use std::fs;
use std::path::Path;

use crate::bom::{BomSummary, build_bom, verify_bom_against_tree};
use crate::cpio::{decode_cpio_gzip, encode_cpio_gzip};
use crate::error::{PackageError, Result};
use crate::tree::{DEFAULT_TIMESTAMP, EntryKind, FileTree};
use crate::xar::{PkgSigner, XarChecksum, XarNode, read_xar, write_xar, xml_escape};

/// Options for building a macOS component installer package (`.pkg`).
#[derive(Debug, Clone)]
pub struct PkgOptions {
    /// Reverse-DNS package identifier (e.g. `"com.example.myapp"`).
    pub identifier: String,
    /// Package version string (e.g. `"1.0.0"`).
    pub version: String,
    /// Installation location (e.g. `"/Applications"` or `"/usr/local/bin"`).
    pub install_location: String,
    /// Fixed deterministic timestamp (defaults to [`DEFAULT_TIMESTAMP`]).
    pub timestamp: u64,
    /// Gzip compression level for `Payload` (0..=9, default 6).
    pub compression_level: u32,
    /// XAR TOC & file checksum algorithm (default SHA-1 for broad `pkgutil` compatibility).
    pub checksum: XarChecksum,
    /// Preserve extended attributes via AppleDouble `._` entries in `Payload`.
    pub preserve_xattrs: bool,
    /// Optional distribution wrapper title. When `Some`, builds a product archive
    /// (with a `Distribution` XML and embedded component package) suitable for
    /// Installer.app and Mac App Store workflows.
    pub product_title: Option<String>,
}

impl PkgOptions {
    pub fn new(
        identifier: impl Into<String>,
        version: impl Into<String>,
        install_location: impl Into<String>,
    ) -> Self {
        Self {
            identifier: identifier.into(),
            version: version.into(),
            install_location: install_location.into(),
            timestamp: DEFAULT_TIMESTAMP,
            compression_level: 6,
            checksum: XarChecksum::Sha1,
            preserve_xattrs: true,
            product_title: None,
        }
    }
}

/// Verified metadata and payload summary extracted from a `.pkg` archive.
#[derive(Debug, Clone)]
pub struct PkgInfo {
    pub is_product_archive: bool,
    pub has_signature: bool,
    pub identifier: String,
    pub version: String,
    pub install_location: String,
    pub bom: BomSummary,
    pub payload_tree: FileTree,
}

/// Build a macOS flat `.pkg` (component package, or distribution product archive if
/// `options.product_title` is set) in memory from a [`FileTree`].
///
/// An optional [`PkgSigner`] can be supplied so external signing plugs directly into
/// XAR TOC signing without modifying the packaging pipeline.
pub fn create_pkg_bytes(
    tree: &FileTree,
    options: &PkgOptions,
    signer: Option<&dyn PkgSigner>,
) -> Result<Vec<u8>> {
    validate_pkg_options(options)?;
    tree.validate()?;
    if tree.entries.is_empty() {
        return Err(PackageError::unsupported(
            "cannot create a .pkg with an empty payload",
        ));
    }

    let bom_bytes = build_bom(tree, options.timestamp)?;
    let payload_bytes = encode_cpio_gzip(
        tree,
        options.timestamp,
        options.compression_level,
        options.preserve_xattrs,
    )?;

    let number_of_files = tree.entries.len() + 1; // including root `.`
    let install_bytes: u64 = tree
        .entries
        .iter()
        .map(|e| match &e.kind {
            EntryKind::File(d) => d.len() as u64,
            EntryKind::Symlink(t) => t.len() as u64,
            EntryKind::Directory => 0,
        })
        .sum();
    let install_kbytes = install_bytes.div_ceil(1024);

    let package_info_xml = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <pkg-info format-version=\"2\" identifier=\"{}\" version=\"{}\" install-location=\"{}\" auth=\"root\" overwrite-permissions=\"true\">\n\
         \x20<payload numberOfFiles=\"{number_of_files}\" installKBytes=\"{install_kbytes}\"/>\n\
         </pkg-info>\n",
        xml_escape(&options.identifier),
        xml_escape(&options.version),
        xml_escape(&options.install_location),
    );

    let creation_time = format_iso8601_utc(options.timestamp);

    let nodes = if let Some(ref title) = options.product_title {
        let comp_name = format!("{}.pkg", sanitize_component_name(&options.identifier));
        let dist_xml = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
             <installer-gui-script minSpecVersion=\"2\">\n\
             \x20<title>{}</title>\n\
             \x20<options customize=\"never\" require-scripts=\"false\" hostArchitectures=\"x86_64,arm64\"/>\n\
             \x20<choices-outline>\n\
             \x20\x20<line choice=\"default\">\n\
             \x20\x20\x20<line choice=\"{}\"/>\n\
             \x20\x20</line>\n\
             \x20</choices-outline>\n\
             \x20<choice id=\"default\"/>\n\
             \x20<choice id=\"{}\" visible=\"false\">\n\
             \x20\x20<pkg-ref id=\"{}\"/>\n\
             \x20</choice>\n\
             \x20<pkg-ref id=\"{}\" version=\"{}\" onConclusion=\"none\" installKBytes=\"{install_kbytes}\">#{}</pkg-ref>\n\
             </installer-gui-script>\n",
            xml_escape(title),
            xml_escape(&options.identifier),
            xml_escape(&options.identifier),
            xml_escape(&options.identifier),
            xml_escape(&options.identifier),
            xml_escape(&options.version),
            xml_escape(&comp_name),
        );
        vec![
            XarNode::File {
                name: "Distribution".to_string(),
                data: dist_xml.into_bytes(),
            },
            XarNode::Directory {
                name: comp_name,
                children: vec![
                    XarNode::File {
                        name: "Bom".to_string(),
                        data: bom_bytes,
                    },
                    XarNode::File {
                        name: "PackageInfo".to_string(),
                        data: package_info_xml.into_bytes(),
                    },
                    XarNode::File {
                        name: "Payload".to_string(),
                        data: payload_bytes,
                    },
                ],
            },
        ]
    } else {
        vec![
            XarNode::File {
                name: "Bom".to_string(),
                data: bom_bytes,
            },
            XarNode::File {
                name: "PackageInfo".to_string(),
                data: package_info_xml.into_bytes(),
            },
            XarNode::File {
                name: "Payload".to_string(),
                data: payload_bytes,
            },
        ]
    };

    write_xar(&nodes, options.checksum, &creation_time, signer)
}

/// Package a file or directory on disk into a macOS `.pkg` file.
pub fn create_pkg_file(
    input: &Path,
    output: &Path,
    include_root_name: bool,
    options: &PkgOptions,
    signer: Option<&dyn PkgSigner>,
) -> Result<()> {
    let tree = FileTree::from_path(input, include_root_name)?;
    let bytes = create_pkg_bytes(&tree, options, signer)?;
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| PackageError::io(format!("create dir {}", parent.display()), e))?;
    }
    fs::write(output, bytes)
        .map_err(|e| PackageError::io(format!("write PKG {}", output.display()), e))
}

/// Strictly verify a macOS `.pkg` (component or product archive), checking XAR TOC
/// and file checksums, `PackageInfo`, `Bom`, and gzipped `Payload` cpio integrity.
pub fn verify_pkg(bytes: &[u8]) -> Result<PkgInfo> {
    let xar = read_xar(bytes)?;

    let is_product_archive = xar.files.contains_key("Distribution");
    if is_product_archive {
        let dist_bytes = &xar.files["Distribution"];
        let dist_str = std::str::from_utf8(dist_bytes)
            .map_err(|_| PackageError::invalid_format("PKG", "Distribution is not UTF-8"))?;
        crate::xml::validate_well_formed_xml(dist_str, "installer-gui-script", "PKG")?;
    }
    let (pkg_info_bytes, bom_bytes, payload_bytes) = if is_product_archive {
        let pkg_info_key = xar
            .files
            .keys()
            .find(|k| k.ends_with("/PackageInfo"))
            .cloned()
            .ok_or_else(|| {
                PackageError::invalid_format("PKG", "product archive missing component PackageInfo")
            })?;
        let comp_prefix = &pkg_info_key[..pkg_info_key.len() - "/PackageInfo".len()];
        let bom_key = format!("{comp_prefix}/Bom");
        let payload_key = format!("{comp_prefix}/Payload");
        let bom = xar.files.get(&bom_key).ok_or_else(|| {
            PackageError::invalid_format("PKG", format!("missing component '{bom_key}'"))
        })?;
        let payload = xar.files.get(&payload_key).ok_or_else(|| {
            PackageError::invalid_format("PKG", format!("missing component '{payload_key}'"))
        })?;
        (&xar.files[&pkg_info_key], bom, payload)
    } else {
        let pkg_info = xar
            .files
            .get("PackageInfo")
            .ok_or_else(|| PackageError::invalid_format("PKG", "missing PackageInfo"))?;
        let bom = xar
            .files
            .get("Bom")
            .ok_or_else(|| PackageError::invalid_format("PKG", "missing Bom"))?;
        let payload = xar
            .files
            .get("Payload")
            .ok_or_else(|| PackageError::invalid_format("PKG", "missing Payload"))?;
        (pkg_info, bom, payload)
    };

    let pkg_info_str = std::str::from_utf8(pkg_info_bytes)
        .map_err(|_| PackageError::invalid_format("PKG", "PackageInfo is not UTF-8"))?;
    crate::xml::validate_well_formed_xml(pkg_info_str, "pkg-info", "PKG")?;
    let pkg_info_tag = extract_tag(pkg_info_str, "pkg-info").ok_or_else(|| {
        PackageError::invalid_format("PKG", "PackageInfo missing <pkg-info> element")
    })?;
    let identifier = crate::xml::unescape_xml(
        &extract_attr(pkg_info_tag, "identifier")
            .ok_or_else(|| PackageError::invalid_format("PKG", "PackageInfo missing identifier"))?,
        "PKG",
    )?;
    let version = crate::xml::unescape_xml(
        &extract_attr(pkg_info_tag, "version")
            .ok_or_else(|| PackageError::invalid_format("PKG", "PackageInfo missing version"))?,
        "PKG",
    )?;
    let install_location = crate::xml::unescape_xml(
        &extract_attr(pkg_info_tag, "install-location").unwrap_or_default(),
        "PKG",
    )?;

    let payload_tree = decode_cpio_gzip(payload_bytes)?;
    let bom = verify_bom_against_tree(bom_bytes, &payload_tree)?;

    Ok(PkgInfo {
        is_product_archive,
        has_signature: xar.has_signature,
        identifier,
        version,
        install_location,
        bom,
        payload_tree,
    })
}

fn validate_pkg_options(options: &PkgOptions) -> Result<()> {
    if options.identifier.trim().is_empty() {
        return Err(PackageError::unsupported(
            "PKG identifier must not be empty",
        ));
    }
    crate::xml::validate_xml_chars(&options.identifier, "PKG identifier")?;
    if options.version.trim().is_empty() {
        return Err(PackageError::unsupported("PKG version must not be empty"));
    }
    crate::xml::validate_xml_chars(&options.version, "PKG version")?;
    if !options.install_location.starts_with('/') {
        return Err(PackageError::unsupported(format!(
            "PKG install_location must be an absolute path starting with '/', got {:?}",
            options.install_location
        )));
    }
    crate::xml::validate_xml_chars(&options.install_location, "PKG install_location")?;
    if let Some(ref title) = options.product_title {
        crate::xml::validate_xml_chars(title, "PKG product_title")?;
    }
    Ok(())
}

fn sanitize_component_name(identifier: &str) -> String {
    let last = identifier.rsplit('.').next().unwrap_or(identifier);
    let cleaned: String = last
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "Component".to_string()
    } else {
        cleaned
    }
}

fn extract_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}");
    let start = xml.find(&open)?;
    let end = xml[start..].find('>')? + start + 1;
    Some(&xml[start..end])
}

fn extract_attr(xml: &str, attr: &str) -> Option<String> {
    let needle = format!("{attr}=\"");
    let mut offset = 0;
    while let Some(pos) = xml[offset..].find(&needle) {
        let abs = offset + pos;
        let boundary_ok =
            abs == 0 || matches!(xml.as_bytes()[abs - 1], b' ' | b'\t' | b'\n' | b'\r');
        if boundary_ok {
            let start = abs + needle.len();
            let end = xml[start..].find('"')? + start;
            return Some(xml[start..end].to_string());
        }
        offset = abs + 1;
    }
    None
}

fn format_iso8601_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = (secs % 86_400) as u32;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}
