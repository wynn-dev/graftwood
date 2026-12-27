use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::error::{PackageError, Result};
use crate::macho::{
    PLATFORM_IOSSIMULATOR, PLATFORM_TVOSSIMULATOR, PLATFORM_WATCHOSSIMULATOR,
    PLATFORM_XROSSIMULATOR, inspect_macho,
};
use crate::tree::{DEFAULT_TIMESTAMP, EntryKind, FileTree};
use crate::zip::{ZipOptions, create_zip_bytes, read_zip};

/// Options controlling `.ipa` creation.
#[derive(Debug, Clone)]
pub struct IpaOptions {
    /// Fixed deterministic timestamp (defaults to [`DEFAULT_TIMESTAMP`]).
    pub timestamp: u64,
    /// Deflate compression level (0..=9, default 6).
    pub compression_level: u32,
    /// Preserve extended attributes via `__MACOSX/._...` AppleDouble entries.
    pub preserve_xattrs: bool,
    /// Reject Mach-O binaries inside the bundle that target simulator platforms.
    pub reject_simulator_slices: bool,
}

impl Default for IpaOptions {
    fn default() -> Self {
        Self {
            timestamp: DEFAULT_TIMESTAMP,
            compression_level: 6,
            preserve_xattrs: true,
            reject_simulator_slices: true,
        }
    }
}

/// Summary returned after verifying an `.ipa` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpaInfo {
    /// Name of the primary `.app` bundle inside `Payload/`.
    pub app_name: String,
    /// Bundle identifier extracted from XML `Info.plist` when available.
    pub bundle_identifier: Option<String>,
    /// Executable name extracted from XML `Info.plist` when available.
    pub executable_name: Option<String>,
    /// Total entries inside the IPA.
    pub entry_count: usize,
}

/// Build an `.ipa` archive in memory from an iOS `.app` [`FileTree`] (whose top-level
/// directory is `<AppName>.app`).
pub fn create_ipa_bytes(app_tree: &FileTree, options: &IpaOptions) -> Result<Vec<u8>> {
    validate_ios_app_tree(app_tree, options.reject_simulator_slices)?;
    let payload_tree = app_tree.with_prefix("Payload")?;
    let zip_opts = ZipOptions {
        timestamp: options.timestamp,
        compression_level: options.compression_level,
        preserve_xattrs: options.preserve_xattrs,
    };
    create_zip_bytes(&payload_tree, &zip_opts)
}

/// Package an iOS `.app` bundle directory on disk into an `.ipa` file.
pub fn create_ipa_file(app_bundle: &Path, output: &Path, options: &IpaOptions) -> Result<IpaInfo> {
    let app_name = app_bundle
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| {
            PackageError::invalid_bundle(app_bundle, "bundle path has no valid UTF-8 basename")
        })?;
    if !app_name.ends_with(".app") {
        return Err(PackageError::invalid_bundle(
            app_bundle,
            "IPA input must be a .app bundle directory",
        ));
    }
    let meta = fs::symlink_metadata(app_bundle)
        .map_err(|e| PackageError::io(format!("stat {}", app_bundle.display()), e))?;
    if !meta.is_dir() {
        return Err(PackageError::invalid_bundle(
            app_bundle,
            "IPA input must be a directory",
        ));
    }

    let app_tree = FileTree::from_path(app_bundle, true)?;
    let bytes = create_ipa_bytes(&app_tree, options)?;
    let info = verify_ipa(&bytes)?;
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| PackageError::io(format!("create dir {}", parent.display()), e))?;
    }
    fs::write(output, &bytes)
        .map_err(|e| PackageError::io(format!("write IPA {}", output.display()), e))?;
    Ok(info)
}

/// Strictly verify an `.ipa` archive's ZIP structure, `Payload/<App>.app` layout,
/// `Info.plist`, and Mach-O slices.
pub fn verify_ipa(bytes: &[u8]) -> Result<IpaInfo> {
    let tree = read_zip(bytes)?;
    verify_ipa_tree(&tree)
}

/// Verify an already-parsed [`FileTree`] representing the contents of an `.ipa`.
pub fn verify_ipa_tree(tree: &FileTree) -> Result<IpaInfo> {
    const ALLOWED_TOP_DIRS: &[&str] = &[
        "Payload",
        "Symbols",
        "SwiftSupport",
        "BCSymbolMaps",
        "WatchKitSupport2",
        "MessagesApplicationExtensionSupport",
    ];

    let mut apps = BTreeSet::new();
    for entry in &tree.entries {
        let top = entry.path.split('/').next().unwrap_or("");
        if !ALLOWED_TOP_DIRS.contains(&top) {
            return Err(PackageError::invalid_format(
                "IPA",
                format!("unexpected top-level entry '{top}'"),
            ));
        }
        if let Some(rest) = entry.path.strip_prefix("Payload/") {
            let bundle = rest.split('/').next().unwrap_or("");
            if bundle.ends_with(".app") {
                apps.insert(bundle.to_string());
            }
        }
    }

    if apps.is_empty() {
        return Err(PackageError::invalid_format(
            "IPA",
            "missing Payload/<App>.app bundle",
        ));
    }
    if apps.len() > 1 {
        return Err(PackageError::invalid_format(
            "IPA",
            format!(
                "expected exactly one .app under Payload/, found {}",
                apps.len()
            ),
        ));
    }
    let app_name = apps.into_iter().next().unwrap();

    // Strip Payload/ prefix to run standard iOS bundle checks.
    let mut app_entries = Vec::new();
    let app_prefix = format!("Payload/{app_name}");
    for entry in &tree.entries {
        if entry.path == app_prefix || entry.path.starts_with(&format!("{app_prefix}/")) {
            let mut stripped = entry.clone();
            stripped.path = entry.path["Payload/".len()..].to_string();
            app_entries.push(stripped);
        }
    }
    let app_tree = FileTree {
        entries: app_entries,
    };
    let (bundle_identifier, executable_name) = validate_ios_app_tree(&app_tree, true)?;

    Ok(IpaInfo {
        app_name,
        bundle_identifier,
        executable_name,
        entry_count: tree.entries.len(),
    })
}

fn validate_ios_app_tree(
    tree: &FileTree,
    reject_simulator_slices: bool,
) -> Result<(Option<String>, Option<String>)> {
    tree.validate()?;
    let mut top_dirs = BTreeSet::new();
    for entry in &tree.entries {
        let top = entry.path.split('/').next().unwrap_or("");
        top_dirs.insert(top);
    }
    if top_dirs.len() != 1 {
        return Err(PackageError::invalid_bundle(
            ".",
            "expected exactly one top-level .app directory",
        ));
    }
    let app_name = *top_dirs.iter().next().unwrap();
    if !app_name.ends_with(".app") {
        return Err(PackageError::invalid_bundle(
            app_name,
            "top-level bundle directory must end with .app",
        ));
    }

    let info_plist_path = format!("{app_name}/Info.plist");
    let macos_plist_path = format!("{app_name}/Contents/Info.plist");
    let plist_entry = tree.entries.iter().find(|e| e.path == info_plist_path);
    let plist_bytes = match plist_entry {
        Some(e) => match &e.kind {
            EntryKind::File(data) if !data.is_empty() => data.as_slice(),
            _ => {
                return Err(PackageError::invalid_bundle(
                    app_name,
                    "Info.plist must be a non-empty regular file",
                ));
            }
        },
        None => {
            if tree.entries.iter().any(|e| e.path == macos_plist_path) {
                return Err(PackageError::invalid_bundle(
                    app_name,
                    "bundle has macOS Contents/Info.plist layout instead of iOS <App>.app/Info.plist",
                ));
            }
            return Err(PackageError::invalid_bundle(
                app_name,
                "missing Info.plist at bundle root",
            ));
        }
    };

    let (bundle_id, executable_name) = parse_plist_keys(plist_bytes, app_name)?;

    if let Some(ref exe) = executable_name {
        let exe_path = format!("{app_name}/{exe}");
        let exe_entry = tree
            .entries
            .iter()
            .find(|e| e.path == exe_path)
            .ok_or_else(|| {
                PackageError::invalid_bundle(
                    app_name,
                    format!("CFBundleExecutable '{exe}' not found at '{exe_path}'"),
                )
            })?;
        match &exe_entry.kind {
            EntryKind::File(data) => {
                if data.is_empty() {
                    return Err(PackageError::invalid_bundle(
                        app_name,
                        format!("executable '{exe}' is empty"),
                    ));
                }
                if looks_like_macho(data) {
                    let info = inspect_macho(data)?;
                    if reject_simulator_slices {
                        for slice in &info.slices {
                            if matches!(
                                slice.platform,
                                Some(
                                    PLATFORM_IOSSIMULATOR
                                        | PLATFORM_TVOSSIMULATOR
                                        | PLATFORM_WATCHOSSIMULATOR
                                        | PLATFORM_XROSSIMULATOR
                                )
                            ) {
                                return Err(PackageError::invalid_bundle(
                                    app_name,
                                    format!(
                                        "executable '{exe}' contains a simulator slice ({}); device .ipa cannot contain simulator binaries",
                                        slice.arch_name()
                                    ),
                                ));
                            }
                        }
                    }
                }
            }
            _ => {
                return Err(PackageError::invalid_bundle(
                    app_name,
                    format!("CFBundleExecutable '{exe}' is not a regular file"),
                ));
            }
        }
    }

    Ok((bundle_id, executable_name))
}

fn looks_like_macho(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let m_be = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let m_le = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    matches!(m_be, crate::macho::FAT_MAGIC | crate::macho::FAT_MAGIC_64)
        || matches!(
            m_le,
            crate::macho::MH_MAGIC
                | crate::macho::MH_MAGIC_64
                | crate::macho::MH_CIGAM
                | crate::macho::MH_CIGAM_64
        )
}

fn parse_plist_keys(bytes: &[u8], app_name: &str) -> Result<(Option<String>, Option<String>)> {
    // Accept binary plist (bplist00) after validating magic + trailer length,
    // or XML plist where we extract CFBundleIdentifier and CFBundleExecutable.
    if bytes.starts_with(b"bplist00") {
        if bytes.len() < 40 {
            return Err(PackageError::invalid_bundle(
                app_name,
                "truncated binary Info.plist",
            ));
        }
        return Ok((None, None));
    }

    let text = std::str::from_utf8(bytes).map_err(|_| {
        PackageError::invalid_bundle(
            app_name,
            "Info.plist is neither bplist00 nor valid UTF-8 XML",
        )
    })?;
    if !text.contains("<plist") || !text.contains("<dict") {
        return Err(PackageError::invalid_bundle(
            app_name,
            "Info.plist is not a valid XML property list",
        ));
    }

    let bundle_id = extract_xml_plist_string(text, "CFBundleIdentifier");
    let executable = extract_xml_plist_string(text, "CFBundleExecutable");
    Ok((bundle_id, executable))
}

pub(crate) fn extract_xml_plist_string(xml: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let idx = xml.find(&needle)?;
    let rest = &xml[idx + needle.len()..];
    let trimmed = rest.trim_start();
    let after_open = trimmed.strip_prefix("<string>")?;
    let end = after_open.find("</string>")?;
    Some(after_open[..end].to_string())
}
