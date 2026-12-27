use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::error::{PackageError, Result};
use crate::macho::{
    CPU_TYPE_ARM, CPU_TYPE_ARM64, CPU_TYPE_ARM64_32, FAT_MAGIC, FAT_MAGIC_64, MH_CIGAM, MH_CIGAM_64,
    MH_EXECUTE, MH_MAGIC, MH_MAGIC_64, PLATFORM_IOS, PLATFORM_IOSSIMULATOR, PLATFORM_MACCATALYST,
    PLATFORM_MACOS, PLATFORM_TVOSSIMULATOR, PLATFORM_WATCHOSSIMULATOR, PLATFORM_XROSSIMULATOR, inspect_macho,
};
use crate::tree::{DEFAULT_TIMESTAMP, EntryKind, FileTree};
use crate::xml::{unescape_xml, validate_well_formed_xml};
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
        .ok_or_else(|| PackageError::invalid_bundle(app_bundle, "bundle path has no valid UTF-8 basename"))?;
    if !app_name.ends_with(".app") {
        return Err(PackageError::invalid_bundle(app_bundle, "IPA input must be a .app bundle directory"));
    }
    let meta = fs::symlink_metadata(app_bundle)
        .map_err(|e| PackageError::io(format!("stat {}", app_bundle.display()), e))?;
    if !meta.is_dir() {
        return Err(PackageError::invalid_bundle(app_bundle, "IPA input must be a directory"));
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
    fs::write(output, &bytes).map_err(|e| PackageError::io(format!("write IPA {}", output.display()), e))?;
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
            return Err(PackageError::invalid_format("IPA", format!("unexpected top-level entry '{top}'")));
        }
        if let Some(rest) = entry.path.strip_prefix("Payload/") {
            let bundle = rest.split('/').next().unwrap_or("");
            if bundle.ends_with(".app") {
                apps.insert(bundle.to_string());
            }
        }
    }

    if apps.is_empty() {
        return Err(PackageError::invalid_format("IPA", "missing Payload/<App>.app bundle"));
    }
    if apps.len() > 1 {
        return Err(PackageError::invalid_format(
            "IPA",
            format!("expected exactly one .app under Payload/, found {}", apps.len()),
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
    let app_tree = FileTree { entries: app_entries };
    let (bundle_identifier, executable_name) = validate_ios_app_tree(&app_tree, true)?;

    Ok(IpaInfo { app_name, bundle_identifier, executable_name, entry_count: tree.entries.len() })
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
        return Err(PackageError::invalid_bundle(".", "expected exactly one top-level .app directory"));
    }
    let app_name = *top_dirs.iter().next().unwrap();
    if !app_name.ends_with(".app") {
        return Err(PackageError::invalid_bundle(app_name, "top-level bundle directory must end with .app"));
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
            return Err(PackageError::invalid_bundle(app_name, "missing Info.plist at bundle root"));
        }
    };

    let (bundle_id, executable_name) = parse_plist_keys(plist_bytes, app_name)?;

    let exe = executable_name
        .as_deref()
        .ok_or_else(|| PackageError::invalid_bundle(app_name, "Info.plist missing CFBundleExecutable"))?;
    if exe.is_empty() || exe.contains('/') || exe == "." || exe == ".." {
        return Err(PackageError::invalid_bundle(app_name, format!("invalid CFBundleExecutable '{exe}'")));
    }

    let exe_path = format!("{app_name}/{exe}");
    let exe_entry = tree.entries.iter().find(|e| e.path == exe_path).ok_or_else(|| {
        PackageError::invalid_bundle(
            app_name,
            format!("CFBundleExecutable '{exe}' not found at '{exe_path}'"),
        )
    })?;
    if (exe_entry.mode & 0o111) == 0 {
        return Err(PackageError::invalid_bundle(
            app_name,
            format!("CFBundleExecutable '{exe}' is not marked executable (mode {:04o})", exe_entry.mode),
        ));
    }
    match &exe_entry.kind {
        EntryKind::File(data) => {
            let info = inspect_macho(data).map_err(|e| {
                PackageError::invalid_bundle(
                    app_name,
                    format!("CFBundleExecutable '{exe}' is not a valid Mach-O executable: {e}"),
                )
            })?;
            for slice in &info.slices {
                if slice.filetype != MH_EXECUTE {
                    return Err(PackageError::invalid_bundle(
                        app_name,
                        format!(
                            "CFBundleExecutable '{exe}' slice ({}) is not an executable Mach-O (filetype={})",
                            slice.arch_name(),
                            slice.filetype
                        ),
                    ));
                }
                validate_ios_device_slice(app_name, &exe_path, slice, reject_simulator_slices)?;
            }
        }
        _ => {
            return Err(PackageError::invalid_bundle(
                app_name,
                format!("CFBundleExecutable '{exe}' is not a regular file"),
            ));
        }
    }

    // Validate every embedded Mach-O binary (frameworks, dylibs, app extensions, plugins).
    for entry in &tree.entries {
        if entry.path == exe_path {
            continue;
        }
        if let EntryKind::File(data) = &entry.kind
            && looks_like_macho(data)
        {
            let info = inspect_macho(data).map_err(|e| {
                PackageError::invalid_bundle(
                    app_name,
                    format!("embedded Mach-O '{}' is invalid: {e}", entry.path),
                )
            })?;
            for slice in &info.slices {
                validate_ios_device_slice(app_name, &entry.path, slice, reject_simulator_slices)?;
            }
        }
    }

    Ok((bundle_id, executable_name))
}

fn validate_ios_device_slice(
    app_name: &str,
    binary_path: &str,
    slice: &crate::macho::MachOSliceInfo,
    reject_simulator_slices: bool,
) -> Result<()> {
    if !reject_simulator_slices {
        return Ok(());
    }
    match slice.platform {
        Some(
            PLATFORM_IOSSIMULATOR
            | PLATFORM_TVOSSIMULATOR
            | PLATFORM_WATCHOSSIMULATOR
            | PLATFORM_XROSSIMULATOR,
        ) => Err(PackageError::invalid_bundle(
            app_name,
            format!(
                "binary '{binary_path}' contains a simulator slice ({}); device .ipa cannot contain simulator binaries",
                slice.arch_name()
            ),
        )),
        Some(PLATFORM_MACOS | PLATFORM_MACCATALYST) => Err(PackageError::invalid_bundle(
            app_name,
            format!(
                "binary '{binary_path}' targets macOS/Catalyst ({}); device .ipa requires iOS device binaries",
                slice.arch_name()
            ),
        )),
        Some(PLATFORM_IOS) => Ok(()),
        Some(other) => Err(PackageError::invalid_bundle(
            app_name,
            format!(
                "binary '{binary_path}' targets unsupported platform {other} ({}); device .ipa requires iOS device binaries",
                slice.arch_name()
            ),
        )),
        None => {
            if matches!(slice.cputype, CPU_TYPE_ARM64 | CPU_TYPE_ARM64_32 | CPU_TYPE_ARM) {
                Ok(())
            } else {
                Err(PackageError::invalid_bundle(
                    app_name,
                    format!(
                        "binary '{binary_path}' has non-ARM architecture ({}) without an iOS device platform tag",
                        slice.arch_name()
                    ),
                ))
            }
        }
    }
}

fn looks_like_macho(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let m_be = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let m_le = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if matches!(m_le, MH_MAGIC | MH_MAGIC_64 | MH_CIGAM | MH_CIGAM_64) {
        return true;
    }
    if m_be == FAT_MAGIC_64 {
        return true;
    }
    if m_be == FAT_MAGIC {
        if data.len() < 8 {
            return true;
        }
        // Disambiguate Java .class (0xCAFEBABE + u16 minor + u16 major) from Fat Mach-O
        // (0xCAFEBABE + u32 nfat_arch). Per JVMS §4.1, major versions 45..=55 allow any
        // minor version, while major >= 56 allows minor 0 or 0xFFFF. Any nfat_arch in
        // 0..45 (including damaged counts 0 or 33..44) has major < 45 and cannot be a
        // Java class file, so it is forwarded to inspect_macho.
        let minor = u16::from_be_bytes([data[4], data[5]]);
        let major = u16::from_be_bytes([data[6], data[7]]);
        let is_java_class = data.len() >= 10
            && ((45..=55).contains(&major) || (major >= 56 && (minor == 0 || minor == 0xFFFF)));
        return !is_java_class;
    }
    false
}

fn parse_plist_keys(bytes: &[u8], app_name: &str) -> Result<(Option<String>, Option<String>)> {
    if bytes.starts_with(b"bplist00") {
        return parse_bplist00_keys(bytes, app_name);
    }

    let text = std::str::from_utf8(bytes).map_err(|_| {
        PackageError::invalid_bundle(app_name, "Info.plist is neither bplist00 nor valid UTF-8 XML")
    })?;
    validate_well_formed_xml(text, "plist", "IPA Info.plist")
        .map_err(|e| PackageError::invalid_bundle(app_name, format!("malformed XML Info.plist: {e}")))?;

    parse_xml_plist_root_dict(text, app_name)
}

fn skip_xml_trivia(xml: &str, i: &mut usize) {
    let bytes = xml.as_bytes();
    let len = bytes.len();
    loop {
        while *i < len && bytes[*i].is_ascii_whitespace() {
            *i += 1;
        }
        if xml[*i..].starts_with("<!--") {
            if let Some(end) = xml[*i + 4..].find("-->") {
                *i += 4 + end + 3;
                continue;
            }
        } else if xml[*i..].starts_with("<?") {
            if let Some(end) = xml[*i + 2..].find("?>") {
                *i += 2 + end + 2;
                continue;
            }
        } else if xml[*i..].starts_with("<!DOCTYPE") {
            let mut depth = 0usize;
            let mut quote: Option<u8> = None;
            while *i < len {
                let b = bytes[*i];
                if let Some(q) = quote {
                    if b == q {
                        quote = None;
                    }
                } else if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'<' {
                    depth += 1;
                } else if b == b'>' {
                    depth -= 1;
                    *i += 1;
                    if depth == 0 {
                        break;
                    }
                    continue;
                }
                *i += 1;
            }
            continue;
        }
        break;
    }
}

/// Read an XML opening tag at `*i` (which must point to `<` of a start/empty element),
/// advancing `*i` past `>` and returning `(tag_name, is_self_closing)`.
fn read_open_tag<'a>(xml: &'a str, i: &mut usize, app_name: &str) -> Result<(&'a str, bool)> {
    let bytes = xml.as_bytes();
    let len = bytes.len();
    if *i >= len || bytes[*i] != b'<' || xml[*i..].starts_with("</") {
        return Err(PackageError::invalid_bundle(app_name, "expected XML start tag in Info.plist"));
    }
    *i += 1;
    let name_start = *i;
    while *i < len && !bytes[*i].is_ascii_whitespace() && bytes[*i] != b'>' && bytes[*i] != b'/' {
        *i += 1;
    }
    let name = &xml[name_start..*i];
    let mut quote: Option<u8> = None;
    while *i < len {
        let b = bytes[*i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            *i += 1;
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
            *i += 1;
        } else if xml[*i..].starts_with("/>") {
            *i += 2;
            return Ok((name, true));
        } else if b == b'>' {
            *i += 1;
            return Ok((name, false));
        } else {
            *i += 1;
        }
    }
    Err(PackageError::invalid_bundle(app_name, format!("unterminated XML tag <{name}> in Info.plist")))
}

const MAX_PLIST_DEPTH: usize = 128;

/// Consume a closing XML tag `</expected[ \t\r\n]*>` if present at `*i`.
/// Returns `Ok(false)` when `*i` does not start with `</`.
fn try_consume_close_tag(xml: &str, i: &mut usize, expected: &str, app_name: &str) -> Result<bool> {
    if !xml[*i..].starts_with("</") {
        return Ok(false);
    }
    let bytes = xml.as_bytes();
    let len = bytes.len();
    let mut pos = *i + 2;
    let name_start = pos;
    while pos < len && !bytes[pos].is_ascii_whitespace() && bytes[pos] != b'>' {
        pos += 1;
    }
    let name = &xml[name_start..pos];
    while pos < len && matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n') {
        pos += 1;
    }
    if pos >= len || bytes[pos] != b'>' {
        return Err(PackageError::invalid_bundle(app_name, "unterminated closing tag in Info.plist"));
    }
    if name != expected {
        return Err(PackageError::invalid_bundle(
            app_name,
            format!("expected </{expected}>, found </{name}> in Info.plist"),
        ));
    }
    *i = pos + 1;
    Ok(true)
}

/// Read text/CDATA content of a leaf XML element (ignoring nested comments) up to `</tag>`.
fn read_leaf_element_text(xml: &str, i: &mut usize, tag: &str, app_name: &str) -> Result<String> {
    let bytes = xml.as_bytes();
    let len = bytes.len();
    let mut out = String::new();
    while *i < len {
        if bytes[*i] == b'<' {
            if xml[*i..].starts_with("<!--") {
                let end = xml[*i + 4..].find("-->").ok_or_else(|| {
                    PackageError::invalid_bundle(app_name, "unterminated comment in Info.plist")
                })?;
                *i += 4 + end + 3;
            } else if xml[*i..].starts_with("<![CDATA[") {
                let end = xml[*i + 9..].find("]]>").ok_or_else(|| {
                    PackageError::invalid_bundle(app_name, "unterminated CDATA in Info.plist")
                })?;
                out.push_str(&xml[*i + 9..*i + 9 + end]);
                *i += 9 + end + 3;
            } else if try_consume_close_tag(xml, i, tag, app_name)? {
                return Ok(out);
            } else {
                return Err(PackageError::invalid_bundle(
                    app_name,
                    format!("unexpected nested element inside <{tag}> in Info.plist"),
                ));
            }
        } else {
            let start = *i;
            while *i < len && bytes[*i] != b'<' {
                *i += 1;
            }
            let unescaped = unescape_xml(&xml[start..*i], "IPA Info.plist")
                .map_err(|e| PackageError::invalid_bundle(app_name, e.to_string()))?;
            out.push_str(&unescaped);
        }
    }
    Err(PackageError::invalid_bundle(app_name, format!("unclosed <{tag}> in Info.plist")))
}

enum XmlPlistValue {
    String(String),
    Other,
}

fn validate_plist_integer(s: &str, app_name: &str) -> Result<()> {
    if s.is_empty() {
        return Err(PackageError::invalid_bundle(app_name, "empty <integer> in Info.plist"));
    }
    let rest = s.strip_prefix(['+', '-']).unwrap_or(s);
    if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        if hex.is_empty()
            || !hex.bytes().all(|b| b.is_ascii_hexdigit())
            || u128::from_str_radix(hex, 16).is_err()
        {
            return Err(PackageError::invalid_bundle(
                app_name,
                format!("invalid hex <integer> '{s}' in Info.plist"),
            ));
        }
        return Ok(());
    }
    if rest.is_empty()
        || !rest.bytes().all(|b| b.is_ascii_digit())
        || (s.parse::<i128>().is_err() && s.parse::<u128>().is_err())
    {
        return Err(PackageError::invalid_bundle(app_name, format!("invalid <integer> '{s}' in Info.plist")));
    }
    Ok(())
}

fn validate_plist_real(s: &str, app_name: &str) -> Result<()> {
    if s.is_empty() || s.parse::<f64>().is_err() {
        return Err(PackageError::invalid_bundle(app_name, format!("invalid <real> '{s}' in Info.plist")));
    }
    Ok(())
}

fn validate_plist_base64(s: &str, app_name: &str) -> Result<()> {
    let clean: Vec<u8> = s.bytes().filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n')).collect();
    if !clean.len().is_multiple_of(4) {
        return Err(PackageError::invalid_bundle(app_name, "invalid base64 length in Info.plist <data>"));
    }
    let pad = clean.iter().rev().take_while(|&&b| b == b'=').count();
    if pad > 2 {
        return Err(PackageError::invalid_bundle(app_name, "invalid base64 padding in Info.plist <data>"));
    }
    let body = &clean[..clean.len() - pad];
    if !body.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/') {
        return Err(PackageError::invalid_bundle(app_name, "invalid base64 character in Info.plist <data>"));
    }
    Ok(())
}

fn validate_plist_date(s: &str, app_name: &str) -> Result<()> {
    let without_z = s.strip_suffix('Z').ok_or_else(|| {
        PackageError::invalid_bundle(app_name, format!("invalid <date> '{s}' in Info.plist"))
    })?;
    let main = match without_z.split_once('.') {
        Some((m, frac)) => {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return Err(PackageError::invalid_bundle(
                    app_name,
                    format!("invalid <date> '{s}' in Info.plist"),
                ));
            }
            m
        }
        None => without_z,
    };
    let b = main.as_bytes();
    let valid_shape = b.len() == 19
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18].iter().all(|&idx| b[idx].is_ascii_digit());
    if !valid_shape {
        return Err(PackageError::invalid_bundle(app_name, format!("invalid <date> '{s}' in Info.plist")));
    }
    let year: u32 = main[0..4].parse().unwrap_or(0);
    let month: u32 = main[5..7].parse().unwrap_or(0);
    let day: u32 = main[8..10].parse().unwrap_or(0);
    let hour: u32 = main[11..13].parse().unwrap_or(99);
    let minute: u32 = main[14..16].parse().unwrap_or(99);
    let second: u32 = main[17..19].parse().unwrap_or(99);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400) {
                29
            } else {
                28
            }
        }
        _ => 0,
    };
    if year == 0 || day == 0 || day > max_day || hour > 23 || minute > 59 || second > 59 {
        return Err(PackageError::invalid_bundle(app_name, format!("invalid <date> '{s}' in Info.plist")));
    }
    Ok(())
}

/// Strictly parse and validate any XML Property List value element according to
/// Apple's PropertyList-1.0 DTD.
fn parse_xml_plist_value(xml: &str, i: &mut usize, depth: usize, app_name: &str) -> Result<XmlPlistValue> {
    if depth > MAX_PLIST_DEPTH {
        return Err(PackageError::invalid_bundle(app_name, "XML Info.plist nesting exceeds limit"));
    }
    let (tag, empty) = read_open_tag(xml, i, app_name)?;
    match tag {
        "string" => {
            let val = if empty { String::new() } else { read_leaf_element_text(xml, i, "string", app_name)? };
            Ok(XmlPlistValue::String(val))
        }
        "dict" => {
            if !empty {
                loop {
                    skip_xml_trivia(xml, i);
                    if try_consume_close_tag(xml, i, "dict", app_name)? {
                        break;
                    }
                    let (ktag, kempty) = read_open_tag(xml, i, app_name)?;
                    if ktag != "key" {
                        return Err(PackageError::invalid_bundle(
                            app_name,
                            format!("expected <key> in Info.plist <dict>, got <{ktag}>"),
                        ));
                    }
                    let key =
                        if kempty { String::new() } else { read_leaf_element_text(xml, i, "key", app_name)? };
                    skip_xml_trivia(xml, i);
                    if xml[*i..].starts_with("</") {
                        return Err(PackageError::invalid_bundle(
                            app_name,
                            format!("Info.plist <key>{key}</key> is missing a value element"),
                        ));
                    }
                    parse_xml_plist_value(xml, i, depth + 1, app_name)?;
                }
            }
            Ok(XmlPlistValue::Other)
        }
        "array" => {
            if !empty {
                loop {
                    skip_xml_trivia(xml, i);
                    if try_consume_close_tag(xml, i, "array", app_name)? {
                        break;
                    }
                    parse_xml_plist_value(xml, i, depth + 1, app_name)?;
                }
            }
            Ok(XmlPlistValue::Other)
        }
        "true" | "false" => {
            if !empty {
                let body = read_leaf_element_text(xml, i, tag, app_name)?;
                if !body.is_empty() {
                    return Err(PackageError::invalid_bundle(
                        app_name,
                        format!("<{tag}> element in Info.plist must be empty"),
                    ));
                }
            }
            Ok(XmlPlistValue::Other)
        }
        "integer" => {
            if empty {
                return Err(PackageError::invalid_bundle(app_name, "empty <integer> in Info.plist"));
            }
            let raw = read_leaf_element_text(xml, i, "integer", app_name)?;
            validate_plist_integer(raw.trim(), app_name)?;
            Ok(XmlPlistValue::Other)
        }
        "real" => {
            if empty {
                return Err(PackageError::invalid_bundle(app_name, "empty <real> in Info.plist"));
            }
            let raw = read_leaf_element_text(xml, i, "real", app_name)?;
            validate_plist_real(raw.trim(), app_name)?;
            Ok(XmlPlistValue::Other)
        }
        "data" => {
            if !empty {
                let raw = read_leaf_element_text(xml, i, "data", app_name)?;
                validate_plist_base64(&raw, app_name)?;
            }
            Ok(XmlPlistValue::Other)
        }
        "date" => {
            if empty {
                return Err(PackageError::invalid_bundle(app_name, "empty <date> in Info.plist"));
            }
            let raw = read_leaf_element_text(xml, i, "date", app_name)?;
            validate_plist_date(raw.trim(), app_name)?;
            Ok(XmlPlistValue::Other)
        }
        _ => Err(PackageError::invalid_bundle(
            app_name,
            format!("unsupported XML plist element <{tag}> in Info.plist"),
        )),
    }
}

/// Strictly parse and validate the direct root `<dict>` child of `<plist>`, returning
/// `(CFBundleIdentifier, CFBundleExecutable)` while validating all nested plist values
/// and rejecting duplicate or non-string executable/identifier declarations.
fn parse_xml_plist_root_dict(xml: &str, app_name: &str) -> Result<(Option<String>, Option<String>)> {
    let mut i = if xml.starts_with('\u{FEFF}') { 3 } else { 0 };
    skip_xml_trivia(xml, &mut i);
    let (root_name, root_empty) = read_open_tag(xml, &mut i, app_name)?;
    if root_name != "plist" || root_empty {
        return Err(PackageError::invalid_bundle(app_name, "XML Info.plist missing non-empty <plist> root"));
    }

    skip_xml_trivia(xml, &mut i);
    let (child_name, dict_empty) = read_open_tag(xml, &mut i, app_name)?;
    if child_name != "dict" {
        return Err(PackageError::invalid_bundle(
            app_name,
            format!("XML Info.plist root object must be <dict>, got <{child_name}>"),
        ));
    }

    let mut bundle_id: Option<String> = None;
    let mut executable: Option<String> = None;
    let mut saw_bundle_id = false;
    let mut saw_executable = false;

    if !dict_empty {
        loop {
            skip_xml_trivia(xml, &mut i);
            if try_consume_close_tag(xml, &mut i, "dict", app_name)? {
                break;
            }
            let (ktag, kempty) = read_open_tag(xml, &mut i, app_name)?;
            if ktag != "key" {
                return Err(PackageError::invalid_bundle(
                    app_name,
                    format!("expected <key> in Info.plist root <dict>, got <{ktag}>"),
                ));
            }
            let key =
                if kempty { String::new() } else { read_leaf_element_text(xml, &mut i, "key", app_name)? };

            skip_xml_trivia(xml, &mut i);
            if xml[i..].starts_with("</") {
                return Err(PackageError::invalid_bundle(
                    app_name,
                    format!("Info.plist <key>{key}</key> is missing a value element"),
                ));
            }
            let val = parse_xml_plist_value(xml, &mut i, 1, app_name)?;
            if key == "CFBundleExecutable" {
                if saw_executable {
                    return Err(PackageError::invalid_bundle(
                        app_name,
                        "duplicate CFBundleExecutable key in Info.plist",
                    ));
                }
                saw_executable = true;
                match val {
                    XmlPlistValue::String(s) => executable = Some(s),
                    XmlPlistValue::Other => {
                        return Err(PackageError::invalid_bundle(
                            app_name,
                            "CFBundleExecutable in Info.plist must be a string",
                        ));
                    }
                }
            } else if key == "CFBundleIdentifier" {
                if saw_bundle_id {
                    return Err(PackageError::invalid_bundle(
                        app_name,
                        "duplicate CFBundleIdentifier key in Info.plist",
                    ));
                }
                saw_bundle_id = true;
                match val {
                    XmlPlistValue::String(s) => bundle_id = Some(s),
                    XmlPlistValue::Other => {
                        return Err(PackageError::invalid_bundle(
                            app_name,
                            "CFBundleIdentifier in Info.plist must be a string",
                        ));
                    }
                }
            }
        }
    }

    skip_xml_trivia(xml, &mut i);
    if !try_consume_close_tag(xml, &mut i, "plist", app_name)? {
        return Err(PackageError::invalid_bundle(
            app_name,
            "XML Info.plist has extra elements after root <dict>",
        ));
    }
    skip_xml_trivia(xml, &mut i);
    if i != xml.len() {
        return Err(PackageError::invalid_bundle(
            app_name,
            "XML Info.plist has trailing content after </plist>",
        ));
    }
    Ok((bundle_id, executable))
}

fn parse_bplist00_keys(bytes: &[u8], app_name: &str) -> Result<(Option<String>, Option<String>)> {
    if bytes.len() < 40 {
        return Err(PackageError::invalid_bundle(app_name, "truncated binary Info.plist"));
    }
    let trailer = &bytes[bytes.len() - 32..];
    let offset_int_size = trailer[6] as usize;
    let object_ref_size = trailer[7] as usize;
    if !matches!(offset_int_size, 1 | 2 | 4 | 8) || !matches!(object_ref_size, 1 | 2 | 4 | 8) {
        return Err(PackageError::invalid_bundle(app_name, "invalid bplist00 trailer integer sizes"));
    }
    let num_objects = u64::from_be_bytes(trailer[8..16].try_into().unwrap()) as usize;
    let top_object = u64::from_be_bytes(trailer[16..24].try_into().unwrap()) as usize;
    let offset_table_offset = u64::from_be_bytes(trailer[24..32].try_into().unwrap()) as usize;

    let table_bytes = num_objects
        .checked_mul(offset_int_size)
        .ok_or_else(|| PackageError::invalid_bundle(app_name, "bplist00 offset table overflow"))?;
    let table_end = offset_table_offset
        .checked_add(table_bytes)
        .ok_or_else(|| PackageError::invalid_bundle(app_name, "bplist00 offset table overflow"))?;
    if offset_table_offset < 8
        || table_end != bytes.len() - 32
        || num_objects == 0
        || top_object >= num_objects
    {
        return Err(PackageError::invalid_bundle(app_name, "corrupted bplist00 offset table or trailer"));
    }

    let read_be_uint = |off: usize, width: usize| -> Result<usize> {
        let slice = bytes
            .get(off..off + width)
            .ok_or_else(|| PackageError::invalid_bundle(app_name, "truncated bplist00 integer"))?;
        let mut val = 0u64;
        for &b in slice {
            val = (val << 8) | u64::from(b);
        }
        usize::try_from(val).map_err(|_| PackageError::invalid_bundle(app_name, "bplist00 integer overflow"))
    };

    let mut offsets = Vec::with_capacity(num_objects);
    for idx in 0..num_objects {
        let obj_off = read_be_uint(offset_table_offset + idx * offset_int_size, offset_int_size)?;
        if obj_off < 8 || obj_off >= offset_table_offset {
            return Err(PackageError::invalid_bundle(app_name, "bplist00 object offset out of range"));
        }
        offsets.push(obj_off);
    }

    let read_count = |mut pos: usize, low_nibble: u8| -> Result<(usize, usize)> {
        if low_nibble < 0x0F {
            return Ok((low_nibble as usize, pos));
        }
        let int_marker = *bytes
            .get(pos)
            .ok_or_else(|| PackageError::invalid_bundle(app_name, "truncated bplist00 extended length"))?;
        pos += 1;
        if (int_marker & 0xF0) != 0x10 {
            return Err(PackageError::invalid_bundle(app_name, "invalid bplist00 extended length marker"));
        }
        let width = 1usize << (int_marker & 0x0F);
        if width > 8 {
            return Err(PackageError::invalid_bundle(app_name, "unsupported bplist00 extended length width"));
        }
        let val = read_be_uint(pos, width)?;
        Ok((val, pos + width))
    };

    let decode_string = |obj_idx: usize| -> Result<Option<String>> {
        let obj_off = *offsets.get(obj_idx).ok_or_else(|| {
            PackageError::invalid_bundle(app_name, "bplist00 object reference out of range")
        })?;
        let marker = bytes[obj_off];
        let kind = marker & 0xF0;
        let low = marker & 0x0F;
        match kind {
            0x50 | 0x70 => {
                let (char_len, start) = read_count(obj_off + 1, low)?;
                let end = start.checked_add(char_len).ok_or_else(|| {
                    PackageError::invalid_bundle(app_name, "bplist00 ASCII string overflow")
                })?;
                if end > offset_table_offset {
                    return Err(PackageError::invalid_bundle(
                        app_name,
                        "bplist00 ASCII string extends past object table",
                    ));
                }
                let s = std::str::from_utf8(&bytes[start..end]).map_err(|_| {
                    PackageError::invalid_bundle(app_name, "invalid ASCII/UTF-8 string in bplist00")
                })?;
                Ok(Some(s.to_string()))
            }
            0x60 => {
                let (unit_len, start) = read_count(obj_off + 1, low)?;
                let byte_len = unit_len.checked_mul(2).ok_or_else(|| {
                    PackageError::invalid_bundle(app_name, "bplist00 UTF-16 string overflow")
                })?;
                let end = start.checked_add(byte_len).ok_or_else(|| {
                    PackageError::invalid_bundle(app_name, "bplist00 UTF-16 string overflow")
                })?;
                if end > offset_table_offset {
                    return Err(PackageError::invalid_bundle(
                        app_name,
                        "bplist00 UTF-16 string extends past object table",
                    ));
                }
                let units: Vec<u16> = bytes[start..end]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
                let s = String::from_utf16(&units).map_err(|_| {
                    PackageError::invalid_bundle(app_name, "invalid UTF-16 string in bplist00")
                })?;
                Ok(Some(s))
            }
            _ => Ok(None),
        }
    };

    // Validate the entire reachable bplist00 object graph from top_object so broken
    // references, truncated objects, or non-string dictionary keys anywhere in Info.plist
    // are refused.
    let mut visiting = std::collections::BTreeSet::new();
    let mut validated = std::collections::BTreeSet::new();
    validate_bplist_object(
        bytes,
        offset_table_offset,
        &offsets,
        object_ref_size,
        top_object,
        0,
        &mut visiting,
        &mut validated,
        app_name,
    )?;

    let root_off = offsets[top_object];
    let root_marker = bytes[root_off];
    if (root_marker & 0xF0) != 0xD0 {
        return Err(PackageError::invalid_bundle(app_name, "bplist00 root object is not a dictionary"));
    }
    let (pair_count, refs_start) = read_count(root_off + 1, root_marker & 0x0F)?;

    let mut bundle_id = None;
    let mut executable = None;
    for idx in 0..pair_count {
        let key_ref = read_be_uint(refs_start + idx * object_ref_size, object_ref_size)?;
        let val_ref = read_be_uint(refs_start + (pair_count + idx) * object_ref_size, object_ref_size)?;
        let key = decode_string(key_ref)?.ok_or_else(|| {
            PackageError::invalid_bundle(app_name, "bplist00 root dictionary key is not a string")
        })?;
        if key == "CFBundleIdentifier" {
            if bundle_id.is_some() {
                return Err(PackageError::invalid_bundle(
                    app_name,
                    "duplicate CFBundleIdentifier key in binary Info.plist",
                ));
            }
            bundle_id = Some(decode_string(val_ref)?.ok_or_else(|| {
                PackageError::invalid_bundle(
                    app_name,
                    "CFBundleIdentifier in binary Info.plist must be a string",
                )
            })?);
        } else if key == "CFBundleExecutable" {
            if executable.is_some() {
                return Err(PackageError::invalid_bundle(
                    app_name,
                    "duplicate CFBundleExecutable key in binary Info.plist",
                ));
            }
            executable = Some(decode_string(val_ref)?.ok_or_else(|| {
                PackageError::invalid_bundle(
                    app_name,
                    "CFBundleExecutable in binary Info.plist must be a string",
                )
            })?);
        }
    }

    Ok((bundle_id, executable))
}

#[allow(clippy::too_many_arguments)]
fn validate_bplist_object(
    bytes: &[u8],
    offset_table_offset: usize,
    offsets: &[usize],
    object_ref_size: usize,
    obj_idx: usize,
    depth: usize,
    visiting: &mut std::collections::BTreeSet<usize>,
    validated: &mut std::collections::BTreeSet<usize>,
    app_name: &str,
) -> Result<()> {
    if depth > MAX_PLIST_DEPTH {
        return Err(PackageError::invalid_bundle(app_name, "bplist00 nesting exceeds limit"));
    }
    if validated.contains(&obj_idx) {
        return Ok(());
    }
    if !visiting.insert(obj_idx) {
        return Err(PackageError::invalid_bundle(app_name, "cycle in bplist00 object graph"));
    }
    let obj_off = *offsets
        .get(obj_idx)
        .ok_or_else(|| PackageError::invalid_bundle(app_name, "bplist00 object reference out of range"))?;
    let marker = *bytes
        .get(obj_off)
        .ok_or_else(|| PackageError::invalid_bundle(app_name, "truncated bplist00 object"))?;
    let kind = marker & 0xF0;
    let low = marker & 0x0F;

    let read_be_uint = |off: usize, width: usize| -> Result<usize> {
        let slice = bytes
            .get(off..off + width)
            .ok_or_else(|| PackageError::invalid_bundle(app_name, "truncated bplist00 integer"))?;
        let mut val = 0u64;
        for &b in slice {
            val = (val << 8) | u64::from(b);
        }
        usize::try_from(val).map_err(|_| PackageError::invalid_bundle(app_name, "bplist00 integer overflow"))
    };

    let read_count = |mut pos: usize, low_nibble: u8| -> Result<(usize, usize)> {
        if low_nibble < 0x0F {
            return Ok((low_nibble as usize, pos));
        }
        let int_marker = *bytes
            .get(pos)
            .ok_or_else(|| PackageError::invalid_bundle(app_name, "truncated bplist00 extended length"))?;
        pos += 1;
        if (int_marker & 0xF0) != 0x10 {
            return Err(PackageError::invalid_bundle(app_name, "invalid bplist00 extended length marker"));
        }
        let width = 1usize << (int_marker & 0x0F);
        if width > 8 {
            return Err(PackageError::invalid_bundle(app_name, "unsupported bplist00 extended length width"));
        }
        let val = read_be_uint(pos, width)?;
        Ok((val, pos + width))
    };

    match kind {
        0x00 => {
            if !matches!(low, 0x00 | 0x08 | 0x09 | 0x0F) {
                return Err(PackageError::invalid_bundle(
                    app_name,
                    format!("invalid bplist00 singleton marker 0x{marker:02x}"),
                ));
            }
        }
        0x10 => {
            if low > 4 {
                return Err(PackageError::invalid_bundle(app_name, "unsupported bplist00 integer width"));
            }
            let width = 1usize << low;
            if obj_off + 1 + width > offset_table_offset {
                return Err(PackageError::invalid_bundle(app_name, "truncated bplist00 integer"));
            }
        }
        0x20 => {
            if !matches!(low, 2 | 3) {
                return Err(PackageError::invalid_bundle(app_name, "unsupported bplist00 real width"));
            }
            let width = 1usize << low;
            if obj_off + 1 + width > offset_table_offset {
                return Err(PackageError::invalid_bundle(app_name, "truncated bplist00 real"));
            }
        }
        0x30 => {
            if low != 3 || obj_off + 1 + 8 > offset_table_offset {
                return Err(PackageError::invalid_bundle(app_name, "invalid or truncated bplist00 date"));
            }
        }
        0x40 => {
            let (len, start) = read_count(obj_off + 1, low)?;
            if start.checked_add(len).is_none_or(|e| e > offset_table_offset) {
                return Err(PackageError::invalid_bundle(
                    app_name,
                    "bplist00 data extends past object table",
                ));
            }
        }
        0x50 | 0x70 => {
            let (len, start) = read_count(obj_off + 1, low)?;
            let end = start
                .checked_add(len)
                .ok_or_else(|| PackageError::invalid_bundle(app_name, "bplist00 string length overflow"))?;
            if end > offset_table_offset {
                return Err(PackageError::invalid_bundle(
                    app_name,
                    "bplist00 string extends past object table",
                ));
            }
            std::str::from_utf8(&bytes[start..end])
                .map_err(|_| PackageError::invalid_bundle(app_name, "invalid UTF-8 string in bplist00"))?;
        }
        0x60 => {
            let (units, start) = read_count(obj_off + 1, low)?;
            let byte_len = units
                .checked_mul(2)
                .ok_or_else(|| PackageError::invalid_bundle(app_name, "bplist00 UTF-16 length overflow"))?;
            let end = start
                .checked_add(byte_len)
                .ok_or_else(|| PackageError::invalid_bundle(app_name, "bplist00 UTF-16 length overflow"))?;
            if end > offset_table_offset {
                return Err(PackageError::invalid_bundle(
                    app_name,
                    "bplist00 UTF-16 string extends past object table",
                ));
            }
            let u16s: Vec<u16> = bytes[start..end]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16(&u16s)
                .map_err(|_| PackageError::invalid_bundle(app_name, "invalid UTF-16 string in bplist00"))?;
        }
        0x80 => {
            let width = (low as usize) + 1;
            if obj_off + 1 + width > offset_table_offset {
                return Err(PackageError::invalid_bundle(app_name, "truncated bplist00 UID"));
            }
        }
        0xA0 | 0xC0 => {
            let (count, refs_start) = read_count(obj_off + 1, low)?;
            let refs_bytes = count
                .checked_mul(object_ref_size)
                .ok_or_else(|| PackageError::invalid_bundle(app_name, "bplist00 array size overflow"))?;
            if refs_start.checked_add(refs_bytes).is_none_or(|e| e > offset_table_offset) {
                return Err(PackageError::invalid_bundle(
                    app_name,
                    "bplist00 array extends past object table",
                ));
            }
            for i in 0..count {
                let child_ref = read_be_uint(refs_start + i * object_ref_size, object_ref_size)?;
                validate_bplist_object(
                    bytes,
                    offset_table_offset,
                    offsets,
                    object_ref_size,
                    child_ref,
                    depth + 1,
                    visiting,
                    validated,
                    app_name,
                )?;
            }
        }
        0xD0 => {
            let (pair_count, refs_start) = read_count(obj_off + 1, low)?;
            let refs_bytes = pair_count
                .checked_mul(2)
                .and_then(|n| n.checked_mul(object_ref_size))
                .ok_or_else(|| PackageError::invalid_bundle(app_name, "bplist00 dict size overflow"))?;
            if refs_start.checked_add(refs_bytes).is_none_or(|e| e > offset_table_offset) {
                return Err(PackageError::invalid_bundle(
                    app_name,
                    "bplist00 dict extends past object table",
                ));
            }
            for i in 0..pair_count {
                let key_ref = read_be_uint(refs_start + i * object_ref_size, object_ref_size)?;
                let val_ref = read_be_uint(refs_start + (pair_count + i) * object_ref_size, object_ref_size)?;
                let key_off = *offsets.get(key_ref).ok_or_else(|| {
                    PackageError::invalid_bundle(app_name, "bplist00 dictionary key reference out of range")
                })?;
                let key_marker = *bytes.get(key_off).ok_or_else(|| {
                    PackageError::invalid_bundle(app_name, "truncated bplist00 dictionary key object")
                })?;
                if !matches!(key_marker & 0xF0, 0x50 | 0x60 | 0x70) {
                    return Err(PackageError::invalid_bundle(
                        app_name,
                        "bplist00 dictionary key is not a string",
                    ));
                }
                validate_bplist_object(
                    bytes,
                    offset_table_offset,
                    offsets,
                    object_ref_size,
                    key_ref,
                    depth + 1,
                    visiting,
                    validated,
                    app_name,
                )?;
                validate_bplist_object(
                    bytes,
                    offset_table_offset,
                    offsets,
                    object_ref_size,
                    val_ref,
                    depth + 1,
                    visiting,
                    validated,
                    app_name,
                )?;
            }
        }
        _ => {
            return Err(PackageError::invalid_bundle(
                app_name,
                format!("unsupported bplist00 object marker 0x{marker:02x}"),
            ));
        }
    }

    visiting.remove(&obj_idx);
    validated.insert(obj_idx);
    Ok(())
}
