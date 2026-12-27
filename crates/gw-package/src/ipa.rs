use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::error::{PackageError, Result};
use crate::macho::{
    CPU_TYPE_ARM, CPU_TYPE_ARM64, CPU_TYPE_ARM64_32, FAT_MAGIC, FAT_MAGIC_64, MH_CIGAM,
    MH_CIGAM_64, MH_EXECUTE, MH_MAGIC, MH_MAGIC_64, PLATFORM_IOS, PLATFORM_IOSSIMULATOR,
    PLATFORM_MACCATALYST, PLATFORM_MACOS, PLATFORM_TVOSSIMULATOR, PLATFORM_WATCHOSSIMULATOR,
    PLATFORM_XROSSIMULATOR, inspect_macho,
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

    let exe = executable_name.as_deref().ok_or_else(|| {
        PackageError::invalid_bundle(app_name, "Info.plist missing CFBundleExecutable")
    })?;
    if exe.is_empty() || exe.contains('/') || exe == "." || exe == ".." {
        return Err(PackageError::invalid_bundle(
            app_name,
            format!("invalid CFBundleExecutable '{exe}'"),
        ));
    }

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
    if (exe_entry.mode & 0o111) == 0 {
        return Err(PackageError::invalid_bundle(
            app_name,
            format!(
                "CFBundleExecutable '{exe}' is not marked executable (mode {:04o})",
                exe_entry.mode
            ),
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
            if matches!(
                slice.cputype,
                CPU_TYPE_ARM64 | CPU_TYPE_ARM64_32 | CPU_TYPE_ARM
            ) {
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
    if data.len() < 8 {
        return false;
    }
    let m_be = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let m_le = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if matches!(m_be, FAT_MAGIC | FAT_MAGIC_64) {
        // Disambiguate Java .class (0xCAFEBABE with major_version >= 45 in bytes 6..8) from Fat Mach-O.
        let nfat = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        return (1..=64).contains(&nfat);
    }
    matches!(m_le, MH_MAGIC | MH_MAGIC_64 | MH_CIGAM | MH_CIGAM_64)
}

fn parse_plist_keys(bytes: &[u8], app_name: &str) -> Result<(Option<String>, Option<String>)> {
    if bytes.starts_with(b"bplist00") {
        return parse_bplist00_keys(bytes, app_name);
    }

    let text = std::str::from_utf8(bytes).map_err(|_| {
        PackageError::invalid_bundle(
            app_name,
            "Info.plist is neither bplist00 nor valid UTF-8 XML",
        )
    })?;
    validate_well_formed_xml(text, "plist", "IPA Info.plist").map_err(|e| {
        PackageError::invalid_bundle(app_name, format!("malformed XML Info.plist: {e}"))
    })?;

    let dict_body = extract_top_level_dict(text).ok_or_else(|| {
        PackageError::invalid_bundle(app_name, "XML Info.plist missing top-level <dict>")
    })?;
    let pairs = parse_xml_dict_strings(dict_body, app_name)?;
    let bundle_id = pairs.get("CFBundleIdentifier").cloned();
    let executable = pairs.get("CFBundleExecutable").cloned();
    Ok((bundle_id, executable))
}

fn extract_top_level_dict(xml: &str) -> Option<&str> {
    let start_tag = xml.find("<dict>")?;
    let body_start = start_tag + "<dict>".len();
    let mut depth = 1usize;
    let mut cur = body_start;
    while cur < xml.len() {
        let next_open = xml[cur..].find("<dict>");
        let next_close = xml[cur..].find("</dict>");
        match (next_open, next_close) {
            (Some(o), Some(c)) if o < c => {
                depth += 1;
                cur += o + "<dict>".len();
            }
            (_, Some(c)) => {
                depth -= 1;
                if depth == 0 {
                    return Some(&xml[body_start..cur + c]);
                }
                cur += c + "</dict>".len();
            }
            _ => return None,
        }
    }
    None
}

fn parse_xml_dict_strings(
    body: &str,
    app_name: &str,
) -> Result<std::collections::BTreeMap<String, String>> {
    let mut out = std::collections::BTreeMap::new();
    let bytes = body.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut nested_depth = 0usize;

    while i < len {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if body[i..].starts_with("<!--") {
            if let Some(end) = body[i + 4..].find("-->") {
                i += 4 + end + 3;
                continue;
            }
            break;
        }
        if body[i..].starts_with("<dict>") || body[i..].starts_with("<array>") {
            nested_depth += 1;
            i += if body[i..].starts_with("<dict>") {
                6
            } else {
                7
            };
            continue;
        }
        if body[i..].starts_with("</dict>") || body[i..].starts_with("</array>") {
            nested_depth = nested_depth.saturating_sub(1);
            i += if body[i..].starts_with("</dict>") {
                7
            } else {
                8
            };
            continue;
        }
        if nested_depth == 0 && body[i..].starts_with("<key>") {
            let k_start = i + "<key>".len();
            let k_end = body[k_start..].find("</key>").ok_or_else(|| {
                PackageError::invalid_bundle(app_name, "unclosed <key> in Info.plist")
            })?;
            let raw_key = &body[k_start..k_start + k_end];
            let key = unescape_xml(raw_key, "IPA Info.plist")
                .map_err(|e| PackageError::invalid_bundle(app_name, e.to_string()))?;
            i = k_start + k_end + "</key>".len();
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if body[i..].starts_with("<string>") {
                let v_start = i + "<string>".len();
                let v_end = body[v_start..].find("</string>").ok_or_else(|| {
                    PackageError::invalid_bundle(app_name, "unclosed <string> in Info.plist")
                })?;
                let raw_val = &body[v_start..v_start + v_end];
                let val = unescape_xml(raw_val, "IPA Info.plist")
                    .map_err(|e| PackageError::invalid_bundle(app_name, e.to_string()))?;
                out.insert(key, val);
                i = v_start + v_end + "</string>".len();
            } else if body[i..].starts_with("<string/>") {
                out.insert(key, String::new());
                i += "<string/>".len();
            }
            continue;
        }
        i += 1;
    }

    Ok(out)
}

fn parse_bplist00_keys(bytes: &[u8], app_name: &str) -> Result<(Option<String>, Option<String>)> {
    if bytes.len() < 40 {
        return Err(PackageError::invalid_bundle(
            app_name,
            "truncated binary Info.plist",
        ));
    }
    let trailer = &bytes[bytes.len() - 32..];
    let offset_int_size = trailer[6] as usize;
    let object_ref_size = trailer[7] as usize;
    if !matches!(offset_int_size, 1 | 2 | 4 | 8) || !matches!(object_ref_size, 1 | 2 | 4 | 8) {
        return Err(PackageError::invalid_bundle(
            app_name,
            "invalid bplist00 trailer integer sizes",
        ));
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
        return Err(PackageError::invalid_bundle(
            app_name,
            "corrupted bplist00 offset table or trailer",
        ));
    }

    let read_be_uint = |off: usize, width: usize| -> Result<usize> {
        let slice = bytes
            .get(off..off + width)
            .ok_or_else(|| PackageError::invalid_bundle(app_name, "truncated bplist00 integer"))?;
        let mut val = 0u64;
        for &b in slice {
            val = (val << 8) | u64::from(b);
        }
        usize::try_from(val)
            .map_err(|_| PackageError::invalid_bundle(app_name, "bplist00 integer overflow"))
    };

    let mut offsets = Vec::with_capacity(num_objects);
    for idx in 0..num_objects {
        let obj_off = read_be_uint(offset_table_offset + idx * offset_int_size, offset_int_size)?;
        if obj_off < 8 || obj_off >= offset_table_offset {
            return Err(PackageError::invalid_bundle(
                app_name,
                "bplist00 object offset out of range",
            ));
        }
        offsets.push(obj_off);
    }

    let read_count = |mut pos: usize, low_nibble: u8| -> Result<(usize, usize)> {
        if low_nibble < 0x0F {
            return Ok((low_nibble as usize, pos));
        }
        let int_marker = *bytes.get(pos).ok_or_else(|| {
            PackageError::invalid_bundle(app_name, "truncated bplist00 extended length")
        })?;
        pos += 1;
        if (int_marker & 0xF0) != 0x10 {
            return Err(PackageError::invalid_bundle(
                app_name,
                "invalid bplist00 extended length marker",
            ));
        }
        let width = 1usize << (int_marker & 0x0F);
        if width > 8 {
            return Err(PackageError::invalid_bundle(
                app_name,
                "unsupported bplist00 extended length width",
            ));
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
            0x50 => {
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

    let root_off = offsets[top_object];
    let root_marker = bytes[root_off];
    if (root_marker & 0xF0) != 0xD0 {
        return Err(PackageError::invalid_bundle(
            app_name,
            "bplist00 root object is not a dictionary",
        ));
    }
    let (pair_count, refs_start) = read_count(root_off + 1, root_marker & 0x0F)?;
    let refs_bytes = pair_count
        .checked_mul(2)
        .and_then(|n| n.checked_mul(object_ref_size))
        .ok_or_else(|| PackageError::invalid_bundle(app_name, "bplist00 dict size overflow"))?;
    if refs_start
        .checked_add(refs_bytes)
        .is_none_or(|e| e > offset_table_offset)
    {
        return Err(PackageError::invalid_bundle(
            app_name,
            "bplist00 root dictionary extends past object table",
        ));
    }

    let mut bundle_id = None;
    let mut executable = None;
    for idx in 0..pair_count {
        let key_ref = read_be_uint(refs_start + idx * object_ref_size, object_ref_size)?;
        let val_ref = read_be_uint(
            refs_start + (pair_count + idx) * object_ref_size,
            object_ref_size,
        )?;
        if let Some(key) = decode_string(key_ref)? {
            if key == "CFBundleIdentifier" {
                bundle_id = decode_string(val_ref)?;
            } else if key == "CFBundleExecutable" {
                executable = decode_string(val_ref)?;
            }
        }
    }

    Ok((bundle_id, executable))
}
