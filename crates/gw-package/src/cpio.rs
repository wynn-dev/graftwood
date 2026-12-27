use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};

use flate2::{Compression, GzBuilder, read::GzDecoder};

use crate::appledouble::{APPLEDOUBLE_MAGIC, decode_appledouble, encode_appledouble};
use crate::error::{PackageError, Result};
use crate::tree::{EntryKind, FileTree, TreeEntry, split_parent_name, validate_relative_path};

const ODC_MAGIC: &[u8; 6] = b"070707";
const ODC_HEADER_LEN: usize = 76;
const ODC_TRAILER: &str = "TRAILER!!!";

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;

/// Maximum file size representable in 11 octal digits (8 GiB - 1).
const MAX_ODC_FILESIZE: u64 = 0o777_7777_7777;
/// Maximum name length (including NUL) representable in 6 octal digits.
const MAX_ODC_NAMESIZE: usize = 0o77_7777;

/// Encode a [`FileTree`] into a POSIX `odc` (`070707`) cpio archive suitable for
/// a macOS `.pkg` `Payload`.
///
/// Extended attributes are serialized as AppleDouble `._<name>` entries immediately
/// preceding each entry, matching Apple's `ditto` / `pkgbuild` / `installer` convention.
pub fn encode_odc_cpio(tree: &FileTree, timestamp: u64, preserve_xattrs: bool) -> Result<Vec<u8>> {
    tree.validate()?;
    let input_paths: BTreeSet<&str> = tree.entries.iter().map(|e| e.path.as_str()).collect();
    if preserve_xattrs {
        for entry in &tree.entries {
            if !entry.xattrs.is_empty() {
                let (parent, name) = split_parent_name(&entry.path);
                let ad_rel = if parent.is_empty() {
                    format!("._{name}")
                } else {
                    format!("{parent}/._{name}")
                };
                if input_paths.contains(ad_rel.as_str()) {
                    return Err(PackageError::unsupported(format!(
                        "input entry '{ad_rel}' collides with AppleDouble metadata sidecar for '{}'",
                        entry.path
                    )));
                }
            }
            if let EntryKind::File(data) = &entry.kind {
                let (_, base) = split_parent_name(&entry.path);
                if base.starts_with("._")
                    && base.len() > 2
                    && data.len() >= 4
                    && u32::from_be_bytes([data[0], data[1], data[2], data[3]]) == APPLEDOUBLE_MAGIC
                {
                    return Err(PackageError::unsupported(format!(
                        "raw AppleDouble sidecar file '{}' is not supported as PKG payload input; attach extended attributes to the target entry instead",
                        entry.path
                    )));
                }
            }
        }
    }

    let mut out = Vec::new();
    let mut ino: u32 = 1;

    // Root directory entry `.`
    write_odc_entry(&mut out, ".", S_IFDIR | 0o755, ino, 2, timestamp, &[])?;
    ino += 1;

    for entry in &tree.entries {
        let cpio_path = format!("./{}", entry.path);

        if preserve_xattrs && !entry.xattrs.is_empty() {
            let ad = encode_appledouble(&entry.xattrs)?;
            let (parent, name) = split_parent_name(&entry.path);
            let ad_path = if parent.is_empty() {
                format!("./._{name}")
            } else {
                format!("./{parent}/._{name}")
            };
            write_odc_entry(&mut out, &ad_path, S_IFREG | 0o644, ino, 1, timestamp, &ad)?;
            ino = ino.wrapping_add(1).max(1);
        }

        match &entry.kind {
            EntryKind::Directory => {
                let mode = S_IFDIR | u32::from(entry.mode & 0o7777);
                write_odc_entry(&mut out, &cpio_path, mode, ino, 2, timestamp, &[])?;
            }
            EntryKind::File(data) => {
                let mode = S_IFREG | u32::from(entry.mode & 0o7777);
                write_odc_entry(&mut out, &cpio_path, mode, ino, 1, timestamp, data)?;
            }
            EntryKind::Symlink(target) => {
                let mode = S_IFLNK | u32::from(entry.mode & 0o7777);
                write_odc_entry(
                    &mut out,
                    &cpio_path,
                    mode,
                    ino,
                    1,
                    timestamp,
                    target.as_bytes(),
                )?;
            }
        }
        ino = ino.wrapping_add(1).max(1);
    }

    // End-of-archive trailer.
    write_odc_entry(&mut out, ODC_TRAILER, 0, 0, 1, 0, &[])?;
    Ok(out)
}

/// Encode a [`FileTree`] as a deterministic gzip-compressed `odc` cpio `Payload`.
pub fn encode_cpio_gzip(
    tree: &FileTree,
    timestamp: u64,
    compression_level: u32,
    preserve_xattrs: bool,
) -> Result<Vec<u8>> {
    if compression_level > 9 {
        return Err(PackageError::unsupported(format!(
            "gzip compression level must be 0..=9, got {compression_level}"
        )));
    }
    let raw = encode_odc_cpio(tree, timestamp, preserve_xattrs)?;
    let mut enc = GzBuilder::new()
        .mtime(0)
        .operating_system(3) // Unix
        .write(Vec::new(), Compression::new(compression_level));
    enc.write_all(&raw)
        .map_err(|e| PackageError::io("gzip payload write", e))?;
    enc.finish()
        .map_err(|e| PackageError::io("gzip payload finish", e))
}

/// Decode a gzip-compressed `odc` cpio `Payload` back into a [`FileTree`].
pub fn decode_cpio_gzip(gzip_bytes: &[u8]) -> Result<FileTree> {
    let mut dec = GzDecoder::new(gzip_bytes);
    let mut raw = Vec::new();
    dec.read_to_end(&mut raw).map_err(|e| {
        PackageError::invalid_format("PKG Payload", format!("gzip decompression failed: {e}"))
    })?;
    decode_odc_cpio(&raw)
}

/// Strictly decode an uncompressed POSIX `odc` (`070707`) cpio archive into a [`FileTree`].
pub fn decode_odc_cpio(bytes: &[u8]) -> Result<FileTree> {
    let mut cur = 0usize;
    let mut saw_trailer = false;
    let mut entries: BTreeMap<String, TreeEntry> = BTreeMap::new();
    let mut appledoubles: Vec<(String, Vec<u8>)> = Vec::new();

    while cur < bytes.len() {
        if cur + ODC_HEADER_LEN > bytes.len() {
            return Err(PackageError::invalid_format("CPIO", "truncated odc header"));
        }
        let hdr = &bytes[cur..cur + ODC_HEADER_LEN];
        if &hdr[0..6] != ODC_MAGIC {
            return Err(PackageError::invalid_format(
                "CPIO",
                format!("bad odc magic at offset {cur}"),
            ));
        }
        let mode = parse_octal(&hdr[18..24])? as u32;
        let namesize = parse_octal(&hdr[59..65])? as usize;
        let filesize = parse_octal(&hdr[65..76])? as usize;

        let name_start = cur + ODC_HEADER_LEN;
        let name_end = name_start
            .checked_add(namesize)
            .ok_or_else(|| PackageError::invalid_format("CPIO", "namesize overflow"))?;
        let data_end = name_end
            .checked_add(filesize)
            .ok_or_else(|| PackageError::invalid_format("CPIO", "filesize overflow"))?;
        if namesize == 0 || data_end > bytes.len() {
            return Err(PackageError::invalid_format(
                "CPIO",
                "truncated cpio entry name or data",
            ));
        }
        let raw_name = &bytes[name_start..name_end];
        let name_no_nul = raw_name.strip_suffix(&[0]).ok_or_else(|| {
            PackageError::invalid_format("CPIO", "entry name missing NUL terminator")
        })?;
        let name = std::str::from_utf8(name_no_nul)
            .map_err(|_| PackageError::invalid_format("CPIO", "non-UTF-8 entry name"))?;
        let data = &bytes[name_end..data_end];
        cur = data_end;

        if name == ODC_TRAILER {
            saw_trailer = true;
            break;
        }
        if name == "." || name == "./" {
            continue;
        }

        let norm = name.strip_prefix("./").unwrap_or(name);
        let norm = norm.trim_end_matches('/');
        validate_relative_path(norm)?;

        let file_type = mode & S_IFMT;
        let perm = (mode & 0o7777) as u16;

        // Detect AppleDouble ._ sidecar entries used by macOS pkg payloads for xattrs.
        let (parent, base) = split_parent_name(norm);
        if file_type == S_IFREG
            && base.starts_with("._")
            && base.len() > 2
            && data.len() >= 4
            && u32::from_be_bytes([data[0], data[1], data[2], data[3]]) == APPLEDOUBLE_MAGIC
        {
            let target_base = &base[2..];
            let target_path = if parent.is_empty() {
                target_base.to_string()
            } else {
                format!("{parent}/{target_base}")
            };
            appledoubles.push((target_path, data.to_vec()));
            continue;
        }

        let kind = match file_type {
            S_IFDIR => EntryKind::Directory,
            S_IFREG => EntryKind::File(data.to_vec()),
            S_IFLNK => {
                let target = std::str::from_utf8(data).map_err(|_| {
                    PackageError::invalid_format(
                        "CPIO",
                        format!("non-UTF-8 symlink target for '{norm}'"),
                    )
                })?;
                EntryKind::Symlink(target.to_string())
            }
            other => {
                return Err(PackageError::unsupported(format!(
                    "unsupported cpio file type 0o{other:o} on '{norm}'"
                )));
            }
        };

        if entries.contains_key(norm) {
            return Err(PackageError::invalid_format(
                "CPIO",
                format!("duplicate entry '{norm}'"),
            ));
        }
        entries.insert(
            norm.to_string(),
            TreeEntry {
                path: norm.to_string(),
                mode: perm,
                kind,
                xattrs: BTreeMap::new(),
            },
        );
    }

    if !saw_trailer {
        return Err(PackageError::invalid_format(
            "CPIO",
            "missing TRAILER!!! sentinel",
        ));
    }

    let mut seen_ad_targets: BTreeSet<String> = BTreeSet::new();
    for (target_path, ad_bytes) in appledoubles {
        if !seen_ad_targets.insert(target_path.clone()) {
            return Err(PackageError::invalid_format(
                "CPIO",
                format!("duplicate AppleDouble entry for '{target_path}'"),
            ));
        }
        let decoded = decode_appledouble(&ad_bytes)?;
        let entry = entries.get_mut(&target_path).ok_or_else(|| {
            PackageError::invalid_format(
                "CPIO",
                format!("orphan AppleDouble entry for missing path '{target_path}'"),
            )
        })?;
        for (k, v) in decoded {
            entry.xattrs.insert(k, v);
        }
    }

    let tree = FileTree {
        entries: entries.into_values().collect(),
    };
    tree.validate()?;
    Ok(tree)
}

fn write_odc_entry(
    out: &mut Vec<u8>,
    name: &str,
    mode: u32,
    ino: u32,
    nlink: u32,
    mtime: u64,
    data: &[u8],
) -> Result<()> {
    let namesize = name.len() + 1;
    if namesize > MAX_ODC_NAMESIZE {
        return Err(PackageError::unsupported(format!(
            "CPIO path exceeds odc limit ({MAX_ODC_NAMESIZE} bytes): {name}"
        )));
    }
    let filesize = data.len() as u64;
    if filesize > MAX_ODC_FILESIZE {
        return Err(PackageError::unsupported(format!(
            "file exceeds POSIX odc cpio 8 GiB limit: {name}"
        )));
    }
    let header = format!(
        "070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}",
        0u32,                    // c_dev
        ino & 0o77_7777,         // c_ino
        mode & 0o77_7777,        // c_mode
        0u32,                    // c_uid
        0u32,                    // c_gid
        nlink & 0o77_7777,       // c_nlink
        0u32,                    // c_rdev
        mtime & 0o777_7777_7777, // c_mtime
        namesize,                // c_namesize
        filesize,                // c_filesize
    );
    debug_assert_eq!(header.len(), ODC_HEADER_LEN);
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    out.extend_from_slice(data);
    Ok(())
}

fn parse_octal(slice: &[u8]) -> Result<u64> {
    let s = std::str::from_utf8(slice)
        .map_err(|_| PackageError::invalid_format("CPIO", "non-ASCII octal field"))?;
    u64::from_str_radix(s, 8)
        .map_err(|_| PackageError::invalid_format("CPIO", format!("invalid octal field '{s}'")))
}
