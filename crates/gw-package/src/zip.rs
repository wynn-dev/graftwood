use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;

use crate::appledouble::{decode_appledouble, encode_appledouble};
use crate::error::{PackageError, Result};
use crate::tree::{
    DEFAULT_TIMESTAMP, EntryKind, FileTree, TreeEntry, split_parent_name, validate_relative_path,
};

const SIG_LOCAL_FILE: u32 = 0x0403_4b50;
const SIG_CENTRAL_DIR: u32 = 0x0201_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;
const SIG_ZIP64_EOCD: u32 = 0x0606_4b50;
const SIG_ZIP64_LOCATOR: u32 = 0x0706_4b50;
const EXTRA_ZIP64: u16 = 0x0001;
const EXTRA_EXTENDED_TIMESTAMP: u16 = 0x5455;

const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;
const FLAG_UTF8: u16 = 0x0800;

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;

/// Options controlling deterministic ZIP creation.
#[derive(Debug, Clone)]
pub struct ZipOptions {
    /// Unix timestamp written to all entries (defaults to [`DEFAULT_TIMESTAMP`]).
    pub timestamp: u64,
    /// Compression level (0..=9, default 6).
    pub compression_level: u32,
    /// Emit `__MACOSX/._...` AppleDouble sidecar entries when any entry has extended attributes.
    pub preserve_xattrs: bool,
}

impl Default for ZipOptions {
    fn default() -> Self {
        Self {
            timestamp: DEFAULT_TIMESTAMP,
            compression_level: 6,
            preserve_xattrs: true,
        }
    }
}

struct RawZipItem {
    name: String,
    unix_mode: u32,
    dos_attrs: u8,
    data: Vec<u8>,
    allow_deflate: bool,
}

struct CentralRecord {
    name: Vec<u8>,
    flags: u16,
    method: u16,
    dos_time: u16,
    dos_date: u16,
    crc32: u32,
    comp_size: u64,
    uncomp_size: u64,
    local_offset: u64,
    external_attrs: u32,
    version_made_by: u16,
    version_needed: u16,
    extra: Vec<u8>,
}

/// Build a deterministic, macOS `ditto`-compatible ZIP archive in memory from a [`FileTree`].
pub fn create_zip_bytes(tree: &FileTree, options: &ZipOptions) -> Result<Vec<u8>> {
    tree.validate()?;
    if options.compression_level > 9 {
        return Err(PackageError::unsupported(format!(
            "ZIP compression level must be 0..=9, got {}",
            options.compression_level
        )));
    }

    let mut raw_items: Vec<RawZipItem> = Vec::new();
    let mut macosx_dirs: BTreeSet<String> = BTreeSet::new();
    let mut macosx_files: Vec<(String, Vec<u8>)> = Vec::new();

    for entry in &tree.entries {
        if entry.path == "__MACOSX" || entry.path.starts_with("__MACOSX/") {
            return Err(PackageError::unsupported(format!(
                "path '{}' conflicts with reserved '__MACOSX' AppleDouble metadata namespace",
                entry.path
            )));
        }
        match &entry.kind {
            EntryKind::Directory => {
                raw_items.push(RawZipItem {
                    name: format!("{}/", entry.path),
                    unix_mode: S_IFDIR | u32::from(entry.mode & 0o7777),
                    dos_attrs: 0x10,
                    data: Vec::new(),
                    allow_deflate: false,
                });
            }
            EntryKind::File(data) => {
                raw_items.push(RawZipItem {
                    name: entry.path.clone(),
                    unix_mode: S_IFREG | u32::from(entry.mode & 0o7777),
                    dos_attrs: 0,
                    data: data.clone(),
                    allow_deflate: true,
                });
            }
            EntryKind::Symlink(target) => {
                raw_items.push(RawZipItem {
                    name: entry.path.clone(),
                    unix_mode: S_IFLNK | u32::from(entry.mode & 0o7777),
                    dos_attrs: 0,
                    data: target.as_bytes().to_vec(),
                    allow_deflate: false,
                });
            }
        }

        if options.preserve_xattrs && !entry.xattrs.is_empty() {
            let ad_bytes = encode_appledouble(&entry.xattrs)?;
            let (parent, name) = split_parent_name(&entry.path);
            macosx_dirs.insert("__MACOSX/".to_string());
            let sidecar_path = if parent.is_empty() {
                format!("__MACOSX/._{name}")
            } else {
                let mut cur = "__MACOSX".to_string();
                for part in parent.split('/') {
                    cur.push('/');
                    cur.push_str(part);
                    macosx_dirs.insert(format!("{cur}/"));
                }
                format!("__MACOSX/{parent}/._{name}")
            };
            macosx_files.push((sidecar_path, ad_bytes));
        }
    }

    if !macosx_files.is_empty() {
        for dir in macosx_dirs {
            raw_items.push(RawZipItem {
                name: dir,
                unix_mode: S_IFDIR | 0o755,
                dos_attrs: 0x10,
                data: Vec::new(),
                allow_deflate: false,
            });
        }
        macosx_files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        for (path, data) in macosx_files {
            raw_items.push(RawZipItem {
                name: path,
                unix_mode: S_IFREG | 0o644,
                dos_attrs: 0,
                data,
                allow_deflate: true,
            });
        }
    }

    write_raw_zip(&raw_items, options.timestamp, options.compression_level)
}

/// Package a file or directory on disk into a deterministic ZIP file.
pub fn create_zip_file(
    input: &Path,
    output: &Path,
    include_root_name: bool,
    options: &ZipOptions,
) -> Result<()> {
    let tree = FileTree::from_path(input, include_root_name)?;
    let bytes = create_zip_bytes(&tree, options)?;
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| PackageError::io(format!("create dir {}", parent.display()), e))?;
    }
    fs::write(output, bytes)
        .map_err(|e| PackageError::io(format!("write ZIP {}", output.display()), e))
}

/// Strictly parse and verify a ZIP archive, returning its reconstructed [`FileTree`]
/// (including symlinks, POSIX modes, UTF-8 names, and restored AppleDouble extended attributes).
pub fn read_zip(bytes: &[u8]) -> Result<FileTree> {
    let eocd_pos = find_eocd(bytes)?;
    let disk_num = read_u16_le(bytes, eocd_pos + 4)?;
    let cd_disk = read_u16_le(bytes, eocd_pos + 6)?;
    if disk_num != 0 || cd_disk != 0 {
        return Err(PackageError::unsupported(
            "multi-disk ZIP archives are not supported",
        ));
    }

    let mut total_entries = u64::from(read_u16_le(bytes, eocd_pos + 10)?);
    let mut cd_size = u64::from(read_u32_le(bytes, eocd_pos + 12)?);
    let mut cd_offset = u64::from(read_u32_le(bytes, eocd_pos + 16)?);
    let comment_len = read_u16_le(bytes, eocd_pos + 20)? as usize;
    if eocd_pos + 22 + comment_len != bytes.len() {
        return Err(PackageError::invalid_format(
            "ZIP",
            "trailing bytes or truncated EOCD comment",
        ));
    }

    // Check for ZIP64 locator immediately preceding EOCD.
    if total_entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
        if eocd_pos < 20 {
            return Err(PackageError::invalid_format(
                "ZIP",
                "missing ZIP64 EOCD locator",
            ));
        }
        let loc_pos = eocd_pos - 20;
        if read_u32_le(bytes, loc_pos)? != SIG_ZIP64_LOCATOR {
            return Err(PackageError::invalid_format(
                "ZIP",
                "invalid ZIP64 EOCD locator signature",
            ));
        }
        let z64_off = read_u64_le(bytes, loc_pos + 8)? as usize;
        if z64_off + 56 > loc_pos || read_u32_le(bytes, z64_off)? != SIG_ZIP64_EOCD {
            return Err(PackageError::invalid_format(
                "ZIP",
                "invalid or truncated ZIP64 EOCD",
            ));
        }
        total_entries = read_u64_le(bytes, z64_off + 32)?;
        cd_size = read_u64_le(bytes, z64_off + 40)?;
        cd_offset = read_u64_le(bytes, z64_off + 48)?;
    }

    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or_else(|| PackageError::invalid_format("ZIP", "central directory range overflow"))?;
    if cd_end > eocd_pos as u64 {
        return Err(PackageError::invalid_format(
            "ZIP",
            "central directory extends past EOCD",
        ));
    }

    let mut cur = cd_offset as usize;
    let mut normal_entries: BTreeMap<String, TreeEntry> = BTreeMap::new();
    let mut appledouble_entries: Vec<(String, Vec<u8>)> = Vec::new();

    for idx in 0..total_entries {
        if cur + 46 > cd_end as usize {
            return Err(PackageError::invalid_format(
                "ZIP",
                format!("truncated central directory header {idx}"),
            ));
        }
        if read_u32_le(bytes, cur)? != SIG_CENTRAL_DIR {
            return Err(PackageError::invalid_format(
                "ZIP",
                format!("bad central directory signature at entry {idx}"),
            ));
        }

        let version_made_by = read_u16_le(bytes, cur + 4)?;
        let flags = read_u16_le(bytes, cur + 8)?;
        if flags & 0x0001 != 0 {
            return Err(PackageError::unsupported(
                "encrypted ZIP entries are not supported",
            ));
        }
        let method = read_u16_le(bytes, cur + 10)?;
        let expected_crc = read_u32_le(bytes, cur + 16)?;
        let mut comp_size = u64::from(read_u32_le(bytes, cur + 20)?);
        let mut uncomp_size = u64::from(read_u32_le(bytes, cur + 24)?);
        let name_len = read_u16_le(bytes, cur + 28)? as usize;
        let extra_len = read_u16_le(bytes, cur + 30)? as usize;
        let comment_len = read_u16_le(bytes, cur + 32)? as usize;
        let external_attrs = read_u32_le(bytes, cur + 38)?;
        let mut local_offset = u64::from(read_u32_le(bytes, cur + 42)?);

        let name_start = cur + 46;
        let extra_start = name_start + name_len;
        let next_cur = extra_start + extra_len + comment_len;
        if next_cur > cd_end as usize {
            return Err(PackageError::invalid_format(
                "ZIP",
                format!("central directory entry {idx} extends past directory end"),
            ));
        }

        let raw_name = std::str::from_utf8(&bytes[name_start..extra_start]).map_err(|_| {
            PackageError::invalid_format("ZIP", format!("non-UTF-8 entry name at index {idx}"))
        })?;
        let extra = &bytes[extra_start..extra_start + extra_len];
        apply_zip64_extra(extra, &mut uncomp_size, &mut comp_size, &mut local_offset)?;

        // Validate Local File Header.
        let lfh = local_offset as usize;
        if lfh + 30 > bytes.len() || read_u32_le(bytes, lfh)? != SIG_LOCAL_FILE {
            return Err(PackageError::invalid_format(
                "ZIP",
                format!("bad or truncated local file header for '{raw_name}'"),
            ));
        }
        let lfh_flags = read_u16_le(bytes, lfh + 6)?;
        if (lfh_flags & 0x0008) != (flags & 0x0008) {
            return Err(PackageError::invalid_format(
                "ZIP",
                format!("local header data-descriptor flag mismatch for '{raw_name}'"),
            ));
        }
        let lfh_method = read_u16_le(bytes, lfh + 8)?;
        if lfh_method != method {
            return Err(PackageError::invalid_format(
                "ZIP",
                format!("compression method mismatch for '{raw_name}'"),
            ));
        }
        let lfh_crc = read_u32_le(bytes, lfh + 14)?;
        let mut lfh_comp_size = u64::from(read_u32_le(bytes, lfh + 18)?);
        let mut lfh_uncomp_size = u64::from(read_u32_le(bytes, lfh + 22)?);
        let lfh_name_len = read_u16_le(bytes, lfh + 26)? as usize;
        let lfh_extra_len = read_u16_le(bytes, lfh + 28)? as usize;
        let data_start = lfh
            .checked_add(30)
            .and_then(|v| v.checked_add(lfh_name_len))
            .and_then(|v| v.checked_add(lfh_extra_len))
            .ok_or_else(|| PackageError::invalid_format("ZIP", "local header offset overflow"))?;
        if data_start > bytes.len() {
            return Err(PackageError::invalid_format(
                "ZIP",
                format!("truncated local header for '{raw_name}'"),
            ));
        }
        if &bytes[lfh + 30..lfh + 30 + lfh_name_len] != raw_name.as_bytes() {
            return Err(PackageError::invalid_format(
                "ZIP",
                format!("local header filename mismatch for '{raw_name}'"),
            ));
        }
        let lfh_extra = &bytes[lfh + 30 + lfh_name_len..data_start];
        if (flags & 0x0008) == 0 {
            let mut dummy_offset = 0u64;
            apply_zip64_extra(
                lfh_extra,
                &mut lfh_uncomp_size,
                &mut lfh_comp_size,
                &mut dummy_offset,
            )?;
            if lfh_crc != expected_crc
                || lfh_comp_size != comp_size
                || lfh_uncomp_size != uncomp_size
            {
                return Err(PackageError::invalid_format(
                    "ZIP",
                    format!(
                        "local header metadata mismatch for '{raw_name}' (crc/comp/uncomp differ from central directory)"
                    ),
                ));
            }
        }
        let data_end = (data_start as u64)
            .checked_add(comp_size)
            .ok_or_else(|| PackageError::invalid_format("ZIP", "entry data range overflow"))?;
        if data_end > cd_offset {
            return Err(PackageError::invalid_format(
                "ZIP",
                format!("entry '{raw_name}' data extends past central directory"),
            ));
        }

        let compressed = &bytes[data_start..data_end as usize];
        let data = match method {
            METHOD_STORED => {
                if comp_size != uncomp_size {
                    return Err(PackageError::invalid_format(
                        "ZIP",
                        format!("stored entry '{raw_name}' size mismatch"),
                    ));
                }
                compressed.to_vec()
            }
            METHOD_DEFLATE => {
                let mut decoder = DeflateDecoder::new(compressed);
                let mut out = Vec::with_capacity(uncomp_size.min(64 * 1024 * 1024) as usize);
                decoder.read_to_end(&mut out).map_err(|e| {
                    PackageError::invalid_format(
                        "ZIP",
                        format!("deflate decode failed for '{raw_name}': {e}"),
                    )
                })?;
                if out.len() as u64 != uncomp_size {
                    return Err(PackageError::invalid_format(
                        "ZIP",
                        format!(
                            "uncompressed size mismatch for '{raw_name}': expected {uncomp_size}, got {}",
                            out.len()
                        ),
                    ));
                }
                out
            }
            other => {
                return Err(PackageError::unsupported(format!(
                    "unsupported ZIP compression method {other} on '{raw_name}'"
                )));
            }
        };

        let actual_crc = crc32fast::hash(&data);
        if actual_crc != expected_crc {
            return Err(PackageError::invalid_format(
                "ZIP",
                format!(
                    "CRC32 mismatch for '{raw_name}': expected 0x{expected_crc:08x}, got 0x{actual_crc:08x}"
                ),
            ));
        }

        // Handle __MACOSX AppleDouble sidecars separately.
        if raw_name == "__MACOSX/" || raw_name.starts_with("__MACOSX/") {
            if !raw_name.ends_with('/') {
                let sub = &raw_name["__MACOSX/".len()..];
                validate_relative_path(sub)?;
                let (parent, base) = split_parent_name(sub);
                if let Some(target_base) = base.strip_prefix("._") {
                    let target_path = if parent.is_empty() {
                        target_base.to_string()
                    } else {
                        format!("{parent}/{target_base}")
                    };
                    appledouble_entries.push((target_path, data));
                } else {
                    return Err(PackageError::invalid_format(
                        "ZIP",
                        format!("unexpected non-AppleDouble file under __MACOSX/: '{raw_name}'"),
                    ));
                }
            }
            cur = next_cur;
            continue;
        }

        let is_dir_name = raw_name.ends_with('/');
        let norm_path = raw_name.trim_end_matches('/');
        validate_relative_path(norm_path)?;

        let host_os = version_made_by >> 8;
        let unix_mode = if host_os == 3 {
            external_attrs >> 16
        } else {
            0
        };
        let file_type = unix_mode & S_IFMT;
        let has_unix_mode = host_os == 3 && unix_mode != 0;
        let perm = (unix_mode & 0o7777) as u16;

        let (kind, mode) = if is_dir_name || file_type == S_IFDIR {
            (
                EntryKind::Directory,
                if has_unix_mode { perm } else { 0o755 },
            )
        } else if file_type == S_IFLNK {
            let target = String::from_utf8(data).map_err(|_| {
                PackageError::invalid_format(
                    "ZIP",
                    format!("non-UTF-8 symlink target for '{norm_path}'"),
                )
            })?;
            (
                EntryKind::Symlink(target),
                if has_unix_mode { perm } else { 0o777 },
            )
        } else {
            (
                EntryKind::File(data),
                if has_unix_mode { perm } else { 0o644 },
            )
        };

        if normal_entries.contains_key(norm_path) {
            return Err(PackageError::invalid_format(
                "ZIP",
                format!("duplicate entry '{norm_path}'"),
            ));
        }
        normal_entries.insert(
            norm_path.to_string(),
            TreeEntry {
                path: norm_path.to_string(),
                mode,
                kind,
                xattrs: BTreeMap::new(),
            },
        );
        cur = next_cur;
    }

    if cur != cd_end as usize {
        return Err(PackageError::invalid_format(
            "ZIP",
            "central directory length does not match entry count",
        ));
    }

    for (target_path, ad_bytes) in appledouble_entries {
        let decoded = decode_appledouble(&ad_bytes)?;
        let entry = normal_entries.get_mut(&target_path).ok_or_else(|| {
            PackageError::invalid_format(
                "ZIP",
                format!("orphan __MACOSX AppleDouble sidecar for missing entry '{target_path}'"),
            )
        })?;
        for (k, v) in decoded {
            entry.xattrs.insert(k, v);
        }
    }

    let tree = FileTree {
        entries: normal_entries.into_values().collect(),
    };
    tree.validate()?;
    Ok(tree)
}

/// Extract a ZIP file on disk to `dest_dir`, preserving symlinks, permissions,
/// UTF-8 filenames, and extended attributes.
pub fn extract_zip_file(archive: &Path, dest_dir: &Path) -> Result<FileTree> {
    let bytes = fs::read(archive)
        .map_err(|e| PackageError::io(format!("read ZIP {}", archive.display()), e))?;
    let tree = read_zip(&bytes)?;
    tree.write_to_dir(dest_dir)?;
    Ok(tree)
}

fn write_raw_zip(items: &[RawZipItem], timestamp: u64, compression_level: u32) -> Result<Vec<u8>> {
    let (dos_time, dos_date) = unix_to_dos_datetime(timestamp);
    let mut out = Vec::new();
    let mut records = Vec::with_capacity(items.len());

    for item in items {
        let name_bytes = item.name.as_bytes();
        if name_bytes.len() > u16::MAX as usize {
            return Err(PackageError::unsupported(format!(
                "ZIP entry path exceeds 65535 bytes: {}",
                item.name
            )));
        }

        let crc = crc32fast::hash(&item.data);
        let uncomp_size = item.data.len() as u64;

        let (method, payload) =
            if item.allow_deflate && !item.data.is_empty() && compression_level > 0 {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::new(compression_level));
                enc.write_all(&item.data)
                    .map_err(|e| PackageError::io("deflate write", e))?;
                let compressed = enc
                    .finish()
                    .map_err(|e| PackageError::io("deflate finish", e))?;
                if compressed.len() < item.data.len() {
                    (METHOD_DEFLATE, compressed)
                } else {
                    (METHOD_STORED, item.data.clone())
                }
            } else {
                (METHOD_STORED, item.data.clone())
            };

        let comp_size = payload.len() as u64;
        let local_offset = out.len() as u64;
        let need_z64_sizes = comp_size >= u64::from(u32::MAX) || uncomp_size >= u64::from(u32::MAX);
        let need_z64_offset = local_offset >= u64::from(u32::MAX);

        let mut local_extra = Vec::new();
        if need_z64_sizes {
            local_extra.extend_from_slice(&EXTRA_ZIP64.to_le_bytes());
            local_extra.extend_from_slice(&16u16.to_le_bytes());
            local_extra.extend_from_slice(&uncomp_size.to_le_bytes());
            local_extra.extend_from_slice(&comp_size.to_le_bytes());
        }
        // Extended Timestamp extra field (UT, flags = 1 for mtime present).
        if let Ok(ts32) = u32::try_from(timestamp) {
            local_extra.extend_from_slice(&EXTRA_EXTENDED_TIMESTAMP.to_le_bytes());
            local_extra.extend_from_slice(&5u16.to_le_bytes());
            local_extra.push(0x01);
            local_extra.extend_from_slice(&ts32.to_le_bytes());
        }

        let version_needed: u16 = if need_z64_sizes || need_z64_offset {
            45
        } else {
            20
        };
        let version_made_by: u16 = (3 << 8) | version_needed.max(30);

        // Local file header (30 bytes)
        out.extend_from_slice(&SIG_LOCAL_FILE.to_le_bytes());
        out.extend_from_slice(&version_needed.to_le_bytes());
        out.extend_from_slice(&FLAG_UTF8.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&dos_time.to_le_bytes());
        out.extend_from_slice(&dos_date.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(
            &(if need_z64_sizes {
                u32::MAX
            } else {
                comp_size as u32
            })
            .to_le_bytes(),
        );
        out.extend_from_slice(
            &(if need_z64_sizes {
                u32::MAX
            } else {
                uncomp_size as u32
            })
            .to_le_bytes(),
        );
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&(local_extra.len() as u16).to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&local_extra);
        out.extend_from_slice(&payload);

        let mut cd_extra = Vec::new();
        if need_z64_sizes || need_z64_offset {
            let mut z64_body = Vec::new();
            if uncomp_size >= u64::from(u32::MAX) {
                z64_body.extend_from_slice(&uncomp_size.to_le_bytes());
            }
            if comp_size >= u64::from(u32::MAX) {
                z64_body.extend_from_slice(&comp_size.to_le_bytes());
            }
            if local_offset >= u64::from(u32::MAX) {
                z64_body.extend_from_slice(&local_offset.to_le_bytes());
            }
            cd_extra.extend_from_slice(&EXTRA_ZIP64.to_le_bytes());
            cd_extra.extend_from_slice(&(z64_body.len() as u16).to_le_bytes());
            cd_extra.extend_from_slice(&z64_body);
        }
        if let Ok(ts32) = u32::try_from(timestamp) {
            cd_extra.extend_from_slice(&EXTRA_EXTENDED_TIMESTAMP.to_le_bytes());
            cd_extra.extend_from_slice(&5u16.to_le_bytes());
            cd_extra.push(0x01);
            cd_extra.extend_from_slice(&ts32.to_le_bytes());
        }

        let external_attrs = (item.unix_mode << 16) | u32::from(item.dos_attrs);
        records.push(CentralRecord {
            name: name_bytes.to_vec(),
            flags: FLAG_UTF8,
            method,
            dos_time,
            dos_date,
            crc32: crc,
            comp_size,
            uncomp_size,
            local_offset,
            external_attrs,
            version_made_by,
            version_needed,
            extra: cd_extra,
        });
    }

    let cd_offset = out.len() as u64;
    for rec in &records {
        out.extend_from_slice(&SIG_CENTRAL_DIR.to_le_bytes());
        out.extend_from_slice(&rec.version_made_by.to_le_bytes());
        out.extend_from_slice(&rec.version_needed.to_le_bytes());
        out.extend_from_slice(&rec.flags.to_le_bytes());
        out.extend_from_slice(&rec.method.to_le_bytes());
        out.extend_from_slice(&rec.dos_time.to_le_bytes());
        out.extend_from_slice(&rec.dos_date.to_le_bytes());
        out.extend_from_slice(&rec.crc32.to_le_bytes());
        out.extend_from_slice(&(rec.comp_size.min(u64::from(u32::MAX)) as u32).to_le_bytes());
        out.extend_from_slice(&(rec.uncomp_size.min(u64::from(u32::MAX)) as u32).to_le_bytes());
        out.extend_from_slice(&(rec.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(rec.extra.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out.extend_from_slice(&0u16.to_le_bytes()); // disk start
        out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        out.extend_from_slice(&rec.external_attrs.to_le_bytes());
        out.extend_from_slice(&(rec.local_offset.min(u64::from(u32::MAX)) as u32).to_le_bytes());
        out.extend_from_slice(&rec.name);
        out.extend_from_slice(&rec.extra);
    }

    let cd_size = out.len() as u64 - cd_offset;
    let total_entries = records.len() as u64;
    let need_z64_eocd = total_entries >= u64::from(u16::MAX)
        || cd_size >= u64::from(u32::MAX)
        || cd_offset >= u64::from(u32::MAX);

    if need_z64_eocd {
        let z64_offset = out.len() as u64;
        // ZIP64 EOCD (56 bytes)
        out.extend_from_slice(&SIG_ZIP64_EOCD.to_le_bytes());
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&((3u16 << 8) | 45).to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&total_entries.to_le_bytes());
        out.extend_from_slice(&total_entries.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        // ZIP64 EOCD Locator (20 bytes)
        out.extend_from_slice(&SIG_ZIP64_LOCATOR.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&z64_offset.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
    }

    // Standard EOCD (22 bytes)
    out.extend_from_slice(&SIG_EOCD.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    let e16 = total_entries.min(u64::from(u16::MAX)) as u16;
    out.extend_from_slice(&e16.to_le_bytes());
    out.extend_from_slice(&e16.to_le_bytes());
    out.extend_from_slice(&(cd_size.min(u64::from(u32::MAX)) as u32).to_le_bytes());
    out.extend_from_slice(&(cd_offset.min(u64::from(u32::MAX)) as u32).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    Ok(out)
}

fn find_eocd(bytes: &[u8]) -> Result<usize> {
    if bytes.len() < 22 {
        return Err(PackageError::invalid_format(
            "ZIP",
            "file too short to contain End of Central Directory",
        ));
    }
    let min_pos = bytes.len().saturating_sub(22 + u16::MAX as usize);
    for pos in (min_pos..=bytes.len() - 22).rev() {
        if read_u32_le(bytes, pos)? == SIG_EOCD {
            let comment_len = read_u16_le(bytes, pos + 20)? as usize;
            if pos + 22 + comment_len == bytes.len() {
                return Ok(pos);
            }
        }
    }
    Err(PackageError::invalid_format(
        "ZIP",
        "End of Central Directory signature not found",
    ))
}

fn apply_zip64_extra(
    extra: &[u8],
    uncomp_size: &mut u64,
    comp_size: &mut u64,
    local_offset: &mut u64,
) -> Result<()> {
    let mut cur = 0usize;
    while cur + 4 <= extra.len() {
        let id = read_u16_le(extra, cur)?;
        let len = read_u16_le(extra, cur + 2)? as usize;
        cur += 4;
        if cur + len > extra.len() {
            return Err(PackageError::invalid_format("ZIP", "truncated extra field"));
        }
        if id == EXTRA_ZIP64 {
            let mut off = cur;
            let end = cur + len;
            if *uncomp_size == u64::from(u32::MAX) {
                if off + 8 > end {
                    return Err(PackageError::invalid_format(
                        "ZIP",
                        "truncated ZIP64 uncompressed size",
                    ));
                }
                *uncomp_size = read_u64_le(extra, off)?;
                off += 8;
            }
            if *comp_size == u64::from(u32::MAX) {
                if off + 8 > end {
                    return Err(PackageError::invalid_format(
                        "ZIP",
                        "truncated ZIP64 compressed size",
                    ));
                }
                *comp_size = read_u64_le(extra, off)?;
                off += 8;
            }
            if *local_offset == u64::from(u32::MAX) {
                if off + 8 > end {
                    return Err(PackageError::invalid_format(
                        "ZIP",
                        "truncated ZIP64 local header offset",
                    ));
                }
                *local_offset = read_u64_le(extra, off)?;
            }
        }
        cur += len;
    }
    Ok(())
}

/// Convert Unix seconds since 1970-01-01T00:00:00Z into MS-DOS `(time, date)`.
fn unix_to_dos_datetime(secs: u64) -> (u16, u16) {
    let days = (secs / 86_400) as i64;
    let rem = (secs % 86_400) as u32;
    let hour = (rem / 3600) as u16;
    let minute = ((rem % 3600) / 60) as u16;
    let second = (rem % 60) as u16;

    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u16;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u16;
    let year = (if month <= 2 { y + 1 } else { y }).clamp(1980, 2107) as u16;

    let dos_time = (hour << 11) | (minute << 5) | (second / 2);
    let dos_date = ((year - 1980) << 9) | (month << 5) | day;
    (dos_time, dos_date)
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16> {
    let s = buf
        .get(off..off + 2)
        .ok_or_else(|| PackageError::invalid_format("ZIP", "unexpected EOF"))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32> {
    let s = buf
        .get(off..off + 4)
        .ok_or_else(|| PackageError::invalid_format("ZIP", "unexpected EOF"))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64> {
    let s = buf
        .get(off..off + 8)
        .ok_or_else(|| PackageError::invalid_format("ZIP", "unexpected EOF"))?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}
