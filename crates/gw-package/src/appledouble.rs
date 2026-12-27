use std::collections::BTreeMap;

use crate::error::{PackageError, Result};

/// AppleDouble magic number (`0x00051607`).
pub const APPLEDOUBLE_MAGIC: u32 = 0x0005_1607;
/// AppleDouble version 2 (`0x00020000`).
pub const APPLEDOUBLE_VERSION: u32 = 0x0002_0000;
/// Entry ID for Finder Info (which holds embedded macOS extended attributes).
pub const ENTRY_ID_FINDER_INFO: u32 = 9;
/// Entry ID for Resource Fork.
pub const ENTRY_ID_RESOURCE_FORK: u32 = 2;
/// Magic number for the macOS extended attributes header inside FinderInfo (`"ATTR"`).
pub const ATTR_HEADER_MAGIC: u32 = 0x4154_5452;

const MAC_OSX_FILLER: [u8; 16] = *b"Mac OS X        ";
const FINDER_INFO_SIZE: usize = 32;
const ATTR_HEADER_SIZE: usize = 36;
const MAX_XATTR_NAME_LEN: usize = 127;

/// Encode a map of extended attributes (and optional `com.apple.FinderInfo` /
/// `com.apple.ResourceFork`) into a macOS-compatible AppleDouble v2 (`._`) byte stream.
///
/// The layout follows RFC 1740 + Apple's `ATTR` extended attribute section inside
/// the FinderInfo entry (ID 9), which `ditto` and `installer` / `pkgutil` restore
/// natively as extended attributes on macOS.
pub fn encode_appledouble(xattrs: &BTreeMap<String, Vec<u8>>) -> Result<Vec<u8>> {
    let mut finder_info = [0u8; FINDER_INFO_SIZE];
    let mut resource_fork: &[u8] = &[];
    let mut inline_attrs: Vec<(&str, &[u8])> = Vec::new();

    for (name, value) in xattrs {
        if name == "com.apple.FinderInfo" {
            if value.len() != FINDER_INFO_SIZE {
                return Err(PackageError::unsupported(format!(
                    "com.apple.FinderInfo must be {FINDER_INFO_SIZE} bytes, got {}",
                    value.len()
                )));
            }
            finder_info.copy_from_slice(value);
        } else if name == "com.apple.ResourceFork" {
            resource_fork = value.as_slice();
        } else {
            if name.is_empty() || name.contains('\0') {
                return Err(PackageError::unsupported(format!(
                    "invalid extended attribute name: {name:?}"
                )));
            }
            if name.len() > MAX_XATTR_NAME_LEN {
                return Err(PackageError::unsupported(format!(
                    "extended attribute name exceeds {MAX_XATTR_NAME_LEN} bytes: {name}"
                )));
            }
            inline_attrs.push((name.as_str(), value.as_slice()));
        }
    }

    // Header (26 bytes) + 2 entry descriptors (24 bytes) = 50 bytes.
    const HEADER_END: usize = 26 + 2 * 12; // 50
    // FinderInfo starts at 50, length 32 -> 82, then 2 bytes padding -> 84 (4-byte aligned).
    const ATTR_HEADER_OFFSET: usize = HEADER_END + FINDER_INFO_SIZE + 2; // 84

    let mut finder_entry_len = FINDER_INFO_SIZE;
    let mut attr_section = Vec::new();

    if !inline_attrs.is_empty() {
        if inline_attrs.len() > u16::MAX as usize {
            return Err(PackageError::unsupported(
                "too many extended attributes for AppleDouble",
            ));
        }

        // Compute table size of attr entries (each 4-byte aligned).
        let mut entries_table_len = 0usize;
        for (name, _) in &inline_attrs {
            let namelen_with_nul = name.len() + 1;
            let raw_entry_len = 11 + namelen_with_nul;
            entries_table_len += align4(raw_entry_len);
        }

        let data_start = ATTR_HEADER_OFFSET + ATTR_HEADER_SIZE + entries_table_len;
        let data_length: usize = inline_attrs.iter().map(|(_, v)| v.len()).sum();
        let total_size = data_start.checked_add(data_length).ok_or_else(|| {
            PackageError::unsupported("AppleDouble extended attributes size overflow")
        })?;
        if total_size > u32::MAX as usize {
            return Err(PackageError::unsupported(
                "AppleDouble extended attributes exceed 4 GiB limit",
            ));
        }

        // Build ATTR header (36 bytes) + attr entries + attr data.
        attr_section.reserve(2 + ATTR_HEADER_SIZE + entries_table_len + data_length);
        // 2-byte alignment padding after 32-byte FinderInfo.
        attr_section.extend_from_slice(&[0u8; 2]);
        // attr_header_t
        attr_section.extend_from_slice(&ATTR_HEADER_MAGIC.to_be_bytes());
        attr_section.extend_from_slice(&0u32.to_be_bytes()); // debug_tag
        attr_section.extend_from_slice(&(total_size as u32).to_be_bytes());
        attr_section.extend_from_slice(&(data_start as u32).to_be_bytes());
        attr_section.extend_from_slice(&(data_length as u32).to_be_bytes());
        attr_section.extend_from_slice(&[0u8; 12]); // reserved[3]
        attr_section.extend_from_slice(&0u16.to_be_bytes()); // flags
        attr_section.extend_from_slice(&(inline_attrs.len() as u16).to_be_bytes());

        // attr_entry_t records
        let mut cur_data_offset = data_start;
        for (name, val) in &inline_attrs {
            let namelen_with_nul = name.len() + 1;
            attr_section.extend_from_slice(&(cur_data_offset as u32).to_be_bytes());
            attr_section.extend_from_slice(&(val.len() as u32).to_be_bytes());
            attr_section.extend_from_slice(&0u16.to_be_bytes()); // flags
            attr_section.push(namelen_with_nul as u8);
            attr_section.extend_from_slice(name.as_bytes());
            attr_section.push(0); // NUL terminator
            let pad = align4(11 + namelen_with_nul) - (11 + namelen_with_nul);
            attr_section.resize(attr_section.len() + pad, 0);
            cur_data_offset += val.len();
        }

        // attr values
        for (_, val) in &inline_attrs {
            attr_section.extend_from_slice(val);
        }

        finder_entry_len = FINDER_INFO_SIZE + attr_section.len();
    }

    let rsrc_offset = HEADER_END + finder_entry_len;
    if rsrc_offset.checked_add(resource_fork.len()).is_none()
        || rsrc_offset + resource_fork.len() > u32::MAX as usize
    {
        return Err(PackageError::unsupported(
            "AppleDouble file exceeds 4 GiB limit",
        ));
    }

    let mut out = Vec::with_capacity(rsrc_offset + resource_fork.len());
    // AppleDouble header (26 bytes)
    out.extend_from_slice(&APPLEDOUBLE_MAGIC.to_be_bytes());
    out.extend_from_slice(&APPLEDOUBLE_VERSION.to_be_bytes());
    out.extend_from_slice(&MAC_OSX_FILLER);
    out.extend_from_slice(&2u16.to_be_bytes());

    // Entry 0: FinderInfo (+ ATTR section)
    out.extend_from_slice(&ENTRY_ID_FINDER_INFO.to_be_bytes());
    out.extend_from_slice(&(HEADER_END as u32).to_be_bytes());
    out.extend_from_slice(&(finder_entry_len as u32).to_be_bytes());

    // Entry 1: ResourceFork
    out.extend_from_slice(&ENTRY_ID_RESOURCE_FORK.to_be_bytes());
    out.extend_from_slice(&(rsrc_offset as u32).to_be_bytes());
    out.extend_from_slice(&(resource_fork.len() as u32).to_be_bytes());

    // Entry payloads
    out.extend_from_slice(&finder_info);
    out.extend_from_slice(&attr_section);
    out.extend_from_slice(resource_fork);

    Ok(out)
}

/// Decode a macOS AppleDouble v2 (`._`) byte stream back into extended attributes.
pub fn decode_appledouble(bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>> {
    if bytes.len() < 26 {
        return Err(PackageError::invalid_format(
            "AppleDouble",
            "truncated header (fewer than 26 bytes)",
        ));
    }
    let magic = read_u32_be(bytes, 0)?;
    if magic != APPLEDOUBLE_MAGIC {
        return Err(PackageError::invalid_format(
            "AppleDouble",
            format!("bad magic 0x{magic:08x}"),
        ));
    }
    let version = read_u32_be(bytes, 4)?;
    if version != APPLEDOUBLE_VERSION {
        return Err(PackageError::invalid_format(
            "AppleDouble",
            format!("unsupported version 0x{version:08x}"),
        ));
    }
    let num_entries = read_u16_be(bytes, 24)? as usize;
    let table_end =
        26usize
            .checked_add(num_entries.checked_mul(12).ok_or_else(|| {
                PackageError::invalid_format("AppleDouble", "entry count overflow")
            })?)
            .ok_or_else(|| PackageError::invalid_format("AppleDouble", "header overflow"))?;
    if table_end > bytes.len() {
        return Err(PackageError::invalid_format(
            "AppleDouble",
            "truncated entry descriptor table",
        ));
    }

    let mut xattrs = BTreeMap::new();
    for i in 0..num_entries {
        let off = 26 + i * 12;
        let entry_id = read_u32_be(bytes, off)?;
        let entry_offset = read_u32_be(bytes, off + 4)? as usize;
        let entry_len = read_u32_be(bytes, off + 8)? as usize;
        let entry_end = entry_offset.checked_add(entry_len).ok_or_else(|| {
            PackageError::invalid_format("AppleDouble", "entry offset/length overflow")
        })?;
        if entry_end > bytes.len() {
            return Err(PackageError::invalid_format(
                "AppleDouble",
                format!("entry {entry_id} extends past end of file"),
            ));
        }

        if entry_id == ENTRY_ID_RESOURCE_FORK && entry_len > 0 {
            xattrs.insert(
                "com.apple.ResourceFork".to_string(),
                bytes[entry_offset..entry_end].to_vec(),
            );
        } else if entry_id == ENTRY_ID_FINDER_INFO && entry_len >= FINDER_INFO_SIZE {
            let fi = &bytes[entry_offset..entry_offset + FINDER_INFO_SIZE];
            if fi.iter().any(|&b| b != 0) {
                xattrs.insert("com.apple.FinderInfo".to_string(), fi.to_vec());
            }

            // Check for embedded ATTR header (4-byte aligned after FinderInfo).
            let attr_off = align4(entry_offset + FINDER_INFO_SIZE);
            if attr_off + ATTR_HEADER_SIZE <= entry_end {
                let attr_magic = read_u32_be(bytes, attr_off)?;
                if attr_magic == ATTR_HEADER_MAGIC {
                    let total_size = read_u32_be(bytes, attr_off + 8)? as usize;
                    let data_start = read_u32_be(bytes, attr_off + 12)? as usize;
                    let data_length = read_u32_be(bytes, attr_off + 16)? as usize;
                    let num_attrs = read_u16_be(bytes, attr_off + 34)? as usize;

                    if total_size > bytes.len() {
                        return Err(PackageError::invalid_format(
                            "AppleDouble",
                            "ATTR total_size exceeds file size",
                        ));
                    }
                    let data_end = data_start.checked_add(data_length).ok_or_else(|| {
                        PackageError::invalid_format("AppleDouble", "ATTR data range overflow")
                    })?;
                    if data_end > bytes.len() {
                        return Err(PackageError::invalid_format(
                            "AppleDouble",
                            "ATTR data range exceeds file size",
                        ));
                    }

                    let mut cur = attr_off + ATTR_HEADER_SIZE;
                    for _ in 0..num_attrs {
                        if cur + 11 > bytes.len() {
                            return Err(PackageError::invalid_format(
                                "AppleDouble",
                                "truncated ATTR entry",
                            ));
                        }
                        let val_off = read_u32_be(bytes, cur)? as usize;
                        let val_len = read_u32_be(bytes, cur + 4)? as usize;
                        let namelen = bytes[cur + 10] as usize;
                        if namelen == 0 || cur + 11 + namelen > bytes.len() {
                            return Err(PackageError::invalid_format(
                                "AppleDouble",
                                "invalid ATTR entry name length",
                            ));
                        }
                        let name_raw = &bytes[cur + 11..cur + 11 + namelen];
                        let name_bytes = name_raw.strip_suffix(&[0]).ok_or_else(|| {
                            PackageError::invalid_format(
                                "AppleDouble",
                                "ATTR name missing NUL terminator",
                            )
                        })?;
                        let name = std::str::from_utf8(name_bytes).map_err(|_| {
                            PackageError::invalid_format("AppleDouble", "non-UTF-8 ATTR name")
                        })?;
                        let val_end = val_off.checked_add(val_len).ok_or_else(|| {
                            PackageError::invalid_format("AppleDouble", "ATTR value range overflow")
                        })?;
                        if val_end > bytes.len() {
                            return Err(PackageError::invalid_format(
                                "AppleDouble",
                                "ATTR value extends past end of file",
                            ));
                        }
                        xattrs.insert(name.to_string(), bytes[val_off..val_end].to_vec());
                        cur = align4(cur + 11 + namelen);
                    }
                }
            }
        }
    }

    Ok(xattrs)
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn read_u32_be(buf: &[u8], off: usize) -> Result<u32> {
    let slice = buf
        .get(off..off + 4)
        .ok_or_else(|| PackageError::invalid_format("AppleDouble", "unexpected EOF"))?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u16_be(buf: &[u8], off: usize) -> Result<u16> {
    let slice = buf
        .get(off..off + 2)
        .ok_or_else(|| PackageError::invalid_format("AppleDouble", "unexpected EOF"))?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}
