use std::cmp::Ordering;
use std::collections::BTreeMap;

use unicode_normalization::UnicodeNormalization;

use crate::error::{PackageError, Result};
use crate::tree::{EntryKind, FileTree, TreeEntry, split_parent_name};

pub const HFS_BLOCK_SIZE: usize = 4096;
const HFS_SIGNATURE: u16 = 0x482B; // "H+"
const HFS_VERSION: u16 = 4;
const HFS_VOLUME_UNMOUNTED_MASK: u32 = 1 << 8;
const HFS_LAST_MOUNTED_VERSION: u32 = 0x3130_2E30; // "10.0"

/// Seconds between HFS+ epoch (1904-01-01) and Unix epoch (1970-01-01).
const HFS_EPOCH_DELTA: u64 = 2_082_844_800;

const CNID_ROOT_PARENT: u32 = 1;
const CNID_ROOT_FOLDER: u32 = 2;
const CNID_FIRST_USER: u32 = 16;

const REC_FOLDER: u16 = 0x0001;
const REC_FILE: u16 = 0x0002;
const REC_FOLDER_THREAD: u16 = 0x0003;
const REC_FILE_THREAD: u16 = 0x0004;

const FLAG_THREAD_EXISTS: u16 = 0x0002;
const FLAG_HAS_ATTRIBUTES: u16 = 0x0004;

const ATTR_INLINE_DATA: u32 = 0x0000_0010;
const ATTR_FORK_DATA: u32 = 0x0000_0020;
const MAX_INLINE_ATTR_SIZE: usize = 3802;

const BT_LEAF_NODE: i8 = -1;
const BT_INDEX_NODE: i8 = 0;
const BT_HEADER_NODE: i8 = 1;

const BT_BIG_KEYS_MASK: u32 = 0x0002;
const BT_VAR_INDEX_KEYS_MASK: u32 = 0x0004;
const KEY_COMPARE_CASE_FOLDING: u8 = 0xCF;

const CATALOG_NODE_SIZE: usize = 4096;
const EXTENTS_NODE_SIZE: usize = 4096;
const ATTRIBUTES_NODE_SIZE: usize = 8192;

const S_IFDIR: u16 = 0o040000;
const S_IFREG: u16 = 0o100000;
const S_IFLNK: u16 = 0o120000;

/// Metadata extracted when verifying an HFS+ volume image.
#[derive(Debug, Clone)]
pub struct HfsPlusInfo {
    pub volume_name: String,
    pub block_size: u32,
    pub total_blocks: u32,
    pub free_blocks: u32,
    pub file_count: u32,
    pub folder_count: u32,
    pub tree: FileTree,
}

#[derive(Debug, Clone, Copy, Default)]
struct Extent {
    start_block: u32,
    block_count: u32,
}

#[derive(Debug, Clone, Copy, Default)]
struct ForkData {
    logical_size: u64,
    clump_size: u32,
    total_blocks: u32,
    extent: Extent,
}

impl ForkData {
    fn encode(&self) -> [u8; 80] {
        let mut buf = [0u8; 80];
        buf[0..8].copy_from_slice(&self.logical_size.to_be_bytes());
        buf[8..12].copy_from_slice(&self.clump_size.to_be_bytes());
        buf[12..16].copy_from_slice(&self.total_blocks.to_be_bytes());
        buf[16..20].copy_from_slice(&self.extent.start_block.to_be_bytes());
        buf[20..24].copy_from_slice(&self.extent.block_count.to_be_bytes());
        buf
    }

    fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 80 {
            return Err(PackageError::invalid_format("HFS+", "truncated fork data"));
        }
        Ok(Self {
            logical_size: u64::from_be_bytes(buf[0..8].try_into().unwrap()),
            clump_size: u32::from_be_bytes(buf[8..12].try_into().unwrap()),
            total_blocks: u32::from_be_bytes(buf[12..16].try_into().unwrap()),
            extent: Extent {
                start_block: u32::from_be_bytes(buf[16..20].try_into().unwrap()),
                block_count: u32::from_be_bytes(buf[20..24].try_into().unwrap()),
            },
        })
    }
}

struct PreparedNode<'a> {
    cnid: u32,
    parent_cnid: u32,
    name_u16: Vec<u16>,
    entry: &'a TreeEntry,
    finder_info: [u8; 32],
    resource_fork: Vec<u8>,
    attrs: Vec<(Vec<u16>, Vec<u8>)>,
}

struct NodeExtents {
    data_rel: (u32, u32, u64),
    rsrc_rel: (u32, u32, u64),
    large_attr_rels: Vec<Option<(u32, u32, u64)>>,
}

/// Build a read-only, contiguous, deterministic HFS+ volume image containing `tree`.
///
/// Supports regular files, directories, symlinks, POSIX permissions, non-ASCII UTF-16 NFD
/// filenames, FinderInfo/ResourceFork, and arbitrary extended attributes via the HFS+
/// Attributes B-Tree.
pub fn build_hfsplus_image(
    volume_name: &str,
    tree: &FileTree,
    timestamp: u64,
    preserve_xattrs: bool,
) -> Result<Vec<u8>> {
    tree.validate()?;
    if volume_name.is_empty() || volume_name.contains('/') || volume_name.contains(':') {
        return Err(PackageError::unsupported(format!(
            "invalid HFS+ volume name: {volume_name:?}"
        )));
    }
    let vol_name_u16 = encode_hfs_name(volume_name)?;
    let hfs_time = unix_to_hfs_time(timestamp);

    // Assign CNIDs and build parent -> child counts (valence) and detect case-insensitive collisions.
    let mut path_to_cnid: BTreeMap<String, u32> = BTreeMap::new();
    path_to_cnid.insert(String::new(), CNID_ROOT_FOLDER);

    let mut valences: BTreeMap<u32, u32> = BTreeMap::new();
    valences.insert(CNID_ROOT_FOLDER, 0);

    let mut per_dir_folded: BTreeMap<u32, BTreeMap<Vec<u16>, String>> = BTreeMap::new();
    let mut next_cnid = CNID_FIRST_USER;
    let mut file_count = 0u32;
    let mut folder_count = 0u32;

    for entry in &tree.entries {
        let cnid = next_cnid;
        next_cnid = next_cnid
            .checked_add(1)
            .ok_or_else(|| PackageError::unsupported("HFS+ CNID overflow"))?;
        path_to_cnid.insert(entry.path.clone(), cnid);
        match entry.kind {
            EntryKind::Directory => {
                folder_count += 1;
                valences.insert(cnid, 0);
            }
            EntryKind::File(_) | EntryKind::Symlink(_) => {
                file_count += 1;
            }
        }
    }

    // Validate parents, valence counts, and HFS+ case-insensitive name uniqueness.
    let mut prepared: Vec<PreparedNode<'_>> = Vec::with_capacity(tree.entries.len());
    for entry in &tree.entries {
        let (parent_path, name) = split_parent_name(&entry.path);
        let parent_cnid = *path_to_cnid.get(parent_path).ok_or_else(|| {
            PackageError::invalid_format(
                "HFS+",
                format!("missing parent folder '{parent_path}' for '{}'", entry.path),
            )
        })?;
        *valences.entry(parent_cnid).or_insert(0) += 1;

        let name_u16 = encode_hfs_name(name)?;
        let folded = hfs_fold_utf16(&name_u16);
        let dir_map = per_dir_folded.entry(parent_cnid).or_default();
        if let Some(existing) = dir_map.insert(folded, entry.path.clone()) {
            return Err(PackageError::unsupported(format!(
                "case-insensitive filename collision in HFS+ volume: '{existing}' and '{}'",
                entry.path
            )));
        }

        let mut finder_info = [0u8; 32];
        let mut resource_fork = Vec::new();
        let mut attrs = Vec::new();

        if matches!(entry.kind, EntryKind::Symlink(_)) {
            // Symlinks in HFS+ carry Finder type 'slnk' and creator 'rhap'.
            finder_info[0..4].copy_from_slice(b"slnk");
            finder_info[4..8].copy_from_slice(b"rhap");
        }

        if preserve_xattrs {
            for (attr_name, attr_val) in &entry.xattrs {
                if attr_name == "com.apple.FinderInfo" {
                    if attr_val.len() != 32 {
                        return Err(PackageError::unsupported(format!(
                            "com.apple.FinderInfo must be 32 bytes, got {}",
                            attr_val.len()
                        )));
                    }
                    finder_info.copy_from_slice(attr_val);
                } else if attr_name == "com.apple.ResourceFork" {
                    resource_fork = attr_val.clone();
                } else {
                    let attr_u16 = encode_hfs_attr_name(attr_name)?;
                    attrs.push((attr_u16, attr_val.clone()));
                }
            }
        }

        prepared.push(PreparedNode {
            cnid: path_to_cnid[&entry.path],
            parent_cnid,
            name_u16,
            entry,
            finder_info,
            resource_fork,
            attrs,
        });
    }

    // Step 1: Collect fork payloads and assign relative block offsets (to be shifted once we
    // know the exact start block of the data area after Allocation, Extents, Catalog, Attributes).
    let mut fork_blobs: Vec<Vec<u8>> = Vec::new();
    let mut data_block_count = 0u32;

    let mut alloc_fork_rel = |bytes: &[u8]| -> Result<(u32, u32)> {
        if bytes.is_empty() {
            return Ok((0, 0));
        }
        let blocks = bytes.len().div_ceil(HFS_BLOCK_SIZE);
        let blocks_u32 = u32::try_from(blocks)
            .map_err(|_| PackageError::unsupported("HFS+ fork exceeds u32 block count"))?;
        let rel_start = data_block_count;
        data_block_count = data_block_count
            .checked_add(blocks_u32)
            .ok_or_else(|| PackageError::unsupported("HFS+ volume block count overflow"))?;
        fork_blobs.push(bytes.to_vec());
        Ok((rel_start, blocks_u32))
    };

    // Record relative extents for each node's data fork, resource fork, and any large xattr forks.
    let mut node_extents = Vec::with_capacity(prepared.len());
    let mut has_any_attrs = false;

    for node in &prepared {
        let data_bytes: &[u8] = match &node.entry.kind {
            EntryKind::Directory => &[],
            EntryKind::File(d) => d.as_slice(),
            EntryKind::Symlink(t) => t.as_bytes(),
        };
        let (ds, dc) = alloc_fork_rel(data_bytes)?;
        let (rs, rc) = alloc_fork_rel(&node.resource_fork)?;
        let mut large_attr_rels = Vec::with_capacity(node.attrs.len());
        for (_, val) in &node.attrs {
            has_any_attrs = true;
            if val.len() > MAX_INLINE_ATTR_SIZE {
                let (as_, ac) = alloc_fork_rel(val)?;
                large_attr_rels.push(Some((as_, ac, val.len() as u64)));
            } else {
                large_attr_rels.push(None);
            }
        }
        node_extents.push(NodeExtents {
            data_rel: (ds, dc, data_bytes.len() as u64),
            rsrc_rel: (rs, rc, node.resource_fork.len() as u64),
            large_attr_rels,
        });
    }

    // Build placeholder Catalog and Attributes B-Trees first to determine their exact sizes
    // (their sizes do not depend on absolute block numbers because extents are fixed-size fields!).
    let extents_bytes = build_empty_btree(EXTENTS_NODE_SIZE, 10, BT_BIG_KEYS_MASK, 0);
    let extents_blocks = (extents_bytes.len() / HFS_BLOCK_SIZE) as u32;

    let sample_catalog = build_catalog_btree(
        &vol_name_u16,
        valences[&CNID_ROOT_FOLDER],
        hfs_time,
        &prepared,
        &valences,
        &node_extents,
        0,
    )?;
    let catalog_blocks = (sample_catalog.len() / HFS_BLOCK_SIZE) as u32;

    let sample_attrs = if has_any_attrs {
        build_attributes_btree(&prepared, &node_extents, 0)?
    } else {
        Vec::new()
    };
    let attrs_blocks = (sample_attrs.len() / HFS_BLOCK_SIZE) as u32;

    // Solve for Allocation File size & totalBlocks (iterates at most twice).
    let mut alloc_blocks = 1u32;
    let total_blocks = loop {
        // Block 0 (header) + alloc + extents + catalog + attrs + data + alt header (1 block)
        let used = 1u32
            .checked_add(alloc_blocks)
            .and_then(|v| v.checked_add(extents_blocks))
            .and_then(|v| v.checked_add(catalog_blocks))
            .and_then(|v| v.checked_add(attrs_blocks))
            .and_then(|v| v.checked_add(data_block_count))
            .and_then(|v| v.checked_add(1))
            .ok_or_else(|| PackageError::unsupported("HFS+ volume size overflow"))?;
        // Add headroom (>= 64 free blocks, min 256 blocks = 1 MiB) so macOS mounts cleanly.
        let spare = (used / 20).max(64);
        let total = (used + spare).max(256);
        let needed_alloc_bytes = (total as usize).div_ceil(8);
        let needed_alloc_blocks = needed_alloc_bytes.div_ceil(HFS_BLOCK_SIZE) as u32;
        if needed_alloc_blocks == alloc_blocks {
            break total;
        }
        alloc_blocks = needed_alloc_blocks;
    };

    // Final block layout:
    //   [0]                                   : Boot blocks + Primary Volume Header
    //   [1 .. 1+alloc_blocks)                 : Allocation File
    //   [extents_start .. +extents_blocks)    : Extents Overflow B-Tree
    //   [catalog_start .. +catalog_blocks)    : Catalog B-Tree
    //   [attrs_start .. +attrs_blocks)        : Attributes B-Tree (if non-empty)
    //   [data_start .. +data_block_count)     : Contiguous file/symlink/rsrc/attr forks
    //   [data_end .. total_blocks - 1)        : Free blocks (all zeros)
    //   [total_blocks - 1]                    : Alternate Volume Header + reserved 512B
    let alloc_start = 1u32;
    let extents_start = alloc_start + alloc_blocks;
    let catalog_start = extents_start + extents_blocks;
    let attrs_start = catalog_start + catalog_blocks;
    let data_start = attrs_start + attrs_blocks;
    let data_end = data_start + data_block_count;
    let last_block = total_blocks - 1;
    debug_assert!(data_end <= last_block);

    // Now build final Catalog and Attributes B-Trees with real absolute block offsets.
    let catalog_bytes = build_catalog_btree(
        &vol_name_u16,
        valences[&CNID_ROOT_FOLDER],
        hfs_time,
        &prepared,
        &valences,
        &node_extents,
        data_start,
    )?;
    debug_assert_eq!(
        catalog_bytes.len(),
        catalog_blocks as usize * HFS_BLOCK_SIZE
    );

    let attrs_bytes = if has_any_attrs {
        build_attributes_btree(&prepared, &node_extents, data_start)?
    } else {
        Vec::new()
    };
    debug_assert_eq!(attrs_bytes.len(), attrs_blocks as usize * HFS_BLOCK_SIZE);

    // Build Allocation File bitmap.
    let mut alloc_bitmap = vec![0u8; alloc_blocks as usize * HFS_BLOCK_SIZE];
    let mark_allocated = |bm: &mut [u8], block: u32| {
        let byte_idx = (block / 8) as usize;
        let bit_idx = 7 - (block % 8);
        bm[byte_idx] |= 1 << bit_idx;
    };
    for b in 0..data_end {
        mark_allocated(&mut alloc_bitmap, b);
    }
    mark_allocated(&mut alloc_bitmap, last_block);

    let allocated_blocks = data_end + 1;
    let free_blocks = total_blocks - allocated_blocks;

    // Build 512-byte HFSPlusVolumeHeader.
    let mut vh = [0u8; 512];
    vh[0..2].copy_from_slice(&HFS_SIGNATURE.to_be_bytes());
    vh[2..4].copy_from_slice(&HFS_VERSION.to_be_bytes());
    vh[4..8].copy_from_slice(&HFS_VOLUME_UNMOUNTED_MASK.to_be_bytes());
    vh[8..12].copy_from_slice(&HFS_LAST_MOUNTED_VERSION.to_be_bytes());
    vh[12..16].copy_from_slice(&0u32.to_be_bytes()); // journalInfoBlock
    vh[16..20].copy_from_slice(&hfs_time.to_be_bytes()); // createDate
    vh[20..24].copy_from_slice(&hfs_time.to_be_bytes()); // modifyDate
    vh[24..28].copy_from_slice(&0u32.to_be_bytes()); // backupDate
    vh[28..32].copy_from_slice(&hfs_time.to_be_bytes()); // checkedDate
    vh[32..36].copy_from_slice(&file_count.to_be_bytes());
    vh[36..40].copy_from_slice(&folder_count.to_be_bytes());
    vh[40..44].copy_from_slice(&(HFS_BLOCK_SIZE as u32).to_be_bytes());
    vh[44..48].copy_from_slice(&total_blocks.to_be_bytes());
    vh[48..52].copy_from_slice(&free_blocks.to_be_bytes());
    vh[52..56].copy_from_slice(&data_end.to_be_bytes()); // nextAllocation
    vh[56..60].copy_from_slice(&((HFS_BLOCK_SIZE * 16) as u32).to_be_bytes()); // rsrcClumpSize
    vh[60..64].copy_from_slice(&((HFS_BLOCK_SIZE * 16) as u32).to_be_bytes()); // dataClumpSize
    vh[64..68].copy_from_slice(&next_cnid.to_be_bytes());
    vh[68..72].copy_from_slice(&1u32.to_be_bytes()); // writeCount
    vh[72..80].copy_from_slice(&1u64.to_be_bytes()); // encodingsBitmap (MacRoman)
    // finderInfo[8] (80..112) = zeros

    let alloc_fork = ForkData {
        logical_size: alloc_bitmap.len() as u64,
        clump_size: HFS_BLOCK_SIZE as u32,
        total_blocks: alloc_blocks,
        extent: Extent {
            start_block: alloc_start,
            block_count: alloc_blocks,
        },
    };
    let extents_fork = ForkData {
        logical_size: extents_bytes.len() as u64,
        clump_size: HFS_BLOCK_SIZE as u32,
        total_blocks: extents_blocks,
        extent: Extent {
            start_block: extents_start,
            block_count: extents_blocks,
        },
    };
    let catalog_fork = ForkData {
        logical_size: catalog_bytes.len() as u64,
        clump_size: HFS_BLOCK_SIZE as u32,
        total_blocks: catalog_blocks,
        extent: Extent {
            start_block: catalog_start,
            block_count: catalog_blocks,
        },
    };
    let attrs_fork = if has_any_attrs {
        ForkData {
            logical_size: attrs_bytes.len() as u64,
            clump_size: ATTRIBUTES_NODE_SIZE as u32,
            total_blocks: attrs_blocks,
            extent: Extent {
                start_block: attrs_start,
                block_count: attrs_blocks,
            },
        }
    } else {
        ForkData::default()
    };

    vh[112..192].copy_from_slice(&alloc_fork.encode());
    vh[192..272].copy_from_slice(&extents_fork.encode());
    vh[272..352].copy_from_slice(&catalog_fork.encode());
    vh[352..432].copy_from_slice(&attrs_fork.encode());
    // startupFile (432..512) = zeros

    // Assemble the full HFS+ volume image.
    let mut img = vec![0u8; total_blocks as usize * HFS_BLOCK_SIZE];
    // Primary Volume Header at offset 1024.
    img[1024..1536].copy_from_slice(&vh);
    // Allocation File.
    let alloc_off = alloc_start as usize * HFS_BLOCK_SIZE;
    img[alloc_off..alloc_off + alloc_bitmap.len()].copy_from_slice(&alloc_bitmap);
    // Extents Overflow B-Tree.
    let ext_off = extents_start as usize * HFS_BLOCK_SIZE;
    img[ext_off..ext_off + extents_bytes.len()].copy_from_slice(&extents_bytes);
    // Catalog B-Tree.
    let cat_off = catalog_start as usize * HFS_BLOCK_SIZE;
    img[cat_off..cat_off + catalog_bytes.len()].copy_from_slice(&catalog_bytes);
    // Attributes B-Tree.
    if has_any_attrs {
        let attr_off = attrs_start as usize * HFS_BLOCK_SIZE;
        img[attr_off..attr_off + attrs_bytes.len()].copy_from_slice(&attrs_bytes);
    }
    // File/symlink/rsrc/xattr data forks.
    let mut cur_block = data_start as usize;
    for blob in &fork_blobs {
        let off = cur_block * HFS_BLOCK_SIZE;
        img[off..off + blob.len()].copy_from_slice(blob);
        cur_block += blob.len().div_ceil(HFS_BLOCK_SIZE);
    }
    // Alternate Volume Header at 1024 bytes before end of volume.
    let alt_off = img.len() - 1024;
    img[alt_off..alt_off + 512].copy_from_slice(&vh);

    Ok(img)
}

/// Strictly parse and verify an HFS+ volume image, reconstructing its full [`FileTree`]
/// (including directories, files, symlinks, POSIX modes, Unicode names, and extended attributes).
pub fn read_hfsplus_image(img: &[u8]) -> Result<HfsPlusInfo> {
    if img.len() < HFS_BLOCK_SIZE * 2 {
        return Err(PackageError::invalid_format(
            "HFS+",
            "volume image too small",
        ));
    }
    let vh = &img[1024..1536];
    let sig = u16::from_be_bytes([vh[0], vh[1]]);
    if sig != HFS_SIGNATURE && sig != 0x4858 {
        return Err(PackageError::invalid_format(
            "HFS+",
            format!("bad volume signature 0x{sig:04x}"),
        ));
    }
    let block_size = u32::from_be_bytes(vh[40..44].try_into().unwrap());
    let total_blocks = u32::from_be_bytes(vh[44..48].try_into().unwrap());
    let free_blocks = u32::from_be_bytes(vh[48..52].try_into().unwrap());
    let file_count = u32::from_be_bytes(vh[32..36].try_into().unwrap());
    let folder_count = u32::from_be_bytes(vh[36..40].try_into().unwrap());

    if block_size == 0 || !block_size.is_power_of_two() || block_size < 512 {
        return Err(PackageError::invalid_format(
            "HFS+",
            format!("invalid block size {block_size}"),
        ));
    }
    let expected_len = (block_size as u64)
        .checked_mul(total_blocks as u64)
        .ok_or_else(|| PackageError::invalid_format("HFS+", "volume size overflow"))?;
    if expected_len > img.len() as u64 {
        return Err(PackageError::invalid_format(
            "HFS+",
            format!(
                "truncated volume: expected {expected_len} bytes, got {}",
                img.len()
            ),
        ));
    }

    // Verify alternate volume header matches primary header.
    let alt_off = expected_len as usize - 1024;
    if &img[alt_off..alt_off + 512] != vh {
        return Err(PackageError::invalid_format(
            "HFS+",
            "alternate volume header does not match primary volume header",
        ));
    }

    let catalog_fork = ForkData::decode(&vh[272..352])?;
    let attrs_fork = ForkData::decode(&vh[352..432])?;

    let catalog_bytes = read_fork_bytes(img, block_size as usize, &catalog_fork)?;
    let catalog_records = read_btree_leaf_records(&catalog_bytes)?;

    // Parse Attributes B-Tree if present.
    let mut xattrs_by_cnid: BTreeMap<u32, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
    if attrs_fork.logical_size > 0 {
        let attrs_bytes = read_fork_bytes(img, block_size as usize, &attrs_fork)?;
        let attr_records = read_btree_leaf_records(&attrs_bytes)?;
        for rec in attr_records {
            if rec.len() < 14 {
                return Err(PackageError::invalid_format(
                    "HFS+",
                    "truncated attribute record",
                ));
            }
            let key_len = u16::from_be_bytes([rec[0], rec[1]]) as usize;
            if 2 + key_len > rec.len() || key_len < 12 {
                return Err(PackageError::invalid_format(
                    "HFS+",
                    "invalid attribute key length",
                ));
            }
            let file_id = u32::from_be_bytes(rec[4..8].try_into().unwrap());
            let attr_name_len = u16::from_be_bytes([rec[12], rec[13]]) as usize;
            if 12 + attr_name_len * 2 > key_len {
                return Err(PackageError::invalid_format(
                    "HFS+",
                    "attribute name exceeds key length",
                ));
            }
            let attr_name = decode_utf16_be_raw(&rec[14..14 + attr_name_len * 2])?;
            let val_off = 2 + key_len;
            if val_off + 4 > rec.len() {
                return Err(PackageError::invalid_format(
                    "HFS+",
                    "truncated attribute value header",
                ));
            }
            let rec_type = u32::from_be_bytes(rec[val_off..val_off + 4].try_into().unwrap());
            let attr_val = match rec_type {
                ATTR_INLINE_DATA => {
                    if val_off + 16 > rec.len() {
                        return Err(PackageError::invalid_format(
                            "HFS+",
                            "truncated inline attribute record",
                        ));
                    }
                    let attr_size =
                        u32::from_be_bytes(rec[val_off + 12..val_off + 16].try_into().unwrap())
                            as usize;
                    if val_off + 16 + attr_size > rec.len() {
                        return Err(PackageError::invalid_format(
                            "HFS+",
                            "truncated inline attribute payload",
                        ));
                    }
                    rec[val_off + 16..val_off + 16 + attr_size].to_vec()
                }
                ATTR_FORK_DATA => {
                    if val_off + 88 > rec.len() {
                        return Err(PackageError::invalid_format(
                            "HFS+",
                            "truncated fork attribute record",
                        ));
                    }
                    let fork = ForkData::decode(&rec[val_off + 8..val_off + 88])?;
                    read_fork_bytes(img, block_size as usize, &fork)?
                }
                other => {
                    return Err(PackageError::unsupported(format!(
                        "unsupported HFS+ attribute record type 0x{other:x}"
                    )));
                }
            };
            if xattrs_by_cnid
                .entry(file_id)
                .or_default()
                .insert(attr_name.clone(), attr_val)
                .is_some()
            {
                return Err(PackageError::invalid_format(
                    "HFS+",
                    format!("duplicate extended attribute '{attr_name}' on CNID {file_id}"),
                ));
            }
        }
    }

    // Parse Catalog records.
    struct RawCatItem {
        parent_id: u32,
        cnid: u32,
        name: String,
        mode: u16,
        kind: EntryKind,
        finder_info: [u8; 32],
        resource_fork: Vec<u8>,
    }
    let mut items: Vec<RawCatItem> = Vec::new();
    let mut volume_name = None;

    for rec in catalog_records {
        if rec.len() < 10 {
            return Err(PackageError::invalid_format(
                "HFS+",
                "truncated catalog record",
            ));
        }
        let key_len = u16::from_be_bytes([rec[0], rec[1]]) as usize;
        if key_len < 6 || 2 + key_len + 2 > rec.len() {
            return Err(PackageError::invalid_format(
                "HFS+",
                "invalid catalog key length",
            ));
        }
        let parent_id = u32::from_be_bytes(rec[2..6].try_into().unwrap());
        let name_len = u16::from_be_bytes([rec[6], rec[7]]) as usize;
        if 6 + name_len * 2 > key_len {
            return Err(PackageError::invalid_format(
                "HFS+",
                "catalog name exceeds key length",
            ));
        }
        let name = decode_utf16_be(&rec[8..8 + name_len * 2])?;
        // Normalize back to NFC when reading? Keep exact Unicode string (note: macOS HFS+ stores NFD).
        let val = &rec[2 + key_len..];
        let rec_type = u16::from_be_bytes([val[0], val[1]]);

        match rec_type {
            REC_FOLDER => {
                if val.len() < 88 {
                    return Err(PackageError::invalid_format(
                        "HFS+",
                        "truncated catalog folder record",
                    ));
                }
                let cnid = u32::from_be_bytes(val[8..12].try_into().unwrap());
                let file_mode = u16::from_be_bytes([val[42], val[43]]);
                let mut fi = [0u8; 32];
                fi.copy_from_slice(&val[48..80]);
                if cnid == CNID_ROOT_FOLDER && parent_id == CNID_ROOT_PARENT {
                    volume_name = Some(name);
                } else {
                    items.push(RawCatItem {
                        parent_id,
                        cnid,
                        name,
                        mode: file_mode & 0o7777,
                        kind: EntryKind::Directory,
                        finder_info: fi,
                        resource_fork: Vec::new(),
                    });
                }
            }
            REC_FILE => {
                if val.len() < 248 {
                    return Err(PackageError::invalid_format(
                        "HFS+",
                        "truncated catalog file record",
                    ));
                }
                let cnid = u32::from_be_bytes(val[8..12].try_into().unwrap());
                let file_mode = u16::from_be_bytes([val[42], val[43]]);
                let mut fi = [0u8; 32];
                fi.copy_from_slice(&val[48..80]);
                let data_fork = ForkData::decode(&val[88..168])?;
                let rsrc_fork = ForkData::decode(&val[168..248])?;
                let data_bytes = read_fork_bytes(img, block_size as usize, &data_fork)?;
                let rsrc_bytes = read_fork_bytes(img, block_size as usize, &rsrc_fork)?;

                let is_symlink = (file_mode & 0o170000) == S_IFLNK
                    || (&fi[0..4] == b"slnk" && &fi[4..8] == b"rhap");
                let kind = if is_symlink {
                    let target = String::from_utf8(data_bytes).map_err(|_| {
                        PackageError::invalid_format("HFS+", "non-UTF-8 symlink target")
                    })?;
                    EntryKind::Symlink(target)
                } else {
                    EntryKind::File(data_bytes)
                };
                if is_symlink && &fi[0..4] == b"slnk" && &fi[4..8] == b"rhap" {
                    fi = [0u8; 32];
                }
                items.push(RawCatItem {
                    parent_id,
                    cnid,
                    name,
                    mode: file_mode & 0o7777,
                    kind,
                    finder_info: fi,
                    resource_fork: rsrc_bytes,
                });
            }
            REC_FOLDER_THREAD | REC_FILE_THREAD => {}
            other => {
                return Err(PackageError::invalid_format(
                    "HFS+",
                    format!("unknown catalog record type 0x{other:04x}"),
                ));
            }
        }
    }

    let volume_name = volume_name
        .ok_or_else(|| PackageError::invalid_format("HFS+", "missing root folder record"))?;

    // Reconstruct full paths from (parent_id, name).
    let mut parent_of: BTreeMap<u32, (u32, String)> = BTreeMap::new();
    for item in &items {
        parent_of.insert(item.cnid, (item.parent_id, item.name.clone()));
    }

    let mut entries = Vec::with_capacity(items.len());
    for item in items {
        let mut parts = vec![item.name.clone()];
        let mut cur_parent = item.parent_id;
        let mut hops = 0usize;
        while cur_parent != CNID_ROOT_FOLDER {
            hops += 1;
            if hops > 512 {
                return Err(PackageError::invalid_format(
                    "HFS+",
                    "cycle detected in catalog parent links",
                ));
            }
            let (p, pname) = parent_of.get(&cur_parent).ok_or_else(|| {
                PackageError::invalid_format("HFS+", format!("dangling parent CNID {cur_parent}"))
            })?;
            parts.push(pname.clone());
            cur_parent = *p;
        }
        parts.reverse();
        let path = parts.join("/");

        let mut xattrs = xattrs_by_cnid.remove(&item.cnid).unwrap_or_default();
        if item.finder_info.iter().any(|&b| b != 0) {
            xattrs.insert(
                "com.apple.FinderInfo".to_string(),
                item.finder_info.to_vec(),
            );
        }
        if !item.resource_fork.is_empty() {
            xattrs.insert("com.apple.ResourceFork".to_string(), item.resource_fork);
        }

        entries.push(TreeEntry {
            path,
            mode: item.mode,
            kind: item.kind,
            xattrs,
        });
    }

    entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let tree = FileTree { entries };
    tree.validate()?;

    Ok(HfsPlusInfo {
        volume_name,
        block_size,
        total_blocks,
        free_blocks,
        file_count,
        folder_count,
        tree,
    })
}

fn read_fork_bytes(img: &[u8], block_size: usize, fork: &ForkData) -> Result<Vec<u8>> {
    if fork.logical_size == 0 {
        return Ok(Vec::new());
    }
    let start = (fork.extent.start_block as usize)
        .checked_mul(block_size)
        .ok_or_else(|| PackageError::invalid_format("HFS+", "fork offset overflow"))?;
    let alloc_len = (fork.extent.block_count as usize)
        .checked_mul(block_size)
        .ok_or_else(|| PackageError::invalid_format("HFS+", "fork extent overflow"))?;
    let logical = fork.logical_size as usize;
    if logical > alloc_len {
        return Err(PackageError::invalid_format(
            "HFS+",
            "fork logical size exceeds first extent (fragmented extents not supported in reader)",
        ));
    }
    let end = start
        .checked_add(logical)
        .ok_or_else(|| PackageError::invalid_format("HFS+", "fork end overflow"))?;
    if end > img.len() {
        return Err(PackageError::invalid_format(
            "HFS+",
            "fork extends past end of volume",
        ));
    }
    Ok(img[start..end].to_vec())
}

// --- Catalog & Attributes B-Tree construction ---

struct CatalogRecord {
    parent_id: u32,
    name_u16: Vec<u16>,
    key_bytes: Vec<u8>,
    value_bytes: Vec<u8>,
}

fn encode_catalog_key(parent_id: u32, name_u16: &[u16]) -> Vec<u8> {
    let key_len = (6 + name_u16.len() * 2) as u16;
    let mut buf = Vec::with_capacity(2 + key_len as usize);
    buf.extend_from_slice(&key_len.to_be_bytes());
    buf.extend_from_slice(&parent_id.to_be_bytes());
    buf.extend_from_slice(&(name_u16.len() as u16).to_be_bytes());
    for &u in name_u16 {
        buf.extend_from_slice(&u.to_be_bytes());
    }
    buf
}

fn encode_folder_record(
    cnid: u32,
    valence: u32,
    flags: u16,
    hfs_time: u32,
    mode: u16,
    finder_info: &[u8; 32],
) -> Vec<u8> {
    let mut buf = vec![0u8; 88];
    buf[0..2].copy_from_slice(&REC_FOLDER.to_be_bytes());
    buf[2..4].copy_from_slice(&flags.to_be_bytes());
    buf[4..8].copy_from_slice(&valence.to_be_bytes());
    buf[8..12].copy_from_slice(&cnid.to_be_bytes());
    buf[12..16].copy_from_slice(&hfs_time.to_be_bytes());
    buf[16..20].copy_from_slice(&hfs_time.to_be_bytes());
    buf[20..24].copy_from_slice(&hfs_time.to_be_bytes());
    buf[24..28].copy_from_slice(&hfs_time.to_be_bytes());
    // HFSPlusBSDInfo at 32..48: ownerID=99 (_unknown), groupID=99, fileMode
    buf[32..36].copy_from_slice(&99u32.to_be_bytes());
    buf[36..40].copy_from_slice(&99u32.to_be_bytes());
    buf[42..44].copy_from_slice(&(S_IFDIR | (mode & 0o7777)).to_be_bytes());
    buf[48..80].copy_from_slice(finder_info);
    buf
}

#[allow(clippy::too_many_arguments)]
fn encode_file_record(
    cnid: u32,
    flags: u16,
    hfs_time: u32,
    full_mode: u16,
    finder_info: &[u8; 32],
    data_fork: &ForkData,
    rsrc_fork: &ForkData,
) -> Vec<u8> {
    let mut buf = vec![0u8; 248];
    buf[0..2].copy_from_slice(&REC_FILE.to_be_bytes());
    buf[2..4].copy_from_slice(&flags.to_be_bytes());
    buf[8..12].copy_from_slice(&cnid.to_be_bytes());
    buf[12..16].copy_from_slice(&hfs_time.to_be_bytes());
    buf[16..20].copy_from_slice(&hfs_time.to_be_bytes());
    buf[20..24].copy_from_slice(&hfs_time.to_be_bytes());
    buf[24..28].copy_from_slice(&hfs_time.to_be_bytes());
    // HFSPlusBSDInfo
    buf[32..36].copy_from_slice(&99u32.to_be_bytes());
    buf[36..40].copy_from_slice(&99u32.to_be_bytes());
    buf[42..44].copy_from_slice(&full_mode.to_be_bytes());
    buf[48..80].copy_from_slice(finder_info);
    buf[88..168].copy_from_slice(&data_fork.encode());
    buf[168..248].copy_from_slice(&rsrc_fork.encode());
    buf
}

fn encode_thread_record(rec_type: u16, parent_id: u32, name_u16: &[u16]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(10 + name_u16.len() * 2);
    buf.extend_from_slice(&rec_type.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes()); // reserved
    buf.extend_from_slice(&parent_id.to_be_bytes());
    buf.extend_from_slice(&(name_u16.len() as u16).to_be_bytes());
    for &u in name_u16 {
        buf.extend_from_slice(&u.to_be_bytes());
    }
    buf
}

fn build_catalog_btree(
    vol_name_u16: &[u16],
    root_valence: u32,
    hfs_time: u32,
    prepared: &[impl CatalogSource],
    valences: &BTreeMap<u32, u32>,
    extents: &[impl ExtentSource],
    data_start_block: u32,
) -> Result<Vec<u8>> {
    let mut records = Vec::with_capacity((prepared.len() + 1) * 2);

    // Root folder record & thread
    records.push(CatalogRecord {
        parent_id: CNID_ROOT_PARENT,
        name_u16: vol_name_u16.to_vec(),
        key_bytes: encode_catalog_key(CNID_ROOT_PARENT, vol_name_u16),
        value_bytes: encode_folder_record(
            CNID_ROOT_FOLDER,
            root_valence,
            FLAG_THREAD_EXISTS,
            hfs_time,
            0o755,
            &[0u8; 32],
        ),
    });
    records.push(CatalogRecord {
        parent_id: CNID_ROOT_FOLDER,
        name_u16: Vec::new(),
        key_bytes: encode_catalog_key(CNID_ROOT_FOLDER, &[]),
        value_bytes: encode_thread_record(REC_FOLDER_THREAD, CNID_ROOT_PARENT, vol_name_u16),
    });

    for (node, ext) in prepared.iter().zip(extents.iter()) {
        let mut flags = FLAG_THREAD_EXISTS;
        if node.has_btree_attrs() {
            flags |= FLAG_HAS_ATTRIBUTES;
        }
        let val = match node.kind() {
            EntryKind::Directory => encode_folder_record(
                node.cnid(),
                valences.get(&node.cnid()).copied().unwrap_or(0),
                flags,
                hfs_time,
                node.mode(),
                node.finder_info(),
            ),
            EntryKind::File(_) | EntryKind::Symlink(_) => {
                let full_mode = match node.kind() {
                    EntryKind::Symlink(_) => S_IFLNK | (node.mode() & 0o7777),
                    _ => S_IFREG | (node.mode() & 0o7777),
                };
                let (ds, dc, dlen) = ext.data_rel();
                let (rs, rc, rlen) = ext.rsrc_rel();
                let data_fork = if dc > 0 {
                    ForkData {
                        logical_size: dlen,
                        clump_size: HFS_BLOCK_SIZE as u32,
                        total_blocks: dc,
                        extent: Extent {
                            start_block: data_start_block + ds,
                            block_count: dc,
                        },
                    }
                } else {
                    ForkData::default()
                };
                let rsrc_fork = if rc > 0 {
                    ForkData {
                        logical_size: rlen,
                        clump_size: HFS_BLOCK_SIZE as u32,
                        total_blocks: rc,
                        extent: Extent {
                            start_block: data_start_block + rs,
                            block_count: rc,
                        },
                    }
                } else {
                    ForkData::default()
                };
                encode_file_record(
                    node.cnid(),
                    flags,
                    hfs_time,
                    full_mode,
                    node.finder_info(),
                    &data_fork,
                    &rsrc_fork,
                )
            }
        };

        records.push(CatalogRecord {
            parent_id: node.parent_cnid(),
            name_u16: node.name_u16().to_vec(),
            key_bytes: encode_catalog_key(node.parent_cnid(), node.name_u16()),
            value_bytes: val,
        });

        let thread_type = match node.kind() {
            EntryKind::Directory => REC_FOLDER_THREAD,
            _ => REC_FILE_THREAD,
        };
        records.push(CatalogRecord {
            parent_id: node.cnid(),
            name_u16: Vec::new(),
            key_bytes: encode_catalog_key(node.cnid(), &[]),
            value_bytes: encode_thread_record(thread_type, node.parent_cnid(), node.name_u16()),
        });
    }

    records.sort_by(|a, b| {
        a.parent_id
            .cmp(&b.parent_id)
            .then_with(|| hfs_fast_unicode_compare(&a.name_u16, &b.name_u16))
    });

    let kv_pairs: Vec<(Vec<u8>, Vec<u8>)> = records
        .into_iter()
        .map(|r| (r.key_bytes, r.value_bytes))
        .collect();

    build_btree(
        CATALOG_NODE_SIZE,
        516,
        BT_BIG_KEYS_MASK | BT_VAR_INDEX_KEYS_MASK,
        KEY_COMPARE_CASE_FOLDING,
        &kv_pairs,
    )
}

fn build_attributes_btree(
    prepared: &[impl CatalogSource],
    extents: &[impl ExtentSource],
    data_start_block: u32,
) -> Result<Vec<u8>> {
    struct AttrRec {
        file_id: u32,
        name_u16: Vec<u16>,
        key_bytes: Vec<u8>,
        val_bytes: Vec<u8>,
    }

    let mut records = Vec::new();
    for (node, ext) in prepared.iter().zip(extents.iter()) {
        for (i, (attr_name_u16, attr_val)) in node.attrs().iter().enumerate() {
            // HFSPlusAttrKey: keyLength(2) + pad(2) + fileID(4) + startBlock(4) + attrNameLen(2) + attrName(2*len)
            let key_len = (12 + attr_name_u16.len() * 2) as u16;
            let mut key_bytes = Vec::with_capacity(2 + key_len as usize);
            key_bytes.extend_from_slice(&key_len.to_be_bytes());
            key_bytes.extend_from_slice(&0u16.to_be_bytes()); // pad
            key_bytes.extend_from_slice(&node.cnid().to_be_bytes());
            key_bytes.extend_from_slice(&0u32.to_be_bytes()); // startBlock
            key_bytes.extend_from_slice(&(attr_name_u16.len() as u16).to_be_bytes());
            for &u in attr_name_u16 {
                key_bytes.extend_from_slice(&u.to_be_bytes());
            }

            let val_bytes = if let Some((as_, ac, alen)) = ext.large_attr_rel(i) {
                let mut v = Vec::with_capacity(88);
                v.extend_from_slice(&ATTR_FORK_DATA.to_be_bytes());
                v.extend_from_slice(&0u32.to_be_bytes());
                let fork = ForkData {
                    logical_size: alen,
                    clump_size: HFS_BLOCK_SIZE as u32,
                    total_blocks: ac,
                    extent: Extent {
                        start_block: data_start_block + as_,
                        block_count: ac,
                    },
                };
                v.extend_from_slice(&fork.encode());
                v
            } else {
                let mut v = Vec::with_capacity(16 + attr_val.len() + 1);
                v.extend_from_slice(&ATTR_INLINE_DATA.to_be_bytes());
                v.extend_from_slice(&0u32.to_be_bytes()); // reserved[0]
                v.extend_from_slice(&0u32.to_be_bytes()); // reserved[1]
                v.extend_from_slice(&(attr_val.len() as u32).to_be_bytes());
                v.extend_from_slice(attr_val);
                if v.len() % 2 != 0 {
                    v.push(0); // 2-byte alignment padding
                }
                v
            };

            records.push(AttrRec {
                file_id: node.cnid(),
                name_u16: attr_name_u16.clone(),
                key_bytes,
                val_bytes,
            });
        }
    }

    // Attributes B-Tree keys are ordered by (fileID, attrName UTF-16 code units, startBlock).
    records.sort_by(|a, b| {
        a.file_id
            .cmp(&b.file_id)
            .then_with(|| a.name_u16.cmp(&b.name_u16))
    });

    let kv_pairs: Vec<(Vec<u8>, Vec<u8>)> = records
        .into_iter()
        .map(|r| (r.key_bytes, r.val_bytes))
        .collect();

    build_btree(
        ATTRIBUTES_NODE_SIZE,
        266,
        BT_BIG_KEYS_MASK | BT_VAR_INDEX_KEYS_MASK,
        0,
        &kv_pairs,
    )
}

// Helper traits to keep the two-pass builder clean without duplicating node structs.
trait CatalogSource {
    fn cnid(&self) -> u32;
    fn parent_cnid(&self) -> u32;
    fn name_u16(&self) -> &[u16];
    fn kind(&self) -> &EntryKind;
    fn mode(&self) -> u16;
    fn finder_info(&self) -> &[u8; 32];
    fn attrs(&self) -> &[(Vec<u16>, Vec<u8>)];
    fn has_btree_attrs(&self) -> bool {
        !self.attrs().is_empty()
    }
}

trait ExtentSource {
    fn data_rel(&self) -> (u32, u32, u64);
    fn rsrc_rel(&self) -> (u32, u32, u64);
    fn large_attr_rel(&self, idx: usize) -> Option<(u32, u32, u64)>;
}

impl CatalogSource for PreparedNode<'_> {
    fn cnid(&self) -> u32 {
        self.cnid
    }
    fn parent_cnid(&self) -> u32 {
        self.parent_cnid
    }
    fn name_u16(&self) -> &[u16] {
        &self.name_u16
    }
    fn kind(&self) -> &EntryKind {
        &self.entry.kind
    }
    fn mode(&self) -> u16 {
        self.entry.mode
    }
    fn finder_info(&self) -> &[u8; 32] {
        &self.finder_info
    }
    fn attrs(&self) -> &[(Vec<u16>, Vec<u8>)] {
        &self.attrs
    }
}

impl ExtentSource for NodeExtents {
    fn data_rel(&self) -> (u32, u32, u64) {
        self.data_rel
    }
    fn rsrc_rel(&self) -> (u32, u32, u64) {
        self.rsrc_rel
    }
    fn large_attr_rel(&self, idx: usize) -> Option<(u32, u32, u64)> {
        self.large_attr_rels.get(idx).copied().flatten()
    }
}

fn build_empty_btree(
    node_size: usize,
    max_key_len: u16,
    attributes: u32,
    key_compare_type: u8,
) -> Vec<u8> {
    build_btree_header_node(
        node_size,
        0,
        0,
        0,
        0,
        0,
        max_key_len,
        1,
        attributes,
        key_compare_type,
    )
}

fn build_btree(
    node_size: usize,
    max_key_len: u16,
    attributes: u32,
    key_compare_type: u8,
    kv_pairs: &[(Vec<u8>, Vec<u8>)],
) -> Result<Vec<u8>> {
    if kv_pairs.is_empty() {
        return Ok(build_empty_btree(
            node_size,
            max_key_len,
            attributes,
            key_compare_type,
        ));
    }

    // Reserve node 0 for header node.
    let mut nodes: Vec<Vec<u8>> = vec![vec![0u8; node_size]];

    // Pack leaf records into leaf nodes (height 1).
    let leaf_groups = pack_records_into_nodes(node_size, kv_pairs)?;
    let first_leaf = nodes.len() as u32;
    let leaf_count = leaf_groups.len();
    let mut level: Vec<(u32, Vec<u8>)> = Vec::with_capacity(leaf_count); // (node_id, first_key)

    for (i, group) in leaf_groups.iter().enumerate() {
        let node_id = first_leaf + i as u32;
        let f_link = if i + 1 < leaf_count { node_id + 1 } else { 0 };
        let b_link = if i > 0 { node_id - 1 } else { 0 };
        let node_bytes = encode_btree_node(node_size, BT_LEAF_NODE, 1, f_link, b_link, group);
        nodes.push(node_bytes);
        level.push((node_id, group[0].0.clone()));
    }
    let last_leaf = first_leaf + (leaf_count as u32) - 1;

    // Build index levels bottom-up until a single root remains.
    let mut height: u8 = 1;
    while level.len() > 1 {
        height += 1;
        let idx_records: Vec<(Vec<u8>, Vec<u8>)> = level
            .iter()
            .map(|(child_id, first_key)| (first_key.clone(), child_id.to_be_bytes().to_vec()))
            .collect();
        let groups = pack_records_into_nodes(node_size, &idx_records)?;
        let level_start = nodes.len() as u32;
        let group_count = groups.len();
        let mut next_level = Vec::with_capacity(group_count);
        for (i, group) in groups.iter().enumerate() {
            let node_id = level_start + i as u32;
            let f_link = if i + 1 < group_count { node_id + 1 } else { 0 };
            let b_link = if i > 0 { node_id - 1 } else { 0 };
            let node_bytes =
                encode_btree_node(node_size, BT_INDEX_NODE, height, f_link, b_link, group);
            nodes.push(node_bytes);
            next_level.push((node_id, group[0].0.clone()));
        }
        level = next_level;
    }

    let root_node = level[0].0;
    let total_nodes = nodes.len() as u32;
    let max_map_bits = (node_size - 256) * 8;
    if total_nodes as usize > max_map_bits {
        return Err(PackageError::unsupported(format!(
            "HFS+ B-Tree node count {total_nodes} exceeds single header map capacity ({max_map_bits})"
        )));
    }

    nodes[0] = build_btree_header_node(
        node_size,
        u16::from(height),
        root_node,
        kv_pairs.len() as u32,
        first_leaf,
        last_leaf,
        max_key_len,
        total_nodes,
        attributes,
        key_compare_type,
    );

    let mut out = Vec::with_capacity(nodes.len() * node_size);
    for node in nodes {
        out.extend_from_slice(&node);
    }
    Ok(out)
}

type BTreeRecord = (Vec<u8>, Vec<u8>);

fn pack_records_into_nodes(
    node_size: usize,
    records: &[BTreeRecord],
) -> Result<Vec<Vec<BTreeRecord>>> {
    let mut groups: Vec<Vec<BTreeRecord>> = Vec::new();
    let mut cur: Vec<BTreeRecord> = Vec::new();
    let mut used = 14usize; // BTNodeDescriptor
    let mut offsets_bytes = 2usize; // free-space offset slot

    for (k, v) in records {
        let rec_len = k.len() + v.len();
        if 14 + rec_len + 4 > node_size {
            return Err(PackageError::unsupported(format!(
                "HFS+ B-Tree record ({rec_len} bytes) exceeds node size {node_size}"
            )));
        }
        if !cur.is_empty() && used + rec_len + offsets_bytes + 2 > node_size {
            groups.push(cur);
            cur = Vec::new();
            used = 14;
            offsets_bytes = 2;
        }
        cur.push((k.clone(), v.clone()));
        used += rec_len;
        offsets_bytes += 2;
    }
    if !cur.is_empty() {
        groups.push(cur);
    }
    Ok(groups)
}

fn encode_btree_node(
    node_size: usize,
    kind: i8,
    height: u8,
    f_link: u32,
    b_link: u32,
    records: &[(Vec<u8>, Vec<u8>)],
) -> Vec<u8> {
    let mut buf = vec![0u8; node_size];
    buf[0..4].copy_from_slice(&f_link.to_be_bytes());
    buf[4..8].copy_from_slice(&b_link.to_be_bytes());
    buf[8] = kind as u8;
    buf[9] = height;
    buf[10..12].copy_from_slice(&(records.len() as u16).to_be_bytes());
    // reserved[12..14] = 0

    let mut pos = 14usize;
    let mut offsets = Vec::with_capacity(records.len() + 1);
    for (k, v) in records {
        offsets.push(pos as u16);
        buf[pos..pos + k.len()].copy_from_slice(k);
        pos += k.len();
        buf[pos..pos + v.len()].copy_from_slice(v);
        pos += v.len();
    }
    offsets.push(pos as u16); // free space offset

    for (i, off) in offsets.iter().enumerate() {
        let slot = node_size - 2 * (i + 1);
        buf[slot..slot + 2].copy_from_slice(&off.to_be_bytes());
    }
    buf
}

#[allow(clippy::too_many_arguments)]
fn build_btree_header_node(
    node_size: usize,
    tree_depth: u16,
    root_node: u32,
    leaf_records: u32,
    first_leaf: u32,
    last_leaf: u32,
    max_key_len: u16,
    total_nodes: u32,
    attributes: u32,
    key_compare_type: u8,
) -> Vec<u8> {
    let mut buf = vec![0u8; node_size];
    // BTNodeDescriptor (14 bytes)
    buf[8] = BT_HEADER_NODE as u8;
    buf[9] = 0; // height = 0
    buf[10..12].copy_from_slice(&3u16.to_be_bytes()); // 3 records: header, userdata, map

    // Record 0: BTHeaderRec at offset 14 (106 bytes -> ends at 120)
    let h = &mut buf[14..120];
    h[0..2].copy_from_slice(&tree_depth.to_be_bytes());
    h[2..6].copy_from_slice(&root_node.to_be_bytes());
    h[6..10].copy_from_slice(&leaf_records.to_be_bytes());
    h[10..14].copy_from_slice(&first_leaf.to_be_bytes());
    h[14..18].copy_from_slice(&last_leaf.to_be_bytes());
    h[18..20].copy_from_slice(&(node_size as u16).to_be_bytes());
    h[20..22].copy_from_slice(&max_key_len.to_be_bytes());
    h[22..26].copy_from_slice(&total_nodes.to_be_bytes());
    h[26..30].copy_from_slice(&0u32.to_be_bytes()); // freeNodes
    h[32..36].copy_from_slice(&(node_size as u32).to_be_bytes()); // clumpSize
    h[36] = 0; // btreeType = kHFSBTreeType
    h[37] = key_compare_type;
    h[38..42].copy_from_slice(&attributes.to_be_bytes());

    // Record 1: User data (120..248 = 128 zero bytes)
    // Record 2: Map record (248 .. node_size - 8)
    let map = &mut buf[248..node_size - 8];
    for node_idx in 0..total_nodes {
        let byte_idx = (node_idx / 8) as usize;
        let bit_idx = 7 - (node_idx % 8);
        map[byte_idx] |= 1 << bit_idx;
    }

    // Record offsets at end of node (4 u16s: rec0=14, rec1=120, rec2=248, free=node_size-8)
    let offsets: [u16; 4] = [14, 120, 248, (node_size - 8) as u16];
    for (i, off) in offsets.iter().enumerate() {
        let slot = node_size - 2 * (i + 1);
        buf[slot..slot + 2].copy_from_slice(&off.to_be_bytes());
    }
    buf
}

fn read_btree_leaf_records(btree: &[u8]) -> Result<Vec<&[u8]>> {
    if btree.len() < 120 {
        return Err(PackageError::invalid_format("HFS+", "truncated B-Tree"));
    }
    if btree[8] as i8 != BT_HEADER_NODE {
        return Err(PackageError::invalid_format(
            "HFS+",
            "B-Tree node 0 is not a header node",
        ));
    }
    let leaf_records = u32::from_be_bytes(btree[20..24].try_into().unwrap()) as usize;
    let first_leaf = u32::from_be_bytes(btree[24..28].try_into().unwrap()) as usize;
    let node_size = u16::from_be_bytes([btree[32], btree[33]]) as usize;
    let total_nodes = u32::from_be_bytes(btree[36..40].try_into().unwrap()) as usize;

    if node_size < 512 || !node_size.is_power_of_two() || total_nodes * node_size > btree.len() {
        return Err(PackageError::invalid_format(
            "HFS+",
            "invalid B-Tree node size or truncated B-Tree",
        ));
    }

    if leaf_records == 0 || first_leaf == 0 {
        return Ok(Vec::new());
    }

    let mut out = Vec::with_capacity(leaf_records);
    let mut cur_node = first_leaf;
    let mut visited = 0usize;

    while cur_node != 0 {
        visited += 1;
        if visited > total_nodes || cur_node >= total_nodes {
            return Err(PackageError::invalid_format(
                "HFS+",
                "invalid or cyclic B-Tree leaf chain",
            ));
        }
        let node = &btree[cur_node * node_size..(cur_node + 1) * node_size];
        if node[8] as i8 != BT_LEAF_NODE {
            return Err(PackageError::invalid_format(
                "HFS+",
                "non-leaf node in B-Tree leaf chain",
            ));
        }
        let f_link = u32::from_be_bytes(node[0..4].try_into().unwrap()) as usize;
        let num_recs = u16::from_be_bytes([node[10], node[11]]) as usize;
        if (num_recs + 1) * 2 + 14 > node_size {
            return Err(PackageError::invalid_format(
                "HFS+",
                "B-Tree leaf record count exceeds node size",
            ));
        }
        for i in 0..num_recs {
            let off_slot = node_size - 2 * (i + 1);
            let next_slot = node_size - 2 * (i + 2);
            let start = u16::from_be_bytes([node[off_slot], node[off_slot + 1]]) as usize;
            let end = u16::from_be_bytes([node[next_slot], node[next_slot + 1]]) as usize;
            if start < 14 || end < start || end > node_size - 2 * (num_recs + 1) {
                return Err(PackageError::invalid_format(
                    "HFS+",
                    "invalid B-Tree record offset",
                ));
            }
            out.push(&node[start..end]);
        }
        cur_node = f_link;
    }

    if out.len() != leaf_records {
        return Err(PackageError::invalid_format(
            "HFS+",
            format!(
                "B-Tree leaf record count mismatch: header says {leaf_records}, found {}",
                out.len()
            ),
        ));
    }

    Ok(out)
}

/// Returns true for Unicode ranges excluded from HFS+ TN1150 NFD decomposition.
fn is_hfs_non_decomposed(ch: char) -> bool {
    let cp = ch as u32;
    (0x2000..=0x2FFF).contains(&cp)
        || (0xF900..=0xFAFF).contains(&cp)
        || (0x2F800..=0x2FAFF).contains(&cp)
}

/// Encode a UTF-8 filename into HFS+ NFD UTF-16 code units (respecting TN1150's
/// non-decomposed ranges U+2000..=U+2FFF, U+F900..=U+FAFF, U+2F800..=U+2FAFF).
///
/// Decomposes all characters outside the TN1150 excluded ranges, then applies the
/// Unicode Canonical Ordering Algorithm across the entire string so combining marks
/// (including non-decomposed combining marks like U+20D0) are ordered identically.
fn encode_hfs_name(name: &str) -> Result<Vec<u16>> {
    let mut chars: Vec<char> = Vec::with_capacity(name.len());
    for ch in name.chars() {
        if is_hfs_non_decomposed(ch) {
            chars.push(ch);
        } else {
            chars.extend(ch.nfd());
        }
    }

    // Unicode Canonical Ordering Algorithm (Standard D108/D109):
    // sort adjacent combining marks (ccc != 0) into ascending canonical combining class order.
    let mut i = 1usize;
    while i < chars.len() {
        let ccc_cur = unicode_normalization::char::canonical_combining_class(chars[i]);
        if ccc_cur != 0 {
            let mut j = i;
            while j > 0 {
                let ccc_prev = unicode_normalization::char::canonical_combining_class(chars[j - 1]);
                if ccc_prev == 0 || ccc_prev <= ccc_cur {
                    break;
                }
                chars.swap(j - 1, j);
                j -= 1;
            }
        }
        i += 1;
    }

    let mut u16s = Vec::with_capacity(chars.len());
    for ch in chars {
        let mut tmp = [0u16; 2];
        u16s.extend_from_slice(ch.encode_utf16(&mut tmp));
    }
    if u16s.len() > 255 {
        return Err(PackageError::unsupported(format!(
            "HFS+ filename exceeds 255 UTF-16 code units: {name}"
        )));
    }
    Ok(u16s)
}

fn encode_hfs_attr_name(name: &str) -> Result<Vec<u16>> {
    let u16s: Vec<u16> = name.encode_utf16().collect();
    if u16s.is_empty() || u16s.len() > 127 {
        return Err(PackageError::unsupported(format!(
            "HFS+ extended attribute name must be 1..=127 UTF-16 code units: {name}"
        )));
    }
    Ok(u16s)
}

fn decode_utf16_be_raw(bytes: &[u8]) -> Result<String> {
    if !bytes.len().is_multiple_of(2) {
        return Err(PackageError::invalid_format(
            "HFS+",
            "odd UTF-16 byte length",
        ));
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16(&units)
        .map_err(|_| PackageError::invalid_format("HFS+", "invalid UTF-16 sequence"))
}

fn decode_utf16_be(bytes: &[u8]) -> Result<String> {
    let s = decode_utf16_be_raw(bytes)?;
    // Normalize catalog filenames back to NFC for consistent comparison with Linux/UTF-8 paths.
    Ok(s.nfc().collect())
}

/// TN1150 FastUnicodeCompare-compatible case folding for BMP/Unicode UTF-16 strings.
fn hfs_fold_utf16(units: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(units.len());
    for &u in units {
        // TN1150 ignorable characters.
        if u == 0x0000
            || (0x200C..=0x200F).contains(&u)
            || (0x202A..=0x202E).contains(&u)
            || (0x206A..=0x206F).contains(&u)
            || u == 0xFEFF
        {
            continue;
        }
        if let Some(ch) = char::from_u32(u32::from(u)) {
            let mut lower = ch.to_lowercase();
            if let (Some(lc), None) = (lower.next(), lower.next())
                && (lc as u32) <= 0xFFFF
            {
                out.push(lc as u16);
                continue;
            }
        }
        out.push(u);
    }
    out
}

fn hfs_fast_unicode_compare(a: &[u16], b: &[u16]) -> Ordering {
    hfs_fold_utf16(a).cmp(&hfs_fold_utf16(b))
}

fn unix_to_hfs_time(unix_secs: u64) -> u32 {
    unix_secs
        .saturating_add(HFS_EPOCH_DELTA)
        .min(u64::from(u32::MAX)) as u32
}
