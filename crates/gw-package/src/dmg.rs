use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use sha2::{Digest, Sha256};

use crate::error::{PackageError, Result};
use crate::gpt::{
    GPT_TABLE_SECTORS, HFS_START_LBA, SECTOR_SIZE, extract_hfsplus_from_gpt, wrap_hfsplus_in_gpt,
};
use crate::hfsplus::{HfsPlusInfo, build_hfsplus_image, read_hfsplus_image};
use crate::tree::{DEFAULT_TIMESTAMP, EntryKind, FileTree, TreeEntry};
use crate::xar::{base64_decode, base64_encode, xml_escape};

const KOLY_MAGIC: &[u8; 4] = b"koly";
const KOLY_SIZE: usize = 512;
const MISH_MAGIC: &[u8; 4] = b"mish";
const MISH_HEADER_SIZE: usize = 204;
const MISH_CHUNK_SIZE: usize = 40;

const CHECKSUM_TYPE_CRC32: u32 = 2;
const CHUNK_ZERO_FILL: u32 = 0x0000_0000;
const CHUNK_RAW: u32 = 0x0000_0001;
const CHUNK_IGNORE: u32 = 0x0000_0002;
const CHUNK_ZLIB: u32 = 0x8000_0005;
const CHUNK_COMMENT: u32 = 0x7FFF_FFFE;
const CHUNK_TERMINATOR: u32 = 0xFFFF_FFFF;

/// Maximum uncompressed sectors per UDZO zlib chunk (2048 sectors = 1 MiB).
const MAX_SECTORS_PER_CHUNK: usize = 2048;

/// Options for building a UDIF (UDZO, HFS+ inside GPT) `.dmg` disk image.
#[derive(Debug, Clone)]
pub struct DmgOptions {
    /// Mounted volume name shown in Finder / `/Volumes/<volume_name>`.
    pub volume_name: String,
    /// Fixed deterministic timestamp (defaults to [`DEFAULT_TIMESTAMP`]).
    pub timestamp: u64,
    /// Zlib compression level (0..=9, default 6).
    pub compression_level: u32,
    /// Preserve extended attributes in the HFS+ Attributes B-Tree.
    pub preserve_xattrs: bool,
    /// Add a top-level `Applications -> /Applications` symlink inside the DMG.
    pub include_applications_symlink: bool,
}

impl DmgOptions {
    pub fn new(volume_name: impl Into<String>) -> Self {
        Self {
            volume_name: volume_name.into(),
            timestamp: DEFAULT_TIMESTAMP,
            compression_level: 6,
            preserve_xattrs: true,
            include_applications_symlink: false,
        }
    }
}

/// Parsed fields from the 512-byte UDIF `koly` trailer, exposed for verification
/// and external signing/stapling integration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KolyHeader {
    pub version: u32,
    pub flags: u32,
    pub data_fork_offset: u64,
    pub data_fork_length: u64,
    pub segment_id: [u8; 16],
    pub data_fork_crc32: u32,
    pub xml_offset: u64,
    pub xml_length: u64,
    pub code_signature_offset: u64,
    pub code_signature_length: u64,
    pub master_crc32: u32,
    pub sector_count: u64,
}

/// Extension hook allowing an external code signer to attach a Mach-O CodeSignature
/// SuperBlob to a DMG during creation.
///
/// The signing implementation lives outside `gw-package`. When provided, the returned
/// SuperBlob is placed directly after the UDIF XML plist and referenced via
/// `koly.code_signature_offset` and `koly.code_signature_length`.
pub trait DmgSigner {
    fn sign_dmg(
        &self,
        data_fork: &[u8],
        xml_plist: &[u8],
        koly_preview: &KolyHeader,
    ) -> Result<Vec<u8>>;
}

/// Summary returned after strictly verifying a `.dmg` file.
#[derive(Debug, Clone)]
pub struct DmgInfo {
    pub koly: KolyHeader,
    pub has_code_signature: bool,
    pub hfs: HfsPlusInfo,
}

/// Build a deterministic UDIF (UDZO) `.dmg` containing a GPT-partitioned HFS+ volume
/// in memory from a [`FileTree`].
pub fn create_dmg_bytes(
    tree: &FileTree,
    options: &DmgOptions,
    signer: Option<&dyn DmgSigner>,
) -> Result<Vec<u8>> {
    if options.compression_level > 9 {
        return Err(PackageError::unsupported(format!(
            "DMG zlib compression level must be 0..=9, got {}",
            options.compression_level
        )));
    }
    let mut final_tree = tree.clone();
    if options.include_applications_symlink
        && !final_tree.entries.iter().any(|e| e.path == "Applications")
    {
        final_tree.entries.push(TreeEntry {
            path: "Applications".to_string(),
            mode: 0o777,
            kind: EntryKind::Symlink("/Applications".to_string()),
            xattrs: Default::default(),
        });
        final_tree
            .entries
            .sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    }

    let hfs_image = build_hfsplus_image(
        &options.volume_name,
        &final_tree,
        options.timestamp,
        options.preserve_xattrs,
    )?;
    let gpt = wrap_hfsplus_in_gpt(&hfs_image)?;

    let backup_table_lba = gpt.hfs_start_lba + gpt.hfs_sector_count;
    let backup_header_lba = backup_table_lba + GPT_TABLE_SECTORS;

    // Partition descriptors matching Apple's standard GPT UDIF `blkx` layout.
    let regions: Vec<(&str, i32, u64, u64, bool)> = vec![
        ("Protective Master Boot Record (MBR : 0)", -1, 0, 1, false),
        ("GPT Header (Primary GPT Header : 1)", 0, 1, 1, false),
        (
            "GPT Partition Data (Primary GPT Table : 2)",
            1,
            2,
            GPT_TABLE_SECTORS,
            false,
        ),
        (
            "(Apple_Free : 3)",
            2,
            2 + GPT_TABLE_SECTORS,
            HFS_START_LBA - (2 + GPT_TABLE_SECTORS),
            true,
        ),
        (
            "disk image (Apple_HFS : 4)",
            3,
            gpt.hfs_start_lba,
            gpt.hfs_sector_count,
            false,
        ),
        (
            "GPT Partition Data (Backup GPT Table : 5)",
            4,
            backup_table_lba,
            GPT_TABLE_SECTORS,
            false,
        ),
        (
            "GPT Header (Backup GPT Header : 6)",
            5,
            backup_header_lba,
            1,
            false,
        ),
    ];

    let mut data_fork = Vec::new();
    let mut blkx_entries: Vec<(String, i32, Vec<u8>)> = Vec::with_capacity(regions.len());
    let mut mish_crcs_be = Vec::with_capacity(regions.len() * 4);

    for (idx, (name, id, start_lba, sector_count, is_free)) in regions.into_iter().enumerate() {
        let byte_start = start_lba as usize * SECTOR_SIZE;
        let byte_len = sector_count as usize * SECTOR_SIZE;
        let region_bytes = &gpt.raw_image[byte_start..byte_start + byte_len];
        // UDIF `CHUNK_IGNORE` (0x00000002) regions are skipped by `hdiutil verify`
        // when hashing a partition, yielding a CRC32 of 0.
        let region_crc = if is_free {
            0
        } else {
            crc32fast::hash(region_bytes)
        };
        mish_crcs_be.extend_from_slice(&region_crc.to_be_bytes());

        let part_data_offset = data_fork.len() as u64;
        let mut chunks: Vec<(u32, u64, u64, u64, u64)> = Vec::new();

        if is_free {
            chunks.push((CHUNK_IGNORE, 0, sector_count, 0, 0));
        } else {
            let mut rel_sector = 0usize;
            while rel_sector < sector_count as usize {
                let take = (sector_count as usize - rel_sector).min(MAX_SECTORS_PER_CHUNK);
                let slice =
                    &region_bytes[rel_sector * SECTOR_SIZE..(rel_sector + take) * SECTOR_SIZE];
                let rel_comp_off = (data_fork.len() as u64) - part_data_offset;
                if slice.iter().all(|&b| b == 0) {
                    chunks.push((
                        CHUNK_ZERO_FILL,
                        rel_sector as u64,
                        take as u64,
                        rel_comp_off,
                        0,
                    ));
                } else {
                    let mut enc =
                        ZlibEncoder::new(Vec::new(), Compression::new(options.compression_level));
                    enc.write_all(slice)
                        .map_err(|e| PackageError::io("dmg zlib write", e))?;
                    let comp = enc
                        .finish()
                        .map_err(|e| PackageError::io("dmg zlib finish", e))?;
                    if comp.len() < slice.len() {
                        data_fork.extend_from_slice(&comp);
                        chunks.push((
                            CHUNK_ZLIB,
                            rel_sector as u64,
                            take as u64,
                            rel_comp_off,
                            comp.len() as u64,
                        ));
                    } else {
                        data_fork.extend_from_slice(slice);
                        chunks.push((
                            CHUNK_RAW,
                            rel_sector as u64,
                            take as u64,
                            rel_comp_off,
                            slice.len() as u64,
                        ));
                    }
                }
                rel_sector += take;
            }
        }
        // Terminator chunk.
        let end_rel_off = (data_fork.len() as u64) - part_data_offset;
        chunks.push((CHUNK_TERMINATOR, sector_count, 0, end_rel_off, 0));

        let mish = encode_mish(
            start_lba,
            sector_count,
            part_data_offset,
            idx as u32,
            region_crc,
            &chunks,
        );
        blkx_entries.push((name.to_string(), id, mish));
    }

    let xml_plist = build_udif_xml_plist(&blkx_entries);
    let data_fork_crc32 = crc32fast::hash(&data_fork);
    let master_crc32 = crc32fast::hash(&mish_crcs_be);

    // Deterministic 16-byte segment UUID from SHA-256 of data_fork.
    let seg_hash = Sha256::digest(&data_fork);
    let mut segment_id = [0u8; 16];
    segment_id.copy_from_slice(&seg_hash[0..16]);

    let xml_offset = data_fork.len() as u64;
    let xml_length = xml_plist.len() as u64;

    let mut koly = KolyHeader {
        version: 4,
        flags: 1,
        data_fork_offset: 0,
        data_fork_length: data_fork.len() as u64,
        segment_id,
        data_fork_crc32,
        xml_offset,
        xml_length,
        code_signature_offset: 0,
        code_signature_length: 0,
        master_crc32,
        sector_count: gpt.total_sectors,
    };

    let sig_bytes = if let Some(s) = signer {
        let sig = s.sign_dmg(&data_fork, xml_plist.as_bytes(), &koly)?;
        if sig.is_empty() {
            return Err(PackageError::signing(
                "DmgSigner returned empty code signature",
            ));
        }
        koly.code_signature_offset = xml_offset + xml_length;
        koly.code_signature_length = sig.len() as u64;
        Some(sig)
    } else {
        None
    };

    let koly_bytes = encode_koly(&koly);
    let mut out = Vec::with_capacity(
        data_fork.len() + xml_plist.len() + sig_bytes.as_ref().map_or(0, Vec::len) + KOLY_SIZE,
    );
    out.extend_from_slice(&data_fork);
    out.extend_from_slice(xml_plist.as_bytes());
    if let Some(sig) = sig_bytes {
        out.extend_from_slice(&sig);
    }
    out.extend_from_slice(&koly_bytes);

    Ok(out)
}

/// Package a file or directory on disk into a `.dmg` file.
pub fn create_dmg_file(
    input: &Path,
    output: &Path,
    include_root_name: bool,
    options: &DmgOptions,
    signer: Option<&dyn DmgSigner>,
) -> Result<()> {
    let tree = FileTree::from_path(input, include_root_name)?;
    let bytes = create_dmg_bytes(&tree, options, signer)?;
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| PackageError::io(format!("create dir {}", parent.display()), e))?;
    }
    fs::write(output, bytes)
        .map_err(|e| PackageError::io(format!("write DMG {}", output.display()), e))
}

/// Attach a pre-computed code signature SuperBlob to an existing unsigned UDIF DMG,
/// updating `koly.code_signature_offset` and `koly.code_signature_length`.
///
/// This is the post-packaging hook used when signing a DMG independently from creation.
pub fn attach_dmg_signature(dmg_bytes: &[u8], signature: &[u8]) -> Result<Vec<u8>> {
    if signature.is_empty() {
        return Err(PackageError::signing("DMG signature must not be empty"));
    }
    let mut koly = parse_koly(dmg_bytes)?;
    let xml_end = (koly.xml_offset + koly.xml_length) as usize;
    if xml_end + KOLY_SIZE > dmg_bytes.len() {
        return Err(PackageError::invalid_format(
            "DMG",
            "XML plist range extends past koly trailer",
        ));
    }
    koly.code_signature_offset = xml_end as u64;
    koly.code_signature_length = signature.len() as u64;

    let mut out = Vec::with_capacity(xml_end + signature.len() + KOLY_SIZE);
    out.extend_from_slice(&dmg_bytes[..xml_end]);
    out.extend_from_slice(signature);
    out.extend_from_slice(&encode_koly(&koly));
    Ok(out)
}

/// Strictly verify a UDIF `.dmg` image: validates the `koly` trailer, data fork CRC32,
/// XML plist, every `mish` table and partition CRC32, master CRC32, GPT headers/CRCs,
/// and the inner HFS+ filesystem (including extended attributes).
pub fn verify_dmg(dmg_bytes: &[u8]) -> Result<DmgInfo> {
    let koly = parse_koly(dmg_bytes)?;
    let trailer_start = dmg_bytes.len() - KOLY_SIZE;

    let df_start = koly.data_fork_offset as usize;
    let df_end = df_start
        .checked_add(koly.data_fork_length as usize)
        .ok_or_else(|| PackageError::invalid_format("DMG", "data fork range overflow"))?;
    if df_end > trailer_start {
        return Err(PackageError::invalid_format(
            "DMG",
            "data fork extends past koly trailer",
        ));
    }
    let data_fork = &dmg_bytes[df_start..df_end];
    let actual_df_crc = crc32fast::hash(data_fork);
    if actual_df_crc != koly.data_fork_crc32 {
        return Err(PackageError::invalid_format(
            "DMG",
            format!(
                "data fork CRC32 mismatch: expected 0x{:08x}, got 0x{:08x}",
                koly.data_fork_crc32, actual_df_crc
            ),
        ));
    }

    let xml_start = koly.xml_offset as usize;
    let xml_end = xml_start
        .checked_add(koly.xml_length as usize)
        .ok_or_else(|| PackageError::invalid_format("DMG", "XML plist range overflow"))?;
    if xml_end > trailer_start {
        return Err(PackageError::invalid_format(
            "DMG",
            "XML plist extends past koly trailer",
        ));
    }
    let xml_str = std::str::from_utf8(&dmg_bytes[xml_start..xml_end])
        .map_err(|_| PackageError::invalid_format("DMG", "XML plist is not valid UTF-8"))?;

    if koly.code_signature_length > 0 {
        let sig_end = koly
            .code_signature_offset
            .checked_add(koly.code_signature_length)
            .ok_or_else(|| PackageError::invalid_format("DMG", "code signature range overflow"))?;
        if sig_end > trailer_start as u64 {
            return Err(PackageError::invalid_format(
                "DMG",
                "code signature extends past koly trailer",
            ));
        }
    }

    let mish_blobs = extract_blkx_mish_blobs(xml_str)?;
    if mish_blobs.is_empty() {
        return Err(PackageError::invalid_format(
            "DMG",
            "no blkx mish tables found in XML plist",
        ));
    }

    let total_disk_bytes = (koly.sector_count as usize)
        .checked_mul(SECTOR_SIZE)
        .ok_or_else(|| PackageError::invalid_format("DMG", "disk image size overflow"))?;
    if total_disk_bytes > 512 * 1024 * 1024 {
        return Err(PackageError::unsupported(
            "in-memory DMG verification limit (512 MiB) exceeded",
        ));
    }
    let mut disk = vec![0u8; total_disk_bytes];
    let mut mish_crcs_be = Vec::with_capacity(mish_blobs.len() * 4);

    for mish in &mish_blobs {
        if mish.len() < MISH_HEADER_SIZE || &mish[0..4] != MISH_MAGIC {
            return Err(PackageError::invalid_format("DMG", "invalid mish header"));
        }
        let part_start_sector = u64::from_be_bytes(mish[8..16].try_into().unwrap());
        let part_sector_count = u64::from_be_bytes(mish[16..24].try_into().unwrap());
        let part_data_offset = u64::from_be_bytes(mish[24..32].try_into().unwrap());
        let expected_mish_crc = u32::from_be_bytes(mish[72..76].try_into().unwrap());
        let chunk_count = u32::from_be_bytes(mish[200..204].try_into().unwrap()) as usize;

        if MISH_HEADER_SIZE + chunk_count * MISH_CHUNK_SIZE > mish.len() {
            return Err(PackageError::invalid_format(
                "DMG",
                "mish chunk table truncated",
            ));
        }

        let part_byte_start = (part_start_sector as usize)
            .checked_mul(SECTOR_SIZE)
            .ok_or_else(|| PackageError::invalid_format("DMG", "partition byte offset overflow"))?;
        let part_byte_len = (part_sector_count as usize)
            .checked_mul(SECTOR_SIZE)
            .ok_or_else(|| PackageError::invalid_format("DMG", "partition byte length overflow"))?;
        if part_byte_start + part_byte_len > disk.len() {
            return Err(PackageError::invalid_format(
                "DMG",
                "mish partition exceeds koly sector_count",
            ));
        }

        let mut saw_terminator = false;
        let mut mish_hasher = crc32fast::Hasher::new();
        for c in 0..chunk_count {
            let off = MISH_HEADER_SIZE + c * MISH_CHUNK_SIZE;
            let entry_type = u32::from_be_bytes(mish[off..off + 4].try_into().unwrap());
            let rel_sector = u64::from_be_bytes(mish[off + 8..off + 16].try_into().unwrap());
            let sec_count = u64::from_be_bytes(mish[off + 16..off + 24].try_into().unwrap());
            let comp_off = u64::from_be_bytes(mish[off + 24..off + 32].try_into().unwrap());
            let comp_len = u64::from_be_bytes(mish[off + 32..off + 40].try_into().unwrap());

            if entry_type == CHUNK_TERMINATOR {
                saw_terminator = true;
                break;
            }
            if entry_type == CHUNK_COMMENT {
                continue;
            }

            let dst_start = part_byte_start + (rel_sector as usize) * SECTOR_SIZE;
            let dst_len = (sec_count as usize) * SECTOR_SIZE;
            if dst_start + dst_len > part_byte_start + part_byte_len {
                return Err(PackageError::invalid_format(
                    "DMG",
                    "mish chunk writes past partition boundary",
                ));
            }

            match entry_type {
                CHUNK_ZERO_FILL => {
                    disk[dst_start..dst_start + dst_len].fill(0);
                    mish_hasher.update(&disk[dst_start..dst_start + dst_len]);
                }
                CHUNK_IGNORE => {
                    disk[dst_start..dst_start + dst_len].fill(0);
                }
                CHUNK_RAW => {
                    let src_start = (part_data_offset + comp_off) as usize;
                    let src_end = src_start + (comp_len as usize);
                    if src_end > data_fork.len() || comp_len as usize != dst_len {
                        return Err(PackageError::invalid_format(
                            "DMG",
                            "raw chunk out of bounds or size mismatch",
                        ));
                    }
                    disk[dst_start..dst_start + dst_len]
                        .copy_from_slice(&data_fork[src_start..src_end]);
                    mish_hasher.update(&disk[dst_start..dst_start + dst_len]);
                }
                CHUNK_ZLIB => {
                    let src_start = (part_data_offset + comp_off) as usize;
                    let src_end = src_start.checked_add(comp_len as usize).ok_or_else(|| {
                        PackageError::invalid_format("DMG", "zlib chunk overflow")
                    })?;
                    if src_end > data_fork.len() {
                        return Err(PackageError::invalid_format(
                            "DMG",
                            "zlib chunk extends past data fork",
                        ));
                    }
                    let mut dec = ZlibDecoder::new(&data_fork[src_start..src_end]);
                    let mut raw = Vec::with_capacity(dst_len);
                    dec.read_to_end(&mut raw).map_err(|e| {
                        PackageError::invalid_format(
                            "DMG",
                            format!("zlib chunk decompression failed: {e}"),
                        )
                    })?;
                    if raw.len() != dst_len {
                        return Err(PackageError::invalid_format(
                            "DMG",
                            format!(
                                "zlib chunk size mismatch: expected {dst_len}, got {}",
                                raw.len()
                            ),
                        ));
                    }
                    disk[dst_start..dst_start + dst_len].copy_from_slice(&raw);
                    mish_hasher.update(&raw);
                }
                other => {
                    return Err(PackageError::unsupported(format!(
                        "unsupported UDIF blkx chunk type 0x{other:08x}"
                    )));
                }
            }
        }
        if !saw_terminator {
            return Err(PackageError::invalid_format(
                "DMG",
                "mish chunk table missing terminator (0xFFFFFFFF)",
            ));
        }

        let actual_mish_crc = mish_hasher.finalize();
        if actual_mish_crc != expected_mish_crc {
            return Err(PackageError::invalid_format(
                "DMG",
                format!(
                    "mish partition CRC32 mismatch: expected 0x{expected_mish_crc:08x}, got 0x{actual_mish_crc:08x}"
                ),
            ));
        }
        mish_crcs_be.extend_from_slice(&expected_mish_crc.to_be_bytes());
    }

    let actual_master_crc = crc32fast::hash(&mish_crcs_be);
    if actual_master_crc != koly.master_crc32 {
        return Err(PackageError::invalid_format(
            "DMG",
            format!(
                "koly master CRC32 mismatch: expected 0x{:08x}, got 0x{:08x}",
                koly.master_crc32, actual_master_crc
            ),
        ));
    }

    let hfs_slice = extract_hfsplus_from_gpt(&disk)?;
    let hfs = read_hfsplus_image(hfs_slice)?;

    Ok(DmgInfo {
        has_code_signature: koly.code_signature_length > 0,
        koly,
        hfs,
    })
}

fn encode_mish(
    sector_number: u64,
    sector_count: u64,
    data_offset: u64,
    block_descriptors: u32,
    crc32: u32,
    chunks: &[(u32, u64, u64, u64, u64)],
) -> Vec<u8> {
    let mut buf = vec![0u8; MISH_HEADER_SIZE + chunks.len() * MISH_CHUNK_SIZE];
    buf[0..4].copy_from_slice(MISH_MAGIC);
    buf[4..8].copy_from_slice(&1u32.to_be_bytes()); // version
    buf[8..16].copy_from_slice(&sector_number.to_be_bytes());
    buf[16..24].copy_from_slice(&sector_count.to_be_bytes());
    buf[24..32].copy_from_slice(&data_offset.to_be_bytes());
    buf[32..36].copy_from_slice(&((MAX_SECTORS_PER_CHUNK + 8) as u32).to_be_bytes());
    buf[36..40].copy_from_slice(&block_descriptors.to_be_bytes());
    // 64..200: UDIFChecksum (136 bytes)
    buf[64..68].copy_from_slice(&CHECKSUM_TYPE_CRC32.to_be_bytes());
    buf[68..72].copy_from_slice(&32u32.to_be_bytes()); // size in bits
    buf[72..76].copy_from_slice(&crc32.to_be_bytes());
    // 200..204: chunk count
    buf[200..204].copy_from_slice(&(chunks.len() as u32).to_be_bytes());

    for (i, &(entry_type, rel_sec, sec_cnt, comp_off, comp_len)) in chunks.iter().enumerate() {
        let off = MISH_HEADER_SIZE + i * MISH_CHUNK_SIZE;
        buf[off..off + 4].copy_from_slice(&entry_type.to_be_bytes());
        buf[off + 4..off + 8].copy_from_slice(&0u32.to_be_bytes()); // comment
        buf[off + 8..off + 16].copy_from_slice(&rel_sec.to_be_bytes());
        buf[off + 16..off + 24].copy_from_slice(&sec_cnt.to_be_bytes());
        buf[off + 24..off + 32].copy_from_slice(&comp_off.to_be_bytes());
        buf[off + 32..off + 40].copy_from_slice(&comp_len.to_be_bytes());
    }
    buf
}

fn encode_koly(koly: &KolyHeader) -> [u8; KOLY_SIZE] {
    let mut buf = [0u8; KOLY_SIZE];
    buf[0..4].copy_from_slice(KOLY_MAGIC);
    buf[4..8].copy_from_slice(&koly.version.to_be_bytes());
    buf[8..12].copy_from_slice(&(KOLY_SIZE as u32).to_be_bytes());
    buf[12..16].copy_from_slice(&koly.flags.to_be_bytes());
    // 16..24: running_data_fork_offset = 0
    buf[24..32].copy_from_slice(&koly.data_fork_offset.to_be_bytes());
    buf[32..40].copy_from_slice(&koly.data_fork_length.to_be_bytes());
    // 40..56: rsrc_fork_offset = 0, rsrc_fork_length = 0
    buf[56..60].copy_from_slice(&1u32.to_be_bytes()); // segment_number
    buf[60..64].copy_from_slice(&1u32.to_be_bytes()); // segment_count
    buf[64..80].copy_from_slice(&koly.segment_id);
    // 80..216: data_fork_checksum (136 bytes)
    buf[80..84].copy_from_slice(&CHECKSUM_TYPE_CRC32.to_be_bytes());
    buf[84..88].copy_from_slice(&32u32.to_be_bytes());
    buf[88..92].copy_from_slice(&koly.data_fork_crc32.to_be_bytes());
    // 216..232: xml_offset, xml_length
    buf[216..224].copy_from_slice(&koly.xml_offset.to_be_bytes());
    buf[224..232].copy_from_slice(&koly.xml_length.to_be_bytes());
    // 232..248: code_signature_offset, code_signature_length (inside reserved1)
    buf[232..240].copy_from_slice(&koly.code_signature_offset.to_be_bytes());
    buf[240..248].copy_from_slice(&koly.code_signature_length.to_be_bytes());
    // 352..488: master_checksum (136 bytes)
    buf[352..356].copy_from_slice(&CHECKSUM_TYPE_CRC32.to_be_bytes());
    buf[356..360].copy_from_slice(&32u32.to_be_bytes());
    buf[360..364].copy_from_slice(&koly.master_crc32.to_be_bytes());
    // 488..492: image_variant = 1 (UDIF)
    buf[488..492].copy_from_slice(&1u32.to_be_bytes());
    // 492..500: sector_count
    buf[492..500].copy_from_slice(&koly.sector_count.to_be_bytes());
    buf
}

fn parse_koly(dmg_bytes: &[u8]) -> Result<KolyHeader> {
    if dmg_bytes.len() < KOLY_SIZE {
        return Err(PackageError::invalid_format(
            "DMG",
            "file too short to contain 512-byte koly trailer",
        ));
    }
    let k = &dmg_bytes[dmg_bytes.len() - KOLY_SIZE..];
    if &k[0..4] != KOLY_MAGIC {
        return Err(PackageError::invalid_format(
            "DMG",
            "missing 'koly' trailer signature",
        ));
    }
    let version = u32::from_be_bytes(k[4..8].try_into().unwrap());
    let header_size = u32::from_be_bytes(k[8..12].try_into().unwrap());
    if version != 4 || header_size != KOLY_SIZE as u32 {
        return Err(PackageError::invalid_format(
            "DMG",
            format!("unsupported koly version {version} or header_size {header_size}"),
        ));
    }
    let mut segment_id = [0u8; 16];
    segment_id.copy_from_slice(&k[64..80]);

    Ok(KolyHeader {
        version,
        flags: u32::from_be_bytes(k[12..16].try_into().unwrap()),
        data_fork_offset: u64::from_be_bytes(k[24..32].try_into().unwrap()),
        data_fork_length: u64::from_be_bytes(k[32..40].try_into().unwrap()),
        segment_id,
        data_fork_crc32: u32::from_be_bytes(k[88..92].try_into().unwrap()),
        xml_offset: u64::from_be_bytes(k[216..224].try_into().unwrap()),
        xml_length: u64::from_be_bytes(k[224..232].try_into().unwrap()),
        code_signature_offset: u64::from_be_bytes(k[232..240].try_into().unwrap()),
        code_signature_length: u64::from_be_bytes(k[240..248].try_into().unwrap()),
        master_crc32: u32::from_be_bytes(k[360..364].try_into().unwrap()),
        sector_count: u64::from_be_bytes(k[492..500].try_into().unwrap()),
    })
}

fn build_udif_xml_plist(blkx_entries: &[(String, i32, Vec<u8>)]) -> String {
    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n");
    xml.push_str("<plist version=\"1.0\">\n");
    xml.push_str("<dict>\n");
    xml.push_str("\t<key>resource-fork</key>\n");
    xml.push_str("\t<dict>\n");
    xml.push_str("\t\t<key>blkx</key>\n");
    xml.push_str("\t\t<array>\n");

    for (name, id, mish) in blkx_entries {
        let escaped = xml_escape(name);
        let b64 = base64_encode(mish);
        xml.push_str("\t\t\t<dict>\n");
        xml.push_str("\t\t\t\t<key>Attributes</key>\n");
        xml.push_str("\t\t\t\t<string>0x0050</string>\n");
        xml.push_str("\t\t\t\t<key>CFName</key>\n");
        xml.push_str(&format!("\t\t\t\t<string>{escaped}</string>\n"));
        xml.push_str("\t\t\t\t<key>Data</key>\n");
        xml.push_str("\t\t\t\t<data>\n");
        for line in b64.as_bytes().chunks(68) {
            xml.push_str("\t\t\t\t");
            xml.push_str(std::str::from_utf8(line).unwrap());
            xml.push('\n');
        }
        xml.push_str("\t\t\t\t</data>\n");
        xml.push_str("\t\t\t\t<key>ID</key>\n");
        xml.push_str(&format!("\t\t\t\t<string>{id}</string>\n"));
        xml.push_str("\t\t\t\t<key>Name</key>\n");
        xml.push_str(&format!("\t\t\t\t<string>{escaped}</string>\n"));
        xml.push_str("\t\t\t</dict>\n");
    }

    xml.push_str("\t\t</array>\n");
    xml.push_str("\t</dict>\n");
    xml.push_str("</dict>\n");
    xml.push_str("</plist>\n");
    xml
}

fn extract_blkx_mish_blobs(xml: &str) -> Result<Vec<Vec<u8>>> {
    crate::xml::validate_well_formed_xml(xml, "plist", "DMG")?;
    let blkx_start = xml
        .find("<key>blkx</key>")
        .ok_or_else(|| PackageError::invalid_format("DMG", "missing blkx array in XML plist"))?;
    let array_start = xml[blkx_start..]
        .find("<array>")
        .ok_or_else(|| PackageError::invalid_format("DMG", "missing <array> after blkx key"))?
        + blkx_start;
    let array_end = xml[array_start..]
        .find("</array>")
        .ok_or_else(|| PackageError::invalid_format("DMG", "unclosed blkx <array>"))?
        + array_start;
    let section = &xml[array_start..array_end];

    let mut blobs = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = section[pos..].find("<data>") {
        let start = pos + rel + "<data>".len();
        let end = section[start..]
            .find("</data>")
            .ok_or_else(|| PackageError::invalid_format("DMG", "unclosed <data> element"))?
            + start;
        let b64 = &section[start..end];
        blobs.push(base64_decode(b64)?);
        pos = end + "</data>".len();
    }
    Ok(blobs)
}
