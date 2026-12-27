use sha2::{Digest, Sha256};

use crate::error::{PackageError, Result};

pub const SECTOR_SIZE: usize = 512;
pub const GPT_PARTITION_ENTRIES: usize = 128;
pub const GPT_ENTRY_SIZE: usize = 128;
pub const GPT_TABLE_SECTORS: u64 = (GPT_PARTITION_ENTRIES * GPT_ENTRY_SIZE / SECTOR_SIZE) as u64; // 32
/// HFS+ partition starts at LBA 40 (20 KiB, aligned to 4 KiB).
pub const HFS_START_LBA: u64 = 40;

/// Apple HFS+ partition type GUID (`48465300-0000-11AA-AA11-00306543ECAC`), GPT mixed-endian.
pub const APPLE_HFS_TYPE_GUID: [u8; 16] = [
    0x00, 0x53, 0x46, 0x48, // 48465300 LE
    0x00, 0x00, // 0000 LE
    0xAA, 0x11, // 11AA LE
    0xAA, 0x11, // AA11 BE
    0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC, // 00306543ECAC BE
];

/// Regions of a GPT-partitioned disk image, used to emit matching UDIF `blkx` sections.
#[derive(Debug, Clone)]
pub struct GptDisk {
    pub total_sectors: u64,
    pub hfs_start_lba: u64,
    pub hfs_sector_count: u64,
    pub raw_image: Vec<u8>,
}

/// Wrap an HFS+ volume image inside a Protective MBR + Primary/Backup GPT disk image.
///
/// Disk and partition GUIDs are derived deterministically from the SHA-256 of the
/// HFS+ payload so identical inputs produce identical bytes.
pub fn wrap_hfsplus_in_gpt(hfs_image: &[u8]) -> Result<GptDisk> {
    if hfs_image.is_empty() || !hfs_image.len().is_multiple_of(SECTOR_SIZE) {
        return Err(PackageError::invalid_format(
            "GPT",
            "HFS+ image size must be a non-zero multiple of 512 bytes",
        ));
    }

    let hfs_sectors = (hfs_image.len() / SECTOR_SIZE) as u64;
    // Layout:
    //   LBA 0                  : Protective MBR (1 sector)
    //   LBA 1                  : Primary GPT Header (1 sector)
    //   LBA 2..34              : Primary GPT Partition Table (32 sectors)
    //   LBA 34..40             : Alignment padding (6 sectors)
    //   LBA 40..40+hfs_sectors : Apple_HFS partition
    //   backup_table_lba..+32  : Backup GPT Partition Table (32 sectors)
    //   backup_header_lba      : Backup GPT Header (1 sector)
    let backup_table_lba = HFS_START_LBA + hfs_sectors;
    let backup_header_lba = backup_table_lba + GPT_TABLE_SECTORS;
    let total_sectors = backup_header_lba + 1;

    let mut disk = vec![0u8; total_sectors as usize * SECTOR_SIZE];

    // 1. Protective MBR at LBA 0.
    {
        let mbr = &mut disk[0..SECTOR_SIZE];
        let entry = &mut mbr[446..462];
        entry[0] = 0x00;
        entry[1..4].copy_from_slice(&[0x00, 0x02, 0x00]); // CHS start
        entry[4] = 0xEE; // GPT protective partition
        entry[5..8].copy_from_slice(&[0xFF, 0xFF, 0xFF]); // CHS end
        entry[8..12].copy_from_slice(&1u32.to_le_bytes()); // LBA start = 1
        let mbr_len = (total_sectors - 1).min(u64::from(u32::MAX)) as u32;
        entry[12..16].copy_from_slice(&mbr_len.to_le_bytes());
        mbr[510] = 0x55;
        mbr[511] = 0xAA;
    }

    // Deterministic GUIDs derived from SHA-256 of HFS+ volume bytes.
    let hash = Sha256::digest(hfs_image);
    let mut disk_guid = [0u8; 16];
    disk_guid.copy_from_slice(&hash[0..16]);
    disk_guid[7] = (disk_guid[7] & 0x0F) | 0x40; // version 4 style
    disk_guid[8] = (disk_guid[8] & 0x3F) | 0x80; // RFC 4122 variant

    let mut part_guid = [0u8; 16];
    part_guid.copy_from_slice(&hash[16..32]);
    part_guid[7] = (part_guid[7] & 0x0F) | 0x40;
    part_guid[8] = (part_guid[8] & 0x3F) | 0x80;

    // 2. Partition Entry Array (128 * 128 = 16384 bytes).
    let mut part_table = vec![0u8; GPT_PARTITION_ENTRIES * GPT_ENTRY_SIZE];
    {
        let p0 = &mut part_table[0..GPT_ENTRY_SIZE];
        p0[0..16].copy_from_slice(&APPLE_HFS_TYPE_GUID);
        p0[16..32].copy_from_slice(&part_guid);
        p0[32..40].copy_from_slice(&HFS_START_LBA.to_le_bytes());
        p0[40..48].copy_from_slice(&(HFS_START_LBA + hfs_sectors - 1).to_le_bytes());
        p0[48..56].copy_from_slice(&0u64.to_le_bytes()); // attributes
        // Partition name in UTF-16LE ("disk image")
        for (i, ch) in "disk image".encode_utf16().enumerate() {
            let off = 56 + i * 2;
            p0[off..off + 2].copy_from_slice(&ch.to_le_bytes());
        }
    }
    let part_table_crc = crc32fast::hash(&part_table);

    let first_usable_lba = 2 + GPT_TABLE_SECTORS; // 34
    let last_usable_lba = backup_table_lba - 1;

    // 3. Primary GPT Header at LBA 1.
    let primary_hdr = build_gpt_header(
        1,
        backup_header_lba,
        first_usable_lba,
        last_usable_lba,
        &disk_guid,
        2,
        part_table_crc,
    );
    disk[SECTOR_SIZE..2 * SECTOR_SIZE].copy_from_slice(&primary_hdr);

    // 4. Primary Partition Table at LBA 2..34.
    let pt_off = 2 * SECTOR_SIZE;
    disk[pt_off..pt_off + part_table.len()].copy_from_slice(&part_table);

    // 5. HFS+ partition at LBA 40.
    let hfs_off = HFS_START_LBA as usize * SECTOR_SIZE;
    disk[hfs_off..hfs_off + hfs_image.len()].copy_from_slice(hfs_image);

    // 6. Backup Partition Table.
    let bpt_off = backup_table_lba as usize * SECTOR_SIZE;
    disk[bpt_off..bpt_off + part_table.len()].copy_from_slice(&part_table);

    // 7. Backup GPT Header at last sector.
    let backup_hdr = build_gpt_header(
        backup_header_lba,
        1,
        first_usable_lba,
        last_usable_lba,
        &disk_guid,
        backup_table_lba,
        part_table_crc,
    );
    let bh_off = backup_header_lba as usize * SECTOR_SIZE;
    disk[bh_off..bh_off + SECTOR_SIZE].copy_from_slice(&backup_hdr);

    Ok(GptDisk {
        total_sectors,
        hfs_start_lba: HFS_START_LBA,
        hfs_sector_count: hfs_sectors,
        raw_image: disk,
    })
}

/// Strictly verify a GPT disk image and extract its Apple HFS+ partition slice.
pub fn extract_hfsplus_from_gpt(disk: &[u8]) -> Result<&[u8]> {
    if disk.len() < 40 * SECTOR_SIZE || !disk.len().is_multiple_of(SECTOR_SIZE) {
        return Err(PackageError::invalid_format(
            "GPT",
            "disk image too small or not sector-aligned",
        ));
    }
    // Check Protective MBR signature.
    if disk[510] != 0x55 || disk[511] != 0xAA {
        return Err(PackageError::invalid_format(
            "GPT",
            "invalid protective MBR boot signature",
        ));
    }

    // Verify Primary GPT header at LBA 1.
    let hdr = &disk[SECTOR_SIZE..2 * SECTOR_SIZE];
    if &hdr[0..8] != b"EFI PART" {
        return Err(PackageError::invalid_format(
            "GPT",
            "missing EFI PART signature in primary GPT header",
        ));
    }
    let hdr_size = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
    if !(92..=SECTOR_SIZE).contains(&hdr_size) {
        return Err(PackageError::invalid_format(
            "GPT",
            "invalid GPT header size",
        ));
    }
    let stored_hdr_crc = u32::from_le_bytes(hdr[16..20].try_into().unwrap());
    let mut hdr_copy = hdr[..hdr_size].to_vec();
    hdr_copy[16..20].fill(0);
    if crc32fast::hash(&hdr_copy) != stored_hdr_crc {
        return Err(PackageError::invalid_format(
            "GPT",
            "primary GPT header CRC32 mismatch",
        ));
    }

    let part_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap()) as usize;
    let num_entries = u32::from_le_bytes(hdr[80..84].try_into().unwrap()) as usize;
    let entry_size = u32::from_le_bytes(hdr[84..88].try_into().unwrap()) as usize;
    let stored_table_crc = u32::from_le_bytes(hdr[88..92].try_into().unwrap());

    if entry_size < 128 || num_entries == 0 {
        return Err(PackageError::invalid_format(
            "GPT",
            "invalid partition table dimensions",
        ));
    }
    let table_start = part_lba
        .checked_mul(SECTOR_SIZE)
        .ok_or_else(|| PackageError::invalid_format("GPT", "partition table offset overflow"))?;
    let table_len = num_entries
        .checked_mul(entry_size)
        .ok_or_else(|| PackageError::invalid_format("GPT", "partition table length overflow"))?;
    if table_start + table_len > disk.len() {
        return Err(PackageError::invalid_format(
            "GPT",
            "partition table extends past end of disk",
        ));
    }
    let table = &disk[table_start..table_start + table_len];
    if crc32fast::hash(table) != stored_table_crc {
        return Err(PackageError::invalid_format(
            "GPT",
            "GPT partition table CRC32 mismatch",
        ));
    }

    // Locate Apple HFS+ partition entry.
    for i in 0..num_entries {
        let e = &table[i * entry_size..(i + 1) * entry_size];
        if e[0..16] == APPLE_HFS_TYPE_GUID {
            let start_lba = u64::from_le_bytes(e[32..40].try_into().unwrap()) as usize;
            let end_lba = u64::from_le_bytes(e[40..48].try_into().unwrap()) as usize;
            if end_lba < start_lba {
                return Err(PackageError::invalid_format(
                    "GPT",
                    "invalid HFS+ partition LBA range",
                ));
            }
            let byte_start = start_lba * SECTOR_SIZE;
            let byte_end = (end_lba + 1) * SECTOR_SIZE;
            if byte_end > disk.len() {
                return Err(PackageError::invalid_format(
                    "GPT",
                    "HFS+ partition extends past end of disk",
                ));
            }
            return Ok(&disk[byte_start..byte_end]);
        }
    }

    Err(PackageError::invalid_format(
        "GPT",
        "no Apple HFS+ partition found in GPT",
    ))
}

fn build_gpt_header(
    my_lba: u64,
    alternate_lba: u64,
    first_usable_lba: u64,
    last_usable_lba: u64,
    disk_guid: &[u8; 16],
    partition_entry_lba: u64,
    partition_table_crc: u32,
) -> [u8; SECTOR_SIZE] {
    let mut hdr = [0u8; SECTOR_SIZE];
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes()); // revision 1.0
    hdr[12..16].copy_from_slice(&92u32.to_le_bytes()); // header size
    // 16..20: header CRC32 filled below
    // 20..24: reserved
    hdr[24..32].copy_from_slice(&my_lba.to_le_bytes());
    hdr[32..40].copy_from_slice(&alternate_lba.to_le_bytes());
    hdr[40..48].copy_from_slice(&first_usable_lba.to_le_bytes());
    hdr[48..56].copy_from_slice(&last_usable_lba.to_le_bytes());
    hdr[56..72].copy_from_slice(disk_guid);
    hdr[72..80].copy_from_slice(&partition_entry_lba.to_le_bytes());
    hdr[80..84].copy_from_slice(&(GPT_PARTITION_ENTRIES as u32).to_le_bytes());
    hdr[84..88].copy_from_slice(&(GPT_ENTRY_SIZE as u32).to_le_bytes());
    hdr[88..92].copy_from_slice(&partition_table_crc.to_le_bytes());

    let crc = crc32fast::hash(&hdr[0..92]);
    hdr[16..20].copy_from_slice(&crc.to_le_bytes());
    hdr
}
