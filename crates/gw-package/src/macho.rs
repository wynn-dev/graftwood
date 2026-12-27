use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::error::{PackageError, Result};

// Mach-O magic numbers (public <mach-o/loader.h> and <mach-o/fat.h>).
pub const MH_MAGIC: u32 = 0xfeed_face;
pub const MH_CIGAM: u32 = 0xcefa_edfe;
pub const MH_MAGIC_64: u32 = 0xfeed_facf;
pub const MH_CIGAM_64: u32 = 0xcffa_edfe;
pub const FAT_MAGIC: u32 = 0xcafe_babe;
pub const FAT_CIGAM: u32 = 0xbeba_feca;
pub const FAT_MAGIC_64: u32 = 0xcafe_babf;
pub const FAT_CIGAM_64: u32 = 0xbfba_feca;

// Common Mach-O CPU types (<mach/machine.h>).
pub const CPU_ARCH_ABI64: u32 = 0x0100_0000;
pub const CPU_ARCH_ABI64_32: u32 = 0x0200_0000;
pub const CPU_TYPE_X86: u32 = 7;
pub const CPU_TYPE_X86_64: u32 = CPU_TYPE_X86 | CPU_ARCH_ABI64;
pub const CPU_TYPE_ARM: u32 = 12;
pub const CPU_TYPE_ARM64: u32 = CPU_TYPE_ARM | CPU_ARCH_ABI64;
pub const CPU_TYPE_ARM64_32: u32 = CPU_TYPE_ARM | CPU_ARCH_ABI64_32;

pub const CPU_SUBTYPE_MASK: u32 = 0xff00_0000;
pub const CPU_SUBTYPE_X86_64_ALL: u32 = 3;
pub const CPU_SUBTYPE_ARM64_ALL: u32 = 0;
pub const CPU_SUBTYPE_ARM64_V8: u32 = 1;
pub const CPU_SUBTYPE_ARM64E: u32 = 2;

// Load command constants.
const LC_BUILD_VERSION: u32 = 0x0000_0032;

// Platform IDs in LC_BUILD_VERSION (<mach-o/loader.h>).
pub const PLATFORM_MACOS: u32 = 1;
pub const PLATFORM_IOS: u32 = 2;
pub const PLATFORM_TVOS: u32 = 3;
pub const PLATFORM_WATCHOS: u32 = 4;
pub const PLATFORM_BRIDGEOS: u32 = 5;
pub const PLATFORM_MACCATALYST: u32 = 6;
pub const PLATFORM_IOSSIMULATOR: u32 = 7;
pub const PLATFORM_TVOSSIMULATOR: u32 = 8;
pub const PLATFORM_WATCHOSSIMULATOR: u32 = 9;
pub const PLATFORM_XROS: u32 = 11;
pub const PLATFORM_XROSSIMULATOR: u32 = 12;

/// Metadata parsed from a single thin Mach-O slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachOSliceInfo {
    pub cputype: u32,
    pub cpusubtype: u32,
    pub filetype: u32,
    pub is_64: bool,
    pub little_endian: bool,
    pub platform: Option<u32>,
    pub offset: u64,
    pub size: u64,
    pub align: u32,
}

impl MachOSliceInfo {
    /// Human-readable Apple architecture name matching `lipo -info` conventions.
    pub fn arch_name(&self) -> String {
        let sub = self.cpusubtype & !CPU_SUBTYPE_MASK;
        match (self.cputype, sub) {
            (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL) => "x86_64".to_string(),
            (CPU_TYPE_X86_64, 8) => "x86_64h".to_string(),
            (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL) => "arm64".to_string(),
            (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_V8) => "arm64v8".to_string(),
            (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E) => "arm64e".to_string(),
            (CPU_TYPE_ARM64_32, 1) => "arm64_32".to_string(),
            (CPU_TYPE_X86, _) => "i386".to_string(),
            (CPU_TYPE_ARM, 9) => "armv7".to_string(),
            (CPU_TYPE_ARM, 11) => "armv7s".to_string(),
            _ => format!("cpu(0x{:x},0x{:x})", self.cputype, sub),
        }
    }

    /// Key used to detect duplicate architecture slices.
    pub fn arch_key(&self) -> (u32, u32) {
        (self.cputype, self.cpusubtype & !CPU_SUBTYPE_MASK)
    }
}

/// Inspection result for a thin or universal Mach-O binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachOInfo {
    pub is_universal: bool,
    pub slices: Vec<MachOSliceInfo>,
}

/// Inspect a Mach-O binary (thin or universal) and validate its structure and slice bounds.
pub fn inspect_macho(bytes: &[u8]) -> Result<MachOInfo> {
    if bytes.len() < 4 {
        return Err(PackageError::invalid_macho(
            "file too short to contain Mach-O magic",
        ));
    }
    let magic_be = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let magic_le = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);

    if magic_be == FAT_MAGIC || magic_be == FAT_MAGIC_64 {
        let is_fat64 = magic_be == FAT_MAGIC_64;
        if bytes.len() < 8 {
            return Err(PackageError::invalid_macho("truncated fat header"));
        }
        let nfat = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
        // Distinguish Java .class files (which also start with 0xCAFEBABE, followed by
        // minor/major version numbers like 0x00000034 -> nfat >= 0x20) and empty fat files.
        if nfat == 0 || nfat > 32 {
            return Err(PackageError::invalid_macho(format!(
                "invalid fat architecture count {nfat} (not a valid Mach-O universal binary)"
            )));
        }
        let entry_size = if is_fat64 { 32 } else { 20 };
        let header_end = 8usize
            .checked_add(nfat * entry_size)
            .ok_or_else(|| PackageError::invalid_macho("fat header size overflow"))?;
        if header_end > bytes.len() {
            return Err(PackageError::invalid_macho(
                "truncated fat architecture table",
            ));
        }

        let mut slices = Vec::with_capacity(nfat);
        let mut seen_archs = BTreeSet::new();
        for i in 0..nfat {
            let off = 8 + i * entry_size;
            let cputype = read_u32_be(bytes, off)?;
            let cpusubtype = read_u32_be(bytes, off + 4)?;
            let (slice_off, slice_size, align) = if is_fat64 {
                (
                    read_u64_be(bytes, off + 8)?,
                    read_u64_be(bytes, off + 16)?,
                    read_u32_be(bytes, off + 24)?,
                )
            } else {
                (
                    u64::from(read_u32_be(bytes, off + 8)?),
                    u64::from(read_u32_be(bytes, off + 12)?),
                    read_u32_be(bytes, off + 16)?,
                )
            };

            if align > 30 {
                return Err(PackageError::invalid_macho(format!(
                    "unreasonable slice alignment 2^{align}"
                )));
            }
            let align_bytes = 1u64 << align;
            if slice_off % align_bytes != 0 {
                return Err(PackageError::invalid_macho(format!(
                    "slice {i} offset 0x{slice_off:x} is not aligned to 2^{align}"
                )));
            }
            if slice_off < header_end as u64 {
                return Err(PackageError::invalid_macho(format!(
                    "slice {i} overlaps fat header"
                )));
            }
            let slice_end = slice_off
                .checked_add(slice_size)
                .ok_or_else(|| PackageError::invalid_macho("slice range overflow"))?;
            if slice_end > bytes.len() as u64 {
                return Err(PackageError::invalid_macho(format!(
                    "slice {i} extends past end of file ({slice_end} > {})",
                    bytes.len()
                )));
            }
            let slice_bytes = &bytes[slice_off as usize..slice_end as usize];
            let mut info = parse_thin_macho(slice_bytes)?;
            if info.cputype != cputype || info.cpusubtype != cpusubtype {
                return Err(PackageError::invalid_macho(format!(
                    "fat header CPU (0x{cputype:x}, 0x{cpusubtype:x}) mismatches thin slice header (0x{:x}, 0x{:x})",
                    info.cputype, info.cpusubtype
                )));
            }
            if !seen_archs.insert(info.arch_key()) {
                return Err(PackageError::invalid_macho(format!(
                    "duplicate architecture {} in universal binary",
                    info.arch_name()
                )));
            }
            info.offset = slice_off;
            info.size = slice_size;
            info.align = align;
            slices.push(info);
        }

        validate_slice_compatibility(&slices)?;
        Ok(MachOInfo {
            is_universal: true,
            slices,
        })
    } else if matches!(magic_le, MH_MAGIC | MH_MAGIC_64 | MH_CIGAM | MH_CIGAM_64) {
        let info = parse_thin_macho(bytes)?;
        Ok(MachOInfo {
            is_universal: false,
            slices: vec![info],
        })
    } else {
        Err(PackageError::invalid_macho(format!(
            "unrecognized magic 0x{magic_be:08x}"
        )))
    }
}

/// Join two or more thin (or already-universal) Mach-O binaries into one deterministic
/// universal (fat) Mach-O binary.
///
/// Slices are validated, checked for duplicate architectures and incompatible
/// device/simulator platform mixes, sorted deterministically by `(cputype, cpusubtype)`,
/// and aligned to Apple's page requirements (16 KiB for arm64, 4 KiB for x86_64).
pub fn create_universal(inputs: &[&[u8]]) -> Result<Vec<u8>> {
    if inputs.is_empty() {
        return Err(PackageError::invalid_macho(
            "at least one Mach-O input is required",
        ));
    }

    let mut slices: Vec<(MachOSliceInfo, Vec<u8>)> = Vec::new();
    let mut seen_archs = BTreeSet::new();

    for input in inputs {
        let info = inspect_macho(input)?;
        for slice in info.slices {
            let key = slice.arch_key();
            if !seen_archs.insert(key) {
                return Err(PackageError::invalid_macho(format!(
                    "duplicate architecture {} across inputs",
                    slice.arch_name()
                )));
            }
            let start = slice.offset as usize;
            let end = (slice.offset + slice.size) as usize;
            slices.push((slice, input[start..end].to_vec()));
        }
    }

    if slices.len() < 2 {
        return Err(PackageError::invalid_macho(
            "creating a universal binary requires at least two distinct architectures",
        ));
    }

    let infos: Vec<MachOSliceInfo> = slices.iter().map(|(i, _)| i.clone()).collect();
    validate_slice_compatibility(&infos)?;

    // Sort deterministically by (cputype, cpusubtype) so x86_64 (0x01000007) precedes
    // arm64 (0x0100000c), matching Apple's standard `lipo` layout.
    slices.sort_by_key(|(info, _)| (info.cputype, info.cpusubtype));

    // Compute alignments and offsets.
    let mut planned: Vec<(MachOSliceInfo, u64, u32, &[u8])> = Vec::with_capacity(slices.len());
    let mut use_fat64 = false;

    // First try 32-bit fat header (8 + 20 * n).
    let mut cursor = (8 + 20 * slices.len()) as u64;
    for (info, data) in &slices {
        let align = default_alignment(info.cputype);
        let aligned = align_up(cursor, 1u64 << align);
        let end = aligned
            .checked_add(data.len() as u64)
            .ok_or_else(|| PackageError::unsupported("universal binary exceeds u64 size"))?;
        if aligned > u64::from(u32::MAX) || data.len() as u64 > u64::from(u32::MAX) {
            use_fat64 = true;
        }
        planned.push((info.clone(), aligned, align, data.as_slice()));
        cursor = end;
    }

    if use_fat64 {
        planned.clear();
        cursor = (8 + 32 * slices.len()) as u64;
        for (info, data) in &slices {
            let align = default_alignment(info.cputype);
            let aligned = align_up(cursor, 1u64 << align);
            let end = aligned
                .checked_add(data.len() as u64)
                .ok_or_else(|| PackageError::unsupported("universal binary exceeds u64 size"))?;
            planned.push((info.clone(), aligned, align, data.as_slice()));
            cursor = end;
        }
    }

    let mut out = vec![0u8; cursor as usize];
    if use_fat64 {
        out[0..4].copy_from_slice(&FAT_MAGIC_64.to_be_bytes());
        out[4..8].copy_from_slice(&(planned.len() as u32).to_be_bytes());
        for (idx, (info, offset, align, data)) in planned.iter().enumerate() {
            let hdr = 8 + idx * 32;
            out[hdr..hdr + 4].copy_from_slice(&info.cputype.to_be_bytes());
            out[hdr + 4..hdr + 8].copy_from_slice(&info.cpusubtype.to_be_bytes());
            out[hdr + 8..hdr + 16].copy_from_slice(&offset.to_be_bytes());
            out[hdr + 16..hdr + 24].copy_from_slice(&(data.len() as u64).to_be_bytes());
            out[hdr + 24..hdr + 28].copy_from_slice(&align.to_be_bytes());
            // reserved: 4 zero bytes already zeroed
            let off = *offset as usize;
            out[off..off + data.len()].copy_from_slice(data);
        }
    } else {
        out[0..4].copy_from_slice(&FAT_MAGIC.to_be_bytes());
        out[4..8].copy_from_slice(&(planned.len() as u32).to_be_bytes());
        for (idx, (info, offset, align, data)) in planned.iter().enumerate() {
            let hdr = 8 + idx * 20;
            out[hdr..hdr + 4].copy_from_slice(&info.cputype.to_be_bytes());
            out[hdr + 4..hdr + 8].copy_from_slice(&info.cpusubtype.to_be_bytes());
            out[hdr + 8..hdr + 12].copy_from_slice(&(*offset as u32).to_be_bytes());
            out[hdr + 12..hdr + 16].copy_from_slice(&(data.len() as u32).to_be_bytes());
            out[hdr + 16..hdr + 20].copy_from_slice(&align.to_be_bytes());
            let off = *offset as usize;
            out[off..off + data.len()].copy_from_slice(data);
        }
    }

    Ok(out)
}

/// File-based wrapper for [`create_universal`].
pub fn create_universal_file(inputs: &[&Path], output: &Path) -> Result<MachOInfo> {
    let mut buffers = Vec::with_capacity(inputs.len());
    for path in inputs {
        let data = fs::read(path)
            .map_err(|e| PackageError::io(format!("read Mach-O {}", path.display()), e))?;
        buffers.push(data);
    }
    let slices: Vec<&[u8]> = buffers.iter().map(Vec::as_slice).collect();
    let universal = create_universal(&slices)?;
    let info = inspect_macho(&universal)?;
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| PackageError::io(format!("create dir {}", parent.display()), e))?;
    }
    fs::write(output, &universal)
        .map_err(|e| PackageError::io(format!("write universal binary {}", output.display()), e))?;
    // Preserve executable bit on created universal binary.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(output, fs::Permissions::from_mode(0o755))
            .map_err(|e| PackageError::io(format!("chmod {}", output.display()), e))?;
    }
    Ok(info)
}

/// Extract a single architecture slice (by Apple arch name, e.g. `"arm64"`, `"x86_64"`)
/// from a thin or universal Mach-O binary.
pub fn extract_slice(bytes: &[u8], arch: &str) -> Result<Vec<u8>> {
    let info = inspect_macho(bytes)?;
    for slice in &info.slices {
        if slice.arch_name() == arch {
            let start = slice.offset as usize;
            let end = (slice.offset + slice.size) as usize;
            return Ok(bytes[start..end].to_vec());
        }
    }
    Err(PackageError::invalid_macho(format!(
        "architecture '{arch}' not found (available: {})",
        info.slices
            .iter()
            .map(MachOSliceInfo::arch_name)
            .collect::<Vec<_>>()
            .join(", ")
    )))
}

fn parse_thin_macho(bytes: &[u8]) -> Result<MachOSliceInfo> {
    if bytes.len() < 28 {
        return Err(PackageError::invalid_macho("truncated thin Mach-O header"));
    }
    let magic_le = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let (is_64, little_endian) = match magic_le {
        MH_MAGIC => (false, true),
        MH_MAGIC_64 => (true, true),
        MH_CIGAM => (false, false),
        MH_CIGAM_64 => (true, false),
        _ => {
            return Err(PackageError::invalid_macho(format!(
                "invalid thin Mach-O magic 0x{magic_le:08x}"
            )));
        }
    };
    let header_size = if is_64 { 32 } else { 28 };
    if bytes.len() < header_size {
        return Err(PackageError::invalid_macho(
            "truncated 64-bit thin Mach-O header",
        ));
    }

    let read32 = |off: usize| -> u32 {
        let b = [bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]];
        if little_endian {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    };

    let cputype = read32(4);
    let cpusubtype = read32(8);
    let filetype = read32(12);
    let ncmds = read32(16) as usize;
    let sizeofcmds = read32(20) as usize;

    let cmds_end = header_size
        .checked_add(sizeofcmds)
        .ok_or_else(|| PackageError::invalid_macho("sizeofcmds overflow"))?;
    if cmds_end > bytes.len() {
        return Err(PackageError::invalid_macho(format!(
            "load commands extend past end of file ({cmds_end} > {})",
            bytes.len()
        )));
    }

    let mut cur = header_size;
    let mut platform = None;
    for idx in 0..ncmds {
        if cur + 8 > cmds_end {
            return Err(PackageError::invalid_macho(format!(
                "truncated load command {idx}"
            )));
        }
        let cmd = read32(cur);
        let cmdsize = read32(cur + 4) as usize;
        if cmdsize < 8 || cur + cmdsize > cmds_end {
            return Err(PackageError::invalid_macho(format!(
                "invalid load command {idx} size {cmdsize}"
            )));
        }
        if cmd == LC_BUILD_VERSION {
            if cmdsize < 24 {
                return Err(PackageError::invalid_macho(
                    "truncated LC_BUILD_VERSION load command",
                ));
            }
            platform = Some(read32(cur + 8));
        }
        cur += cmdsize;
    }

    Ok(MachOSliceInfo {
        cputype,
        cpusubtype,
        filetype,
        is_64,
        little_endian,
        platform,
        offset: 0,
        size: bytes.len() as u64,
        align: default_alignment(cputype),
    })
}

fn validate_slice_compatibility(slices: &[MachOSliceInfo]) -> Result<()> {
    let mut has_device_ios = false;
    let mut has_sim_ios = false;
    let mut has_device_tvos = false;
    let mut has_sim_tvos = false;
    let mut has_device_watchos = false;
    let mut has_sim_watchos = false;
    let mut has_device_xros = false;
    let mut has_sim_xros = false;

    for slice in slices {
        match slice.platform {
            Some(PLATFORM_IOS) => has_device_ios = true,
            Some(PLATFORM_IOSSIMULATOR) => has_sim_ios = true,
            Some(PLATFORM_TVOS) => has_device_tvos = true,
            Some(PLATFORM_TVOSSIMULATOR) => has_sim_tvos = true,
            Some(PLATFORM_WATCHOS) => has_device_watchos = true,
            Some(PLATFORM_WATCHOSSIMULATOR) => has_sim_watchos = true,
            Some(PLATFORM_XROS) => has_device_xros = true,
            Some(PLATFORM_XROSSIMULATOR) => has_sim_xros = true,
            _ => {}
        }
    }

    if (has_device_ios && has_sim_ios)
        || (has_device_tvos && has_sim_tvos)
        || (has_device_watchos && has_sim_watchos)
        || (has_device_xros && has_sim_xros)
    {
        return Err(PackageError::invalid_macho(
            "cannot combine device and simulator slices in a universal binary (use an XCFramework instead)",
        ));
    }
    Ok(())
}

fn default_alignment(cputype: u32) -> u32 {
    match cputype {
        CPU_TYPE_ARM64 | CPU_TYPE_ARM64_32 => 14, // 16 KiB Apple Silicon page size
        _ => 12,                                  // 4 KiB page size (x86_64, etc.)
    }
}

fn align_up(value: u64, align: u64) -> u64 {
    let mask = align - 1;
    (value + mask) & !mask
}

fn read_u32_be(buf: &[u8], off: usize) -> Result<u32> {
    let s = buf
        .get(off..off + 4)
        .ok_or_else(|| PackageError::invalid_macho("unexpected EOF"))?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_be(buf: &[u8], off: usize) -> Result<u64> {
    let s = buf
        .get(off..off + 8)
        .ok_or_else(|| PackageError::invalid_macho("unexpected EOF"))?;
    Ok(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}
