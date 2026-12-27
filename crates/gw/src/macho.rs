//! Reads Mach-O programs and libraries and makes room in them for a signature.
//!
//! Layout as in Apple's public headers' documentation of `mach_header_64`, `load_command` and
//! `fat_header`: numbers are little-endian, except in the universal header.

use std::ops::Range;

use crate::error::{Error, Result};

const EXECUTABLE: u32 = 2;
const LIBRARY: u32 = 6;
const LOADABLE_BUNDLE: u32 = 8;

const SEGMENT_64: u32 = 0x19;
const UUID: u32 = 0x1b;
const CODE_SIGNATURE: u32 = 0x1d;
const VERSION_MIN_MACOS: u32 = 0x24;
const BUILD_VERSION: u32 = 0x32;

const PLATFORM_MACOS: u32 = 1;
const PLATFORM_CATALYST: u32 = 6;

const CPU_X86_64: u32 = 0x0100_0007;
pub const CPU_ARM64: u32 = 0x0100_000c;

/// Apple's tools give both signature space and universal slices this alignment.
const PAGE: usize = 0x4000;

/// A whole file: one slice, or several in a universal file.
pub struct MachO {
    pub universal: bool,
    pub slices: Vec<Slice>,
}

/// The program or library for one CPU type.
pub struct Slice {
    pub cpu: u32,
    pub subcpu: u32,
    pub data: Vec<u8>,
    kind: u32,
    commands_end: usize,
    linkedit: usize,
    /// The signature's load command, and where the signature is.
    signature: Option<(usize, Range<usize>)>,
    pub text: (u64, u64),
    pub uuid: Option<[u8; 16]>,
    pub min_macos: u32,
    pub sdk: u32,
    info_plist: Option<Range<usize>>,
    first_content: usize,
}

fn broken(what: &str) -> Error {
    Error::input(format!("broken Mach-O file: {what}"))
}

fn le32(data: &[u8], at: usize) -> Result<u32> {
    let bytes =
        at.checked_add(4).and_then(|end| data.get(at..end)).ok_or_else(|| broken("it ends too early"))?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
}

fn le64(data: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from(le32(data, at)?) | u64::from(le32(data, at + 4)?) << 32)
}

fn be32(data: &[u8], at: usize) -> Result<u32> {
    le32(data, at).map(u32::swap_bytes)
}

/// Whether the file starts like a Mach-O file of any sort, supported or not.
pub fn looks_like_macho(head: &[u8]) -> bool {
    match head.get(..4) {
        Some([0xcf | 0xce, 0xfa, 0xed, 0xfe] | [0xfe, 0xed, 0xfa, 0xcf | 0xce]) => true,
        // Java classes share this magic; their version number follows, which is never this small.
        Some([0xca, 0xfe, 0xba, 0xbe | 0xbf]) => be32(head, 4).is_ok_and(|n| n < 40),
        _ => false,
    }
}

/// Whether the file is code that gets its own signature. Object files and debug symbols don't.
pub fn is_signable(data: &[u8]) -> bool {
    if !looks_like_macho(data) {
        return false;
    }
    let at = if data[0] == 0xca { be32(data, 16).unwrap_or(0) as usize } else { 0 };
    matches!(le32(data, at.saturating_add(12)), Ok(EXECUTABLE | LIBRARY | LOADABLE_BUNDLE))
}

impl MachO {
    pub fn parse(data: &[u8]) -> Result<MachO> {
        match data.get(..4) {
            Some([0xcf, 0xfa, 0xed, 0xfe]) => {
                Ok(MachO { universal: false, slices: vec![Slice::parse(data.to_vec())?] })
            }
            Some([0xca, 0xfe, 0xba, 0xbe]) => Self::parse_universal(data),
            _ if looks_like_macho(data) => Err(Error::unsupported("32-bit and big-endian Mach-O files")),
            _ => Err(Error::unsupported("not a Mach-O program or library")),
        }
    }

    fn parse_universal(data: &[u8]) -> Result<MachO> {
        let count = be32(data, 4)? as usize;
        if count == 0 || count > 16 {
            return Err(broken("the number of CPU types"));
        }
        let mut slices: Vec<Slice> = Vec::new();
        let mut end_of_last = 8 + 20 * count;
        for i in 0..count {
            let at = 8 + 20 * i;
            let (cpu, subcpu) = (be32(data, at)?, be32(data, at + 4)?);
            let (start, len) = (be32(data, at + 8)? as usize, be32(data, at + 12)? as usize);
            if start < end_of_last {
                return Err(broken("parts for different CPU types overlap"));
            }
            end_of_last = start + len;
            let part = data.get(start..end_of_last).ok_or_else(|| broken("it ends too early"))?;
            let slice = Slice::parse(part.to_vec())?;
            if slice.cpu != cpu || slices.iter().any(|s| s.cpu == cpu && s.subcpu == subcpu) {
                return Err(broken("the list of CPU types"));
            }
            slices.push(slice);
        }
        if end_of_last != data.len() {
            return Err(broken("data after its last part"));
        }
        Ok(MachO { universal: true, slices })
    }

    pub fn is_executable(&self) -> bool {
        self.slices[0].is_executable()
    }

    /// The file's bytes, with every slice where Apple's `codesign` puts it.
    pub fn join(universal: bool, slices: &[(u32, u32, Vec<u8>)]) -> Result<Vec<u8>> {
        if !universal {
            return Ok(slices[0].2.clone());
        }
        let mut header = 0xcafe_babe_u32.to_be_bytes().to_vec();
        header.extend((slices.len() as u32).to_be_bytes());
        let mut offset = PAGE;
        for (cpu, subcpu, data) in slices {
            let too_big = || Error::unsupported("universal files over 4 GB");
            let start = u32::try_from(offset).map_err(|_| too_big())?;
            let len = u32::try_from(data.len()).map_err(|_| too_big())?;
            for n in [*cpu, *subcpu, start, len, PAGE.trailing_zeros()] {
                header.extend(n.to_be_bytes());
            }
            offset = (offset + data.len()).next_multiple_of(PAGE);
        }
        let mut out = header;
        for (_, _, data) in slices {
            out.resize(out.len().next_multiple_of(PAGE), 0);
            out.extend(data);
        }
        Ok(out)
    }
}

impl Slice {
    fn parse(data: Vec<u8>) -> Result<Slice> {
        if data.get(..4) != Some(&[0xcf, 0xfa, 0xed, 0xfe]) {
            return Err(Error::unsupported("32-bit and big-endian Mach-O files"));
        }
        let kind = le32(&data, 12)?;
        if !matches!(kind, EXECUTABLE | LIBRARY | LOADABLE_BUNDLE) {
            return Err(Error::unsupported(format!("Mach-O file of type {kind}")));
        }
        let cpu = le32(&data, 4)?;
        if !matches!(cpu, CPU_X86_64 | CPU_ARM64) {
            return Err(Error::unsupported(format!("Mach-O file for CPU type {cpu:#x}")));
        }
        let commands_end = 32 + le32(&data, 20)? as usize;
        let (mut at, mut text, mut linkedit) = (32, None, None);
        let (mut signature, mut uuid, mut version, mut info_plist) = (None, None, None, None);
        let mut first_content = data.len();
        for _ in 0..le32(&data, 16)? {
            let (command, size) = (le32(&data, at)?, le32(&data, at + 4)? as usize);
            let end = at + size;
            if size < 8 || end > commands_end || end > data.len() {
                return Err(broken("its load commands"));
            }
            match command {
                SEGMENT_64 => {
                    if size < 72 {
                        return Err(broken("its load commands"));
                    }
                    let (start, len) = (le64(&data, at + 40)?, le64(&data, at + 48)?);
                    if start.checked_add(len).is_none_or(|end| end > data.len() as u64) {
                        return Err(broken("a segment ends after the file does"));
                    }
                    let name = &data[at + 8..at + 24];
                    if name.starts_with(b"__TEXT\0") {
                        text = Some((start, len));
                    } else if name.starts_with(b"__LINKEDIT\0") {
                        linkedit = Some(at);
                    }
                    for i in 0..le32(&data, at + 64)? as usize {
                        let section = at + 72 + 80 * i;
                        if section + 80 > end {
                            return Err(broken("its load commands"));
                        }
                        let (size, start) =
                            (le64(&data, section + 40)? as usize, le32(&data, section + 48)? as usize);
                        // Sections that are only zeros at run time have no offset in the file.
                        if start == 0 {
                            continue;
                        }
                        first_content = first_content.min(start);
                        if data[section..].starts_with(b"__info_plist\0") && name.starts_with(b"__TEXT\0") {
                            let range = start..start.saturating_add(size);
                            data.get(range.clone())
                                .ok_or_else(|| broken("a section ends after the file does"))?;
                            info_plist = Some(range);
                        }
                    }
                }
                UUID if size == 24 => uuid = Some(data[at + 8..at + 24].try_into().unwrap()),
                VERSION_MIN_MACOS if size == 16 => {
                    version = Some((le32(&data, at + 8)?, le32(&data, at + 12)?))
                }
                BUILD_VERSION if size >= 24 => {
                    let platform = le32(&data, at + 8)?;
                    if !matches!(platform, PLATFORM_MACOS | PLATFORM_CATALYST) {
                        return Err(Error::unsupported(format!(
                            "built for platform {platform}, not for macOS"
                        )));
                    }
                    version = Some((le32(&data, at + 12)?, le32(&data, at + 16)?));
                }
                CODE_SIGNATURE if size == 16 => {
                    let start = le32(&data, at + 8)? as usize;
                    let range = start..start.saturating_add(le32(&data, at + 12)? as usize);
                    if signature.is_some()
                        || range.end != data.len()
                        || range.is_empty()
                        || !start.is_multiple_of(16)
                    {
                        return Err(broken("where its signature is"));
                    }
                    signature = Some((at, range));
                }
                UUID | VERSION_MIN_MACOS | BUILD_VERSION | CODE_SIGNATURE => {
                    return Err(broken("its load commands"));
                }
                _ => {}
            }
            at = end;
        }
        if at != commands_end {
            return Err(broken("its load commands"));
        }
        let linkedit = linkedit.ok_or_else(|| broken("it has no __LINKEDIT segment"))?;
        if le64(&data, linkedit + 40)? + le64(&data, linkedit + 48)? != data.len() as u64 {
            return Err(broken("data after its last segment"));
        }
        let (min_macos, sdk) = version
            .ok_or_else(|| Error::unsupported("Mach-O file that doesn't say which macOS it is for"))?;
        Ok(Slice {
            cpu,
            subcpu: le32(&data, 8)?,
            kind,
            commands_end,
            linkedit,
            signature,
            text: text.ok_or_else(|| broken("it has no __TEXT segment"))?,
            uuid,
            min_macos,
            sdk,
            info_plist,
            first_content,
            data,
        })
    }

    pub fn is_executable(&self) -> bool {
        self.kind == EXECUTABLE
    }

    pub fn cpu_name(&self) -> &'static str {
        match (self.cpu, self.subcpu & 0xff) {
            (CPU_ARM64, 2) => "arm64e",
            (CPU_ARM64, _) => "arm64",
            _ => "x86_64",
        }
    }

    /// The Info.plist that command-line tools can carry inside.
    pub fn info_plist(&self) -> Option<&[u8]> {
        self.info_plist.clone().map(|range| &self.data[range])
    }

    /// What the signature covers.
    pub fn code(&self) -> &[u8] {
        &self.data[..self.signature.as_ref().map_or(self.data.len(), |(_, range)| range.start)]
    }

    pub fn signature(&self) -> Option<&[u8]> {
        self.signature.as_ref().map(|(_, range)| &self.data[range.clone()])
    }

    /// The code as it must be before hashing, with `size` bytes announced for the signature.
    pub fn with_room(&self, size: usize) -> Result<Vec<u8>> {
        let mut code = self.code().to_vec();
        code.resize(code.len().next_multiple_of(16), 0);
        let command = match &self.signature {
            Some((at, _)) => *at,
            None => {
                let at = self.commands_end;
                let room = code.get(at..at + 16).filter(|_| at + 16 <= self.first_content);
                if room.is_none_or(|bytes| bytes.iter().any(|b| *b != 0)) {
                    return Err(Error::unsupported(
                        "no room for a signature after the load commands; link it with -headerpad 0x20 or more",
                    ));
                }
                put32(&mut code, 16, le32(&self.data, 16)? + 1);
                put32(&mut code, 20, le32(&self.data, 20)? + 16);
                put32(&mut code, at, CODE_SIGNATURE);
                put32(&mut code, at + 4, 16);
                at
            }
        };
        let start = u32::try_from(code.len()).ok().filter(|s| s.checked_add(size as u32).is_some());
        put32(&mut code, command + 8, start.ok_or_else(|| Error::unsupported("Mach-O files over 4 GB"))?);
        put32(&mut code, command + 12, size as u32);
        let segment_len = (code.len() + size) as u64 - le64(&code, self.linkedit + 40)?;
        put64(&mut code, self.linkedit + 48, segment_len);
        put64(&mut code, self.linkedit + 32, segment_len.next_multiple_of(PAGE as u64));
        Ok(code)
    }
}

fn put32(data: &mut [u8], at: usize, value: u32) {
    data[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put64(data: &mut [u8], at: usize, value: u64) {
    data[at..at + 8].copy_from_slice(&value.to_le_bytes());
}
