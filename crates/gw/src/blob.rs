//! The signature itself: a "superblob" of parts, with the code directory as its centre.
//!
//! Numbers are big-endian. The layout is described in Apple's TN3126 and was compared byte for
//! byte with what Apple's `codesign` writes.

use openssl::hash::{MessageDigest, hash};

use crate::error::{Error, Result};

pub const SIGNATURE_MAGIC: u32 = 0xfade_0cc0;
const DIRECTORY_MAGIC: u32 = 0xfade_0c02;
pub const CMS_MAGIC: u32 = 0xfade_0b01;
pub const ENTITLEMENTS_MAGIC: u32 = 0xfade_7171;
pub const ENTITLEMENTS_DER_MAGIC: u32 = 0xfade_7172;

pub const SLOT_DIRECTORY: u32 = 0;
pub const SLOT_INFO_PLIST: u32 = 1;
pub const SLOT_REQUIREMENTS: u32 = 2;
pub const SLOT_RESOURCES: u32 = 3;
pub const SLOT_ENTITLEMENTS: u32 = 5;
pub const SLOT_ENTITLEMENTS_DER: u32 = 7;
pub const SLOT_ALTERNATE_DIRECTORY: u32 = 0x1000;
pub const SLOT_CMS: u32 = 0x10000;

pub const FLAG_ADHOC: u32 = 0x2;
pub const FLAG_RUNTIME: u32 = 0x10000;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Digest {
    Sha1,
    Sha256,
}

impl Digest {
    pub fn of(self, data: &[u8]) -> Vec<u8> {
        let kind = match self {
            Digest::Sha1 => MessageDigest::sha1(),
            Digest::Sha256 => MessageDigest::sha256(),
        };
        hash(kind, data).expect("OpenSSL has SHA-1 and SHA-256").to_vec()
    }

    fn len(self) -> usize {
        if self == Digest::Sha1 { 20 } else { 32 }
    }
}

pub fn wrap(magic: u32, body: &[u8]) -> Vec<u8> {
    let mut out = magic.to_be_bytes().to_vec();
    out.extend((body.len() as u32 + 8).to_be_bytes());
    out.extend(body);
    out
}

/// Joins parts into a superblob, in the order given.
pub fn join(magic: u32, parts: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut index = (parts.len() as u32).to_be_bytes().to_vec();
    let mut data: Vec<u8> = Vec::new();
    for (slot, blob) in parts {
        index.extend(slot.to_be_bytes());
        index.extend((12 + 8 * parts.len() as u32 + data.len() as u32).to_be_bytes());
        data.extend(blob);
    }
    index.extend(data);
    wrap(magic, &index)
}

fn be32(data: &[u8], at: usize) -> Result<u32> {
    let bytes = at.checked_add(4).and_then(|end| data.get(at..end));
    Ok(u32::from_be_bytes(
        bytes.ok_or_else(|| Error::signature("broken signature data"))?.try_into().unwrap(),
    ))
}

fn be64(data: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from(be32(data, at)?) << 32 | u64::from(be32(data, at + 4)?))
}

/// The slot, magic number and whole bytes of every part of a superblob.
pub fn entries(data: &[u8], magic: u32) -> Result<Vec<(u32, u32, &[u8])>> {
    let broken = || Error::signature("broken signature data");
    let len = be32(data, 4)? as usize;
    let data = data.get(..len).ok_or_else(broken)?;
    if be32(data, 0)? != magic {
        return Err(broken());
    }
    let count = be32(data, 8)? as usize;
    let mut next = 12 + 8 * count;
    let mut out: Vec<(u32, u32, &[u8])> = Vec::new();
    for i in 0..count {
        let (slot, at) = (be32(data, 12 + 8 * i)?, be32(data, 16 + 8 * i)? as usize);
        let len = be32(data, at + 4)? as usize;
        // Parts follow each other, in the order of their slots, and never share bytes.
        if at < next || len < 8 || out.last().is_some_and(|(last, ..)| *last >= slot) {
            return Err(broken());
        }
        next = at + len;
        out.push((slot, be32(data, at)?, data.get(at..next).ok_or_else(broken)?));
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq)]
pub struct CodeDirectory {
    pub digest: Digest,
    pub flags: u32,
    pub identifier: String,
    pub team: Option<String>,
    pub page_bits: u8,
    pub code_len: u64,
    /// Start, length and flags of the segment that holds the program.
    pub text: (u64, u64, u64),
    /// The SDK version, with the hardened runtime only.
    pub runtime: Option<u32>,
    /// Hashes of slot 1 and up; all zeros for a part that isn't there.
    pub special: Vec<Vec<u8>>,
    pub pages: Vec<Vec<u8>>,
}

pub fn hash_pages(digest: Digest, page_bits: u8, code: &[u8]) -> Vec<Vec<u8>> {
    code.chunks(1 << page_bits).map(|page| digest.of(page)).collect()
}

impl CodeDirectory {
    pub fn encode(&self) -> Vec<u8> {
        let header = if self.runtime.is_some() { 96 } else { 88 };
        let mut names = self.identifier.as_bytes().to_vec();
        names.push(0);
        let team = self.team.as_ref().map_or(0, |team| {
            let at = header + names.len();
            names.extend(team.as_bytes());
            names.push(0);
            at
        });
        let hashes = header + names.len() + self.special.len() * self.digest.len();
        let limit = u32::try_from(self.code_len).expect("checked when room was made");
        let mut out = Vec::new();
        for n in [
            if self.runtime.is_some() { 0x20500 } else { 0x20400 },
            self.flags,
            hashes as u32,
            header as u32,
            self.special.len() as u32,
            self.pages.len() as u32,
            limit,
        ] {
            out.extend(n.to_be_bytes());
        }
        out.extend([
            self.digest.len() as u8,
            if self.digest == Digest::Sha1 { 1 } else { 2 },
            0,
            self.page_bits,
        ]);
        for n in [0, 0, team as u32, 0] {
            out.extend(n.to_be_bytes());
        }
        for n in [0, self.text.0, self.text.1, self.text.2] {
            out.extend(n.to_be_bytes());
        }
        if let Some(version) = self.runtime {
            out.extend(version.to_be_bytes());
            out.extend(0u32.to_be_bytes());
        }
        out.extend(names);
        for hash in self.special.iter().rev().chain(&self.pages) {
            out.extend(hash);
        }
        wrap(DIRECTORY_MAGIC, &out)
    }

    pub fn parse(blob: &[u8]) -> Result<CodeDirectory> {
        let broken = || Error::signature("broken code directory");
        if be32(blob, 0)? != DIRECTORY_MAGIC || be32(blob, 4)? as usize != blob.len() {
            return Err(broken());
        }
        let version = be32(blob, 8)?;
        if !(0x20000..0x30000).contains(&version) {
            return Err(Error::unsupported(format!("code directory version {version:#x}")));
        }
        let digest = match (be32(blob, 36)? >> 16, version) {
            (0x1401, _) => Digest::Sha1,
            (0x2002, _) => Digest::Sha256,
            (other, _) => {
                return Err(Error::unsupported(format!("code directory with hash type {other:#x}")));
            }
        };
        let text_at = |at: usize| -> Result<String> {
            let tail = blob.get(at..).ok_or_else(broken)?;
            let end = tail.iter().position(|b| *b == 0).ok_or_else(broken)?;
            String::from_utf8(tail[..end].to_vec()).map_err(|_| broken())
        };
        let has = |since: u32| version >= since;
        if has(0x20100) && be32(blob, 44)? != 0 {
            return Err(Error::unsupported("code directory with scattered pages"));
        }
        let team = if has(0x20200) { be32(blob, 48)? as usize } else { 0 };
        let long_len = if has(0x20300) { be64(blob, 56)? } else { 0 };
        let text = if has(0x20400) { (be64(blob, 64)?, be64(blob, 72)?, be64(blob, 80)?) } else { (0, 0, 0) };
        let (special, pages) = (be32(blob, 24)? as usize, be32(blob, 28)? as usize);
        let (middle, len) = (be32(blob, 16)? as usize, digest.len());
        let start = special.checked_mul(len).and_then(|n| middle.checked_sub(n)).ok_or_else(broken)?;
        let end = pages.checked_mul(len).and_then(|n| n.checked_add(middle)).ok_or_else(broken)?;
        let hashes = |from: usize, to: usize| -> Result<Vec<Vec<u8>>> {
            Ok(blob.get(from..to).ok_or_else(broken)?.chunks(len).map(<[u8]>::to_vec).collect())
        };
        let mut special = hashes(start, middle)?;
        special.reverse();
        Ok(CodeDirectory {
            digest,
            flags: be32(blob, 12)?,
            identifier: text_at(be32(blob, 20)? as usize)?,
            team: if team == 0 { None } else { Some(text_at(team)?) },
            page_bits: blob[39],
            code_len: if long_len != 0 { long_len } else { be32(blob, 32)?.into() },
            text,
            runtime: if has(0x20500) { Some(be32(blob, 88)?).filter(|v| *v != 0) } else { None },
            special,
            pages: hashes(middle, end)?,
        })
    }

    /// The recorded hash of a part, unless it says there is none.
    pub fn slot(&self, slot: u32) -> Option<&[u8]> {
        let hash = self.special.get(slot as usize - 1)?;
        hash.iter().any(|b| *b != 0).then_some(hash)
    }
}

/// The short hash that names a signature everywhere else: in tickets, seals and requirements.
pub fn cdhash(digest: Digest, directory: &[u8]) -> Vec<u8> {
    digest.of(directory)[..20].to_vec()
}
