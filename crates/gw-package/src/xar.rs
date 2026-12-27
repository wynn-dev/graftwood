use std::collections::BTreeMap;
use std::io::{Read, Write};

use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;

use crate::error::{PackageError, Result};

const XAR_MAGIC: &[u8; 4] = b"xar!";
const XAR_HEADER_SIZE: u16 = 28;
const XAR_VERSION: u16 = 1;

/// Hash algorithm used in a XAR header and TOC checksums.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XarChecksum {
    Sha1,
    Sha256,
}

impl XarChecksum {
    /// XAR header checksum algorithm identifier (`xar.h`):
    /// 0 = NONE, 1 = SHA1, 2 = MD5, 3 = SHA256, 4 = SHA512.
    pub fn alg_id(self) -> u32 {
        match self {
            Self::Sha1 => 1,
            Self::Sha256 => 3,
        }
    }

    pub fn style_name(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }

    pub fn digest_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }

    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => {
                let mut h = Sha1::new();
                h.update(data);
                h.finalize().to_vec()
            }
            Self::Sha256 => {
                let mut h = Sha256::new();
                h.update(data);
                h.finalize().to_vec()
            }
        }
    }

    pub fn from_alg_id(id: u32) -> Result<Self> {
        match id {
            1 => Ok(Self::Sha1),
            3 => Ok(Self::Sha256),
            other => Err(PackageError::unsupported(format!(
                "unsupported XAR checksum algorithm id {other}"
            ))),
        }
    }
}

/// Extension hook allowing an external signer to embed a CMS signature into a XAR/PKG archive.
///
/// The signing implementation lives outside `gw-package` (in the signing layer).
/// When provided, the XAR writer reserves heap space for the signature, emits the
/// `<signature>` + `<KeyInfo>` elements in the TOC, hashes the compressed TOC, and
/// writes the returned CMS bytes into the reserved heap slot.
pub trait PkgSigner {
    /// Signature style attribute written to the TOC (typically `"CMS"`).
    fn style(&self) -> &str {
        "CMS"
    }

    /// Number of bytes to reserve in the XAR heap for the CMS signature.
    fn reserved_signature_size(&self) -> usize;

    /// DER-encoded X.509 certificate chain (leaf first, then intermediates) to embed in `<KeyInfo>`.
    fn certificates_der(&self) -> Result<Vec<Vec<u8>>>;

    /// Produce the DER-encoded CMS signature over the compressed TOC digest.
    ///
    /// The returned bytes must fit within [`Self::reserved_signature_size`].
    fn sign_toc_digest(&self, toc_digest: &[u8], algorithm: XarChecksum) -> Result<Vec<u8>>;
}

/// An entry to pack into a XAR archive.
#[derive(Debug, Clone)]
pub enum XarNode {
    File {
        name: String,
        data: Vec<u8>,
    },
    Directory {
        name: String,
        children: Vec<XarNode>,
    },
}

/// Parsed XAR archive contents.
#[derive(Debug, Clone)]
pub struct XarArchive {
    pub checksum_alg: XarChecksum,
    pub toc_xml: String,
    pub has_signature: bool,
    /// Map of relative path (e.g. `"Bom"`, `"PackageInfo"`, `"Payload"`, `"App.pkg/Bom"`) to raw bytes.
    pub files: BTreeMap<String, Vec<u8>>,
}

/// Write a deterministic XAR archive containing `nodes`, optionally calling `signer`
/// to embed a CMS signature into the TOC and heap.
pub fn write_xar(
    nodes: &[XarNode],
    checksum: XarChecksum,
    creation_time_iso: &str,
    signer: Option<&dyn PkgSigner>,
) -> Result<Vec<u8>> {
    let checksum_size = checksum.digest_len();
    let mut heap_cursor: u64 = checksum_size as u64;

    // Optional signature reservation immediately following the TOC checksum in the heap.
    let sig_slot = if let Some(s) = signer {
        let size = s.reserved_signature_size();
        if size == 0 {
            return Err(PackageError::signing(
                "PkgSigner::reserved_signature_size() must be non-zero",
            ));
        }
        let certs = s.certificates_der()?;
        let offset = heap_cursor;
        heap_cursor += size as u64;
        Some((s.style().to_string(), offset, size, certs))
    } else {
        None
    };

    // Build XML entries and collect heap chunks.
    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str("<xar>\n <toc>\n");
    xml.push_str(&format!(
        "  <checksum style=\"{}\">\n   <offset>0</offset>\n   <size>{}</size>\n  </checksum>\n",
        checksum.style_name(),
        checksum_size
    ));
    xml.push_str(&format!(
        "  <creation-time>{}</creation-time>\n",
        xml_escape(creation_time_iso)
    ));

    if let Some((ref style, offset, size, ref certs)) = sig_slot {
        xml.push_str(&format!("  <signature style=\"{}\">\n", xml_escape(style)));
        xml.push_str(&format!("   <offset>{offset}</offset>\n"));
        xml.push_str(&format!("   <size>{size}</size>\n"));
        if !certs.is_empty() {
            xml.push_str("   <KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\n");
            xml.push_str("    <X509Data>\n");
            for cert in certs {
                xml.push_str("     <X509Certificate>");
                xml.push_str(&base64_encode(cert));
                xml.push_str("</X509Certificate>\n");
            }
            xml.push_str("    </X509Data>\n");
            xml.push_str("   </KeyInfo>\n");
        }
        xml.push_str("  </signature>\n");
    }

    let mut next_id = 1u64;
    let mut heap_chunks: Vec<&[u8]> = Vec::new();
    for node in nodes {
        append_xar_node_xml(
            node,
            checksum,
            &mut next_id,
            &mut heap_cursor,
            &mut heap_chunks,
            &mut xml,
            2,
        )?;
    }

    xml.push_str(" </toc>\n</xar>\n");

    let toc_uncomp = xml.as_bytes();
    let mut zlib = ZlibEncoder::new(Vec::new(), Compression::default());
    zlib.write_all(toc_uncomp)
        .map_err(|e| PackageError::io("xar toc zlib write", e))?;
    let toc_comp = zlib
        .finish()
        .map_err(|e| PackageError::io("xar toc zlib finish", e))?;

    let toc_digest = checksum.digest(&toc_comp);

    let sig_bytes = if let (Some(s), Some((_, _, reserved_len, _))) = (signer, &sig_slot) {
        let mut raw_sig = s.sign_toc_digest(&toc_digest, checksum)?;
        if raw_sig.len() > *reserved_len {
            return Err(PackageError::signing(format!(
                "PkgSigner returned {} bytes, exceeding reserved_signature_size {}",
                raw_sig.len(),
                reserved_len
            )));
        }
        raw_sig.resize(*reserved_len, 0);
        Some(raw_sig)
    } else {
        None
    };

    let mut out =
        Vec::with_capacity(usize::from(XAR_HEADER_SIZE) + toc_comp.len() + heap_cursor as usize);
    // 28-byte big-endian XAR header
    out.extend_from_slice(XAR_MAGIC);
    out.extend_from_slice(&XAR_HEADER_SIZE.to_be_bytes());
    out.extend_from_slice(&XAR_VERSION.to_be_bytes());
    out.extend_from_slice(&(toc_comp.len() as u64).to_be_bytes());
    out.extend_from_slice(&(toc_uncomp.len() as u64).to_be_bytes());
    out.extend_from_slice(&checksum.alg_id().to_be_bytes());
    // Compressed TOC
    out.extend_from_slice(&toc_comp);
    // Heap: TOC checksum
    out.extend_from_slice(&toc_digest);
    // Heap: optional signature
    if let Some(sig) = sig_bytes {
        out.extend_from_slice(&sig);
    }
    // Heap: file data
    for chunk in heap_chunks {
        out.extend_from_slice(chunk);
    }

    Ok(out)
}

/// Strictly parse and verify a XAR archive, verifying header, TOC checksum, and every
/// file's archived and extracted checksums.
pub fn read_xar(bytes: &[u8]) -> Result<XarArchive> {
    if bytes.len() < usize::from(XAR_HEADER_SIZE) {
        return Err(PackageError::invalid_format(
            "XAR",
            "truncated header (fewer than 28 bytes)",
        ));
    }
    if &bytes[0..4] != XAR_MAGIC {
        return Err(PackageError::invalid_format("XAR", "bad xar! magic"));
    }
    let header_size = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
    let version = u16::from_be_bytes([bytes[6], bytes[7]]);
    if header_size < 28 || header_size > bytes.len() {
        return Err(PackageError::invalid_format(
            "XAR",
            format!("invalid header size {header_size}"),
        ));
    }
    if version != 1 {
        return Err(PackageError::unsupported(format!(
            "unsupported XAR version {version}"
        )));
    }
    let toc_comp_len = read_u64_be(bytes, 8)? as usize;
    let toc_uncomp_len = read_u64_be(bytes, 16)? as usize;
    let cksum_alg = XarChecksum::from_alg_id(read_u32_be(bytes, 24)?)?;

    let heap_start = header_size
        .checked_add(toc_comp_len)
        .ok_or_else(|| PackageError::invalid_format("XAR", "TOC length overflow"))?;
    if heap_start > bytes.len() {
        return Err(PackageError::invalid_format(
            "XAR",
            "truncated compressed TOC",
        ));
    }

    let toc_comp = &bytes[header_size..heap_start];
    let mut dec = ZlibDecoder::new(toc_comp);
    let mut toc_bytes = Vec::with_capacity(toc_uncomp_len.min(16 * 1024 * 1024));
    dec.read_to_end(&mut toc_bytes).map_err(|e| {
        PackageError::invalid_format("XAR", format!("TOC zlib decompression failed: {e}"))
    })?;
    if toc_bytes.len() != toc_uncomp_len {
        return Err(PackageError::invalid_format(
            "XAR",
            format!(
                "TOC uncompressed size mismatch: expected {toc_uncomp_len}, got {}",
                toc_bytes.len()
            ),
        ));
    }
    let toc_xml = String::from_utf8(toc_bytes)
        .map_err(|_| PackageError::invalid_format("XAR", "TOC XML is not valid UTF-8"))?;
    crate::xml::validate_well_formed_xml(&toc_xml, "xar", "XAR")?;

    let heap = &bytes[heap_start..];
    // Verify TOC checksum at offset 0 of heap (or offset specified in <checksum>).
    let expected_toc_digest = cksum_alg.digest(toc_comp);
    let cksum_section = extract_xml_element(&toc_xml, "checksum")
        .ok_or_else(|| PackageError::invalid_format("XAR", "missing <checksum> element in TOC"))?;
    let cksum_off = extract_xml_element(cksum_section, "offset")
        .and_then(|s| s.trim().parse::<usize>().ok())
        .ok_or_else(|| PackageError::invalid_format("XAR", "invalid TOC checksum offset"))?;
    let cksum_size = extract_xml_element(cksum_section, "size")
        .and_then(|s| s.trim().parse::<usize>().ok())
        .ok_or_else(|| PackageError::invalid_format("XAR", "invalid TOC checksum size"))?;
    if cksum_size != expected_toc_digest.len()
        || cksum_off
            .checked_add(cksum_size)
            .is_none_or(|end| end > heap.len())
    {
        return Err(PackageError::invalid_format(
            "XAR",
            "TOC checksum range out of bounds",
        ));
    }
    if &heap[cksum_off..cksum_off + cksum_size] != expected_toc_digest.as_slice() {
        return Err(PackageError::invalid_format("XAR", "TOC checksum mismatch"));
    }

    let has_signature = toc_xml.contains("<signature ") || toc_xml.contains("<x-signature ");
    let mut files = BTreeMap::new();
    let toc_body = extract_xml_element(&toc_xml, "toc")
        .ok_or_else(|| PackageError::invalid_format("XAR", "missing <toc> element"))?;
    parse_xar_files(toc_body, "", heap, &mut files)?;

    Ok(XarArchive {
        checksum_alg: cksum_alg,
        toc_xml,
        has_signature,
        files,
    })
}

fn append_xar_node_xml<'a>(
    node: &'a XarNode,
    checksum: XarChecksum,
    next_id: &mut u64,
    heap_cursor: &mut u64,
    heap_chunks: &mut Vec<&'a [u8]>,
    xml: &mut String,
    indent: usize,
) -> Result<()> {
    let pad = " ".repeat(indent);
    let id = *next_id;
    *next_id += 1;

    match node {
        XarNode::File { name, data } => {
            if name.is_empty() || name.contains('/') || name.contains('\0') {
                return Err(PackageError::unsupported(format!(
                    "invalid XAR file name: {name:?}"
                )));
            }
            crate::xml::validate_xml_chars(name, "XAR file name")?;
            let offset = *heap_cursor;
            let len = data.len() as u64;
            *heap_cursor = heap_cursor
                .checked_add(len)
                .ok_or_else(|| PackageError::unsupported("XAR heap size overflow"))?;
            heap_chunks.push(data.as_slice());

            let hex = to_hex(&checksum.digest(data));
            let style = checksum.style_name();
            xml.push_str(&format!("{pad}<file id=\"{id}\">\n"));
            xml.push_str(&format!("{pad} <name>{}</name>\n", xml_escape(name)));
            xml.push_str(&format!("{pad} <type>file</type>\n"));
            xml.push_str(&format!("{pad} <data>\n"));
            xml.push_str(&format!("{pad}  <length>{len}</length>\n"));
            xml.push_str(&format!("{pad}  <offset>{offset}</offset>\n"));
            xml.push_str(&format!("{pad}  <size>{len}</size>\n"));
            xml.push_str(&format!(
                "{pad}  <encoding style=\"application/octet-stream\"/>\n"
            ));
            xml.push_str(&format!(
                "{pad}  <archived-checksum style=\"{style}\">{hex}</archived-checksum>\n"
            ));
            xml.push_str(&format!(
                "{pad}  <extracted-checksum style=\"{style}\">{hex}</extracted-checksum>\n"
            ));
            xml.push_str(&format!("{pad} </data>\n"));
            xml.push_str(&format!("{pad}</file>\n"));
        }
        XarNode::Directory { name, children } => {
            if name.is_empty() || name.contains('/') || name.contains('\0') {
                return Err(PackageError::unsupported(format!(
                    "invalid XAR directory name: {name:?}"
                )));
            }
            crate::xml::validate_xml_chars(name, "XAR directory name")?;
            xml.push_str(&format!("{pad}<file id=\"{id}\">\n"));
            xml.push_str(&format!("{pad} <name>{}</name>\n", xml_escape(name)));
            xml.push_str(&format!("{pad} <type>directory</type>\n"));
            for child in children {
                append_xar_node_xml(
                    child,
                    checksum,
                    next_id,
                    heap_cursor,
                    heap_chunks,
                    xml,
                    indent + 1,
                )?;
            }
            xml.push_str(&format!("{pad}</file>\n"));
        }
    }
    Ok(())
}

/// Recursively parse `<file ...>...</file>` blocks at the current nesting level in a XAR TOC.
fn parse_xar_files(
    xml: &str,
    prefix: &str,
    heap: &[u8],
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    let mut pos = 0usize;
    while let Some(rel_start) = xml[pos..].find("<file") {
        let tag_start = pos + rel_start;
        // Ensure it's `<file ` or `<file>`
        let next_ch = xml.as_bytes().get(tag_start + 5).copied();
        if !matches!(next_ch, Some(b' ' | b'>')) {
            pos = tag_start + 5;
            continue;
        }
        let open_end = xml[tag_start..]
            .find('>')
            .ok_or_else(|| PackageError::invalid_format("XAR", "unterminated <file> tag"))?
            + tag_start
            + 1;

        // Find matching closing `</file>` accounting for nested `<file>` tags.
        let mut depth = 1usize;
        let mut scan = open_end;
        let close_start;
        loop {
            let next_open = find_next_file_open(xml, scan);
            let next_close = xml[scan..].find("</file>").map(|i| scan + i);
            match (next_open, next_close) {
                (Some(o), Some(c)) if o < c => {
                    depth += 1;
                    scan = o + 5;
                }
                (_, Some(c)) => {
                    depth -= 1;
                    if depth == 0 {
                        close_start = c;
                        break;
                    }
                    scan = c + 7;
                }
                (_, None) => {
                    return Err(PackageError::invalid_format(
                        "XAR",
                        "unclosed <file> element in TOC",
                    ));
                }
            }
        }

        let body = &xml[open_end..close_start];
        let name = xml_unescape(
            extract_direct_element(body, "name")
                .ok_or_else(|| PackageError::invalid_format("XAR", "missing <name> in <file>"))?
                .trim(),
        );
        let file_type = extract_direct_element(body, "type")
            .ok_or_else(|| PackageError::invalid_format("XAR", "missing <type> in <file>"))?
            .trim();

        let full_path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };

        match file_type {
            "directory" => {
                parse_xar_files(body, &full_path, heap, out)?;
            }
            "file" => {
                let data_sec = extract_direct_element(body, "data").ok_or_else(|| {
                    PackageError::invalid_format("XAR", format!("missing <data> for '{full_path}'"))
                })?;
                let offset = extract_xml_element(data_sec, "offset")
                    .and_then(|s| s.trim().parse::<usize>().ok())
                    .ok_or_else(|| {
                        PackageError::invalid_format(
                            "XAR",
                            format!("invalid offset for '{full_path}'"),
                        )
                    })?;
                let length = extract_xml_element(data_sec, "length")
                    .and_then(|s| s.trim().parse::<usize>().ok())
                    .ok_or_else(|| {
                        PackageError::invalid_format(
                            "XAR",
                            format!("invalid length for '{full_path}'"),
                        )
                    })?;
                let size = extract_xml_element(data_sec, "size")
                    .and_then(|s| s.trim().parse::<usize>().ok())
                    .ok_or_else(|| {
                        PackageError::invalid_format(
                            "XAR",
                            format!("invalid size for '{full_path}'"),
                        )
                    })?;
                let end = offset.checked_add(length).ok_or_else(|| {
                    PackageError::invalid_format(
                        "XAR",
                        format!("data range overflow for '{full_path}'"),
                    )
                })?;
                if end > heap.len() {
                    return Err(PackageError::invalid_format(
                        "XAR",
                        format!("file '{full_path}' extends past end of heap"),
                    ));
                }
                let raw = &heap[offset..end];

                if let Some((style, expected_hex)) =
                    extract_checksum_tag(data_sec, "archived-checksum")
                {
                    verify_hex_checksum(raw, style, expected_hex, &full_path, "archived")?;
                }

                let decoded = if data_sec.contains("application/x-gzip") {
                    let mut dec = ZlibDecoder::new(raw);
                    let mut buf = Vec::with_capacity(size.min(64 * 1024 * 1024));
                    dec.read_to_end(&mut buf).map_err(|e| {
                        PackageError::invalid_format(
                            "XAR",
                            format!("zlib decode failed for '{full_path}': {e}"),
                        )
                    })?;
                    buf
                } else if data_sec.contains("application/octet-stream")
                    || !data_sec.contains("<encoding")
                {
                    raw.to_vec()
                } else {
                    return Err(PackageError::unsupported(format!(
                        "unsupported XAR encoding on '{full_path}'"
                    )));
                };

                if decoded.len() != size {
                    return Err(PackageError::invalid_format(
                        "XAR",
                        format!(
                            "size mismatch for '{full_path}': expected {size}, got {}",
                            decoded.len()
                        ),
                    ));
                }
                if let Some((style, expected_hex)) =
                    extract_checksum_tag(data_sec, "extracted-checksum")
                {
                    verify_hex_checksum(&decoded, style, expected_hex, &full_path, "extracted")?;
                }

                out.insert(full_path, decoded);
            }
            other => {
                return Err(PackageError::unsupported(format!(
                    "unsupported XAR file type '{other}' on '{full_path}'"
                )));
            }
        }

        pos = close_start + 7;
    }
    Ok(())
}

fn find_next_file_open(xml: &str, mut from: usize) -> Option<usize> {
    while let Some(rel) = xml[from..].find("<file") {
        let idx = from + rel;
        if matches!(xml.as_bytes().get(idx + 5), Some(b' ' | b'>')) {
            return Some(idx);
        }
        from = idx + 5;
    }
    None
}

/// Extract `<tag>...</tag>` occurring before any nested `<file` element.
fn extract_direct_element<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let prefix_limit = find_next_file_open(xml, 0).unwrap_or(xml.len());
    extract_xml_element(&xml[..prefix_limit], tag)
}

fn extract_xml_element<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut from = 0;
    while let Some(rel) = xml[from..].find(&open) {
        let start = from + rel;
        let after = start + open.len();
        if matches!(xml.as_bytes().get(after), Some(b'>' | b' ')) {
            let gt = xml[after..].find('>')? + after + 1;
            let end = xml[gt..].find(&close)? + gt;
            return Some(&xml[gt..end]);
        }
        from = after;
    }
    None
}

fn extract_checksum_tag<'a>(xml: &'a str, tag: &str) -> Option<(&'a str, &'a str)> {
    let open = format!("<{tag} ");
    let start = xml.find(&open)?;
    let gt = xml[start..].find('>')? + start;
    let open_tag = &xml[start..gt];
    let style_marker = "style=\"";
    let s_idx = open_tag.find(style_marker)? + style_marker.len();
    let s_end = open_tag[s_idx..].find('"')? + s_idx;
    let style = &open_tag[s_idx..s_end];

    let close = format!("</{tag}>");
    let val_start = gt + 1;
    let val_end = xml[val_start..].find(&close)? + val_start;
    Some((style, xml[val_start..val_end].trim()))
}

fn verify_hex_checksum(
    data: &[u8],
    style: &str,
    expected_hex: &str,
    path: &str,
    kind: &str,
) -> Result<()> {
    let alg = match style.to_ascii_lowercase().as_str() {
        "sha1" => XarChecksum::Sha1,
        "sha256" => XarChecksum::Sha256,
        other => {
            return Err(PackageError::unsupported(format!(
                "unsupported XAR {kind} checksum style '{other}' on '{path}'"
            )));
        }
    };
    let actual_hex = to_hex(&alg.digest(data));
    if !actual_hex.eq_ignore_ascii_case(expected_hex) {
        return Err(PackageError::invalid_format(
            "XAR",
            format!("{kind} checksum mismatch on '{path}'"),
        ));
    }
    Ok(())
}

pub(crate) fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

fn xml_unescape(input: &str) -> String {
    input
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

pub(crate) fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub(crate) fn base64_decode(input: &str) -> Result<Vec<u8>> {
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' => vals.push(b - b'A'),
            b'a'..=b'z' => vals.push(b - b'a' + 26),
            b'0'..=b'9' => vals.push(b - b'0' + 52),
            b'+' => vals.push(62),
            b'/' => vals.push(63),
            b'=' => vals.push(0xFF),
            b' ' | b'\n' | b'\r' | b'\t' => {}
            _ => {
                return Err(PackageError::invalid_format(
                    "base64",
                    format!("invalid base64 byte 0x{b:02x}"),
                ));
            }
        }
    }
    if !vals.len().is_multiple_of(4) {
        return Err(PackageError::invalid_format(
            "base64",
            "base64 length is not a multiple of 4",
        ));
    }
    let mut out = Vec::with_capacity(vals.len() / 4 * 3);
    for (ci, chunk) in vals.as_chunks::<4>().0.iter().enumerate() {
        let is_last = (ci + 1) * 4 == vals.len();
        if chunk[0] == 0xFF || chunk[1] == 0xFF {
            return Err(PackageError::invalid_format("base64", "invalid padding"));
        }
        let a = u32::from(chunk[0]);
        let b = u32::from(chunk[1]);
        out.push(((a << 2) | (b >> 4)) as u8);
        if chunk[2] == 0xFF {
            if !is_last || chunk[3] != 0xFF {
                return Err(PackageError::invalid_format("base64", "invalid padding"));
            }
            break;
        }
        let c = u32::from(chunk[2]);
        out.push((((b & 0x0F) << 4) | (c >> 2)) as u8);
        if chunk[3] == 0xFF {
            if !is_last {
                return Err(PackageError::invalid_format("base64", "invalid padding"));
            }
            break;
        }
        let d = u32::from(chunk[3]);
        out.push((((c & 0x03) << 6) | d) as u8);
    }
    Ok(out)
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn read_u32_be(buf: &[u8], off: usize) -> Result<u32> {
    let s = buf
        .get(off..off + 4)
        .ok_or_else(|| PackageError::invalid_format("XAR", "unexpected EOF"))?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_be(buf: &[u8], off: usize) -> Result<u64> {
    let s = buf
        .get(off..off + 8)
        .ok_or_else(|| PackageError::invalid_format("XAR", "unexpected EOF"))?;
    Ok(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}
