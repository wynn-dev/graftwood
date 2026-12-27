//! Just enough DER to write Apple's CMS and entitlement structures, and to read them back.

use crate::error::{Error, Result};

pub const BOOLEAN: u8 = 0x01;
pub const INTEGER: u8 = 0x02;
pub const OCTET_STRING: u8 = 0x04;
pub const NULL: u8 = 0x05;
pub const OID: u8 = 0x06;
pub const UTF8_STRING: u8 = 0x0c;
pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend(&bytes[skip..]);
    }
    out.extend(content);
    out
}

pub fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(SEQUENCE, &parts.concat())
}

/// SET OF, whose members DER wants sorted. `tag` allows an implicit context tag.
pub fn set_of(tag: u8, mut parts: Vec<Vec<u8>>) -> Vec<u8> {
    parts.sort();
    tlv(tag, &parts.concat())
}

/// An unsigned big-endian number.
pub fn unsigned(bytes: &[u8]) -> Vec<u8> {
    let skip = bytes.iter().take_while(|b| **b == 0).count();
    let mut content = bytes[skip..].to_vec();
    if content.first().is_none_or(|b| b & 0x80 != 0) {
        content.insert(0, 0);
    }
    tlv(INTEGER, &content)
}

/// The content bytes of an object identifier such as `1.2.840`.
pub fn oid_content(dotted: &str) -> Option<Vec<u8>> {
    let arcs = dotted.split('.').map(|a| a.parse::<u64>().ok()).collect::<Option<Vec<_>>>()?;
    let [first @ 0..=2, second, rest @ ..] = arcs.as_slice() else { return None };
    let mut out = Vec::new();
    for arc in std::iter::once(first.checked_mul(40)?.checked_add(*second)?).chain(rest.iter().copied()) {
        let mut groups = vec![(arc & 0x7f) as u8];
        let mut left = arc >> 7;
        while left > 0 {
            groups.push((left & 0x7f) as u8 | 0x80);
            left >>= 7;
        }
        out.extend(groups.iter().rev());
    }
    Some(out)
}

/// The dotted form of an object identifier's content bytes.
pub fn oid_text(content: &[u8]) -> Option<String> {
    let mut arcs = Vec::new();
    let mut value = 0u64;
    for b in content {
        value = value.checked_mul(128)? | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            arcs.push(std::mem::take(&mut value));
        }
    }
    if content.last().is_none_or(|b| b & 0x80 != 0) {
        return None;
    }
    let head = (arcs[0] / 40).min(2);
    let mut out = format!("{head}.{}", arcs[0] - head * 40);
    for arc in &arcs[1..] {
        out.push_str(&format!(".{arc}"));
    }
    Some(out)
}

/// For identifiers written in this program.
pub fn oid(dotted: &str) -> Vec<u8> {
    tlv(OID, &oid_content(dotted).expect("a valid built-in object identifier"))
}

#[derive(Clone, Copy, Debug)]
pub struct Element<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    /// Tag, length and content together.
    pub whole: &'a [u8],
}

fn broken() -> Error {
    Error::signature("broken DER structure")
}

/// Reads elements one after another from a DER structure's content.
#[derive(Clone, Copy)]
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn peek(&self) -> Option<u8> {
        self.0.first().copied()
    }

    pub fn next(&mut self) -> Result<Element<'a>> {
        let data = self.0;
        let [tag, first, rest @ ..] = data else { return Err(broken()) };
        let (len, header) = if *first < 0x80 {
            (usize::from(*first), 2)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 4 || rest.len() < n {
                return Err(broken());
            }
            (rest[..n].iter().fold(0, |acc, b| acc << 8 | usize::from(*b)), 2 + n)
        };
        let end = header + len;
        if tag & 0x1f == 0x1f || data.len() < end {
            return Err(broken());
        }
        self.0 = &data[end..];
        Ok(Element { tag: *tag, content: &data[header..end], whole: &data[..end] })
    }

    pub fn expect(&mut self, tag: u8) -> Result<Element<'a>> {
        let element = self.next()?;
        if element.tag == tag { Ok(element) } else { Err(broken()) }
    }

    /// The next element's content, when it has this tag.
    pub fn enter(&mut self, tag: u8) -> Result<Reader<'a>> {
        Ok(Reader(self.expect(tag)?.content))
    }

    pub fn optional(&mut self, tag: u8) -> Result<Option<Element<'a>>> {
        if self.peek() == Some(tag) { self.next().map(Some) } else { Ok(None) }
    }
}

/// Rewrites BER, which Apple's tools produce, as DER: definite lengths, strings in one piece.
pub fn normalize(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    // Signatures may be followed by padding, so whatever comes after the first element is left out.
    normalize_one(data, &mut out, 0)?;
    Ok(out)
}

/// Appends one element to `out` and returns how much input it took.
fn normalize_one(data: &[u8], out: &mut Vec<u8>, depth: usize) -> Result<usize> {
    if depth > 50 {
        return Err(broken());
    }
    let indefinite = data.get(1) == Some(&0x80);
    let (tag, content, len) = if indefinite {
        (data[0], &data[2..], 0)
    } else {
        let element = Reader(data).next()?;
        (element.tag, element.content, element.whole.len())
    };
    if tag & 0x20 == 0 {
        if indefinite {
            return Err(broken());
        }
        out.extend(&data[..len]);
        return Ok(len);
    }
    let (mut parts, mut at) = (Vec::new(), 0);
    loop {
        if indefinite && content[at..].starts_with(&[0, 0]) {
            break;
        }
        if !indefinite && at == content.len() {
            break;
        }
        at += normalize_one(&content[at..], &mut parts, depth + 1)?;
    }
    if tag == OCTET_STRING | 0x20 {
        let (mut pieces, mut joined) = (Reader(&parts), Vec::new());
        while !pieces.is_empty() {
            joined.extend(pieces.expect(OCTET_STRING)?.content);
        }
        out.extend(tlv(OCTET_STRING, &joined));
    } else {
        out.extend(tlv(tag, &parts));
    }
    Ok(if indefinite { at + 4 } else { len })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_identifiers_round_trip() {
        let content = oid_content("1.2.840.113635.100.6.1.13").unwrap();
        assert_eq!(content, [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 6, 1, 13]);
        assert_eq!(oid_text(&content).unwrap(), "1.2.840.113635.100.6.1.13");
        assert!(oid_content("1").is_none());
        assert!(oid_text(&[0x80]).is_none());
    }

    #[test]
    fn long_lengths_round_trip_and_short_input_is_refused() {
        let data = tlv(OCTET_STRING, &[7; 300]);
        assert_eq!(&data[..4], [4, 0x82, 1, 44]);
        assert_eq!(Reader(&data).next().unwrap().content.len(), 300);
        assert!(Reader(&data[..200]).next().is_err());
        assert!(Reader(&[]).next().is_err());
    }

    #[test]
    fn indefinite_lengths_become_definite() {
        let ber = [0x30, 0x80, 0x24, 0x80, 4, 1, 7, 4, 1, 8, 0, 0, 2, 1, 5, 0, 0, 0xff];
        assert_eq!(normalize(&ber).unwrap(), [0x30, 7, 4, 2, 7, 8, 2, 1, 5]);
        assert!(normalize(&ber[..14]).is_err());
        assert!(normalize(&[0x30; 200]).is_err());
    }
}
