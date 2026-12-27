//! Apple's code signing requirement language: who may have signed a piece of code.
//!
//! The language is described in Apple's Code Signing Guide and TN3127. The binary form was
//! read off the output of Apple's `csreq -b`, which the tests below record.

use openssl::x509::X509;

use crate::cert;
use crate::der;
use crate::error::{Error, Result};

const REQUIREMENT_MAGIC: u32 = 0xfade_0c00;
pub const REQUIREMENTS_MAGIC: u32 = 0xfade_0c01;
const DESIGNATED: u32 = 3;

#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    Always,
    Never,
    Identifier(String),
    AppleGeneric,
    CdHash(Vec<u8>),
    /// The SHA-1 of a certificate; 0 is the leaf, -1 the root.
    CertHash(i32, Vec<u8>),
    /// A subject field such as `subject.OU`; `None` asks only that it exists.
    CertSubject(i32, String, Option<String>),
    /// An extension, by object identifier.
    CertExtension(i32, String),
    Not(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
}

/// What a requirement is checked against.
pub struct Signed<'a> {
    pub identifier: &'a str,
    pub cdhashes: &'a [Vec<u8>],
    /// Leaf first, root last. Empty for ad hoc signatures.
    pub chain: &'a [X509],
    pub apple_issued: bool,
}

impl Expr {
    pub fn and(self, other: Expr) -> Expr {
        Expr::And(Box::new(self), Box::new(other))
    }
    pub fn or(self, other: Expr) -> Expr {
        Expr::Or(Box::new(self), Box::new(other))
    }

    pub fn holds(&self, code: &Signed) -> Result<bool> {
        Ok(match self {
            Expr::Always => true,
            Expr::Never => false,
            Expr::Identifier(id) => id == code.identifier,
            Expr::AppleGeneric => code.apple_issued,
            Expr::CdHash(hash) => code.cdhashes.contains(hash),
            Expr::CertHash(at, hash) => match pick(code.chain, *at) {
                Some(cert) => cert::sha1(cert)? == *hash,
                None => false,
            },
            Expr::CertSubject(at, field, want) => match pick(code.chain, *at) {
                Some(cert) => {
                    let values = cert::subject_values(cert, field)?;
                    want.as_ref().map_or(!values.is_empty(), |w| values.contains(w))
                }
                None => false,
            },
            Expr::CertExtension(at, oid) => match pick(code.chain, *at) {
                Some(cert) => cert::extension(cert, oid)?.is_some(),
                None => false,
            },
            Expr::Not(a) => !a.holds(code)?,
            Expr::And(a, b) => a.holds(code)? && b.holds(code)?,
            Expr::Or(a, b) => a.holds(code)? || b.holds(code)?,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) {
        let mut op = |n: u32| out.extend(n.to_be_bytes());
        match self {
            Expr::Never => op(0),
            Expr::Always => op(1),
            Expr::Identifier(id) => {
                op(2);
                put(out, id.as_bytes());
            }
            Expr::CertHash(at, hash) => {
                op(4);
                out.extend(at.to_be_bytes());
                put(out, hash);
            }
            Expr::And(a, b) => {
                op(6);
                a.encode(out);
                b.encode(out);
            }
            Expr::Or(a, b) => {
                op(7);
                a.encode(out);
                b.encode(out);
            }
            Expr::CdHash(hash) => {
                op(8);
                put(out, hash);
            }
            Expr::Not(a) => {
                op(9);
                a.encode(out);
            }
            Expr::CertSubject(at, field, want) => {
                op(11);
                out.extend(at.to_be_bytes());
                put(out, field.as_bytes());
                match want {
                    None => out.extend(0u32.to_be_bytes()),
                    Some(value) => {
                        out.extend(1u32.to_be_bytes());
                        put(out, value.as_bytes());
                    }
                }
            }
            Expr::CertExtension(at, oid) => {
                op(14);
                out.extend(at.to_be_bytes());
                put(out, &der::oid_content(oid).expect("checked when parsed"));
                out.extend(0u32.to_be_bytes());
            }
            Expr::AppleGeneric => op(15),
        }
    }

    fn text(&self) -> String {
        let exists = "/* exists */";
        match self {
            Expr::Always => "always".into(),
            Expr::Never => "never".into(),
            Expr::Identifier(id) => format!("identifier {}", quote(id)),
            Expr::AppleGeneric => "anchor apple generic".into(),
            Expr::CdHash(hash) => format!("cdhash H\"{}\"", hex(hash)),
            Expr::CertHash(at, hash) => format!("certificate {} = H\"{}\"", slot(*at), hex(hash)),
            Expr::CertSubject(at, f, None) => format!("certificate {}[{f}] {exists}", slot(*at)),
            Expr::CertSubject(at, f, Some(v)) => format!("certificate {}[{f}] = {}", slot(*at), quote(v)),
            Expr::CertExtension(at, oid) => format!("certificate {}[field.{oid}] {exists}", slot(*at)),
            Expr::Not(a) => match **a {
                Expr::And(..) | Expr::Or(..) => format!("! ({a})"),
                _ => format!("! {a}"),
            },
            Expr::And(a, b) => {
                let side =
                    |e: &Expr| if matches!(e, Expr::Or(..)) { format!("({e})") } else { e.to_string() };
                format!("{} and {}", side(a), side(b))
            }
            Expr::Or(a, b) => format!("{a} or {b}"),
        }
    }

    pub fn parse(text: &str) -> Result<Expr> {
        let tokens = tokenize(text)?;
        let mut parser = Parser { tokens: &tokens, text };
        let expr = parser.or()?;
        if parser.tokens.is_empty() { Ok(expr) } else { Err(parser.fail()) }
    }
}

impl std::fmt::Display for Expr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text())
    }
}

/// The signature's requirements blob. Ad hoc signatures carry an empty one.
pub fn requirements_blob(designated: Option<&Expr>) -> Vec<u8> {
    let mut body = Vec::new();
    if let Some(expr) = designated {
        let mut requirement = 1u32.to_be_bytes().to_vec();
        expr.encode(&mut requirement);
        body.extend(1u32.to_be_bytes());
        body.extend(DESIGNATED.to_be_bytes());
        body.extend(20u32.to_be_bytes());
        body.extend(crate::blob::wrap(REQUIREMENT_MAGIC, &requirement));
    } else {
        body.extend(0u32.to_be_bytes());
    }
    crate::blob::wrap(REQUIREMENTS_MAGIC, &body)
}

/// Reads the designated requirement back out of a requirements blob.
pub fn designated(blob: &[u8]) -> Result<Option<Expr>> {
    let mut found = None;
    for (kind, magic, body) in crate::blob::entries(blob, REQUIREMENTS_MAGIC)? {
        if kind != DESIGNATED {
            return Err(Error::unsupported(format!("requirement of kind {kind}")));
        }
        if magic != REQUIREMENT_MAGIC || body.get(8..12) != Some(&[0, 0, 0, 1]) {
            return Err(Error::signature("broken designated requirement"));
        }
        let mut ops = Ops(&body[12..]);
        found = Some(ops.expr(0)?);
        if !ops.0.is_empty() {
            return Err(Error::signature("broken designated requirement"));
        }
    }
    Ok(found)
}

struct Ops<'a>(&'a [u8]);

impl Ops<'_> {
    fn number(&mut self) -> Result<u32> {
        let (head, rest) =
            self.0.split_first_chunk::<4>().ok_or_else(|| Error::signature("broken code requirement"))?;
        self.0 = rest;
        Ok(u32::from_be_bytes(*head))
    }

    fn data(&mut self) -> Result<Vec<u8>> {
        let len = self.number()? as usize;
        let padded = len.checked_next_multiple_of(4).filter(|n| *n <= self.0.len());
        let padded = padded.ok_or_else(|| Error::signature("broken code requirement"))?;
        let out = self.0[..len].to_vec();
        self.0 = &self.0[padded..];
        Ok(out)
    }

    fn string(&mut self) -> Result<String> {
        String::from_utf8(self.data()?).map_err(|_| Error::signature("broken code requirement"))
    }

    fn expr(&mut self, depth: usize) -> Result<Expr> {
        if depth > 100 {
            return Err(Error::signature("code requirement is nested too deeply"));
        }
        let op = self.number()?;
        Ok(match op {
            0 => Expr::Never,
            1 => Expr::Always,
            2 => Expr::Identifier(self.string()?),
            4 => Expr::CertHash(self.number()? as i32, self.data()?),
            6 => self.expr(depth + 1)?.and(self.expr(depth + 1)?),
            7 => self.expr(depth + 1)?.or(self.expr(depth + 1)?),
            8 => Expr::CdHash(self.data()?),
            9 => Expr::Not(Box::new(self.expr(depth + 1)?)),
            11 => {
                let (at, field) = (self.number()? as i32, self.string()?);
                match self.number()? {
                    0 => Expr::CertSubject(at, field, None),
                    1 => Expr::CertSubject(at, field, Some(self.string()?)),
                    n => return Err(Error::unsupported(format!("code requirement with comparison {n}"))),
                }
            }
            14 => {
                let (at, oid) = (self.number()? as i32, self.data()?);
                let oid = der::oid_text(&oid).ok_or_else(|| Error::signature("broken code requirement"))?;
                match self.number()? {
                    0 => Expr::CertExtension(at, oid),
                    n => return Err(Error::unsupported(format!("code requirement with comparison {n}"))),
                }
            }
            15 => Expr::AppleGeneric,
            n => return Err(Error::unsupported(format!("code requirement with operation {n}"))),
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Word(String),
    Quoted(String),
    Mark(char),
}

fn tokenize(text: &str) -> Result<Vec<Token>> {
    let mut out = Vec::new();
    let mut rest = text.trim_start();
    while let Some(c) = rest.chars().next() {
        if let Some(comment) = rest.strip_prefix("/*") {
            let end = comment.find("*/").ok_or_else(|| cannot_read(text))?;
            rest = &comment[end + 2..];
        } else if let Some(quoted) = rest.strip_prefix('"') {
            let (mut value, mut end, mut escaped) = (String::new(), None, false);
            for (i, c) in quoted.char_indices() {
                match c {
                    _ if escaped => {
                        value.push(c);
                        escaped = false;
                    }
                    '\\' => escaped = true,
                    '"' => {
                        end = Some(i);
                        break;
                    }
                    _ => value.push(c),
                }
            }
            rest = &quoted[end.ok_or_else(|| cannot_read(text))? + 1..];
            out.push(Token::Quoted(value));
        } else if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
            let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-'));
            let end = end.unwrap_or(rest.len());
            out.push(Token::Word(rest[..end].into()));
            rest = &rest[end..];
        } else {
            out.push(Token::Mark(c));
            rest = &rest[c.len_utf8()..];
        }
        rest = rest.trim_start();
    }
    Ok(out)
}

fn cannot_read(text: &str) -> Error {
    Error::unsupported(format!("can't read the code requirement `{text}`"))
}

struct Parser<'a> {
    tokens: &'a [Token],
    text: &'a str,
}

impl Parser<'_> {
    fn fail(&self) -> Error {
        cannot_read(self.text)
    }

    fn next(&mut self) -> Result<Token> {
        let (first, rest) = self.tokens.split_first().ok_or_else(|| cannot_read(self.text))?;
        self.tokens = rest;
        Ok(first.clone())
    }

    fn word(&mut self, word: &str) -> bool {
        let found = matches!(self.tokens.first(), Some(Token::Word(w)) if w == word);
        if found {
            self.tokens = &self.tokens[1..];
        }
        found
    }

    fn mark(&mut self, mark: char) -> bool {
        let found = self.tokens.first() == Some(&Token::Mark(mark));
        if found {
            self.tokens = &self.tokens[1..];
        }
        found
    }

    fn or(&mut self) -> Result<Expr> {
        let mut left = self.and()?;
        while self.word("or") {
            left = left.or(self.and()?);
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Expr> {
        let mut left = self.unary()?;
        while self.word("and") {
            left = left.and(self.unary()?);
        }
        Ok(left)
    }

    fn unary(&mut self) -> Result<Expr> {
        if self.mark('!') {
            return Ok(Expr::Not(Box::new(self.unary()?)));
        }
        if self.mark('(') {
            let inner = self.or()?;
            return if self.mark(')') { Ok(inner) } else { Err(self.fail()) };
        }
        let Token::Word(word) = self.next()? else { return Err(self.fail()) };
        match word.as_str() {
            "always" => Ok(Expr::Always),
            "never" => Ok(Expr::Never),
            "identifier" => {
                self.mark('=');
                Ok(Expr::Identifier(self.string()?))
            }
            "anchor" if self.word("apple") && self.word("generic") => Ok(Expr::AppleGeneric),
            "cdhash" => Ok(Expr::CdHash(self.hash()?)),
            "certificate" => self.certificate(),
            _ => Err(self.fail()),
        }
    }

    fn certificate(&mut self) -> Result<Expr> {
        let Token::Word(at) = self.next()? else { return Err(self.fail()) };
        let at = match at.as_str() {
            "leaf" => 0,
            "root" => -1,
            n => n.parse().map_err(|_| self.fail())?,
        };
        if self.mark('=') {
            return Ok(Expr::CertHash(at, self.hash()?));
        }
        if !self.mark('[') {
            return Err(self.fail());
        }
        let Token::Word(field) = self.next()? else { return Err(self.fail()) };
        if !self.mark(']') {
            return Err(self.fail());
        }
        if let Some(oid) = field.strip_prefix("field.") {
            self.word("exists");
            der::oid_content(oid).ok_or_else(|| self.fail())?;
            return Ok(Expr::CertExtension(at, oid.into()));
        }
        let want = if self.mark('=') {
            Some(self.string()?)
        } else {
            self.word("exists");
            None
        };
        Ok(Expr::CertSubject(at, field, want))
    }

    fn string(&mut self) -> Result<String> {
        match self.next()? {
            Token::Word(s) | Token::Quoted(s) => Ok(s),
            Token::Mark(_) => Err(self.fail()),
        }
    }

    fn hash(&mut self) -> Result<Vec<u8>> {
        match (self.next()?, self.next()?) {
            (Token::Word(h), Token::Quoted(hash)) if h == "H" => unhex(&hash).ok_or_else(|| self.fail()),
            _ => Err(self.fail()),
        }
    }
}

fn pick(chain: &[X509], at: i32) -> Option<&X509> {
    let index = if at < 0 { chain.len().checked_sub(at.unsigned_abs() as usize)? } else { at as usize };
    chain.get(index)
}

fn slot(at: i32) -> String {
    match at {
        0 => "leaf".into(),
        -1 => "root".into(),
        n => n.to_string(),
    }
}

/// Apple's tools leave out the quotes only around letters and digits that start with a letter.
fn quote(value: &str) -> String {
    if value.starts_with(|c: char| c.is_ascii_alphabetic())
        && value.chars().all(|c| c.is_ascii_alphanumeric())
    {
        value.into()
    } else {
        format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

fn put(out: &mut Vec<u8>, data: &[u8]) {
    out.extend((data.len() as u32).to_be_bytes());
    out.extend(data);
    out.resize(out.len().next_multiple_of(4), 0);
}

pub fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Text and `csreq -b` output, recorded on macOS 27.0.
    const RECORDED: &[(&str, &str)] = &[
        ("identifier \"a.b\"", "fade0c0000000018000000010000000200000003612e6200"),
        ("identifier abc", "fade0c000000001800000001000000020000000361626300"),
        ("anchor apple generic", "fade0c0000000010000000010000000f"),
        ("always", "fade0c00000000100000000100000001"),
        ("never", "fade0c00000000100000000100000000"),
        (
            "cdhash H\"c73d30ebb54442a5432825faad1b3ca3a6445a6b\"",
            "fade0c0000000028000000010000000800000014c73d30ebb54442a5432825faad1b3ca3a6445a6b",
        ),
        (
            "certificate root = H\"c73d30ebb54442a5432825faad1b3ca3a6445a6b\"",
            "fade0c000000002c0000000100000004ffffffff00000014c73d30ebb54442a5432825faad1b3ca3a6445a6b",
        ),
        (
            "! identifier a and identifier b or identifier c",
            "fade0c000000003c00000001000000070000000600000009000000020000000161000000000000020000000162000000000000020000000163000000",
        ),
        (
            "identifier a and (identifier b or identifier c)",
            "fade0c0000000038000000010000000600000002000000016100000000000007000000020000000162000000000000020000000163000000",
        ),
        (
            "identifier \"org.x.Y\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = ABCDE12345",
            "fade0c0000000094000000010000000600000006000000060000000600000002000000076f72672e782e59000000000f0000000e000000010000000a2a864886f763640602060000000000000000000e000000000000000a2a864886f7636406010d0000000000000000000b000000000000000a7375626a6563742e4f550000000000010000000a414243444531323334350000",
        ),
    ];

    #[test]
    fn matches_what_apples_csreq_writes() {
        for (text, binary) in RECORDED {
            let expr = Expr::parse(text).unwrap();
            assert_eq!(expr.to_string(), *text);
            let blob = requirements_blob(Some(&expr));
            assert_eq!(hex(&blob[20..]), *binary, "{text}");
            assert_eq!(designated(&blob).unwrap().unwrap(), expr);
        }
    }

    #[test]
    fn unknown_language_is_refused() {
        for text in [
            "notarized",
            "anchor apple",
            "identifier",
            "info[X] = y",
            "always always",
            "(always",
            "cdhash H\"zz\"",
        ] {
            assert!(Expr::parse(text).is_err(), "{text}");
        }
        let mut blob = requirements_blob(Some(&Expr::Always));
        *blob.last_mut().unwrap() = 21;
        assert!(designated(&blob).is_err());
    }

    #[test]
    fn evaluates() {
        let code = Signed { identifier: "a", cdhashes: &[vec![1]], chain: &[], apple_issued: false };
        let check = |text: &str| Expr::parse(text).unwrap().holds(&code).unwrap();
        assert!(check("identifier a and cdhash H\"01\""));
        assert!(!check("identifier b or cdhash H\"02\""));
        assert!(!check("anchor apple generic"));
        assert!(!check("certificate leaf[subject.OU] = X or certificate 1[field.1.2.3] exists"));
        assert!(check("! identifier b"));
    }
}
