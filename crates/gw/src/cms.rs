//! The cryptographic part of a signature (CMS, RFC 5652) and its timestamp (RFC 3161).
//!
//! A code signature is a detached CMS signature over the code directory. Apple adds two signed
//! attributes that name every code directory, and TN3126 describes them.

use openssl::hash::MessageDigest;
use openssl::rand::rand_bytes;
use openssl::sign::{Signer, Verifier};
use openssl::x509::X509;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;

use crate::blob::{Digest, cdhash};
use crate::cert;
use crate::der::{self, Reader};
use crate::error::{Error, Result};
use crate::http::Client;
use crate::identity::Identity;

const DATA: &str = "1.2.840.113549.1.7.1";
const SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const TIMESTAMP_INFO: &str = "1.2.840.113549.1.9.16.1.4";
const CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
const MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const SIGNING_TIME: &str = "1.2.840.113549.1.9.5";
const TIMESTAMP_TOKEN: &str = "1.2.840.113549.1.9.16.2.14";
/// Apple's attributes: a property list of short hashes, and a set of full ones.
const CDHASH_LIST: &str = "1.2.840.113635.100.9.1";
const CDHASH_SET: &str = "1.2.840.113635.100.9.2";
const TIMESTAMPING: &str = "1.3.6.1.5.5.7.3.8";

const SHA1: &str = "1.3.14.3.2.26";
const SHA256: &str = "2.16.840.1.101.3.4.2.1";
const CONTEXT_0: u8 = 0xa0;
const CONTEXT_1: u8 = 0xa1;

fn algorithm(oid: &str) -> Vec<u8> {
    der::sequence(&[der::oid(oid), der::tlv(der::NULL, &[])])
}

fn attribute(oid: &str, values: Vec<Vec<u8>>) -> Vec<u8> {
    der::sequence(&[der::oid(oid), der::set_of(der::SET, values)])
}

/// The two attributes Apple adds, for these code directories.
fn directory_attributes(directories: &[(Digest, Vec<u8>)]) -> (Vec<u8>, Vec<Vec<u8>>) {
    let base64 = |data: &[u8]| base64::Engine::encode(&base64::prelude::BASE64_STANDARD, data);
    let mut list = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n\t<key>cdhashes</key>\n\
         \t<array>\n",
    );
    let mut full = Vec::new();
    for (digest, directory) in directories {
        list += &format!("\t\t<data>\n\t\t{}\n\t\t</data>\n", base64(&cdhash(*digest, directory)));
        let oid = if *digest == Digest::Sha1 { SHA1 } else { SHA256 };
        full.push(der::sequence(&[der::oid(oid), der::tlv(der::OCTET_STRING, &digest.of(directory))]));
    }
    list += "\t</array>\n</dict>\n</plist>\n";
    (list.into_bytes(), full)
}

/// Signs the code directories, the first of which is the main one.
pub fn sign(
    identity: &Identity,
    directories: &[(Digest, Vec<u8>)],
    now: OffsetDateTime,
    timestamp_url: Option<&str>,
) -> Result<Vec<u8>> {
    let time = now.format(format_description!("[year repr:last_two][month][day][hour][minute][second]Z"));
    let time = der::tlv(0x17, time.expect("a fixed format").as_bytes());
    let (list, full) = directory_attributes(directories);
    let digest = Digest::Sha256.of(&directories[0].1);
    let attributes = vec![
        attribute(CONTENT_TYPE, vec![der::oid(DATA)]),
        attribute(SIGNING_TIME, vec![time]),
        attribute(MESSAGE_DIGEST, vec![der::tlv(der::OCTET_STRING, &digest)]),
        attribute(CDHASH_SET, full),
        attribute(CDHASH_LIST, vec![der::tlv(der::OCTET_STRING, &list)]),
    ];
    // Signed as a SET, stored under the tag [0].
    let signed = der::set_of(der::SET, attributes);
    let mut stored = signed.clone();
    stored[0] = CONTEXT_0;
    let mut signer = Signer::new(MessageDigest::sha256(), &identity.key)?;
    let signature = signer.sign_oneshot_to_vec(&signed)?;
    let signature_algorithm = match identity.key.id() {
        openssl::pkey::Id::RSA => algorithm("1.2.840.113549.1.1.1"),
        _ => der::sequence(&[der::oid("1.2.840.10045.4.3.2")]),
    };
    let leaf = &identity.chain[0];
    let mut info = vec![
        der::tlv(der::INTEGER, &[1]),
        der::sequence(&[
            leaf.issuer_name().to_der()?,
            der::unsigned(&leaf.serial_number().to_bn()?.to_vec()),
        ]),
        algorithm(SHA256),
        stored,
        signature_algorithm,
        der::tlv(der::OCTET_STRING, &signature),
    ];
    if let Some(url) = timestamp_url {
        let token = request_timestamp(url, &signature)?;
        info.push(der::set_of(CONTEXT_1, vec![attribute(TIMESTAMP_TOKEN, vec![token])]));
    }
    let certificates =
        identity.chain.iter().map(|c| c.to_der()).collect::<std::result::Result<Vec<_>, _>>()?;
    let body = der::sequence(&[
        der::tlv(der::INTEGER, &[1]),
        der::set_of(der::SET, vec![algorithm(SHA256)]),
        der::sequence(&[der::oid(DATA)]),
        der::tlv(CONTEXT_0, &certificates.concat()),
        der::set_of(der::SET, vec![der::sequence(&info)]),
    ]);
    Ok(der::sequence(&[der::oid(SIGNED_DATA), der::tlv(CONTEXT_0, &body)]))
}

/// Asks a timestamp authority to confirm that `signature` existed now.
fn request_timestamp(url: &str, signature: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0; 8];
    rand_bytes(&mut nonce)?;
    let nonce = der::unsigned(&nonce);
    let query = der::sequence(&[
        der::tlv(der::INTEGER, &[1]),
        der::sequence(&[algorithm(SHA256), der::tlv(der::OCTET_STRING, &Digest::Sha256.of(signature))]),
        nonce.clone(),
        der::tlv(der::BOOLEAN, &[0xff]),
    ]);
    let failed = |why: String| Error::new("timestamp", format!("no timestamp from {url}: {why}"));
    let client = Client::new(std::time::Duration::from_secs(60));
    let answer = client.post(url, &[("content-type", "application/timestamp-query")], &query);
    let answer = answer.map_err(|e| failed(e.message))?;
    if answer.status != 200 {
        return Err(failed(format!("the server answered with status {}", answer.status)));
    }
    let answer = der::normalize(&answer.body).map_err(|_| failed("the answer is broken".into()))?;
    let mut reply = Reader(&answer).enter(der::SEQUENCE)?;
    let status = reply.enter(der::SEQUENCE)?.expect(der::INTEGER)?.content;
    if !matches!(status, [0] | [1]) {
        return Err(failed("the server refused the request".into()));
    }
    let token = reply.expect(der::SEQUENCE)?.whole;
    let (_, info) = open_timestamp(token, signature).map_err(|e| failed(e.message))?;
    let mut fields = Reader(&info).enter(der::SEQUENCE)?;
    while !fields.is_empty() {
        let field = fields.next()?;
        // Right after the time come its optional accuracy, an ordering flag and the nonce.
        if field.tag == der::INTEGER && field.whole == nonce {
            return Ok(token.to_vec());
        }
    }
    Err(failed("the answer belongs to another request".into()))
}

/// Who signed, once everything about the signature holds.
pub struct Signature {
    pub chain: Vec<X509>,
    pub claimed_time: Option<OffsetDateTime>,
    pub timestamp: Option<Timestamp>,
}

pub struct Timestamp {
    pub time: OffsetDateTime,
    pub chain: Vec<X509>,
}

/// Checks the signature over the code directories, the first of which is the main one.
pub fn verify(cms: &[u8], directories: &[(Digest, Vec<u8>)]) -> Result<Signature> {
    let cms = der::normalize(cms)?;
    let signed = SignedData::parse(&cms)?;
    if signed.content_type != der::oid(DATA) || signed.content.is_some() {
        return Err(Error::signature("the signature is of another type than code signatures"));
    }
    if signed.digest == MessageDigest::sha1() {
        return Err(Error::unsupported("signature made with SHA-1"));
    }
    let chain = signed.verify(&directories[0].1)?;
    let (list, mut full) = directory_attributes(directories);
    if let Some(values) = signed.attribute(CDHASH_SET)? {
        let mut values: Vec<Vec<u8>> = values.iter().map(|v| v.to_vec()).collect();
        values.sort();
        full.sort();
        if values != full {
            return Err(Error::signature("the signature names other code directories"));
        }
    } else if directories.len() > 1 {
        return Err(Error::signature("the signature doesn't name all code directories"));
    }
    if let Some(values) = signed.attribute(CDHASH_LIST)? {
        let [value] = values[..] else { return Err(Error::signature("broken signature attributes")) };
        let value = Reader(value).expect(der::OCTET_STRING)?.content;
        let read =
            |xml: &[u8]| plist::Value::from_reader_xml(xml).map_err(|_| Error::signature("broken hash list"));
        if read(value)? != read(&list)? {
            return Err(Error::signature("the signature names other code directories"));
        }
    }
    let claimed_time = match signed.attribute(SIGNING_TIME)? {
        Some(values) => Some(read_time(Reader(values.first().copied().unwrap_or_default()).next()?)?),
        None => None,
    };
    let mut timestamp = None;
    let mut unsigned = Reader(signed.unsigned);
    while !unsigned.is_empty() {
        let mut attribute = unsigned.enter(der::SEQUENCE)?;
        if attribute.expect(der::OID)?.whole == der::oid(TIMESTAMP_TOKEN) {
            let token = attribute.enter(der::SET)?.expect(der::SEQUENCE)?;
            timestamp = Some(open_timestamp(token.whole, signed.signature)?.0);
        }
    }
    // A timestamp proves the signing time, so the certificate may have expired since.
    let at = timestamp.as_ref().map_or_else(OffsetDateTime::now_utc, |t: &Timestamp| t.time);
    cert::check_chain(&chain, &*openssl::asn1::Asn1Time::from_unix(at.unix_timestamp())?)?;
    if !cert::allows(&chain[0], "1.3.6.1.5.5.7.3.3")? {
        return Err(Error::new(
            "certificate",
            format!("\"{}\" is not for signing code", cert::name(&chain[0])),
        ));
    }
    Ok(Signature { chain, claimed_time, timestamp })
}

/// Checks a timestamp token against the signature it is for. Also returns its raw statement.
fn open_timestamp(token: &[u8], signature: &[u8]) -> Result<(Timestamp, Vec<u8>)> {
    let signed = SignedData::parse(token)?;
    let info = signed.content.filter(|_| signed.content_type == der::oid(TIMESTAMP_INFO));
    let info = info.ok_or_else(|| Error::signature("broken timestamp"))?;
    let chain = signed.verify(info)?;
    let mut fields = Reader(info).enter(der::SEQUENCE)?;
    fields.expect(der::INTEGER)?;
    fields.expect(der::OID)?;
    let mut imprint = fields.enter(der::SEQUENCE)?;
    let digest = digest_by_algorithm(imprint.expect(der::SEQUENCE)?.content)?;
    if *openssl::hash::hash(digest, signature)? != *imprint.expect(der::OCTET_STRING)?.content {
        return Err(Error::signature("the timestamp belongs to another signature"));
    }
    fields.expect(der::INTEGER)?;
    let time = read_time(fields.expect(0x18)?)?;
    cert::check_chain(&chain, &*openssl::asn1::Asn1Time::from_unix(time.unix_timestamp())?)?;
    if !cert::allows(&chain[0], TIMESTAMPING)? {
        return Err(Error::signature("the timestamp comes from a certificate that isn't for timestamps"));
    }
    Ok((Timestamp { time, chain }, info.to_vec()))
}

fn read_time(element: der::Element) -> Result<OffsetDateTime> {
    let broken = || Error::signature("broken time in the signature");
    let text =
        std::str::from_utf8(element.content).ok().and_then(|t| t.strip_suffix('Z')).ok_or_else(broken)?;
    let full = match element.tag {
        // Two-digit years mean 1950 to 2049 (RFC 5280).
        0x17 if text.is_char_boundary(2) && text.len() == 12 => {
            format!("{}{text}", if text.starts_with(['0', '1', '2', '3', '4']) { "20" } else { "19" })
        }
        0x18 => text.split('.').next().unwrap_or_default().to_string(),
        _ => return Err(broken()),
    };
    let format = format_description!("[year][month][day][hour][minute][second]");
    Ok(time::PrimitiveDateTime::parse(&full, format).map_err(|_| broken())?.assume_utc())
}

pub fn show_time(time: OffsetDateTime) -> String {
    time.format(&Rfc3339).expect("times in signatures have four-digit years")
}

fn digest_by_algorithm(algorithm: &[u8]) -> Result<MessageDigest> {
    let id = Reader(algorithm).expect(der::OID)?.content;
    match der::oid_text(id).as_deref() {
        // Apple's own timestamp server still signs with SHA-1.
        Some(SHA1) => Ok(MessageDigest::sha1()),
        Some(SHA256) => Ok(MessageDigest::sha256()),
        Some("2.16.840.1.101.3.4.2.2") => Ok(MessageDigest::sha384()),
        Some("2.16.840.1.101.3.4.2.3") => Ok(MessageDigest::sha512()),
        other => Err(Error::unsupported(format!("signature with digest {}", other.unwrap_or("unknown")))),
    }
}

/// A parsed CMS structure with exactly one signer.
struct SignedData<'a> {
    content_type: &'a [u8],
    content: Option<&'a [u8]>,
    certificates: Vec<X509>,
    signer_id: &'a [u8],
    digest: MessageDigest,
    attributes: der::Element<'a>,
    signature: &'a [u8],
    unsigned: &'a [u8],
}

impl<'a> SignedData<'a> {
    fn parse(data: &'a [u8]) -> Result<Self> {
        let mut outer = Reader(data).enter(der::SEQUENCE)?;
        if outer.expect(der::OID)?.whole != der::oid(SIGNED_DATA) {
            return Err(Error::signature("the signature isn't CMS signed data"));
        }
        let mut body = outer.enter(CONTEXT_0)?.enter(der::SEQUENCE)?;
        body.expect(der::INTEGER)?;
        body.expect(der::SET)?;
        let mut inner = body.enter(der::SEQUENCE)?;
        let content_type = inner.expect(der::OID)?.whole;
        let content = match inner.optional(CONTEXT_0)? {
            Some(e) => Some(Reader(e.content).expect(der::OCTET_STRING)?.content),
            None => None,
        };
        let mut certificates = Vec::new();
        if let Some(list) = body.optional(CONTEXT_0)? {
            let mut list = Reader(list.content);
            while !list.is_empty() {
                certificates.push(X509::from_der(list.expect(der::SEQUENCE)?.whole)?);
            }
        }
        body.optional(CONTEXT_1)?;
        let mut signers = body.enter(der::SET)?;
        let mut signer = signers.enter(der::SEQUENCE)?;
        if !signers.is_empty() {
            return Err(Error::unsupported("signature by more than one signer"));
        }
        signer.expect(der::INTEGER)?;
        let signer_id = signer.expect(der::SEQUENCE)?.content;
        let digest = digest_by_algorithm(signer.expect(der::SEQUENCE)?.content)?;
        let attributes = signer.expect(CONTEXT_0)?;
        signer.expect(der::SEQUENCE)?;
        let signature = signer.expect(der::OCTET_STRING)?.content;
        let unsigned = signer.optional(CONTEXT_1)?.map_or(&[][..], |e| e.content);
        Ok(Self { content_type, content, certificates, signer_id, digest, attributes, signature, unsigned })
    }

    /// The values of a signed attribute.
    fn attribute(&self, oid: &str) -> Result<Option<Vec<&'a [u8]>>> {
        let (wanted, mut list, mut found) = (der::oid(oid), Reader(self.attributes.content), None);
        while !list.is_empty() {
            let mut attribute = list.enter(der::SEQUENCE)?;
            if attribute.expect(der::OID)?.whole != wanted {
                continue;
            }
            let mut set = attribute.enter(der::SET)?;
            let mut values = Vec::new();
            while !set.is_empty() {
                values.push(set.next()?.whole);
            }
            if found.replace(values).is_some() {
                return Err(Error::signature("the signature repeats an attribute"));
            }
        }
        Ok(found)
    }

    /// Checks the signature over `content` and returns the signer's chain, not yet judged.
    fn verify(&self, content: &[u8]) -> Result<Vec<X509>> {
        let is = |oid: &str, want: Vec<u8>| -> Result<bool> {
            Ok(self.attribute(oid)?.is_some_and(|values| values == [want.as_slice()]))
        };
        if !is(CONTENT_TYPE, self.content_type.to_vec())? {
            return Err(Error::signature("the signature doesn't say what it is for"));
        }
        let digest = openssl::hash::hash(self.digest, content)?;
        if !is(MESSAGE_DIGEST, der::tlv(der::OCTET_STRING, &digest))? {
            return Err(Error::signature("the signature belongs to other content"));
        }
        let leaf = self.certificates.iter().find(|cert| {
            let id = cert.issuer_name().to_der().ok().zip(cert.serial_number().to_bn().ok());
            id.is_some_and(|(issuer, serial)| {
                [issuer, der::unsigned(&serial.to_vec())].concat() == self.signer_id
            })
        });
        let leaf = leaf.ok_or_else(|| Error::signature("the signer's certificate is missing"))?;
        let key = leaf.public_key()?;
        let mut verifier = Verifier::new(self.digest, &key)?;
        let mut signed = self.attributes.whole.to_vec();
        signed[0] = der::SET;
        if !verifier.verify_oneshot(self.signature, &signed).unwrap_or(false) {
            return Err(Error::signature("the cryptographic signature is wrong"));
        }
        cert::chain(leaf, &self.certificates)
    }
}
