//! Certificates: reading them, and building and judging chains.

use std::path::Path;

use openssl::asn1::{Asn1Time, Asn1TimeRef};
use openssl::hash::MessageDigest;
use openssl::stack::Stack;
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::verify::{X509VerifyFlags, X509VerifyParam};
use openssl::x509::{X509, X509Ref, X509StoreContext};

use crate::der;
use crate::error::{Error, Result, read};

/// SHA-256 of "Apple Root CA", as Apple lists it on https://www.apple.com/certificateauthority/.
const APPLE_ROOT: &str = "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024";
pub const DEVELOPER_ID_CA: &str = "1.2.840.113635.100.6.2.6";
pub const DEVELOPER_ID_APPLICATION: &str = "1.2.840.113635.100.6.1.13";
const EXTENDED_KEY_USAGE: &str = "2.5.29.37";

pub fn sha1(cert: &X509Ref) -> Result<Vec<u8>> {
    Ok(cert.digest(MessageDigest::sha1())?.to_vec())
}

pub fn is_apple_root(cert: &X509Ref) -> Result<bool> {
    Ok(crate::requirement::hex(&cert.digest(MessageDigest::sha256())?) == APPLE_ROOT)
}

/// The name people know a certificate by.
pub fn name(cert: &X509Ref) -> String {
    subject_values(cert, "subject.CN")
        .ok()
        .and_then(|names| names.into_iter().next())
        .unwrap_or("unnamed".into())
}

pub fn subject_values(cert: &X509Ref, field: &str) -> Result<Vec<String>> {
    let wanted = match field {
        "subject.CN" => "CN",
        "subject.OU" => "OU",
        "subject.O" => "O",
        "subject.C" => "C",
        _ => return Err(Error::unsupported(format!("code requirement about {field}"))),
    };
    let entries =
        cert.subject_name().entries().filter(|e| e.object().nid().short_name().is_ok_and(|n| n == wanted));
    entries.map(|e| Ok(e.data().to_string()?)).collect()
}

/// The value of a certificate extension.
pub fn extension(cert: &X509Ref, oid: &str) -> Result<Option<Vec<u8>>> {
    let wanted =
        der::oid_content(oid).ok_or_else(|| Error::input(format!("{oid} is no object identifier")))?;
    let bytes = cert.to_der()?;
    let mut fields = der::Reader(&bytes).enter(der::SEQUENCE)?.enter(der::SEQUENCE)?;
    while !fields.is_empty() {
        let field = fields.next()?;
        // Extensions are the certificate's field [3].
        if field.tag != 0xa3 {
            continue;
        }
        let mut extensions = der::Reader(field.content).enter(der::SEQUENCE)?;
        while !extensions.is_empty() {
            let mut extension = extensions.enter(der::SEQUENCE)?;
            let id = extension.expect(der::OID)?.content;
            extension.optional(der::BOOLEAN)?;
            if id == wanted {
                return Ok(Some(extension.expect(der::OCTET_STRING)?.content.to_vec()));
            }
        }
    }
    Ok(None)
}

/// Whether the certificate is meant for this use, such as signing code.
pub fn allows(cert: &X509Ref, purpose: &str) -> Result<bool> {
    let Some(value) = extension(cert, EXTENDED_KEY_USAGE)? else { return Ok(false) };
    let wanted = der::oid(purpose);
    let mut uses = der::Reader(&value).enter(der::SEQUENCE)?;
    while !uses.is_empty() {
        if uses.next()?.whole == wanted {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Orders certificates from `leaf` up to its self-signed root, all taken from `pool`.
pub fn chain(leaf: &X509Ref, pool: &[X509]) -> Result<Vec<X509>> {
    let mut chain = vec![leaf.to_owned()];
    loop {
        let last = chain.last().unwrap();
        if last.issuer_name().to_der()? == last.subject_name().to_der()? {
            return Ok(chain);
        }
        let issuer = pool.iter().find(|c| c.issued(last) == openssl::x509::X509VerifyResult::OK);
        let missing =
            last.issuer_name().entries().filter_map(|e| e.data().to_string().ok()).collect::<Vec<_>>();
        match issuer {
            Some(cert) if chain.len() < 10 => chain.push(cert.clone()),
            _ => {
                return Err(Error::new(
                    "incomplete-chain",
                    format!(
                        "the certificate of the issuer of \"{}\" is missing: {}",
                        name(last),
                        missing.join(", ")
                    ),
                ));
            }
        }
    }
}

/// Checks every signature in a chain, and that all of it was valid at `time`.
pub fn check_chain(chain: &[X509], time: &Asn1TimeRef) -> Result<()> {
    let (leaf, root) = (&chain[0], chain.last().unwrap());
    let mut store = X509StoreBuilder::new()?;
    store.add_cert(root.clone())?;
    let mut param = X509VerifyParam::new()?;
    // Apple marks its own extensions critical, which OpenSSL doesn't know.
    param.set_flags(X509VerifyFlags::IGNORE_CRITICAL)?;
    param.set_time(unix(time)?);
    store.set_param(&param)?;
    let mut middle = Stack::new()?;
    for cert in chain.iter().skip(1) {
        middle.push(cert.clone())?;
    }
    let mut context = X509StoreContext::new()?;
    let (ok, why) = context.init(&store.build(), leaf, &middle, |c| Ok((c.verify_cert()?, c.error())))?;
    if ok {
        return Ok(());
    }
    Err(Error::new(
        "certificate",
        format!("the certificate \"{}\" can't be used: {}", name(leaf), why.error_string()),
    ))
}

pub fn unix(time: &Asn1TimeRef) -> Result<i64> {
    let diff = Asn1Time::from_unix(0)?.diff(time)?;
    Ok(i64::from(diff.days) * 86400 + i64::from(diff.secs))
}

/// Certificates from a PEM file with one or more, or from a DER file.
pub fn load(path: &Path) -> Result<Vec<X509>> {
    let data = read(path)?;
    let certs = if data.starts_with(&[0x30]) {
        X509::from_der(&data).map(|c| vec![c])
    } else {
        X509::stack_from_pem(&data)
    };
    match certs {
        Ok(certs) if !certs.is_empty() => Ok(certs),
        _ => Err(Error::input(format!("{}: no certificate in PEM or DER form", path.display()))),
    }
}
