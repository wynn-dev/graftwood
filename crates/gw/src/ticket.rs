//! Notarization tickets: Apple's signed list of code it has checked.
//!
//! Apple doesn't document the format. It was read off tickets that Apple's `stapler` accepts:
//! a header, the signer's certificates, a list of code hashes, and a signature over all that.

use std::path::Path;

use openssl::hash::MessageDigest;
use openssl::sign::Verifier;
use openssl::x509::X509;
use time::OffsetDateTime;

use crate::cert;
use crate::der::{Reader, SEQUENCE};
use crate::error::{Error, Result};
use crate::verify::Checked;

/// Apple's public root certificate for tickets, from https://www.apple.com/certificateauthority/.
const ROOT: &[u8] = include_bytes!("apple-root-ca-g3.pem");
const TICKET_SIGNER: &str = "Software Ticket Signing";

pub struct Ticket {
    pub time: OffsetDateTime,
    cdhashes: Vec<Vec<u8>>,
}

pub fn extra_roots(file: Option<&Path>) -> Result<Vec<X509>> {
    file.map_or(Ok(Vec::new()), cert::load)
}

impl Ticket {
    pub fn parse(data: &[u8], extra_roots: &[X509]) -> Result<Ticket> {
        let broken = || Error::new("invalid-ticket", "the notarization ticket is broken");
        let number = |at: usize| -> Result<usize> {
            let bytes = data.get(at..at + 4).ok_or_else(broken)?;
            Ok(u32::from_le_bytes(bytes.try_into().unwrap()) as usize)
        };
        if data.get(..4) != Some(b"s8ch") || number(4)? != 1 {
            return Err(broken());
        }
        let payload_at = 16 + number(8)?;
        let signature_at = payload_at.checked_add(number(12)?).ok_or_else(broken)?;
        let payload = data.get(payload_at..signature_at).ok_or_else(broken)?;

        // After the signature come up to three zero bytes, which nothing else would vouch for.
        let mut tail = Reader(&data[signature_at..]);
        let signature = tail.next().map_err(|_| broken())?.whole;
        if tail.0.len() > 3 || tail.0.iter().any(|b| *b != 0) {
            return Err(broken());
        }
        let mut pool = Vec::new();
        let mut list = Reader(&data[16..payload_at]);
        let mut certificates = list.enter(SEQUENCE).map_err(|_| broken())?;
        if !list.is_empty() {
            return Err(broken());
        }
        while !certificates.is_empty() {
            pool.push(
                X509::from_der(certificates.next().map_err(|_| broken())?.whole).map_err(|_| broken())?,
            );
        }
        let leaf = pool.first().ok_or_else(broken)?.clone();
        let key = leaf.public_key()?;
        let mut verifier = Verifier::new(MessageDigest::sha256(), &key)?;
        if !verifier.verify_oneshot(signature, &data[..signature_at]).unwrap_or(false) {
            return Err(Error::new("invalid-ticket", "the notarization ticket's signature is wrong"));
        }

        let head = payload.get(..24).ok_or_else(broken)?;
        if &head[..4] != b"g8tk" || head[4..8] != [2, 0, 20, 0] {
            return Err(broken());
        }
        let time = i64::from_le_bytes(head[16..24].try_into().unwrap());
        let time = OffsetDateTime::from_unix_timestamp(time).map_err(|_| broken())?;
        let entries = &payload[24..];
        let count = u32::from_le_bytes(head[8..12].try_into().unwrap()) as usize;
        if entries.len() != count * 21 {
            return Err(broken());
        }
        let roots: Vec<X509> =
            X509::stack_from_pem(ROOT)?.into_iter().chain(extra_roots.iter().cloned()).collect();
        pool.extend(roots.iter().cloned());
        let stranger = || Error::new("invalid-ticket", "the notarization ticket isn't from Apple");
        let chain = cert::chain(&leaf, &pool).map_err(|_| stranger())?;
        let root = chain.last().expect("never empty").to_der()?;
        if !roots.iter().any(|r| r.to_der().is_ok_and(|r| r == root)) || cert::name(&leaf) != TICKET_SIGNER {
            return Err(stranger());
        }
        cert::check_chain(&chain, &*openssl::asn1::Asn1Time::from_unix(time.unix_timestamp())?)?;
        Ok(Ticket { time, cdhashes: entries.chunks(21).map(|entry| entry[1..].to_vec()).collect() })
    }

    /// Fails unless the ticket names this code, for every CPU type.
    pub fn check_covers(&self, code: &Checked) -> Result<()> {
        for slice in &code.slices {
            if !self.cdhashes.contains(&slice.cdhashes[0]) {
                return Err(Error::new(
                    "invalid-ticket",
                    "the notarization ticket is for another version of the app",
                ));
            }
        }
        Ok(())
    }
}
