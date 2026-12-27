//! Who signs: a certificate file with its private key, and the certificates above it.

use std::path::Path;

use openssl::asn1::Asn1Time;
use openssl::pkcs12::Pkcs12;
use openssl::pkey::{Id, PKey, Private};
use openssl::provider::Provider;
use openssl::x509::X509;

use crate::cert;
use crate::error::{Error, Result, read};
use crate::requirement::Expr;

/// Apple's public certificates above every Developer ID certificate, from
/// https://www.apple.com/certificateauthority/. Exported .p12 files often lack them.
const APPLE_CHAIN: &[u8] = include_bytes!("apple-developer-id.pem");

pub struct Identity {
    pub key: PKey<Private>,
    /// Leaf first, root last.
    pub chain: Vec<X509>,
    /// Apple's ten-character team identifier, for Developer ID certificates.
    pub team: Option<String>,
}

impl Identity {
    pub fn load(file: &Path, password: &str, extra: &[X509]) -> Result<Identity> {
        let bytes = read(file)?;
        let place = file.display();
        // The OpenSSL crate would panic over it, and print the password in doing so.
        if password.contains('\0') {
            return Err(Error::new("certificate-password", "the certificate's password has a NUL character"));
        }
        let p12 = Pkcs12::from_der(&bytes)
            .map_err(|_| Error::input(format!("{place}: not a certificate file (.p12 or .pfx)")))?;
        // Keychain Access still writes files with ciphers that OpenSSL 3 keeps in its "legacy" part.
        let mut legacy = None;
        let parsed = p12.parse2(password).or_else(|first| {
            legacy = Provider::try_load(None, "legacy", true).ok();
            if legacy.is_some() { p12.parse2(password) } else { Err(first) }
        });
        // OpenSSL's reasons are left out on purpose: nothing about the password or key gets printed.
        let parsed = parsed.map_err(|_| {
            Error::new("certificate-password", format!("{place}: can't open it; is the password right?"))
        })?;
        let (Some(key), Some(leaf)) = (parsed.pkey, parsed.cert) else {
            return Err(Error::input(format!("{place}: it needs both a certificate and its private key")));
        };
        if !matches!(key.id(), Id::RSA | Id::EC) {
            return Err(Error::unsupported(format!("{place}: only RSA and elliptic curve keys work")));
        }
        let mut pool: Vec<X509> = parsed.ca.into_iter().flatten().collect();
        pool.extend(extra.iter().cloned());
        pool.extend(X509::stack_from_pem(APPLE_CHAIN)?);
        let chain = cert::chain(&leaf, &pool).map_err(|mut e| {
            e.message += "; add it with --chain";
            e
        })?;
        cert::check_chain(&chain, Asn1Time::days_from_now(0)?.as_ref())?;
        if !cert::allows(&leaf, "1.3.6.1.5.5.7.3.3")? {
            return Err(Error::new(
                "certificate",
                format!("\"{}\" is not for signing code", cert::name(&leaf)),
            ));
        }
        let mut team = None;
        if cert::is_apple_root(chain.last().unwrap())? {
            if cert::extension(&leaf, cert::DEVELOPER_ID_APPLICATION)?.is_none() {
                return Err(Error::unsupported(format!(
                    "\"{}\" is an Apple certificate, but not a Developer ID Application one",
                    cert::name(&leaf)
                )));
            }
            team = cert::subject_values(&leaf, "subject.OU")?.into_iter().next();
            if team.is_none() {
                return Err(Error::new("certificate", "the Developer ID certificate names no team"));
            }
        }
        Ok(Identity { key, chain, team })
    }

    /// The rule that later versions of the same code must meet to count as the same.
    pub fn requirement(&self, identifier: &str) -> Result<Expr> {
        let id = Expr::Identifier(identifier.into());
        if let Some(team) = &self.team {
            // The form Xcode writes and TN3127 explains: from the Mac App Store or with this Developer ID.
            let store = Expr::CertExtension(0, "1.2.840.113635.100.6.1.9".into());
            let developer_id = Expr::CertExtension(1, cert::DEVELOPER_ID_CA.into())
                .and(Expr::CertExtension(0, cert::DEVELOPER_ID_APPLICATION.into()))
                .and(Expr::CertSubject(0, "subject.OU".into(), Some(team.clone())));
            return Ok(Expr::AppleGeneric.and(id).and(store.or(developer_id)));
        }
        let slot = if self.chain.len() == 1 { 0 } else { -1 };
        Ok(id.and(Expr::CertHash(slot, cert::sha1(self.chain.last().unwrap())?)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apples_chain_leads_to_apples_root() {
        let apple = X509::stack_from_pem(APPLE_CHAIN).unwrap();
        for authority in &apple[..2] {
            let chain = cert::chain(authority, &apple).unwrap();
            assert_eq!(chain.len(), 2);
            assert!(cert::is_apple_root(&chain[1]).unwrap());
            assert!(cert::extension(authority, cert::DEVELOPER_ID_CA).unwrap().is_some());
        }
    }
}
