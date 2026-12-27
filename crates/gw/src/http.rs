//! HTTPS requests, with the system's trusted certificates.

use std::time::Duration;

use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

use crate::error::{Error, Result};

pub struct Answer {
    pub status: u16,
    pub retry_after: Option<u64>,
    pub region: Option<String>,
    pub body: Vec<u8>,
}

pub struct Client(ureq::Agent);

const LARGEST_ANSWER: u64 = 64 << 20;

impl Client {
    /// `limit` bounds each request as a whole.
    pub fn new(limit: Duration) -> Client {
        let tls =
            TlsConfig::builder().provider(TlsProvider::NativeTls).root_certs(RootCerts::PlatformVerifier);
        let config = ureq::Agent::config_builder()
            .tls_config(tls.build())
            .timeout_global(Some(limit))
            .timeout_connect(Some(Duration::from_secs(30)))
            .http_status_as_error(false)
            .user_agent(concat!("graftwood/", env!("CARGO_PKG_VERSION")))
            .build();
        Client(config.into())
    }

    /// `limit` bounds this request, whatever the client's own limit is.
    pub fn get(&self, url: &str, headers: &[(&str, &str)], limit: Duration) -> Result<Answer> {
        let mut request = self.0.get(url).config().timeout_global(Some(limit)).build();
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        finish(url, request.call())
    }

    pub fn post(&self, url: &str, headers: &[(&str, &str)], body: &[u8]) -> Result<Answer> {
        let mut request = self.0.post(url);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        finish(url, request.send(body))
    }

    pub fn put_file(&self, url: &str, headers: &[(&str, &str)], file: &std::fs::File) -> Result<Answer> {
        let mut request = self.0.put(url);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        finish(url, request.send(file))
    }
}

fn finish(
    url: &str,
    answer: std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<Answer> {
    // Only the host: a signed download address is a secret of sorts.
    let host = url.split('/').nth(2).unwrap_or(url);
    let failed = |e: ureq::Error| Error::network(format!("{host}: {e}"));
    let mut answer = answer.map_err(failed)?;
    let header = |name: &str| answer.headers().get(name).and_then(|v| v.to_str().ok()).map(String::from);
    let (retry_after, region) = (header("retry-after"), header("x-amz-bucket-region"));
    let body = answer.body_mut().with_config().limit(LARGEST_ANSWER).read_to_vec().map_err(failed)?;
    Ok(Answer {
        status: answer.status().as_u16(),
        retry_after: retry_after.and_then(|s| s.parse().ok()),
        region,
        body,
    })
}
