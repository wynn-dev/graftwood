//! `gw notarize`: Apple's Notary API, as documented on
//! https://developer.apple.com/documentation/notaryapi.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use openssl::ec::EcGroup;
use openssl::hash::{Hasher, MessageDigest};
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::sign::Signer;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::macros::format_description;
use zip::write::SimpleFileOptions;

use crate::blob;
use crate::entitlements::Entitlements;
use crate::error::{Error, Result, read};
use crate::http::{Answer, Client};
use crate::report::Report;
use crate::requirement::hex;
use crate::verify::{self, Checked};

const SERVICE: &str = "https://appstoreconnect.apple.com/notary/v2";
/// Where Apple's bucket is. Another region in the server's answer is followed.
const REGION: &str = "us-west-2";
const ATTEMPTS: u32 = 5;
const REQUEST_LIMIT: Duration = Duration::from_secs(60);

/// The key ID and issuer ID come from the variables GW_NOTARY_KEY_ID and GW_NOTARY_ISSUER_ID.
#[derive(clap::Args)]
#[command(
    after_help = "The API key's IDs are read from the variables GW_NOTARY_KEY_ID and GW_NOTARY_ISSUER_ID."
)]
pub struct Options {
    /// The signed app or command-line tool
    #[arg(required_unless_present = "id")]
    pub path: Option<PathBuf>,
    /// Private key file (.p8) of an App Store Connect API key
    #[arg(long, env = "GW_NOTARY_KEY", value_name = "FILE")]
    pub api_key: PathBuf,
    /// Look after an earlier submission instead of sending a new one
    #[arg(long, value_name = "SUBMISSION", conflicts_with_all = ["path", "no_wait"])]
    pub id: Option<String>,
    /// How long to wait for the answer, such as 90s, 30m or 2h
    #[arg(long, default_value = "1h", value_parser = parse_duration)]
    pub timeout: Duration,
    /// Send it and don't wait for the answer
    #[arg(long)]
    pub no_wait: bool,
    /// Save Apple's log to this file
    #[arg(long, value_name = "FILE")]
    pub log: Option<PathBuf>,
    /// Time between two questions about the state
    #[arg(long, default_value = "15s", value_parser = parse_duration)]
    pub poll_interval: Duration,
    /// Address of the notary service, for tests with a stand-in
    #[arg(long, env = "GW_NOTARY_URL", default_value = SERVICE, hide = true)]
    pub service_url: String,
    /// Address of the storage the upload goes to, for tests with a stand-in
    #[arg(long, env = "GW_NOTARY_UPLOAD_URL", hide = true)]
    pub upload_url: Option<String>,
}

pub fn parse_duration(text: &str) -> std::result::Result<Duration, String> {
    let (number, unit) = text.split_at(text.find(|c: char| !c.is_ascii_digit()).unwrap_or(text.len()));
    let number: u64 = number.parse().map_err(|_| "want a number and a unit, such as 30m")?;
    match unit {
        "ms" => Ok(Duration::from_millis(number)),
        "s" => Ok(Duration::from_secs(number)),
        "m" => Ok(Duration::from_secs(number.saturating_mul(60))),
        "h" => Ok(Duration::from_secs(number.saturating_mul(3600))),
        _ => Err("want a unit: s, m or h".into()),
    }
}

pub fn run(options: &Options, report: &mut Report) -> Result<String> {
    let service = Service::new(options)?;
    let id = match (&options.id, &options.path) {
        (Some(id), _) => {
            // It becomes part of an address.
            if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                return Err(Error::new("usage", "that is no submission ID"));
            }
            id.clone()
        }
        (None, path) => {
            let path = path.as_ref().expect("clap asks for it");
            // A tool's folder can be anything, but an app needs its own name in the archive.
            let path =
                std::fs::canonicalize(path).map_err(|e| Error::input(format!("{}: {e}", path.display())))?;
            report.step("check the signature", || {
                let checked = verify::check(&path, None)?;
                let strangers = options.service_url != SERVICE;
                fit_for_notarization(&checked, strangers).map_err(|e| e.at(path.display()))
            })?;
            let name = format!("{}.zip", path.file_name().unwrap_or_default().to_string_lossy());
            let archive = report.step("pack", || pack(&path))?;
            report.fact("upload_bytes", archive.metadata().map_or(0, |m| m.len()));
            let hash = sha256_of(&archive)?;
            let submission = report.step("announce", || service.submit(&name, &hash))?;
            report.fact("id", submission.id.clone());
            let sent = report.step("upload", || service.upload(&submission, &archive, &hash));
            sent.map_err(|e| e.with_data(json!({ "id": submission.id })))?;
            submission.id
        }
    };
    if options.id.is_some() {
        report.fact("id", id.clone());
    }
    if options.no_wait {
        return Ok(format!("Sent. Look after it with: gw notarize --id {id}"));
    }
    let with_id = |e: Error| if e.data.is_some() { e } else { e.with_data(json!({ "id": id })) };
    let status = report.step("wait", || service.wait(&id, options)).map_err(with_id)?;
    report.fact("status", status.clone());

    let log = report.step("fetch the log", || service.log(&id)).map_err(with_id)?;
    if let Some(file) = &options.log {
        std::fs::write(file, &log)
            .map_err(|e| Error::input(format!("{}: {e}", file.display())).with_data(json!({"id": id})))?;
        report.fact("log", file.display().to_string());
    }
    let log: Value =
        serde_json::from_slice(&log).map_err(|_| with_id(Error::network("Apple's log isn't JSON")))?;
    let issues = log["issues"].as_array().cloned().unwrap_or_default();
    report.fact("summary", log["statusSummary"].clone());
    report.fact("issues", issues.clone());
    if status == "Accepted" {
        return Ok("Notarized".into());
    }
    let count = issues.len();
    let message =
        format!("Apple refused it ({status}) with {count} issue{}", if count == 1 { "" } else { "s" });
    Err(with_id(Error::new("not-accepted", message)))
}

/// Finds what Apple would refuse after minutes of waiting.
fn fit_for_notarization(code: &Checked, strangers: bool) -> Result<()> {
    for slice in &code.slices {
        let refuse = |why: &str| {
            Err(Error::new("not-ready", format!("{}: {why}, so Apple would refuse it", slice.cpu)))
        };
        if slice.trust() != "Developer ID" && !(strangers && !slice.is_ad_hoc()) {
            return refuse("it isn't signed with a Developer ID certificate");
        }
        if slice.cms.as_ref().is_none_or(|c| c.timestamp.is_none()) {
            return refuse("its signature has no timestamp");
        }
        if slice.is_program && slice.flags & blob::FLAG_RUNTIME == 0 {
            return refuse("it is signed without the hardened runtime (gw sign --runtime)");
        }
        if let Some(entitlements) = &slice.entitlements
            && Entitlements::parse(entitlements)?.is_on("com.apple.security.get-task-allow")
        {
            return refuse("it has the debugging entitlement com.apple.security.get-task-allow");
        }
    }
    code.nested
        .iter()
        .try_for_each(|(path, code)| fit_for_notarization(code, strangers).map_err(|e| e.at(path.display())))
}

/// Packs an app or tool into a ZIP archive that keeps links and permissions.
fn pack(path: &Path) -> Result<File> {
    let failed = |e: &dyn std::fmt::Display| Error::input(format!("can't pack {}: {e}", path.display()));
    let parent = path.parent().ok_or_else(|| failed(&"it is the root folder"))?;
    let mut archive = zip::ZipWriter::new(tempfile::tempfile().map_err(|e| failed(&e))?);
    for item in walkdir::WalkDir::new(path).sort_by_file_name() {
        let item = item.map_err(|e| failed(&e))?;
        let metadata = item.metadata().map_err(|e| failed(&e))?;
        let name = item.path().strip_prefix(parent).expect("found inside it").to_str();
        let name = name.ok_or_else(|| failed(&"a file name isn't UTF-8"))?;
        let options = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .unix_permissions(metadata.mode() & 0o777)
            .large_file(metadata.len() >= u32::MAX.into());
        if item.file_type().is_dir() {
            archive.add_directory(name, options).map_err(|e| failed(&e))?;
        } else if item.file_type().is_symlink() {
            let target = std::fs::read_link(item.path()).map_err(|e| failed(&e))?;
            archive.add_symlink(name, target.to_string_lossy(), options).map_err(|e| failed(&e))?;
        } else {
            archive.start_file(name, options).map_err(|e| failed(&e))?;
            let mut file = File::open(item.path()).map_err(|e| failed(&e))?;
            std::io::copy(&mut file, &mut archive).map_err(|e| failed(&e))?;
        }
    }
    let mut file = archive.finish().map_err(|e| failed(&e))?;
    file.flush().map_err(|e| failed(&e))?;
    Ok(file)
}

fn sha256_of(mut file: &File) -> Result<String> {
    let failed = |e: std::io::Error| Error::input(format!("can't read the archive: {e}"));
    file.seek(SeekFrom::Start(0)).map_err(failed)?;
    let (mut hasher, mut buffer) = (Hasher::new(MessageDigest::sha256())?, vec![0; 1 << 20]);
    loop {
        let n = file.read(&mut buffer).map_err(failed)?;
        if n == 0 {
            return Ok(hex(&hasher.finish()?));
        }
        hasher.update(&buffer[..n])?;
    }
}

/// Where and with which passing rights to upload. Never printed.
struct Submission {
    id: String,
    access_key: String,
    secret_key: String,
    session_token: String,
    bucket: String,
    object: String,
}

struct Service<'a> {
    options: &'a Options,
    client: Client,
    key: PKey<Private>,
    key_id: String,
    issuer: String,
}

impl<'a> Service<'a> {
    fn new(options: &'a Options) -> Result<Service<'a>> {
        let place = options.api_key.display();
        let pem = read(&options.api_key)?;
        // OpenSSL's reasons stay out of the message: they are about the content of a secret file.
        let key = PKey::private_key_from_pem(&pem).ok().filter(|key| {
            key.ec_key().is_ok_and(|k| {
                k.group().curve_name()
                    == EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).ok().and_then(|g| g.curve_name())
            })
        });
        let key =
            key.ok_or_else(|| Error::input(format!("{place}: not an App Store Connect API key (.p8)")))?;
        let variable = |name: &str| {
            let value = std::env::var(name).ok().filter(|v| !v.trim().is_empty());
            value
                .map(|v| v.trim().to_string())
                .ok_or_else(|| Error::new("usage", format!("the variable {name} is missing")))
        };
        Ok(Service {
            options,
            client: Client::new(REQUEST_LIMIT),
            key,
            key_id: variable("GW_NOTARY_KEY_ID")?,
            issuer: variable("GW_NOTARY_ISSUER_ID")?,
        })
    }

    /// A fresh token for one request, valid for ten minutes. Apple allows twenty.
    fn token(&self) -> Result<String> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let part = |value: Value| BASE64_URL_SAFE_NO_PAD.encode(value.to_string());
        let head = part(json!({ "alg": "ES256", "kid": self.key_id, "typ": "JWT" }));
        let body =
            part(json!({ "iss": self.issuer, "iat": now, "exp": now + 600, "aud": "appstoreconnect-v1" }));
        let text = format!("{head}.{body}");
        let signature =
            Signer::new(MessageDigest::sha256(), &self.key)?.sign_oneshot_to_vec(text.as_bytes())?;
        // JWTs hold the two numbers of the signature side by side, not as DER.
        let signature = openssl::ecdsa::EcdsaSig::from_der(&signature)?;
        let raw = [signature.r().to_vec_padded(32)?, signature.s().to_vec_padded(32)?].concat();
        Ok(format!("{text}.{}", BASE64_URL_SAFE_NO_PAD.encode(raw)))
    }

    /// Sends a request, again when the failure may pass. Never quotes an answer that may hold secrets.
    fn retry(&self, until: Option<Instant>, send: impl Fn() -> Result<Answer>) -> Result<Answer> {
        for attempt in 1.. {
            let answer = send();
            let passing = match &answer {
                Ok(answer) => answer.status == 429 || answer.status >= 500,
                Err(e) => e.code == "network",
            };
            if !passing || until.is_none() && attempt >= ATTEMPTS {
                return answer;
            }
            let asked = answer.as_ref().ok().and_then(|a| a.retry_after);
            let asked = asked.map(|s| Duration::from_secs(s.min(300)));
            let growing = Duration::from_secs(1 << attempt.min(5)).min(self.options.poll_interval);
            let pause = asked.unwrap_or(growing);
            let left = until.map(time_left);
            std::thread::sleep(left.map_or(pause, |left| pause.min(left)));
            if left.is_some_and(|left| pause >= left) {
                return answer;
            }
        }
        unreachable!("the loop only ends by returning")
    }

    fn call(&self, path: &str, body: Option<&Value>, until: Option<Instant>) -> Result<Value> {
        let url = format!("{}{path}", self.options.service_url);
        let answer = self.retry(until, || {
            let authorization = format!("Bearer {}", self.token()?);
            let headers = [("authorization", authorization.as_str()), ("content-type", "application/json")];
            match body {
                Some(body) => self.client.post(&url, &headers, body.to_string().as_bytes()),
                None => {
                    let limit = until.map_or(REQUEST_LIMIT, |until| time_left(until).min(REQUEST_LIMIT));
                    self.client.get(&url, &headers[..1], limit)
                }
            }
        })?;
        let value = serde_json::from_slice(&answer.body).unwrap_or(Value::Null);
        match answer.status {
            200..=299 => Ok(value),
            401 | 403 => {
                let why = apple_reason(&value);
                Err(Error::new("api-key", format!("Apple refused the API key ({}){why}", answer.status)))
            }
            404 => Err(Error::new(
                "not-found",
                format!("Apple doesn't know this submission{}", apple_reason(&value)),
            )),
            status => Err(Error::network(format!(
                "the notary service answered with status {status}{}",
                apple_reason(&value)
            ))),
        }
    }

    fn submit(&self, name: &str, sha256: &str) -> Result<Submission> {
        let answer =
            self.call("/submissions", Some(&json!({ "submissionName": name, "sha256": sha256 })), None)?;
        let data = &answer["data"];
        let text = |value: &Value| {
            let text =
                value.as_str().filter(|t| !t.is_empty() && !t.contains(['\r', '\n'])).map(String::from);
            text.ok_or_else(|| Error::network("the notary service's answer lacks upload details"))
        };
        let attributes = &data["attributes"];
        Ok(Submission {
            id: text(&data["id"])?,
            access_key: text(&attributes["awsAccessKeyId"])?,
            secret_key: text(&attributes["awsSecretAccessKey"])?,
            session_token: text(&attributes["awsSessionToken"])?,
            bucket: text(&attributes["bucket"])?,
            object: text(&attributes["object"])?,
        })
    }

    fn upload(&self, to: &Submission, archive: &File, sha256: &str) -> Result<()> {
        if archive.metadata().map_or(0, |m| m.len()) > 5 << 30 {
            return Err(Error::unsupported("uploads over 5 GB"));
        }
        let object = to.object.split('/').map(percent_encode).collect::<Vec<_>>().join("/");
        let url = match &self.options.upload_url {
            Some(base) => format!("{base}/{}/{object}", to.bucket),
            None => format!("https://{}.s3-accelerate.amazonaws.com/{object}", to.bucket),
        };
        let client = Client::new(Duration::from_secs(4 * 3600));
        let put = |region: &str| {
            self.retry(None, || {
                let mut archive = archive;
                archive
                    .seek(SeekFrom::Start(0))
                    .map_err(|e| Error::input(format!("can't read the archive: {e}")))?;
                let now = OffsetDateTime::now_utc();
                let headers = storage_headers(to, &url, region, sha256, now)?;
                let headers: Vec<_> = headers.iter().map(|(name, value)| (*name, value.as_str())).collect();
                client.put_file(&url, &headers, archive)
            })
        };
        let mut answer = put(REGION)?;
        if let Some(region) = answer.region.clone().filter(|r| r != REGION && answer.status >= 300) {
            answer = put(&region)?;
        }
        if (200..300).contains(&answer.status) {
            return Ok(());
        }
        // Amazon's explanations quote the access key, so only the short code gets out.
        let body = String::from_utf8_lossy(&answer.body);
        let code =
            body.split_once("<Code>").and_then(|(_, rest)| rest.split_once("</Code>")).map(|(code, _)| code);
        let code = code.filter(|c| c.len() < 60 && c.chars().all(|c| c.is_ascii_alphanumeric()));
        let status = answer.status;
        Err(Error::new(
            "upload",
            format!("the upload failed with status {status} {}", code.unwrap_or_default()),
        ))
    }

    /// Asks until the submission is decided. The answer is Apple's word for it.
    fn wait(&self, id: &str, options: &Options) -> Result<String> {
        let until = Instant::now() + options.timeout;
        let mut why = "Apple hasn't decided yet".to_string();
        while !time_left(until).is_zero() {
            let answer = match self.call(&format!("/submissions/{id}"), None, Some(until)) {
                // Its last request was cut off, or there is no time to try again.
                Err(e) if e.code == "network" && time_left(until).is_zero() => {
                    why = format!("No answer in time ({e})");
                    break;
                }
                answer => answer?,
            };
            match answer["data"]["attributes"]["status"].as_str() {
                Some("In Progress") => {}
                Some(status @ ("Accepted" | "Invalid" | "Rejected")) => return Ok(status.into()),
                _ => return Err(Error::network("the notary service answered with an unknown state")),
            }
            std::thread::sleep(options.poll_interval.min(time_left(until)));
        }
        Err(Error::new("timeout", format!("{why}. Go on waiting with: gw notarize --id {id}")))
    }

    fn log(&self, id: &str) -> Result<Vec<u8>> {
        let answer = self.call(&format!("/submissions/{id}/logs"), None, None)?;
        let url = answer["data"]["attributes"]["developerLogUrl"].as_str();
        let url = url.ok_or_else(|| Error::network("the notary service didn't say where its log is"))?;
        let log = self.retry(None, || self.client.get(url, &[], REQUEST_LIMIT))?;
        match log.status {
            200 => Ok(log.body),
            status => Err(Error::network(format!("Apple's log can't be read: status {status}"))),
        }
    }
}

fn time_left(until: Instant) -> Duration {
    until.saturating_duration_since(Instant::now())
}

/// What Apple says about a failed request, from its documented list of errors.
fn apple_reason(answer: &Value) -> String {
    let error = &answer["errors"][0];
    let text = error["detail"].as_str().or(error["title"].as_str());
    text.map_or(String::new(), |text| format!(": {}", text.chars().take(300).collect::<String>()))
}

fn percent_encode(text: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-._~".contains(&b);
    text.bytes().map(|b| if plain(b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// Signs an upload as Amazon documents it (Signature Version 4).
fn storage_headers(
    to: &Submission,
    url: &str,
    region: &str,
    sha256: &str,
    now: OffsetDateTime,
) -> Result<Vec<(&'static str, String)>> {
    let time = now
        .format(format_description!("[year][month][day]T[hour][minute][second]Z"))
        .expect("a fixed format");
    let day = &time[..8];
    let (host, path) = url.split_once("://").and_then(|(_, rest)| rest.split_once('/')).unwrap_or_default();
    let token = &to.session_token;
    let names = "host;x-amz-content-sha256;x-amz-date;x-amz-security-token";
    let request = format!(
        "PUT\n/{path}\n\nhost:{host}\nx-amz-content-sha256:{sha256}\nx-amz-date:{time}\n\
         x-amz-security-token:{token}\n\n{names}\n{sha256}"
    );
    let scope = format!("{day}/{region}/s3/aws4_request");
    let request_hash = hex(&openssl::hash::hash(MessageDigest::sha256(), request.as_bytes())?);
    let text = format!("AWS4-HMAC-SHA256\n{time}\n{scope}\n{request_hash}");
    let hmac = |key: &[u8], data: &str| -> Result<Vec<u8>> {
        Ok(Signer::new(MessageDigest::sha256(), &*PKey::hmac(key)?)?.sign_oneshot_to_vec(data.as_bytes())?)
    };
    let mut key = format!("AWS4{}", to.secret_key).into_bytes();
    for part in [day, region, "s3", "aws4_request"] {
        key = hmac(&key, part)?;
    }
    let signature = hex(&hmac(&key, &text)?);
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={signature}",
        to.access_key
    );
    Ok(vec![
        ("authorization", authorization),
        ("x-amz-content-sha256", sha256.into()),
        ("x-amz-date", time),
        ("x-amz-security-token", token.clone()),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("90s"), Ok(Duration::from_secs(90)));
        assert_eq!(parse_duration("2h"), Ok(Duration::from_secs(7200)));
        for wrong in ["", "5", "h", "5d", "-1s"] {
            assert!(parse_duration(wrong).is_err(), "{wrong}");
        }
    }

    /// The expected signature is what `curl --aws-sigv4` sent for the same request.
    #[test]
    fn uploads_are_signed_as_curl_does() {
        let submission = Submission {
            id: String::new(),
            access_key: "AKIDEXAMPLE".into(),
            secret_key: "not/a+real+secret".into(),
            session_token: "token+/=".into(),
            bucket: String::new(),
            object: String::new(),
        };
        let url = "http://127.0.0.1:18181/bucket/some/object%2B1.zip";
        let hash = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        let now = time::macros::datetime!(2026-12-27 12:00 UTC);
        let headers = storage_headers(&submission, url, "us-west-2", hash, now).unwrap();
        assert_eq!(
            headers[0].1,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261227/us-west-2/s3/aws4_request, \
             SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token, \
             Signature=951142e423c34e5a886e392e83c6eae02e65f1c94af9d6df41d0e50a76de9277"
        );
    }
}
