//! One local server that stands in for the timestamp, notary, upload and ticket services.
//!
//! It checks requests as strictly as Apple's documentation describes them and panics in the test
//! that made a wrong one.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};
use openssl::ecdsa::EcdsaSig;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::sign::Signer;
use serde_json::{Value, json};

use super::{Issued, Use, certificate, ec_key, gw, put, run, text};

pub const SECRET_KEY: &str = "upload-secret-key";
pub const SESSION_TOKEN: &str = "upload/session+token=";
pub const KEY_ID: &str = "TESTKEY123";
pub const ISSUER: &str = "11111111-2222-3333-4444-555555555555";
pub const SUBMISSION: &str = "2efe2717-52ef-43a5-96dc-0797e4ca1041";

/// What the server does next time it is asked. Changed by tests.
#[derive(Default)]
pub struct Script {
    /// States to answer with, one per question; the last one stays.
    pub states: Vec<&'static str>,
    /// Failures to answer with before anything else, by path: status codes.
    pub failures: Vec<(&'static str, u16)>,
    /// How long an answer about a submission's state takes.
    pub delay: Duration,
    /// How often "no ticket yet" comes first. None: there is never one.
    pub ticket_after: Option<u32>,
    /// The code every ticket names. Uploaded apps join it.
    pub notarized: Vec<Vec<u8>>,
    pub ticket_from_stranger: bool,
    /// Every request: method, path.
    pub seen: Vec<String>,
    pub announced_hash: String,
}

pub struct Server {
    address: String,
    script: Arc<Mutex<Script>>,
    folder: tempfile::TempDir,
}

struct Keys {
    api: PKey<Private>,
    tickets: Issued,
    stranger: Issued,
}

struct Request {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl Server {
    pub fn start() -> Server {
        let folder = tempfile::tempdir().unwrap();
        let root = certificate("Test Ticket Root", Use::Authority, ec_key(), None);
        let keys = Keys {
            api: ec_key(),
            tickets: certificate("Software Ticket Signing", Use::Tickets, ec_key(), Some(&root)),
            stranger: certificate("Software Ticket Signing", Use::Tickets, ec_key(), Some(&root)),
        };
        put(&folder.path().join("ticket-root.pem"), root.0.to_pem().unwrap());
        put(&folder.path().join("AuthKey.p8"), keys.api.private_key_to_pem_pkcs8().unwrap());
        let time = certificate("Test Timestamps", Use::Timestamps, ec_key(), Some(&root));
        put(&folder.path().join("tsa.pem"), time.0.to_pem().unwrap());
        put(&folder.path().join("tsa.key"), time.1.private_key_to_pem_pkcs8().unwrap());
        put(
            &folder.path().join("tsa.cnf"),
            "[tsa]\nserial = $ENV::TSA/serial\ndefault_policy = 1.2.3.4\ndigests = sha256\n\
             signer_digest = sha256\naccuracy = secs:1\n",
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let script = Arc::new(Mutex::new(Script { states: vec!["Accepted"], ..Default::default() }));
        let (shared, place, base) =
            (script.clone(), folder.path().to_path_buf(), format!("http://{address}"));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Some(request) = stream.as_ref().ok().and_then(read) else { continue };
                let (status, body) = answer(&request, &shared, &keys, &place, &base);
                if request.path.ends_with(SUBMISSION) {
                    let delay = shared.lock().unwrap().delay;
                    std::thread::sleep(delay);
                }
                let head = format!(
                    "HTTP/1.1 {status} x\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.unwrap().write_all(&[head.into_bytes(), body].concat());
            }
        });
        Server { address, script, folder }
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.address)
    }

    /// The settings that point `gw` and the release script at this server.
    pub fn settings(&self) -> Vec<(&'static str, String)> {
        let file = |name: &str| self.folder.path().join(name).display().to_string();
        vec![
            ("GW_NOTARY_KEY", file("AuthKey.p8")),
            ("GW_NOTARY_KEY_ID", KEY_ID.into()),
            ("GW_NOTARY_ISSUER_ID", ISSUER.into()),
            ("GW_NOTARY_URL", self.url("/notary/v2")),
            ("GW_NOTARY_UPLOAD_URL", self.url("/upload")),
            ("GW_TICKET_URL", self.url("/tickets")),
            ("GW_TICKET_ROOT", file("ticket-root.pem")),
            ("GW_TIMESTAMP_URL", self.url("/timestamp")),
        ]
    }

    /// Makes this the code that tickets are for.
    pub fn knows(&self, app: &Path) {
        self.script.lock().unwrap().notarized = codes(app);
    }

    pub fn change(&self, change: impl FnOnce(&mut Script)) {
        change(&mut self.script.lock().unwrap());
    }

    pub fn seen(&self) -> Vec<String> {
        self.script.lock().unwrap().seen.clone()
    }
}

/// The hashes that name a signed app or tool, one per CPU type.
fn codes(path: &Path) -> Vec<Vec<u8>> {
    let checked = run(&mut gw(&["verify", text(path)]));
    let list = checked.ok()["architectures"].as_array().unwrap();
    let bytes =
        |hex: &str| (0..40).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
    list.iter().map(|c| bytes(c["cdhash"].as_str().unwrap())).collect()
}

fn read(stream: &TcpStream) -> Option<Request> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut words = line.split_whitespace().map(String::from);
    let (method, path) = (words.next()?, words.next()?);
    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).ok()?;
        let Some((name, value)) = line.trim_end().split_once(": ") else { break };
        headers.insert(name.to_lowercase(), value.to_string());
    }
    let length = headers.get("content-length").map_or(0, |v| v.parse().unwrap());
    let mut body = vec![0; length];
    reader.read_exact(&mut body).ok()?;
    Some(Request { method, path, headers, body })
}

fn answer(
    request: &Request,
    script: &Mutex<Script>,
    keys: &Keys,
    folder: &Path,
    base: &str,
) -> (u16, Vec<u8>) {
    let mut script = script.lock().unwrap();
    let name = format!("{} {}", request.method, request.path);
    script.seen.push(name.clone());
    if let Some(at) = script.failures.iter().position(|(path, _)| request.path.contains(path)) {
        let (_, status) = script.failures.remove(at);
        // Amazon's real answers quote the request's keys like this.
        let xml =
            format!("<Error><Code>AccessDenied</Code><AWSAccessKeyId>{SECRET_KEY}</AWSAccessKeyId></Error>");
        let json =
            json!({ "errors": [{ "code": "X", "title": "Short title", "detail": "The longer reason" }] });
        return (
            status,
            if request.path.starts_with("/upload") { xml.into() } else { json.to_string().into() },
        );
    }
    let json = |value: Value| (200, value.to_string().into_bytes());
    let one = format!("GET /notary/v2/submissions/{SUBMISSION}");
    match name.as_str() {
        "POST /timestamp" => (200, timestamp(&request.body, folder)),
        "POST /tickets" => ticket(request, &mut script, keys),
        "GET /log" => {
            let bad = script.states[0] != "Accepted";
            let issue =
                json!([{ "severity": "error", "path": "Test.zip/Test.app", "message": "It is bad." }]);
            json(json!({
                "jobId": SUBMISSION,
                "status": script.states[0],
                "statusSummary": if bad { "Archive contains critical validation errors" } else { "Ready for distribution" },
                "issues": if bad { issue } else { Value::Null },
            }))
        }
        _ if request.path.starts_with("/upload/") => {
            assert_eq!(name, "PUT /upload/test-bucket/prod/some%20object");
            assert_eq!(request.headers["x-amz-security-token"], SESSION_TOKEN);
            assert_eq!(request.headers["x-amz-content-sha256"], script.announced_hash);
            assert!(request.headers["authorization"].starts_with("AWS4-HMAC-SHA256 Credential=ACCESSKEY/"));
            let hash = openssl::hash::hash(MessageDigest::sha256(), &request.body).unwrap();
            assert_eq!(hash.iter().map(|b| format!("{b:02x}")).collect::<String>(), script.announced_hash);
            // Unpacking shows that links and permissions survived: the signature wouldn't hold otherwise.
            let place = tempfile::tempdir_in(folder).unwrap();
            zip::ZipArchive::new(Cursor::new(&request.body)).unwrap().extract(place.path()).unwrap();
            let [item] =
                &std::fs::read_dir(&place).unwrap().map(|e| e.unwrap().path()).collect::<Vec<_>>()[..]
            else {
                panic!("more than one thing in the archive")
            };
            script.notarized.extend(codes(item));
            (200, Vec::new())
        }
        _ if !request.path.starts_with("/notary/") => (404, Vec::new()),
        _ if !is_authorized(request, keys) => {
            (401, json!({ "errors": [{ "title": "Unauthenticated" }] }).to_string().into())
        }
        "POST /notary/v2/submissions" => {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            assert!(body["submissionName"].as_str().unwrap().ends_with(".zip"));
            script.announced_hash = body["sha256"].as_str().unwrap().into();
            json(json!({ "data": { "id": SUBMISSION, "type": "newSubmissions", "attributes": {
                "awsAccessKeyId": "ACCESSKEY", "awsSecretAccessKey": SECRET_KEY,
                "awsSessionToken": SESSION_TOKEN, "bucket": "test-bucket", "object": "prod/some object",
            }}}))
        }
        _ if name == one => {
            let state = if script.states.len() > 1 { script.states.remove(0) } else { script.states[0] };
            json(json!({ "data": { "id": SUBMISSION, "attributes": { "status": state } } }))
        }
        _ if name == format!("{one}/logs") => {
            json(json!({ "data": { "attributes": { "developerLogUrl": format!("{base}/log") } } }))
        }
        _ => (404, json!({ "errors": [{ "title": "Not found" }] }).to_string().into()),
    }
}

/// Checks the token as https://developer.apple.com/documentation/appstoreconnectapi/generating-tokens-for-api-requests
/// describes it.
fn is_authorized(request: &Request, keys: &Keys) -> bool {
    let token = request.headers["authorization"].strip_prefix("Bearer ").unwrap();
    let (text, signature) = token.rsplit_once('.').unwrap();
    let (head, body) = text.split_once('.').unwrap();
    let part =
        |p: &str| -> Value { serde_json::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(p).unwrap()).unwrap() };
    let (head, body) = (part(head), part(body));
    assert_eq!((&head["alg"], &head["typ"]), (&json!("ES256"), &json!("JWT")));
    assert_eq!(body["aud"], "appstoreconnect-v1");
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let (from, until) = (body["iat"].as_u64().unwrap(), body["exp"].as_u64().unwrap());
    assert!(from <= now + 1 && now < until && until <= from + 1200);
    let raw = BASE64_URL_SAFE_NO_PAD.decode(signature).unwrap();
    assert_eq!(raw.len(), 64);
    let number = |bytes| openssl::bn::BigNum::from_slice(bytes).unwrap();
    let signature = EcdsaSig::from_private_components(number(&raw[..32]), number(&raw[32..])).unwrap();
    let hash = openssl::hash::hash(MessageDigest::sha256(), text.as_bytes()).unwrap();
    head["kid"] == KEY_ID
        && body["iss"] == ISSUER
        && signature.verify(&hash, &keys.api.ec_key().unwrap()).unwrap()
}

/// Lets the `openssl` program answer, so that request and answer are judged by other code than ours.
fn timestamp(query: &[u8], folder: &Path) -> Vec<u8> {
    let place = tempfile::tempdir_in(folder).unwrap();
    let file = |name: &str| place.path().join(name);
    put(&file("query"), query);
    let mut command = Command::new("openssl");
    command.args(["ts", "-reply", "-section", "tsa"]).env("TSA", place.path());
    command.arg("-config").arg(folder.join("tsa.cnf")).arg("-queryfile").arg(file("query"));
    command.arg("-signer").arg(folder.join("tsa.pem")).arg("-inkey").arg(folder.join("tsa.key"));
    command.arg("-chain").arg(folder.join("ticket-root.pem")).arg("-out").arg(file("answer"));
    let out = command.output().expect("these tests need the openssl program");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    std::fs::read(file("answer")).unwrap()
}

fn ticket(request: &Request, script: &mut Script, keys: &Keys) -> (u16, Vec<u8>) {
    let question: Value = serde_json::from_slice(&request.body).unwrap();
    let name = question["records"][0]["recordName"].as_str().unwrap();
    let record = match script.ticket_after {
        Some(0) => {
            assert!(name.starts_with("2/2/") && name.len() == 44, "{name}");
            let data = make_ticket(&script.notarized, keys, script.ticket_from_stranger);
            json!({ "recordName": name, "fields": { "signedTicket": { "value": BASE64_STANDARD.encode(data) } } })
        }
        waiting => {
            script.ticket_after = waiting.map(|n| n - 1);
            json!({ "recordName": name, "serverErrorCode": "NOT_FOUND", "reason": "Record not found" })
        }
    };
    (200, json!({ "records": [record] }).to_string().into_bytes())
}

fn make_ticket(codes: &[Vec<u8>], keys: &Keys, stranger: bool) -> Vec<u8> {
    let (cert, _) = &keys.tickets;
    let cert = cert.to_der().unwrap();
    // One DER sequence around the certificate; both are between 256 and 65535 bytes long.
    let certificates = [&[0x30, 0x82], &(cert.len() as u16).to_be_bytes()[..], &cert].concat();
    let mut payload = b"g8tk\x02\0\x14\0".to_vec();
    payload.extend([codes.len() as u32, 0].map(u32::to_le_bytes).concat());
    payload.extend(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs().to_le_bytes());
    for code in codes {
        payload.push(2);
        payload.extend(code);
    }
    let mut out = b"s8ch\x01\0\0\0".to_vec();
    out.extend([certificates.len() as u32, payload.len() as u32].map(u32::to_le_bytes).concat());
    out.extend([certificates, payload].concat());
    let key = if stranger { &keys.stranger.1 } else { &keys.tickets.1 };
    let signature = Signer::new(MessageDigest::sha256(), key).unwrap().sign_oneshot_to_vec(&out).unwrap();
    out.extend(signature);
    out
}
