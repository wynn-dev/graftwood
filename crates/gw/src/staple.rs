//! `gw staple`: fetches an app's notarization ticket and puts it into the app.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use serde_json::{Value, json};

use crate::bundle::Bundle;
use crate::cms::show_time;
use crate::error::{Error, Result};
use crate::http::Client;
use crate::notarize::parse_duration;
use crate::report::Report;
use crate::requirement::hex;
use crate::ticket::{self, Ticket};
use crate::verify;

/// The public service that Apple's `stapler -v` shows it asks. Apple doesn't document it.
const SERVICE: &str =
    "https://api.apple-cloudkit.com/database/1/com.apple.gk.ticket-delivery/production/public/records/lookup";

#[derive(clap::Args)]
pub struct Options {
    /// The notarized app
    pub path: PathBuf,
    /// How long to wait for a ticket that isn't there yet, such as 5m after notarizing
    #[arg(long, default_value = "0s", value_parser = parse_duration)]
    pub wait: Duration,
    /// Address of the ticket service, for tests with a stand-in
    #[arg(long, env = "GW_TICKET_URL", default_value = SERVICE, hide = true)]
    pub ticket_url: String,
    /// Accept tickets under this root certificate too, for tests with a stand-in
    #[arg(long, env = "GW_TICKET_ROOT", value_name = "FILE", hide = true)]
    pub ticket_root: Option<PathBuf>,
}

pub fn run(options: &Options, report: &mut Report) -> Result<String> {
    let path = &options.path;
    let kind = path.symlink_metadata().map_err(|e| Error::input(format!("{}: {e}", path.display())))?;
    if !kind.is_dir() {
        return Err(Error::unsupported(format!(
            "{}: only apps and bundles can hold a ticket; macOS looks up the ticket of a single file online",
            path.display()
        )));
    }
    let roots = ticket::extra_roots(options.ticket_root.as_deref())?;
    let checked = report.step("check the signature", || verify::check(path, None))?;
    let cdhash = &checked.slices[0].cdhashes[0];
    let data = report.step("fetch the ticket", || {
        let until = Instant::now() + options.wait;
        loop {
            match fetch(&options.ticket_url, cdhash) {
                Err(e) if matches!(e.code, "no-ticket" | "network") && Instant::now() < until => {
                    std::thread::sleep(
                        Duration::from_secs(5).min(until.saturating_duration_since(Instant::now())),
                    );
                }
                done => return done,
            }
        }
    })?;
    let ticket = report.step("check the ticket", || {
        let ticket = Ticket::parse(&data, &roots)?;
        ticket.check_covers(&checked)?;
        Ok(ticket)
    })?;
    let file = Bundle::open(path)?.ticket_file();
    report.step("put it in place", || {
        let failed = |e: std::io::Error| Error::input(format!("{}: {e}", file.display()));
        let mut new =
            tempfile::NamedTempFile::new_in(file.parent().expect("inside the app")).map_err(failed)?;
        new.write_all(&data).map_err(failed)?;
        new.as_file().set_permissions(std::fs::Permissions::from_mode(0o644)).map_err(failed)?;
        new.persist(&file).map_err(|e| failed(e.error))
    })?;
    report.fact("path", path.display().to_string());
    report.fact("identifier", checked.identifier.clone());
    report.fact("cdhash", hex(cdhash));
    report.fact("notarization_ticket", show_time(ticket.time));
    Ok("Stapled".into())
}

fn fetch(url: &str, cdhash: &[u8]) -> Result<Vec<u8>> {
    // The first number is the ticket's version, the second the kind of hash: SHA-256.
    let question = json!({ "records": [{ "recordName": format!("2/2/{}", hex(cdhash)) }] });
    let client = Client::new(Duration::from_secs(60));
    let answer =
        client.post(url, &[("content-type", "application/json")], question.to_string().as_bytes())?;
    if answer.status != 200 {
        return Err(Error::network(format!("the ticket service answered with status {}", answer.status)));
    }
    let answer: Value = serde_json::from_slice(&answer.body).unwrap_or_default();
    let record = &answer["records"][0];
    if record["serverErrorCode"] == "NOT_FOUND" {
        return Err(Error::new(
            "no-ticket",
            "Apple has no ticket for this version of the app; notarize it first",
        ));
    }
    let data =
        record["fields"]["signedTicket"]["value"].as_str().and_then(|v| BASE64_STANDARD.decode(v).ok());
    data.ok_or_else(|| Error::network("the ticket service's answer has no ticket"))
}
