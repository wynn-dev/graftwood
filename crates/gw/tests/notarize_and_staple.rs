//! `gw notarize`, `gw staple` and the release script, against local stand-ins for Apple's servers.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use common::servers::{SUBMISSION, Server};
use common::*;

fn command(server: &Server, arguments: &[&str]) -> Command {
    let mut command = gw(arguments);
    command.envs(server.settings());
    command
}

fn notarize(server: &Server, app: &Path) -> Command {
    command(server, &["notarize", text(app), "--poll-interval", "20ms"])
}

fn signed(server: &Server) -> (tempfile::TempDir, PathBuf) {
    let folder = tempfile::tempdir().unwrap();
    let app = sign_app(folder.path(), server);
    (folder, app)
}

#[test]
fn accepted_after_waiting_and_passing_failures() {
    let server = Server::start();
    let (folder, app) = signed(&server);
    server.change(|s| {
        s.states = vec!["In Progress", "In Progress", "Accepted"];
        s.failures = vec![("/submissions", 503), ("/upload", 500), ("/logs", 429)];
    });
    let log = folder.path().join("log.json");
    let done = run(notarize(&server, &app).args(["--log", text(&log)]));
    assert_eq!((&done.ok()["id"], &done.json["status"]), (&SUBMISSION.into(), &"Accepted".into()));
    assert_eq!(done.json["summary"], "Ready for distribution");
    assert!(fs::read_to_string(log).unwrap().contains("Ready for distribution"));
    assert_eq!(server.seen().iter().filter(|s| s.starts_with("PUT /upload")).count(), 2);
}

#[test]
fn a_bare_tool_can_be_notarized() {
    let (server, folder) = (Server::start(), tempfile::tempdir().unwrap());
    let signer = signer(folder.path(), Use::Code, false, true);
    let tool = folder.path().join("tool");
    put_program(&tool, universal());
    run(command(&server, &["sign", text(&tool), "--runtime"]).env("GW_CERTIFICATE", &signer.file)).ok();
    run(&mut notarize(&server, &tool)).ok();
}

#[test]
fn refused_with_apples_reasons() {
    let server = Server::start();
    let (folder, app) = signed(&server);
    server.change(|s| s.states = vec!["Invalid"]);
    let log = folder.path().join("log.json");
    let done = run(notarize(&server, &app).args(["--log", text(&log)]));
    done.failed(1, "not-accepted");
    assert_eq!(done.json["error"]["id"], SUBMISSION);
    assert_eq!(done.json["issues"][0]["message"], "It is bad.");
    assert!(log.exists());
}

#[test]
fn a_timeout_can_be_picked_up_again() {
    let server = Server::start();
    let (_folder, app) = signed(&server);
    server.change(|s| s.states = vec!["In Progress"]);
    let done = run(notarize(&server, &app).args(["--timeout", "200ms"]));
    assert!(done.failed(3, "timeout").contains(SUBMISSION));
    assert_eq!(done.json["error"]["id"], SUBMISSION);
    server.change(|s| s.states = vec!["In Progress", "Accepted"]);
    run(&mut command(&server, &["notarize", "--id", SUBMISSION, "--poll-interval", "20ms"])).ok();

    let sent = run(notarize(&server, &app).arg("--no-wait"));
    assert_eq!(sent.ok()["id"], SUBMISSION);
    run(&mut command(&server, &["notarize", "--id", "../x"])).failed(2, "usage");
    run(&mut command(&server, &["notarize", "--id", "unknown"])).failed(1, "not-found");
}

#[test]
fn a_slow_answer_doesnt_outlast_the_timeout() {
    let server = Server::start();
    server.change(|s| s.delay = Duration::from_secs(3));
    let ask = |timeout| run(&mut command(&server, &["notarize", "--id", SUBMISSION, "--timeout", timeout]));
    let started = Instant::now();
    let done = ask("100ms");
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(done.failed(3, "timeout").contains(SUBMISSION));
    assert_eq!(done.json["error"]["id"], SUBMISSION);
    server.change(|s| s.delay = Duration::ZERO);
    ask("1m").ok();
    // Nor does a service that only fails.
    server.change(|s| s.failures = vec![("/submissions", 500); 5]);
    ask("100ms").failed(3, "timeout");
}

#[test]
fn failures_of_the_service_and_the_key() {
    let server = Server::start();
    let (folder, app) = signed(&server);
    let failed = run(notarize(&server, &app).env("GW_NOTARY_KEY_ID", "OTHER"));
    assert_eq!(failed.failed(1, "api-key"), "Apple refused the API key (401): Unauthenticated");
    run(notarize(&server, &app).env_remove("GW_NOTARY_ISSUER_ID")).failed(2, "usage");
    let no_key = folder.path().join("no-key.p8");
    put(&no_key, "-----BEGIN PRIVATE KEY-----\nnothing\n");
    run(notarize(&server, &app).env("GW_NOTARY_KEY", &no_key)).failed(1, "invalid-input");

    server.change(|s| s.failures = vec![("/upload", 403)]);
    let failed = run(&mut notarize(&server, &app));
    assert_eq!(failed.failed(1, "upload"), "the upload failed with status 403 AccessDenied");
    server.change(|s| s.failures = vec![("/submissions", 500); 5]);
    let failed = run(&mut notarize(&server, &app));
    assert!(failed.failed(1, "network").ends_with("status 500: The longer reason"));
    run(notarize(&server, &app).env("GW_NOTARY_URL", "http://127.0.0.1:9")).failed(1, "network");
}

#[test]
fn what_apple_would_refuse_is_never_sent() {
    let server = Server::start();
    let (folder, app) = signed(&server);
    let before = server.seen().len();
    let signer = signer(folder.path(), Use::Code, false, true);
    let entitlements = folder.path().join("debug.plist");
    put(
        &entitlements,
        "<plist version=\"1.0\"><dict><key>com.apple.security.get-task-allow</key><true/></dict></plist>",
    );
    let refused = |arguments: &[&str], why: &str| {
        run(command(&server, &["sign", text(&app)]).args(arguments)).ok();
        let failed = run(&mut notarize(&server, &app));
        let message = failed.failed(1, "not-ready");
        assert!(message.contains(why), "{message}");
    };
    let certificate = text(&signer.file);
    refused(&["--runtime"], "Developer ID");
    refused(&["--runtime", "--certificate", certificate, "--no-timestamp"], "no timestamp");
    refused(&["--certificate", certificate], "hardened runtime");
    refused(&["--runtime", "--certificate", certificate, "--entitlements", text(&entitlements)], "debugging");

    // Only one part of a universal tool has the debugging entitlement, and not the file's first.
    let tool = folder.path().join("tool");
    let parts = [(old_thin(), &[][..]), (thin(), &["--entitlements", text(&entitlements)])];
    let parts = parts.map(|(data, more)| {
        put_program(&tool, data);
        let arguments =
            ["sign", text(&tool), "--identifier", "tool", "--runtime", "--certificate", certificate];
        run(command(&server, &arguments).args(more)).ok();
        fs::read(&tool).unwrap()
    });
    fs::write(&tool, join(&parts)).unwrap();
    let checked = run(&mut command(&server, &["verify", text(&tool)]));
    let parts = checked.ok()["architectures"].as_array().unwrap();
    let shown = parts.iter().map(|p| (p["cpu"].as_str().unwrap(), p["entitlements"].as_bool().unwrap()));
    assert_eq!(shown.collect::<Vec<_>>(), [("arm64", true), ("x86_64", false)]);
    let failed = run(&mut notarize(&server, &tool));
    assert!(failed.failed(1, "not-ready").contains("arm64: it has the debugging entitlement"));
    assert!(!server.seen()[before..].iter().any(|s| s.contains("notary")));

    // Without the stand-in's address only a Developer ID will do. This fails before anything is sent.
    let failed = run(notarize(&server, &app).env_remove("GW_NOTARY_URL"));
    assert!(failed.failed(1, "not-ready").contains("Developer ID"));
}

#[test]
fn staples_a_ticket() {
    let server = Server::start();
    let (_folder, app) = signed(&server);
    server.knows(&app);
    let before = snapshot(&app);
    run(&mut command(&server, &["staple", text(&app)])).failed(1, "no-ticket");
    assert_eq!(snapshot(&app), before);

    server.change(|s| s.ticket_after = Some(1));
    run(&mut command(&server, &["staple", text(&app), "--wait", "1m"])).ok();
    let ticket = app.join("Contents/CodeResources");
    let checked = run(&mut command(&server, &["verify", text(&app)]));
    assert!(checked.ok()["notarization_ticket"].is_string());
    // Only Apple's root counts outside of tests.
    run(&mut gw(&["verify", text(&app)])).failed(1, "invalid-ticket");

    let good = fs::read(&ticket).unwrap();
    for at in [0, 8, 200, good.len() - 90, good.len() - 5] {
        let mut bad = good.clone();
        bad[at] ^= 1;
        fs::write(&ticket, bad).unwrap();
        run(&mut command(&server, &["verify", text(&app)])).failed(1, "invalid-ticket");
    }
    // A broken old ticket doesn't stand in the way of a new one.
    run(&mut command(&server, &["staple", text(&app)])).ok();
    run(&mut command(&server, &["verify", text(&app)])).ok();
}

#[test]
fn wrong_tickets_are_not_stapled() {
    let server = Server::start();
    let (folder, app) = signed(&server);
    server.change(|s| (s.ticket_after, s.notarized) = (Some(0), vec![vec![1; 20]]));
    let staple = |app: &Path| run(&mut command(&server, &["staple", text(app)]));
    assert!(staple(&app).failed(1, "invalid-ticket").contains("another version"));
    server.knows(&app);
    server.change(|s| s.ticket_from_stranger = true);
    assert!(staple(&app).failed(1, "invalid-ticket").contains("signature is wrong"));
    server.change(|s| s.ticket_from_stranger = false);
    run(command(&server, &["staple", text(&app)]).env_remove("GW_TICKET_ROOT")).failed(1, "invalid-ticket");
    server.change(|s| s.failures = vec![("/tickets", 500)]);
    staple(&app).failed(1, "network");
    assert!(!app.join("Contents/CodeResources").exists());

    let tool = folder.path().join("tool");
    put_program(&tool, thin());
    staple(&tool).failed(1, "unsupported");
    fs::write(app.join("Contents/Resources/note.txt"), "changed").unwrap();
    staple(&app).failed(1, "invalid-signature");
}

/// The script's whole way. GW_TEST_APP names another unsigned app to take instead of the made one.
#[test]
fn the_release_script() {
    let (server, folder) = (Server::start(), tempfile::tempdir().unwrap());
    let signer = signer(folder.path(), Use::Code, true, true);
    let app = std::env::var_os("GW_TEST_APP").map_or_else(|| app(folder.path()), PathBuf::from);
    let before = snapshot(&app);
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/release-app.sh");
    // Named by a link, which must not lead back to the original.
    let link = folder.path().join("Current.app");
    std::os::unix::fs::symlink(&app, &link).unwrap();
    let release = |out: &Path| {
        let mut command = Command::new("bash");
        for (name, _) in std::env::vars().filter(|(name, _)| name.starts_with("GW_")) {
            command.env_remove(name);
        }
        command.args([Path::new(script), &link, out]).envs(server.settings());
        command.env("GW", env!("CARGO_BIN_EXE_gw")).env("GW_CERTIFICATE", &signer.file);
        command.env("GW_CERTIFICATE_PASSWORD", PASSWORD);
        let done = command.output().unwrap();
        let shown = [done.stdout, done.stderr].map(|s| String::from_utf8(s).unwrap()).concat();
        no_secrets(&shown);
        (done.status.success(), shown)
    };
    server.change(|s| s.ticket_after = Some(0));
    let out = folder.path().join("out");
    let (worked, shown) = release(&out);
    assert!(worked, "{shown}");
    let name = app.file_name().unwrap();
    assert!(
        run(&mut command(&server, &["verify", text(&out.join(name))])).ok()["notarization_ticket"]
            .is_string()
    );
    assert!(out.join("notary-log.json").exists());
    assert_eq!(snapshot(&app), before);
    let (worked, shown) = release(&out);
    assert!(!worked && shown.contains("exists"), "{shown}");

    // Refused by Apple: no ticket, no stapling, but the log is there.
    server.change(|s| s.states = vec!["Invalid"]);
    let (out, asked) = (folder.path().join("out2"), server.seen().len());
    let (worked, shown) = release(&out);
    assert!(!worked && shown.contains("Apple refused it"), "{shown}");
    assert!(out.join("notary-log.json").exists());
    assert!(!server.seen()[asked..].iter().any(|s| s.contains("tickets")));
    let (worked, shown) = release(&Path::new(env!("CARGO_MANIFEST_DIR")).join("out"));
    assert!(!worked && shown.contains("repository"), "{shown}");
}
