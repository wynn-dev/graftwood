//! `gw sign` and `gw verify`. What Apple's own tools say about the same results is in tests/mac.

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use common::servers::Server;
use common::*;
use serde_json::json;

const CHANGED: &str = "invalid-signature";

fn verify(path: &Path) -> Ran {
    run(&mut gw(&["verify", text(path)]))
}

#[test]
fn ad_hoc_tools() {
    let folder = tempfile::tempdir().unwrap();
    for (name, data, cpus) in [("thin", thin(), 1), ("universal", universal(), 2)] {
        let tool = folder.path().join(name);
        put_program(&tool, data);
        verify(&tool).failed(1, "not-signed");
        run(&mut gw(&["sign", text(&tool)])).ok();
        let checked = verify(&tool);
        assert!(checked.ok()["identifier"].as_str().unwrap().starts_with(&format!("{name}-")));
        let parts = checked.json["architectures"].as_array().unwrap();
        assert_eq!(parts.len(), cpus);
        assert!(parts.iter().all(|part| part["trust"] == "ad hoc"));

        // Signing again gives the same file, and the old signature isn't wrapped in a new one.
        let before = fs::read(&tool).unwrap();
        run(&mut gw(&["sign", text(&tool)])).ok();
        assert_eq!(fs::read(&tool).unwrap(), before);
    }
}

#[test]
fn every_changed_byte_of_a_tool_is_noticed() {
    let folder = tempfile::tempdir().unwrap();
    let signer = signer(folder.path(), Use::Code, false, true);
    let tool = folder.path().join("tool");
    put_program(&tool, thin());
    let arguments = ["sign", text(&tool), "--certificate", text(&signer.file), "--no-timestamp"];
    run(&mut gw(&arguments)).ok();
    let good = fs::read(&tool).unwrap();
    let number = |at: usize| u32::from_be_bytes(good[0x4030 + at..0x4034 + at].try_into().unwrap()) as usize;
    let count = number(8);
    let certificate_part = number(12 + 8 * (count - 1) + 4);
    // Load commands, program, and every part of the signature. Left out are a few descriptive bytes
    // around the certificates, such as version numbers, which the signature doesn't cover.
    let program = [0x20, 0x90, 0x1000, 0x3fff, 0x4010].into_iter();
    let signature =
        (8..certificate_part + 4).chain(number(4) - 60..number(4)).step_by(7).map(|at| 0x4030 + at);
    for at in program.chain(signature) {
        let mut bad = good.clone();
        bad[at] ^= 0x10;
        fs::write(&tool, bad).unwrap();
        assert_eq!(verify(&tool).code, 1, "byte {at:#x}");
    }
    fs::write(&tool, &good[..good.len() - 1]).unwrap();
    verify(&tool).failed(1, "invalid-input");
}

#[test]
fn certificates_timestamps_entitlements_and_runtime() {
    let (folder, server) = (tempfile::tempdir().unwrap(), Server::start());
    let entitlements = folder.path().join("e.plist");
    put(
        &entitlements,
        "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>a.b</key><true/></dict></plist>",
    );
    for rsa in [true, false] {
        let signer = signer(folder.path(), Use::Code, rsa, true);
        let tool = folder.path().join("tool");
        put_program(&tool, universal());
        let mut command = gw(&["sign", text(&tool), "--identifier", "org.example.tool", "--runtime"]);
        command.args(["--certificate", text(&signer.file), "--entitlements", text(&entitlements)]);
        command.args(["--timestamp-url", &server.url("/timestamp")]);
        assert_eq!(run(&mut command).ok()["signer"], "Test Signer");
        let checked = verify(&tool);
        let checked = checked.ok();
        assert_eq!(checked["identifier"], "org.example.tool");
        for part in checked["architectures"].as_array().unwrap() {
            assert_eq!(part["signers"], json!(["Test Signer", "Test Root"]));
            assert_eq!((&part["runtime"], &part["entitlements"]), (&json!(true), &json!(true)));
            assert!(part["timestamp"].is_string());
        }
    }
}

#[test]
fn bad_certificates_change_nothing() {
    let folder = tempfile::tempdir().unwrap();
    let tool = folder.path().join("tool");
    put_program(&tool, thin());
    let before = fs::read(&tool).unwrap();
    let sign = |file: &Path| gw(&["sign", text(&tool), "--no-timestamp", "--certificate", text(file)]);

    let good = signer(folder.path(), Use::Code, false, true);
    run(sign(&good.file).env("GW_CERTIFICATE_PASSWORD", "wrong")).failed(1, "certificate-password");
    run(sign(&good.file).env_remove("GW_CERTIFICATE_PASSWORD")).failed(1, "certificate-password");
    run(&mut sign(&tool)).failed(1, "invalid-input");
    // The password as an argument isn't offered, and a wrong option is told without its value.
    run(sign(&good.file).args(["--password", "x"])).failed(2, "usage");
    let mut offline = gw(&["sign", text(&tool), "--certificate", text(&good.file)]);
    run(offline.args(["--timestamp-url", "http://127.0.0.1:9/"])).failed(1, "timestamp");

    let other = signer(folder.path(), Use::Timestamps, false, true);
    run(&mut sign(&other.file)).failed(1, "certificate");
    let alone = signer(folder.path(), Use::Code, false, false);
    run(&mut sign(&alone.file)).failed(1, "incomplete-chain");
    let password = folder.path().join("password");
    // Cut off by a NUL. `run` sees to it that the password isn't shown, `bytes` that its numbers aren't.
    put(&password, format!("{PASSWORD}\0"));
    let mut command = sign(&good.file);
    command.args(["--password-file", text(&password)]);
    run(&mut command).failed(1, "certificate-password");
    let bytes = PASSWORD.as_bytes()[..4].iter().map(u8::to_string).collect::<Vec<_>>().join(", ");
    assert!(!String::from_utf8_lossy(&command.output().unwrap().stderr).contains(&bytes));
    assert_eq!(fs::read(&tool).unwrap(), before);

    // The missing root as a file, and the password from a file.
    put(&password, format!("{PASSWORD}\n"));
    let mut command = sign(&alone.file);
    command.env_remove("GW_CERTIFICATE_PASSWORD");
    run(command.args(["--chain", text(&alone.root), "--password-file", text(&password)])).ok();
    assert_eq!(
        fs::read_dir(folder.path())
            .unwrap()
            .filter(|e| { e.as_ref().unwrap().file_name().to_string_lossy().starts_with(".gw-") })
            .count(),
        0
    );
}

#[test]
fn wrong_input_is_refused() {
    let folder = tempfile::tempdir().unwrap();
    let file = folder.path().join("file");
    for (data, code) in [
        (b"#!/bin/sh\n".to_vec(), "unsupported"),
        (thin()[..0x4000].to_vec(), "invalid-input"),
        ([thin(), vec![0; 4]].concat(), "invalid-input"),
        (universal()[..0xb000].to_vec(), "invalid-input"),
        (b"\xce\xfa\xed\xfe".repeat(20), "unsupported"),
    ] {
        put(&file, data);
        run(&mut gw(&["sign", text(&file)])).failed(1, code);
        verify(&file).failed(1, code);
    }
    run(&mut gw(&["sign", text(&folder.path().join("missing"))])).failed(1, "invalid-input");
    run(&mut gw(&["sign", text(folder.path())])).failed(1, "unsupported");
}

#[test]
fn apps_with_nested_code() {
    let folder = tempfile::tempdir().unwrap();
    let app = app(folder.path());
    let signed = run(&mut gw(&["sign", text(&app)]));
    assert_eq!(signed.ok()["signed_parts"], 4);
    let checked = verify(&app);
    assert_eq!(checked.ok()["nested_parts"], 3);
    assert_eq!(checked.json["identifier"], "org.example.test");

    let good = folder.path().join("good");
    fs::create_dir(&good).unwrap();
    let copy = |to: &Path| {
        let done = std::process::Command::new("cp").args(["-a", text(&app), text(to)]).status();
        assert!(done.unwrap().success());
        to.join("Test.app/Contents")
    };
    let mut number = 0;
    let mut refused = |change: &dyn Fn(&Path)| {
        number += 1;
        let place = folder.path().join(number.to_string());
        fs::create_dir(&place).unwrap();
        let inside = copy(&place);
        change(&inside);
        verify(inside.parent().unwrap()).failed(1, CHANGED).to_string()
    };
    let message = refused(&|app| fs::write(app.join("Resources/note.txt"), "another\n").unwrap());
    assert!(message.ends_with("Resources/note.txt: changed after signing"), "{message}");
    let message = refused(&|app| fs::write(app.join("Resources/new.txt"), "x").unwrap());
    assert!(message.contains("new.txt: added after signing"), "{message}");
    let message = refused(&|app| fs::remove_file(app.join("Resources/note.txt")).unwrap());
    assert!(message.contains("note.txt"), "{message}");
    refused(&|app| {
        fs::remove_file(app.join("Resources/link.txt")).unwrap();
        std::os::unix::fs::symlink("en.lproj", app.join("Resources/link.txt")).unwrap();
    });
    refused(&|app| {
        let info = app.join("Info.plist");
        let changed = fs::read_to_string(&info).unwrap().replace("APPL", "BNDL");
        fs::write(info, changed).unwrap();
    });
    refused(&|app| {
        let library = app.join("Frameworks/Part.framework/Versions/A/Part");
        let mut data = fs::read(&library).unwrap();
        data[0x2000] ^= 1;
        fs::write(library, data).unwrap();
    });
    refused(&|app| fs::write(app.parent().unwrap().join("beside"), "x").unwrap());
    refused(&|app| put(&app.parent().unwrap().join("Versions/beside"), "x"));
    // Another valid program in the place of a nested one.
    let message = refused(&|app| {
        let helper = app.join("Helpers/helper");
        let mut other = thin();
        other[0x2000] ^= 1;
        fs::write(&helper, other).unwrap();
        run(&mut gw(&["sign", text(&helper)])).ok();
    });
    assert!(message.contains("helper: replaced after the app was signed"), "{message}");
}

#[test]
fn each_part_of_a_universal_helper_is_checked() {
    let folder = tempfile::tempdir().unwrap();
    let app = app(folder.path());
    let helper = app.join("Contents/Helpers/helper");
    put_program(&helper, universal());
    run(&mut gw(&["sign", text(&app)])).ok();
    let checked = verify(&helper);
    let identifier = checked.ok()["identifier"].as_str().unwrap();
    let good = split(&fs::read(&helper).unwrap());
    fs::write(&helper, join(&good)).unwrap();
    verify(&app).ok();
    for (i, mut other) in [old_thin(), thin()].into_iter().enumerate() {
        other[0x2000] ^= 1;
        let file = folder.path().join("other");
        put_program(&file, other);
        run(&mut gw(&["sign", text(&file), "--identifier", identifier])).ok();
        let mut parts = good.clone();
        parts[i] = fs::read(&file).unwrap();
        fs::write(&helper, join(&parts)).unwrap();
        verify(&helper).ok();
        let failed = verify(&app);
        assert!(failed.failed(1, CHANGED).contains("helper: replaced after the app was signed"));
    }
}

#[test]
fn an_app_that_cannot_start_is_refused() {
    let folder = tempfile::tempdir().unwrap();
    let app = app(folder.path());
    let program = app.join("Contents/MacOS/Test");
    let mode = |mode| fs::set_permissions(&program, fs::Permissions::from_mode(mode)).unwrap();
    mode(0o644);
    let failed = run(&mut gw(&["sign", text(&app)]));
    let message = failed.failed(1, "invalid-input");
    assert!(message.contains(&format!("{}: not executable", text(&program))), "{message}");
    mode(0o755);
    run(&mut gw(&["sign", text(&app)])).ok();
    mode(0o644);
    verify(&app).failed(1, "invalid-input");
}

#[test]
fn a_tool_may_have_any_name() {
    let folder = tempfile::tempdir().unwrap();
    for name in ["old", "new"] {
        let tool = folder.path().join(name);
        put_program(&tool, thin());
        run(&mut gw(&["sign", text(&tool)])).ok();
        verify(&tool).ok();
    }
}

#[test]
fn a_failing_app_stays_as_it_was() {
    let folder = tempfile::tempdir().unwrap();
    let app = app(folder.path());
    put_program(&app.join("Contents/Frameworks/broken.dylib"), &library()[..0x3000]);
    let before = snapshot(folder.path());
    let failed = run(&mut gw(&["sign", text(&app)]));
    let message = failed.failed(1, "invalid-input");
    assert!(message.contains(text(&app.join("Contents/Frameworks/broken.dylib"))), "{message}");
    assert_eq!(snapshot(folder.path()), before);
}

#[test]
fn entitlements_reach_the_program_they_are_for() {
    let folder = tempfile::tempdir().unwrap();
    let app = app(folder.path());
    let file = folder.path().join("e.plist");
    put(&file, "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>a.b</key><true/></dict></plist>");
    let nested = format!("Contents/Helpers/helper={}", text(&file));
    run(&mut gw(&["sign", text(&app), "--nested-entitlements", &nested])).ok();
    assert_eq!(verify(&app).ok()["architectures"][0]["entitlements"], false);
    assert_eq!(verify(&app.join("Contents/Helpers/helper")).ok()["architectures"][0]["entitlements"], true);

    let nowhere = format!("Contents/Helpers/none={}", text(&file));
    run(&mut gw(&["sign", text(&app), "--nested-entitlements", &nowhere])).failed(1, "invalid-input");
    put(&file, "<plist version=\"1.0\"><array/></plist>");
    run(&mut gw(&["sign", text(&app), "--entitlements", text(&file)])).failed(1, "invalid-input");
}

#[test]
fn plain_output_shows_steps_and_errors() {
    let folder = tempfile::tempdir().unwrap();
    let tool = folder.path().join("tool");
    put_program(&tool, thin());
    let out = gw(&["sign", text(&tool)]).output().unwrap();
    let shown = String::from_utf8(out.stdout).unwrap();
    assert!(
        shown.contains("sign  ") && shown.contains("identifier: tool-") && shown.contains("Signed ("),
        "{shown}"
    );
    let out = gw(&["verify", "/nowhere"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8(out.stderr).unwrap().starts_with("gw verify: /nowhere: "));
}
