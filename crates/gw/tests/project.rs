mod common;

use common::{gw, put, run, text};
use serde_json::json;

#[test]
fn project_settings_in_text_and_json() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("Demo.xcodeproj");
    put(
        &project.join("project.pbxproj"),
        r#"{ rootObject=P; objects={
            P={isa=PBXProject; mainGroup=G; targets=(T,); buildConfigurationList=C;};
            G={isa=PBXGroup;};
            T={isa=PBXNativeTarget; name=App; buildConfigurationList=C;};
            C={isa=XCConfigurationList; buildConfigurations=(R,D,);};
            R={isa=XCBuildConfiguration; name=Release; buildSettings={};};
            D={isa=XCBuildConfiguration; name=Debug; buildSettings={
                "FLAGS[sdk=iphoneos*][arch=arm64]"="$(VERSION)"; VERSION=old;
            };};
        };}"#,
    );
    let settings =
        ["--configuration", "Debug", "--arch", "arm64", "--default-sdk", "iphoneos", "VERSION=a=b"];
    let path = dir.path().join("Demo.xcworkspace");
    put(
        &path.join("contents.xcworkspacedata"),
        r#"<Workspace><FileRef location="group:Demo.xcodeproj"/></Workspace>"#,
    );
    let plain = gw(&["project", text(&path)]).args(settings).output().unwrap();
    assert!(plain.status.success());
    let stdout = String::from_utf8(plain.stdout).unwrap();
    assert!(stdout.contains("Demo (Debug)"));
    assert!(stdout.contains("FLAGS = a=b"));
    assert!(stdout.contains("scheme App"));

    let result = run(gw(&["project", text(&project)]).args(settings));
    let out = result.ok();
    assert_eq!(out["command"], "project");
    assert!(out["steps"][0]["seconds"].is_number());
    let workspace = &out["workspace"];
    assert_eq!(workspace["build_order"], json!(["T"]));
    assert_eq!(workspace["projects"][0]["targets"][0]["settings"]["FLAGS"], "a=b");
}

#[test]
fn standalone_test_plan() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Tests.xctestplan");
    let plan = json!({"version": 1, "configurations": [{"name": "Debug"}], "testTargets": []});
    put(&path, plan.to_string());
    assert_eq!(run(&mut gw(&["project", text(&path)])).ok()["test_plan"], plan);
}

#[test]
fn broken_project_reports_location_and_bad_override_is_usage() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("Bad.xcodeproj");
    put(&project.join("project.pbxproj"), "{\nrootObject = ;");
    let args = ["project", text(&project)];
    let result = run(&mut gw(&args));
    let message = result.failed(1, "invalid-input");
    assert!(message.contains("project.pbxproj: line 2"), "{message}");
    assert!(result.json["steps"][0]["seconds"].is_number());
    let plain = gw(&args).output().unwrap();
    assert_eq!(plain.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&plain.stderr).contains(&format!("gw project: {message}")));
    run(gw(&args).arg("NO_VALUE")).failed(2, "usage");
}
