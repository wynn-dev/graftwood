use gw_project::{Options, read, read_test_plan};
use std::fs;
use tempfile::{TempDir, tempdir};

const PROJECT: &str = r#"// !$*UTF8*$!
{
    rootObject = P;
    objects = {
        P = {isa=PBXProject; mainGroup=G; targets=(App, Generate,); buildConfigurationList=C;};
        G = {isa=PBXGroup; children=(Code, Config, Folder,);};
        Code = {isa=PBXGroup; path="Code Files"; children=(File, Local,);};
        File = {isa=PBXFileReference; path="Hello \"world\".m"; sourceTree="<group>";};
        Local = {isa=PBXVariantGroup; children=(English,); name=Main.strings;};
        English = {isa=PBXFileReference; path=en.lproj/Main.strings;};
        Config = {isa=PBXFileReference; path=App.xcconfig;};
        Folder = {isa=PBXFileSystemSynchronizedRootGroup; path=Shared; exceptions=(Exclude,); explicitFolders=(Images,);};
        Exclude = {isa=PBXFileSystemSynchronizedBuildFileExceptionSet; target=App; membershipExceptions=(Skip.swift,);};
        App = {isa=PBXNativeTarget; name="Demo App"; productType=application;
            buildConfigurationList=TC; buildPhases=(Sources, Resources,);
            dependencies=(D,); fileSystemSynchronizedGroups=(Folder,);};
        Generate = {isa=PBXAggregateTarget; name=Prepare; buildConfigurationList=C;};
        D = {isa=PBXTargetDependency; target=Generate;};
        Sources = {isa=PBXSourcesBuildPhase; files=(A, Mac,);};
        Resources = {isa=PBXResourcesBuildPhase; files=(B,);};
        A = {isa=PBXBuildFile; fileRef=File; settings={COMPILER_FLAGS="-fno-objc-arc";};};
        Mac = {isa=PBXBuildFile; fileRef=File; platformFilter=macos;};
        B = {isa=PBXBuildFile; fileRef=Local;};
        C = {isa=XCConfigurationList; buildConfigurations=(Debug,); defaultConfigurationName=Debug;};
        TC = {isa=XCConfigurationList; buildConfigurations=(TargetDebug,);};
        Debug = {isa=XCBuildConfiguration; name=Debug; buildSettings={FLAGS=(one,two,); BASE=original;};};
        TargetDebug = {isa=XCBuildConfiguration; name=Debug; baseConfigurationReference=Config;
            buildSettings={FLAGS="$(inherited) inline"; BASE="$(BASE)"; SDKROOT=iphoneos;};};
    };
}"#;

fn fixture(project: &str) -> TempDir {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join("Demo.xcodeproj")).unwrap();
    fs::write(root.join("Demo.xcodeproj/project.pbxproj"), project).unwrap();
    fs::create_dir_all(root.join("Shared/Images")).unwrap();
    for file in ["Keep.swift", "Skip.swift", "Excluded.m", "Images/pic.png"] {
        fs::write(root.join("Shared").join(file), "").unwrap();
    }
    fs::write(
        root.join("App.xcconfig"),
        r#"#include "Common.xcconfig"
#include? "Missing.xcconfig"
FLAGS = $(inherited) config
BASE = changed
KEY = fallback
KEY[sdk=iphoneos*][arch=arm64][config=Debug] = $(BASE) \
$(TARGET_NAME:identifier) // trailing comment
SEARCH = $(SDK_DIR)/include
EXCLUDED_SOURCE_FILE_NAMES = Excluded.*
"#,
    )
    .unwrap();
    fs::write(root.join("Common.xcconfig"), "TEXT = $(BASE) $(CONFIGURATION)\n").unwrap();
    dir
}

#[test]
fn explicit_and_synchronized_inputs_in_build_order() {
    let dir = fixture(PROJECT);
    let mut options = Options { arch: Some("arm64".into()), ..Default::default() };
    options.overrides.insert("FLAGS".into(), "$(inherited) cli".into());
    let ws = read(dir.path().join("Demo.xcodeproj"), &options).unwrap();
    let ordered = ws.ordered_targets(&["App"]).unwrap();
    assert_eq!(ordered[0].name, "Prepare");
    let app = ordered[1];
    assert_eq!(app.settings["KEY"], "changed Demo_App");
    assert_eq!(app.settings["FLAGS"], "one two config inline cli");
    assert_eq!(app.settings["TEXT"], "changed Debug");
    assert!(app.needs_sdk.contains("SDK_DIR"));
    assert_eq!(app.settings["SEARCH"], "$(SDK_DIR)/include");
    let files = &app.phases[0].files;
    assert_eq!(files.len(), 2);
    assert_eq!(files[0].path.to_str().unwrap(), "Code Files/Hello \"world\".m");
    assert_eq!(files[0].settings["COMPILER_FLAGS"], "-fno-objc-arc");
    assert!(files[1].path.ends_with("Shared/Keep.swift"));
    let resources = &app.phases[1].files;
    assert_eq!(resources.len(), 2);
    assert!(resources[0].path.ends_with("Code Files/en.lproj/Main.strings"));
    assert!(resources[1].path.ends_with("Shared/Images"));
    assert!(ws.to_string().contains("one two config inline cli"));
    assert_eq!(serde_json::to_value(ws).unwrap()["build_order"][0], "Generate");
}

#[test]
fn workspace_shared_scheme_and_test_plan() {
    let dir = fixture(PROJECT);
    let root = dir.path();
    let path = root.join("Demo.xcworkspace");
    let shared = path.join("xcshareddata/xcschemes");
    fs::create_dir_all(&shared).unwrap();
    fs::write(
        shared.join("CI.xcscheme"),
        r#"<Scheme>
        <BuildAction><BuildActionEntries><BuildActionEntry buildForTesting="YES">
        <BuildableReference BlueprintIdentifier="App"/></BuildActionEntry></BuildActionEntries></BuildAction>
        <TestAction buildConfiguration="Debug"><TestPlans>
        <TestPlanReference reference="container:CI.xctestplan" default="YES"/>
        </TestPlans></TestAction></Scheme>"#,
    )
    .unwrap();
    fs::write(path.join("contents.xcworkspacedata"),
        r#"<Workspace><Group location="container:"><FileRef location="group:Demo.xcodeproj"/></Group></Workspace>"#).unwrap();
    let plan = root.join("CI.xctestplan");
    fs::write(
        &plan,
        r#"{"version":1,"configurations":[{"name":"French"}],"testTargets":[{"target":{"name":"Tests"}}]}"#,
    )
    .unwrap();
    let ws = read(path, &Options::default()).unwrap();
    let scheme = &ws.schemes["CI"];
    assert_eq!(scheme.build[0].target, "App");
    assert_eq!(scheme.build[0].actions, ["Testing"]);
    assert_eq!(scheme.configurations["TestAction"], "Debug");
    assert_eq!(scheme.default_test_plan.as_ref(), Some(&plan));
    assert_eq!(ws.test_plans[&plan]["testTargets"][0]["target"]["name"], "Tests");
    fs::write(&plan, "{\n!").unwrap();
    let err = read_test_plan(&plan).unwrap_err();
    assert!(format!("{err:#}").contains("line 2"));
}

#[test]
fn invalid_inputs_have_locations() {
    for (before, after, reason) in [
        ("path=Shared;", "path=Shared", "expected ';'"),
        ("PBXSourcesBuildPhase", "PBXUnknownBuildPhase", "unsupported build phase"),
        ("fileRef=File;", "fileRef=Missing;", "missing object Missing"),
        ("target=Generate;", "target=App;", "target dependency cycle"),
    ] {
        let dir = fixture(&PROJECT.replacen(before, after, 1));
        let error = read(dir.path().join("Demo.xcodeproj"), &Options::default()).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains(reason) && message.contains("Demo.xcodeproj"), "{message}");
        assert!(message.contains("line "));
    }
}

#[test]
fn linked_product_orders_its_producer_without_an_explicit_dependency() {
    let project = PROJECT
        .replace("dependencies=(D,);", "")
        .replace("name=Prepare;", "name=Prepare; productReference=File;")
        .replace("(Sources, Resources,)", "(Sources, Resources, Link,)")
        .replace("Sources = {", "Link = {isa=PBXFrameworksBuildPhase; files=(A,);}; Sources = {");
    let dir = fixture(&project);
    let workspace = read(dir.path().join("Demo.xcodeproj"), &Options::default()).unwrap();
    assert_eq!(workspace.build_order, ["Generate", "App"]);
}

#[test]
fn repeated_assignments_explicit_sdk_and_variable_cycles() {
    let dir = fixture(PROJECT);
    let path = dir.path().join("Demo.xcodeproj");
    let config = dir.path().join("Common.xcconfig");
    fs::write(&config, "FLAGS = $(inherited) base\nNOTES = [one]\n").unwrap();
    let mut options = Options::default();
    options.overrides.insert("SDKROOT".into(), "macosx".into());
    let ws = read(&path, &options).unwrap();
    let t = &ws.projects[0].targets[0];
    assert_eq!(t.settings["FLAGS"], "one two base config inline");
    assert_eq!(t.settings["KEY"], "fallback");
    assert_eq!(t.settings["NOTES"], "[one]");
    assert_eq!(t.phases[0].files.len(), 3);
    fs::write(config, "A = $(B)\nB = $(A)\n").unwrap();
    let message = format!("{:#}", read(path, &options).unwrap_err());
    assert!(message.contains("cyclic"), "{message}");
}

#[test]
fn broken_configs_and_xml_fail_at_the_input() {
    let dir = fixture(PROJECT);
    let root = dir.path();
    for input in ["#include \"No.xcconfig\"", "BROKEN", "A[unknown=foo] = x", "#include \"Common.xcconfig\""]
    {
        fs::write(root.join("Common.xcconfig"), format!("// config\n{input}")).unwrap();
        let err = read(root.join("Demo.xcodeproj"), &Options::default()).unwrap_err();
        assert!(format!("{err:#}").contains("Common.xcconfig:2"));
    }
    let ws = root.join("Bad.xcworkspace");
    fs::create_dir(&ws).unwrap();
    fs::write(ws.join("contents.xcworkspacedata"), "<Workspace>\n<FileRef/> </Workspace>").unwrap();
    let error = read(&ws, &Options::default()).unwrap_err();
    assert!(format!("{error:#}").contains("contents.xcworkspacedata: 2:1"));
}

#[test]
fn conditional_settings_chain_in_dictionary_and_include_order() {
    let project = PROJECT.replace(
        "SDKROOT=iphoneos;",
        r#"SDKROOT=iphoneos;
        "INLINE[sdk=iphoneos*][config=Debug]" = "$(inherited) debug";
        "INLINE[sdk=iphoneos*]" = "$(inherited) device";
        INLINE = base;"#,
    );
    let dir = fixture(&project);
    fs::write(dir.path().join("Common.xcconfig"), "CODE_SIGN_IDENTITY[sdk=iphoneos*] = iPhone Developer\n")
        .unwrap();
    fs::write(
        dir.path().join("App.xcconfig"),
        r#"#include "Common.xcconfig"
CODE_SIGN_IDENTITY = Apple Development
OTHER_LDFLAGS = -ObjC
OTHER_LDFLAGS[sdk=iphoneos*] = $(inherited) -framework UIKit
"#,
    )
    .unwrap();
    let ws = read(dir.path().join("Demo.xcodeproj"), &Options::default()).unwrap();
    let settings = &ws.projects[0].targets[0].settings;
    assert_eq!(settings["OTHER_LDFLAGS"], "-ObjC -framework UIKit");
    assert_eq!(settings["CODE_SIGN_IDENTITY"], "Apple Development");
    assert_eq!(settings["INLINE"], "base device debug");
}

#[test]
fn package_dependencies_are_products_outside_the_target_graph() {
    let project = PROJECT
        .replace("dependencies=(D,);", "dependencies=(D, Tool, Lib,); packageProductDependencies=(Library,);")
        .replace(
            "D = {",
            r#"Tool = {isa=PBXTargetDependency; productRef=Generator;};
        Lib = {isa=PBXTargetDependency; productRef=Library;};
        Generator = {isa=XCSwiftPackageProductDependency; productName=Tool;};
        Library = {isa=XCSwiftPackageProductDependency; productName=Kit;};
        D = {"#,
        );
    let dir = fixture(&project);
    let ws = read(dir.path().join("Demo.xcodeproj"), &Options::default()).unwrap();
    let app = &ws.projects[0].targets[0];
    assert_eq!(app.package_products, ["Kit", "Tool"]);
    assert_eq!(app.dependencies, ["Generate"]);
    assert_eq!(ws.build_order, ["Generate", "App"]);
}

#[test]
fn ui_test_bundles_share_xctest_settings_and_have_no_generated_scheme() {
    let dir = fixture(
        &PROJECT.replace("productType=application", "productType=com.apple.product-type.bundle.ui-testing"),
    );
    let ws = read(dir.path().join("Demo.xcodeproj"), &Options::default()).unwrap();
    assert!(!ws.schemes.contains_key("Demo App"));
    for key in ["OTHER_SWIFT_FLAGS", "LD_RUNPATH_SEARCH_PATHS", "DEBUG_INFORMATION_FORMAT"] {
        assert!(ws.projects[0].targets[0].needs_sdk.contains(key), "{key}");
    }
}

#[test]
fn empty_macros_escape_url_slashes() {
    let dir = fixture(PROJECT);
    fs::write(dir.path().join("Common.xcconfig"), "URL = https:/$()/api.example.com/${}v1 // comment\n")
        .unwrap();
    let ws = read(dir.path().join("Demo.xcodeproj"), &Options::default()).unwrap();
    let app = &ws.projects[0].targets[0];
    assert_eq!(app.settings["URL"], "https://api.example.com/v1");
    assert!(!app.needs_sdk.contains(""));
}
