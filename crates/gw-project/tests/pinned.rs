//! Fetch with tests/fetch.sh. The normal offline suite needs no network.
use gw_project::{Options, read};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

#[test]
#[ignore = "requires pinned checkouts, see tests/fetch.sh"]
fn xcode_27_3() {
    let dir = PathBuf::from(std::env::var_os("GW_FIXTURES").expect("set GW_FIXTURES"));
    for snapshot in [include_str!("NetNewsWire.json"), include_str!("IceCubesApp.json")] {
        let reference: Value = serde_json::from_str(snapshot).unwrap();
        let name = reference["name"].as_str().unwrap();
        let path = dir.join(name).join(format!("{name}.xcodeproj"));
        for config in ["Debug", "Release"] {
            let mut options = Options {
                configuration: Some(config.into()),
                default_sdk: Some("macosx".into()),
                checkouts: Some(dir.join("packages")),
                ..Default::default()
            };
            options.overrides.insert("CURRENT_PROJECT_VERSION".into(), "9999".into());
            if name == "IceCubesApp" {
                options.overrides.insert("SDKROOT".into(), "iphoneos".into());
            }
            let workspace = read(&path, &options).unwrap();
            let project = &workspace.projects[0];
            assert_eq!(json!(project.configurations), reference["configurations"]);
            assert_eq!(
                json!(project.targets.iter().map(|t| &t.name).collect::<Vec<_>>()),
                reference["targets"]
            );
            assert_eq!(json!(workspace.schemes.keys().collect::<Vec<_>>()), reference["schemes"]);
            assert!(!workspace.pins.is_empty());
            assert!(project.packages.iter().any(|p| p.location.starts_with("https://")));
            let mut compared = 0;
            let mut differences = 0;
            for t in &project.targets {
                let phases: Vec<_> = t
                    .phases
                    .iter()
                    .filter(|p| !p.files.is_empty())
                    .map(|p| {
                        let mut paths: Vec<_> = p.files.iter().map(|f| f.path.to_str().unwrap()).collect();
                        paths.sort_unstable();
                        let fingerprint = format!("{:x}", Sha256::digest(paths.join("\n")));
                        json!([p.kind, paths.len(), fingerprint])
                    })
                    .collect();
                assert_eq!(json!(phases), reference["phases"][&t.name], "{} file membership", t.name);
                for part in ["*", t.name.as_str()] {
                    for (key, value) in reference[config][part].as_object().unwrap() {
                        compared += 1;
                        let actual = &t.settings[key];
                        let expected = value.as_str().unwrap();
                        if actual == expected {
                            continue;
                        }
                        // Check both sides of each measured toolchain contribution.
                        assert!(
                            t.needs_sdk.contains(key),
                            "{} {config} {key}: {actual:?} != {expected:?}",
                            t.name
                        );
                        let effective = match (t.name.as_str(), config, key.as_str()) {
                            ("NetNewsWireTests" | "NetNewsWire-iOSTests", _, "OTHER_SWIFT_FLAGS") => {
                                format!("{actual} -plugin-path $(TESTING_PLUGINS)")
                            }
                            ("NetNewsWireTests", _, "LD_RUNPATH_SEARCH_PATHS") => {
                                format!("@loader_path/../Frameworks {actual}")
                            }
                            ("NetNewsWire-iOSTests", _, "LD_RUNPATH_SEARCH_PATHS") => {
                                format!("@loader_path/Frameworks {actual} @executable_path/Frameworks")
                            }
                            ("NetNewsWire-iOSTests", "Debug", "DEBUG_INFORMATION_FORMAT")
                                if actual == "dwarf" =>
                            {
                                "dwarf-with-dsym".to_owned()
                            }
                            ("IceCubesApp", "Release", "ENABLE_PREVIEWS") if actual == "YES" => {
                                "NO".to_owned()
                            }
                            _ => panic!("{} {config} {key}: {actual:?} != {expected:?}", t.name),
                        };
                        assert_eq!(effective, expected);
                        differences += 1;
                    }
                }
            }
            println!("{name} {config}: {compared} settings, {differences} toolchain differences");
            let totals = match (name, config) {
                ("NetNewsWire", "Debug") => (679, 5),
                ("NetNewsWire", "Release") => (651, 4),
                ("IceCubesApp", "Debug") => (432, 0),
                ("IceCubesApp", "Release") => (416, 1),
                _ => unreachable!(),
            };
            assert_eq!((compared, differences), totals);
        }
    }
}
