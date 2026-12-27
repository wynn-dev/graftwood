use crate::{ProjectReader, Settings, pbx::Fields, settings::glob};
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Serialize)]
pub struct Phase {
    pub kind: String,
    pub files: Vec<Input>,
    /// Copy destinations, script bodies, input/output lists and other phase attributes.
    pub attributes: BTreeMap<String, Value>,
}

#[derive(Debug, Serialize)]
pub struct Input {
    pub path: PathBuf,
    #[serde(skip_serializing_if = "Value::is_null")]
    pub settings: Value,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub platforms: Vec<String>,
}

pub(crate) fn platforms(obj: &Value) -> Result<Vec<String>> {
    let mut list = obj.ids("platformFilters")?;
    if let Some(filter) = obj["platformFilter"].as_str() {
        list.push(filter);
    }
    Ok(list.into_iter().map(str::to_owned).collect())
}

pub(crate) fn applies(filters: &[String], settings: &Settings) -> bool {
    let Some(sdk) = settings.get("SDKROOT") else {
        return true;
    };
    let platform = match sdk.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.') {
        "iphoneos" | "iphonesimulator" => "ios",
        "macosx" => "macos",
        "appletvos" | "appletvsimulator" => "tvos",
        "watchos" | "watchsimulator" => "watchos",
        "xros" | "xrsimulator" => "xros",
        _ => return true,
    };
    filters.is_empty() || filters.iter().any(|s| s == platform)
}

fn included(path: &Path, settings: &Settings) -> bool {
    let matches = |key| {
        settings.get(key).is_some_and(|s| {
            s.split_whitespace().any(|p| {
                glob(p, &path.to_string_lossy())
                    || path.file_name().is_some_and(|n| glob(p, &n.to_string_lossy()))
            })
        })
    };
    !matches("EXCLUDED_SOURCE_FILE_NAMES") || matches("INCLUDED_SOURCE_FILE_NAMES")
}

impl ProjectReader<'_> {
    pub(crate) fn path(&self, id: &str) -> Result<PathBuf> {
        let mut current = id;
        let mut path = PathBuf::new();
        for _ in 0..128 {
            let item = self.doc.get(current)?;
            if let Some(p) = item["path"].as_str() {
                path = if path.as_os_str().is_empty() { PathBuf::from(p) } else { Path::new(p).join(path) };
            }
            match item["sourceTree"].as_str().unwrap_or("<group>") {
                "<group>" => match self.parents.get(current) {
                    Some(parent) => current = parent,
                    None => return Ok(path),
                },
                "SOURCE_ROOT" | "<absolute>" => return Ok(path),
                tree => return Ok(Path::new(&format!("$({tree})")).join(path)),
            }
        }
        bail!("{}: cyclic or too deeply nested group", self.doc.at(id))
    }

    pub(crate) fn phases(&self, id: &str, settings: &Settings) -> Result<Vec<Phase>> {
        let target = self.doc.get(id)?;
        let mut phases = vec![];
        for phase_id in target.ids("buildPhases")? {
            let obj = self.doc.get(phase_id)?;
            let kind = match obj.field("isa")? {
                "PBXSourcesBuildPhase" => "sources",
                "PBXResourcesBuildPhase" => "resources",
                "PBXFrameworksBuildPhase" => "frameworks",
                "PBXHeadersBuildPhase" => "headers",
                "PBXCopyFilesBuildPhase" => "copy-files",
                "PBXShellScriptBuildPhase" => "shell-script",
                other => bail!("{}: unsupported build phase {other}", self.doc.at(phase_id)),
            };
            let mut files = vec![];
            for build_id in obj.ids("files")? {
                let build = self.doc.expect(build_id, "PBXBuildFile")?;
                let filters = platforms(build)?;
                if !applies(&filters, settings) {
                    continue;
                }
                let mut paths = vec![];
                if let Some(file) = build["fileRef"].as_str() {
                    let reference = self.doc.get(file).with_context(|| self.doc.at(build_id))?;
                    if reference["isa"] == "PBXVariantGroup" {
                        for child in reference.ids("children")? {
                            paths.push(self.path(child)?);
                        }
                    } else {
                        paths.push(self.path(file)?);
                    }
                } else if let Some(product) = build["productRef"].as_str() {
                    paths.push(self.doc.get(product)?.field("productName")?.into());
                } else {
                    // Xcode ignores empty resource placeholders left after deleting a file.
                    ensure!(
                        kind == "resources" && build.as_object().unwrap().len() == 1,
                        "{}: missing fileRef or productRef",
                        self.doc.at(build_id)
                    );
                }
                for path in paths {
                    if included(&path, settings) {
                        files.push(Input {
                            path,
                            settings: build["settings"].clone(),
                            platforms: filters.clone(),
                        });
                    }
                }
            }
            let attributes = obj
                .as_object()
                .unwrap()
                .iter()
                .filter(|(k, _)| !matches!(k.as_str(), "isa" | "files"))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            phases.push(Phase { kind: kind.to_owned(), files, attributes });
        }
        let groups = target.ids("fileSystemSynchronizedGroups")?;
        for group in &groups {
            self.doc.expect(group, "PBXFileSystemSynchronizedRootGroup")?;
        }
        for (root_id, paths) in &self.folders {
            let group = self.doc.get(root_id)?;
            let member = groups.contains(&root_id.as_str());
            let mut exceptions = vec![];
            for exception in group.ids("exceptions")? {
                let entry = self.doc.expect(exception, "PBXFileSystemSynchronizedBuildFileExceptionSet")?;
                if entry.field("target")? == id {
                    for key in entry.as_object().unwrap().keys() {
                        ensure!(
                            matches!(key.as_str(), "isa" | "target" | "membershipExceptions"),
                            "{}: unsupported synchronized attribute {key}",
                            self.doc.at(exception)
                        );
                    }
                    exceptions.extend(entry.ids("membershipExceptions")?);
                }
            }
            if !member && exceptions.is_empty() {
                continue;
            }
            let base = self.path(root_id)?;
            for rel in paths {
                let localized = rel
                    .components()
                    .filter(|c| !c.as_os_str().to_string_lossy().ends_with(".lproj"))
                    .collect::<PathBuf>();
                let toggled = exceptions.iter().any(|s| {
                    if let Some(name) = s.strip_prefix("/Localized/") {
                        localized == Path::new(name)
                    } else {
                        rel.starts_with(s)
                    }
                });
                if toggled == member {
                    continue;
                }
                let path = base.join(rel);
                if !included(&path, settings) {
                    continue;
                }
                let ext = rel.extension().and_then(|s| s.to_str()).unwrap_or("");
                let kind = match ext {
                    "swift" | "m" | "mm" | "c" | "cc" | "cpp" | "cxx" | "s" | "S" | "metal"
                    | "applescript" | "xcdatamodeld" | "intentdefinition" | "mlmodel" => "sources",
                    "h" | "hh" | "hpp" => "headers",
                    "entitlements" | "xcconfig" | "xctestplan" | "modulemap" if !toggled => {
                        continue;
                    }
                    _ => "resources",
                };
                if let Some(phase) = phases.iter_mut().find(|p| p.kind == kind) {
                    phase.files.push(Input { path, settings: Value::Null, platforms: vec![] });
                } else if kind != "headers" {
                    bail!("{}: no {kind} phase for {}", self.doc.at(id), path.display());
                }
            }
        }
        Ok(phases)
    }
}

/// Descend into source directories, but leave bundles, catalogs and explicit
/// folder references intact. Never follow a directory symlink.
pub(crate) fn walk(base: &Path, rel: &Path, explicit: &[&str], paths: &mut Vec<PathBuf>) -> Result<()> {
    let dir = base.join(rel);
    for entry in fs::read_dir(&dir).with_context(|| dir.display().to_string())? {
        let entry = entry?;
        if entry.file_name().as_encoded_bytes().starts_with(b".") {
            continue;
        }
        let child = rel.join(entry.file_name());
        let ext = child.extension().and_then(|s| s.to_str()).unwrap_or("");
        if entry.file_type()?.is_dir()
            && !explicit.contains(&child.to_string_lossy().as_ref())
            && !matches!(
                ext,
                "xcassets"
                    | "icon"
                    | "bundle"
                    | "framework"
                    | "xcframework"
                    | "xcdatamodeld"
                    | "mlpackage"
                    | "scnassets"
                    | "docc"
                    | "xcodeproj"
                    | "xcworkspace"
            )
            && !entry.path().join("Package.swift").is_file()
        {
            walk(base, &child, explicit, paths)?;
        } else {
            paths.push(child);
        }
    }
    Ok(())
}
