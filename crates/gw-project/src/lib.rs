//! Read an Xcode project or workspace without executing its scripts or package manifests.
mod files;
mod pbx;
mod settings;
mod workspace;

use anyhow::{Context, Result, bail, ensure};
use pbx::{Document, Fields};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

pub use files::{Input, Phase};
pub use settings::Settings;
pub use workspace::{BuildEntry, Scheme, Workspace, read, read_test_plan};

#[derive(Default)]
pub struct Options {
    pub configuration: Option<String>,
    /// Destination used if the project does not select an SDK. Override SDKROOT to force one.
    pub default_sdk: Option<String>,
    pub arch: Option<String>,
    pub overrides: Settings,
    /// Optional directory of existing SwiftPM checkouts, for their shared schemes.
    pub checkouts: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
pub struct Project {
    pub name: String,
    pub root: PathBuf,
    pub configurations: Vec<String>,
    pub configuration: String,
    pub targets: Vec<Target>,
    pub packages: Vec<Package>,
}

#[derive(Debug, Serialize)]
pub struct Package {
    pub location: String,
    pub requirement: Value,
}

#[derive(Debug, Serialize)]
pub struct Target {
    #[serde(skip)]
    location: String,
    pub id: String,
    pub name: String,
    pub product_type: String,
    pub product: Option<PathBuf>,
    /// Blueprint identifiers, including cross-project target proxies.
    pub dependencies: Vec<String>,
    pub package_products: Vec<String>,
    pub settings: Settings,
    /// External settings or project values requiring SDK/toolchain contributions.
    pub needs_sdk: BTreeSet<String>,
    pub phases: Vec<Phase>,
}

fn is_test_bundle(product_type: &str) -> bool {
    product_type.ends_with("-test") || product_type == "com.apple.product-type.bundle.ui-testing"
}

fn read_text(path: &Path) -> Result<String> {
    fs::read_to_string(path).with_context(|| path.display().to_string())
}

struct ProjectReader<'a> {
    doc: &'a Document,
    project: &'a Value,
    root: &'a Path,
    name: &'a str,
    options: &'a Options,
    parents: BTreeMap<String, String>,
    folders: BTreeMap<String, Vec<PathBuf>>,
}

impl<'a> ProjectReader<'a> {
    fn configurations(&self, owner: &Value) -> Result<Vec<&'a str>> {
        let list = self.doc.expect(owner.field("buildConfigurationList")?, "XCConfigurationList")?;
        let ids = list.ids("buildConfigurations")?;
        ensure!(!ids.is_empty(), "empty configuration list");
        for id in &ids {
            self.doc.expect(id, "XCBuildConfiguration")?.field("name")?;
        }
        Ok(ids)
    }

    fn target(&self, id: &str, config: &str) -> Result<Target> {
        let t = self.doc.get(id)?;
        let kind = t.field("isa")?;
        ensure!(matches!(kind, "PBXNativeTarget" | "PBXAggregateTarget"), "unsupported target {kind}");
        ensure!(t.ids("buildRules")?.is_empty(), "custom build rules are unsupported");
        let (settings, needs_sdk) = self.resolve(t, config)?;
        let mut dependencies = vec![];
        let mut products = t.ids("packageProductDependencies")?;
        for dep in t.ids("dependencies")? {
            let item = self.doc.expect(dep, "PBXTargetDependency")?;
            if !files::applies(&files::platforms(item)?, &settings) {
                continue;
            }
            if let Some(product) = item["productRef"].as_str() {
                if !products.contains(&product) {
                    products.push(product);
                }
                continue;
            }
            let target = if let Some(target) = item["target"].as_str() {
                target
            } else {
                let proxy = self.doc.expect(item.field("targetProxy")?, "PBXContainerItemProxy")?;
                proxy.field("remoteGlobalIDString")?
            };
            dependencies.push(target.to_owned());
        }
        let phases = self.phases(id, &settings)?;
        // A linked product may be the only reference to its producing target.
        // Use the PBX reference identity, since two targets can share an output name.
        for phase in t.ids("buildPhases")? {
            let phase = self.doc.get(phase)?;
            if phase["isa"] != "PBXFrameworksBuildPhase" {
                continue;
            }
            for file in phase.ids("files")? {
                let file = self.doc.get(file)?;
                if let Some(reference) = file["fileRef"].as_str()
                    && files::applies(&files::platforms(file)?, &settings)
                    && let Some(producer) = self
                        .project
                        .ids("targets")?
                        .into_iter()
                        .find(|other| self.doc.data["objects"][other]["productReference"] == reference)
                    && !dependencies.iter().any(|d| d == producer)
                {
                    dependencies.push(producer.to_owned());
                }
            }
        }
        let mut package_products = vec![];
        for product in products {
            package_products.push(
                self.doc.expect(product, "XCSwiftPackageProductDependency")?.field("productName")?.to_owned(),
            );
        }
        Ok(Target {
            location: format!("{}.xcodeproj/project.pbxproj: {}", self.name, self.doc.at(id)),
            id: id.into(),
            name: t.field("name")?.into(),
            product_type: t["productType"].as_str().unwrap_or(kind).into(),
            product: t["productReference"].as_str().map(|p| self.path(p)).transpose()?,
            dependencies,
            package_products,
            phases,
            settings,
            needs_sdk,
        })
    }

    fn finish(mut self) -> Result<Project> {
        let objects = self.doc.data["objects"].as_object().context("missing objects dictionary")?;
        self.doc.expect(self.project.field("mainGroup")?, "PBXGroup")?;
        for (id, item) in objects {
            for child in item.ids("children")? {
                self.doc.get(child).with_context(|| self.doc.at(id))?;
                self.parents.insert(child.into(), id.clone());
            }
        }
        let mut packages = vec![];
        let mut local = BTreeSet::new();
        for id in self.project.ids("packageReferences")? {
            let item = self.doc.get(id)?;
            match item.field("isa")? {
                "XCLocalSwiftPackageReference" => {
                    local.insert(PathBuf::from(item.field("relativePath")?));
                }
                "XCRemoteSwiftPackageReference" => {
                    ensure!(
                        item["requirement"].is_object(),
                        "{}: missing package requirement",
                        self.doc.at(id)
                    );
                    packages.push(Package {
                        location: item.field("repositoryURL")?.into(),
                        requirement: item["requirement"].clone(),
                    })
                }
                kind => bail!("{}: unsupported package reference {kind}", self.doc.at(id)),
            }
        }
        for (id, item) in objects {
            match item.field("isa").with_context(|| self.doc.at(id))? {
                "PBXFileSystemSynchronizedRootGroup" => {
                    item.field("path").with_context(|| self.doc.at(id))?;
                    ensure!(
                        item["explicitFileTypes"].as_object().is_none_or(|o| o.is_empty()),
                        "{}: explicit synchronized file types are unsupported",
                        self.doc.at(id)
                    );
                    let base = self.path(id)?;
                    let mut paths = vec![];
                    files::walk(
                        &self.root.join(&base),
                        Path::new(""),
                        &item.ids("explicitFolders")?,
                        &mut paths,
                    )
                    .with_context(|| self.doc.at(id))?;
                    paths.sort();
                    for path in &paths {
                        if self.root.join(&base).join(path).join("Package.swift").is_file() {
                            local.insert(base.join(path));
                        }
                    }
                    self.folders.insert(id.clone(), paths);
                }
                "PBXFileReference" => {
                    let path = self.path(id)?;
                    if self.root.join(&path).join("Package.swift").is_file() {
                        local.insert(path);
                    }
                }
                _ => {}
            }
        }
        packages.extend(
            local
                .into_iter()
                .map(|path| Package { location: path.display().to_string(), requirement: Value::Null }),
        );
        let list = self.doc.get(self.project.field("buildConfigurationList")?)?;
        let configurations = self
            .configurations(self.project)?
            .iter()
            .map(|id| Ok(self.doc.get(id)?.field("name")?.to_owned()))
            .collect::<Result<Vec<_>>>()?;
        let config = self
            .options
            .configuration
            .as_deref()
            .or(list["defaultConfigurationName"].as_str())
            .unwrap_or(&configurations[0]);
        ensure!(configurations.iter().any(|s| s == config), "unknown configuration {config}");
        let mut targets = vec![];
        ensure!(self.project["targets"].is_array(), "missing targets array");
        for id in self.project.ids("targets")? {
            targets.push(self.target(id, config).with_context(|| self.doc.at(id))?);
        }
        Ok(Project {
            name: self.name.into(),
            root: self.root.into(),
            configuration: config.into(),
            configurations,
            targets,
            packages,
        })
    }
}

fn read_project(path: &Path, options: &Options) -> Result<Project> {
    let file = path.join("project.pbxproj");
    let doc = Document::parse(&read_text(&file)?).with_context(|| file.display().to_string())?;
    let root_id = doc.data.field("rootObject").with_context(|| format!("{}:1", file.display()))?;
    let project = doc.expect(root_id, "PBXProject").with_context(|| file.display().to_string())?;
    let parent = path.parent().context("missing project parent")?;
    let root = match project["projectDirPath"].as_str() {
        None | Some("") => parent.to_owned(),
        Some(dir) => parent.join(dir),
    };
    let name = path.file_stem().and_then(|s| s.to_str()).context("invalid project name")?;
    ProjectReader {
        doc: &doc,
        root: &root,
        name,
        project,
        options,
        parents: BTreeMap::new(),
        folders: BTreeMap::new(),
    }
    .finish()
    .with_context(|| format!("{}: {}", file.display(), doc.at(root_id)))
}
