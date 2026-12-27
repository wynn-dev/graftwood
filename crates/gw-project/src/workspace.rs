use crate::{Options, Project, Target, read_project, read_text};
use anyhow::{Context, Result, bail, ensure};
use regex::Regex;
use roxmltree::{Document, Node};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs,
    path::{Path, PathBuf},
    sync::LazyLock,
};

#[derive(Debug, Serialize, Default)]
pub struct Workspace {
    pub projects: Vec<Project>,
    pub schemes: indexmap::IndexMap<String, Scheme>,
    pub test_plans: BTreeMap<PathBuf, Value>,
    pub pins: Vec<Value>,
    /// Project target identifiers in prerequisite-first order.
    pub build_order: Vec<String>,
}

#[derive(Debug, Serialize, Default)]
pub struct Scheme {
    pub generated: bool,
    pub configurations: BTreeMap<String, String>,
    pub build: Vec<BuildEntry>,
    pub tests: Vec<String>,
    pub auto_test_plan: bool,
    pub test_plans: Vec<PathBuf>,
    pub default_test_plan: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
pub struct BuildEntry {
    pub target: String,
    pub actions: Vec<String>,
}

pub fn read_test_plan(path: impl AsRef<Path>) -> Result<Value> {
    let path = path.as_ref();
    let plan: Value = serde_json::from_str(&read_text(path)?).with_context(|| path.display().to_string())?;
    ensure!(
        plan["version"] == 1 && plan["configurations"].is_array() && plan["testTargets"].is_array(),
        "{}:1: expected a version 1 test plan with configurations and testTargets",
        path.display()
    );
    Ok(plan)
}

fn attribute<'a>(node: Node<'a, '_>, key: &str) -> Result<&'a str> {
    node.attribute(key).with_context(|| {
        format!(
            "{}: missing {key} in {}",
            node.document().text_pos_at(node.range().start),
            node.tag_name().name()
        )
    })
}

fn members(node: Node<'_, '_>, base: &Path, container: &Path, projects: &mut Vec<PathBuf>) -> Result<()> {
    for child in node.children().filter(Node::is_element) {
        let loc = attribute(child, "location")?;
        let path = match loc.split_once(':') {
            Some(("group", p)) => base.join(p),
            Some(("container", p)) => container.join(p),
            Some(("absolute", p)) => PathBuf::from(p),
            Some(("self", "")) => container.to_owned(),
            _ => bail!(
                "{}: unsupported workspace location {loc}",
                child.document().text_pos_at(child.range().start)
            ),
        };
        match child.tag_name().name() {
            "Group" => members(child, &path, container, projects)?,
            "FileRef" => {
                if path.extension().is_some_and(|s| s == "xcodeproj") {
                    projects.push(path);
                }
            }
            other => bail!(
                "{}: unsupported workspace element {other}",
                child.document().text_pos_at(child.range().start)
            ),
        }
    }
    Ok(())
}

impl Workspace {
    fn schemes(&mut self, container: &Path, root: &Path) -> Result<()> {
        let dir = container.join("xcshareddata/xcschemes");
        if !dir.try_exists()? {
            return Ok(());
        }
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if path.extension().is_some_and(|s| s == "xcscheme") {
                self.scheme(&path, root).with_context(|| path.display().to_string())?;
            }
        }
        Ok(())
    }

    fn scheme(&mut self, path: &Path, root: &Path) -> Result<()> {
        let text = read_text(path)?;
        let doc = Document::parse(&text)?;
        ensure!(doc.root_element().has_tag_name("Scheme"), "line 1: expected Scheme");
        let mut scheme = Scheme::default();
        for node in doc.descendants().filter(Node::is_element) {
            if let Some(config) = node.attribute("buildConfiguration") {
                scheme.configurations.insert(node.tag_name().name().into(), config.into());
            }
            match node.tag_name().name() {
                "TestAction" => {
                    scheme.auto_test_plan = node.attribute("shouldAutocreateTestPlan") == Some("YES")
                }
                "BuildActionEntry" | "TestableReference" => {
                    let reference =
                        node.children().find(|c| c.has_tag_name("BuildableReference")).with_context(
                            || format!("{}: missing BuildableReference", doc.text_pos_at(node.range().start)),
                        )?;
                    let target = attribute(reference, "BlueprintIdentifier")?.to_owned();
                    if node.has_tag_name("TestableReference") {
                        if node.attribute("skipped") != Some("YES") {
                            scheme.tests.push(target);
                        }
                    } else {
                        let actions = node
                            .attributes()
                            .filter(|a| a.value() == "YES")
                            .filter_map(|a| a.name().strip_prefix("buildFor").map(str::to_owned))
                            .collect();
                        scheme.build.push(BuildEntry { target, actions });
                    }
                }
                "TestPlanReference" => {
                    let reference = attribute(node, "reference")?;
                    let plan = root.join(reference.strip_prefix("container:").with_context(|| {
                        format!("{}: unsupported test plan {reference}", doc.text_pos_at(node.range().start))
                    })?);
                    if node.attribute("default") == Some("YES") {
                        scheme.default_test_plan = Some(plan.clone());
                    }
                    self.test_plans.insert(plan.clone(), read_test_plan(&plan)?);
                    scheme.test_plans.push(plan);
                }
                _ => {}
            }
        }
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        self.schemes.insert(name, scheme);
        Ok(())
    }

    fn generate(&mut self, name: &str, id: &str) {
        self.schemes.entry(name.into()).or_insert_with(|| Scheme {
            generated: true,
            build: vec![BuildEntry { target: id.into(), actions: vec![] }],
            ..Default::default()
        });
    }

    fn packages(&mut self, project: &Project) -> Result<()> {
        // Only literal local products. Never run Swift code from a checkout.
        static PRODUCT: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r#"\.(?:library|executable)\s*\(\s*name\s*:\s*"([^"]+)""#).unwrap());
        static TEST: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r#"\.testTarget\s*\(\s*name\s*:\s*"([^"]+)""#).unwrap());
        for package in &project.packages {
            if !package.requirement.is_null() {
                continue;
            }
            let root = project.root.join(&package.location);
            let manifest = read_text(&root.join("Package.swift"))?;
            for m in PRODUCT.captures_iter(&manifest) {
                self.generate(&m[1], &m[1]);
            }
            self.schemes(&root.join(".swiftpm/xcode"), &root)?;
            // Shared product schemes requesting automatic test plans expose the package tests separately.
            if PRODUCT.captures_iter(&manifest).any(|m| self.schemes[&m[1]].auto_test_plan) {
                for m in TEST.captures_iter(&manifest) {
                    self.schemes.entry(m[1].into()).or_insert_with(|| Scheme {
                        generated: true,
                        tests: vec![m[1].into()],
                        ..Default::default()
                    });
                }
            }
        }
        Ok(())
    }

    /// Return the transitive build inputs for the selected project targets.
    pub fn ordered_targets(&self, roots: &[&str]) -> Result<Vec<&Target>> {
        let all: BTreeMap<_, _> =
            self.projects.iter().flat_map(|p| &p.targets).map(|t| (t.id.as_str(), t)).collect();
        ensure!(
            all.len() == self.projects.iter().map(|p| p.targets.len()).sum::<usize>(),
            "duplicate target identifier"
        );
        let mut result = vec![];
        let mut done = BTreeSet::new();
        let mut active = BTreeSet::new();
        for root in roots {
            let mut queue = vec![(*root, false)];
            while let Some((id, visited)) = queue.pop() {
                if done.contains(id) {
                    continue;
                }
                let target = *all.get(id).with_context(|| format!("missing target dependency {id}"))?;
                if visited {
                    result.push(target);
                    done.insert(id);
                    active.remove(id);
                } else {
                    ensure!(
                        active.insert(id),
                        "{}: target dependency cycle at {}",
                        target.location,
                        target.name
                    );
                    for dep in &target.dependencies {
                        ensure!(
                            all.contains_key(dep.as_str()),
                            "{}: missing target dependency {dep}",
                            target.location
                        );
                    }
                    queue.push((id, true));
                    queue.extend(target.dependencies.iter().rev().map(|s| (s.as_str(), false)));
                }
            }
        }
        Ok(result)
    }
}

/// Read project settings, phases, shared schemes, package references and test plans.
pub fn read(path: impl AsRef<Path>, options: &Options) -> Result<Workspace> {
    let path = path.as_ref().canonicalize().with_context(|| path.as_ref().display().to_string())?;
    let parent = path.parent().context("missing parent directory")?;
    let mut result = Workspace::default();
    let mut paths = vec![];
    let workspace = match path.extension().and_then(|s| s.to_str()) {
        Some("xcodeproj") => {
            paths.push(path.clone());
            path.join("project.xcworkspace")
        }
        Some("xcworkspace") => {
            let file = path.join("contents.xcworkspacedata");
            let text = read_text(&file)?;
            let doc = Document::parse(&text).with_context(|| file.display().to_string())?;
            ensure!(doc.root_element().has_tag_name("Workspace"), "{}:1: expected Workspace", file.display());
            members(doc.root_element(), parent, parent, &mut paths)
                .with_context(|| file.display().to_string())?;
            path.clone()
        }
        _ => bail!("{}: expected .xcodeproj or .xcworkspace", path.display()),
    };
    let lock = workspace.join("xcshareddata/swiftpm/Package.resolved");
    if lock.try_exists()? {
        let pins: Value =
            serde_json::from_str(&read_text(&lock)?).with_context(|| lock.display().to_string())?;
        let entries = pins["pins"]
            .as_array()
            .or_else(|| pins["object"]["pins"].as_array())
            .with_context(|| format!("{}:1: missing pins", lock.display()))?;
        for entry in entries {
            if let (Some(dir), Some(name)) = (&options.checkouts, entry["identity"].as_str()) {
                let root = dir.join(name);
                result.schemes(&root.join(".swiftpm/xcode"), &root)?;
            }
            result.pins.push(entry.clone());
        }
    }
    for path in paths {
        let project = read_project(&path, options)?;
        result.packages(&project)?;
        result.schemes(&path, &project.root)?;
        for target in &project.targets {
            if crate::is_test_bundle(&target.product_type) {
                continue;
            }
            if target.product_type.ends_with("app-extension")
                && let Some(file) = target.settings.get("INFOPLIST_FILE")
                && fs::read_to_string(project.root.join(file))
                    .is_ok_and(|s| s.contains("<string>com.apple.Safari.extension</string>"))
            {
                continue;
            }
            result.generate(&target.name, &target.id);
        }
        result.projects.push(project);
    }
    result.schemes(&workspace, parent)?;
    result.schemes.sort_by_cached_key(|name, _| name.to_lowercase());
    let roots: Vec<_> =
        result.projects.iter().flat_map(|p| p.targets.iter().map(|t| t.id.as_str())).collect();
    result.build_order = result
        .ordered_targets(&roots)
        .with_context(|| path.display().to_string())?
        .iter()
        .map(|t| t.id.clone())
        .collect();
    Ok(result)
}

impl fmt::Display for Workspace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for p in &self.projects {
            writeln!(f, "{} ({})  configurations {}", p.name, p.configuration, p.configurations.join(", "))?;
            for package in &p.packages {
                write!(f, "  package {}", package.location)?;
                if !package.requirement.is_null() {
                    write!(f, " {}", package.requirement)?;
                }
                writeln!(f)?;
            }
            for t in &p.targets {
                writeln!(f, "  {} [{}]  dependencies {}", t.name, t.id, t.dependencies.join(", "))?;
                for product in &t.package_products {
                    writeln!(f, "    package product {product}")?;
                }
                for (key, value) in &t.settings {
                    writeln!(f, "    {key} = {value}")?;
                }
                for key in &t.needs_sdk {
                    writeln!(f, "    {key} needs SDK or toolchain settings")?;
                }
                for phase in &t.phases {
                    writeln!(f, "    {}", phase.kind)?;
                    for input in &phase.files {
                        write!(f, "      {}", input.path.display())?;
                        if !input.settings.is_null() {
                            write!(f, " {}", input.settings)?;
                        }
                        writeln!(f)?;
                    }
                }
            }
        }
        for pin in &self.pins {
            writeln!(f, "pinned package {pin}")?;
        }
        for (name, scheme) in &self.schemes {
            writeln!(f, "scheme {name}")?;
            for (action, configuration) in &scheme.configurations {
                writeln!(f, "  {action} {configuration}")?;
            }
            for entry in &scheme.build {
                writeln!(f, "  build {} {}", entry.target, entry.actions.join(", "))?;
            }
            for test in &scheme.tests {
                writeln!(f, "  test {test}")?;
            }
            for plan in &scheme.test_plans {
                let marker = if scheme.default_test_plan.as_ref() == Some(plan) { " (default)" } else { "" };
                writeln!(f, "  test plan {}{marker}", plan.display())?;
            }
        }
        for (path, plan) in &self.test_plans {
            writeln!(f, "test plan {}  {plan}", path.display())?;
        }
        writeln!(f, "build order {}", self.build_order.join(" -> "))
    }
}
