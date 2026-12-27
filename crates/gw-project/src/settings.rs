use crate::{Options, ProjectReader, pbx::Fields, read_text};
use anyhow::{Context, Result, bail, ensure};
use regex::Regex;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::LazyLock,
};

pub type Settings = BTreeMap<String, String>;

struct Assignment {
    key: String,
    selectors: Vec<(String, String)>,
    value: String,
}

impl Assignment {
    fn new(name: &str, value: &str) -> Result<Self> {
        let mut parts = name.split('[');
        let key = parts.next().unwrap().trim();
        ensure!(
            !key.is_empty() && key.chars().all(|c| c.is_alphanumeric() || c == '_'),
            "invalid setting {name:?}"
        );
        let mut selectors = vec![];
        for part in parts {
            let (kind, pattern) = part
                .trim()
                .strip_suffix(']')
                .and_then(|s| s.split_once('='))
                .with_context(|| format!("invalid condition on {name}"))?;
            ensure!(
                matches!(kind, "sdk" | "config" | "arch") && !pattern.is_empty(),
                "unsupported condition on {name}"
            );
            selectors.push((kind.to_owned(), pattern.to_owned()));
        }
        Ok(Self { key: key.to_owned(), selectors, value: value.to_owned() })
    }

    fn matches(&self, sdk: &str, config: &str, options: &Options) -> bool {
        self.selectors.iter().all(|(kind, pattern)| {
            let value = match kind.as_str() {
                "sdk" => sdk,
                "arch" => options.arch.as_deref().unwrap_or(""),
                _ => config,
            };
            !value.is_empty() && glob(pattern, value)
        })
    }
}

pub(crate) fn glob(pattern: &str, value: &str) -> bool {
    if !pattern.contains(['*', '?']) {
        return pattern == value;
    }
    let pattern = regex::escape(pattern).replace("\\*", ".*").replace("\\?", ".");
    Regex::new(&format!("^{pattern}$")).is_ok_and(|r| r.is_match(value))
}

fn include(path: &Path, depth: usize, out: &mut Vec<Assignment>) -> Result<()> {
    ensure!(depth < 48, "xcconfig include cycle or too deep at {}", path.display());
    let text = read_text(path)?;
    let mut pending = String::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.split("//").next().unwrap().trim_end();
        if let Some(prefix) = line.strip_suffix('\\') {
            pending.push_str(prefix);
            continue;
        }
        pending.push_str(line);
        let line = pending.trim();
        let location = || format!("{}:{}", path.display(), i + 1);
        if let Some(rest) = line.strip_prefix("#include") {
            let optional = rest.starts_with('?');
            let name = rest.trim_start_matches('?').trim().trim_end_matches(';');
            let name = name
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .with_context(|| format!("{}: expected quoted include path", location()))?;
            let child = path.parent().unwrap().join(name);
            if !optional || child.try_exists()? {
                include(&child, depth + 1, out).with_context(location)?;
            }
        } else if !line.is_empty() {
            let mut in_condition = false;
            let pos = line
                .find(|c| {
                    match c {
                        '[' => in_condition = true,
                        ']' => in_condition = false,
                        _ => {}
                    }
                    c == '=' && !in_condition
                })
                .with_context(|| format!("{}: expected setting = value", location()))?;
            let value = line[pos + 1..].trim().trim_end_matches(';').trim();
            out.push(Assignment::new(&line[..pos], value).with_context(location)?);
        }
        pending.clear();
    }
    ensure!(pending.is_empty(), "{}:{}: incomplete continuation", path.display(), text.lines().count());
    Ok(())
}

impl ProjectReader<'_> {
    fn layers(&self, owner: &Value, config: &str, layers: &mut Vec<Vec<Assignment>>) -> Result<()> {
        let ids = self.configurations(owner)?;
        let id = ids
            .into_iter()
            .find(|id| self.doc.data["objects"][id]["name"] == config)
            .with_context(|| format!("missing configuration {config}"))?;
        let cfg = self.doc.expect(id, "XCBuildConfiguration")?;
        let mut base = vec![];
        if let Some(id) = cfg["baseConfigurationReference"].as_str() {
            include(&self.root.join(self.path(id)?), 0, &mut base)?;
        } else if let Some(id) = cfg["baseConfigurationReferenceAnchor"].as_str() {
            let path =
                self.root.join(self.path(id)?).join(cfg.field("baseConfigurationReferenceRelativePath")?);
            include(&path, 0, &mut base)?;
        }
        layers.push(base);
        let mut inline = vec![];
        for (key, value) in cfg["buildSettings"]
            .as_object()
            .with_context(|| format!("{}: expected buildSettings dictionary", self.doc.at(id)))?
        {
            let value = if value.is_array() {
                cfg["buildSettings"].ids(key)?.join(" ")
            } else {
                cfg["buildSettings"].field(key)?.to_owned()
            };
            inline.push(Assignment::new(key, &value).with_context(|| self.doc.at(id))?);
        }
        layers.push(inline);
        Ok(())
    }

    pub(crate) fn resolve(&self, target: &Value, config: &str) -> Result<(Settings, BTreeSet<String>)> {
        let options = self.options;
        let mut layers = vec![];
        self.layers(self.project, config, &mut layers)?;
        self.layers(target, config, &mut layers)?;
        layers.push(options.overrides.iter().map(|(k, v)| Assignment::new(k, v)).collect::<Result<_>>()?);
        let sdk = layers
            .iter()
            .flatten()
            .rev()
            .find(|a| a.key == "SDKROOT" && a.selectors.is_empty())
            .map(|a| a.value.as_str())
            .filter(|v| *v != "auto")
            .or(options.default_sdk.as_deref())
            .unwrap_or("");
        let mut needs = BTreeSet::new();
        let mut raw = Settings::from([
            ("TARGET_NAME".into(), target.field("name")?.to_owned()),
            ("PROJECT_NAME".into(), self.name.to_owned()),
            ("SRCROOT".into(), self.root.display().to_string()),
            ("PROJECT_DIR".into(), self.root.display().to_string()),
            ("CONFIGURATION".into(), config.to_owned()),
        ]);
        if sdk.is_empty() {
            needs.insert("SDKROOT".into());
        } else {
            raw.insert("SDKROOT".into(), sdk.to_owned());
        }
        for layer in &layers {
            // A matching conditional replaces the unconditional assignment in the same layer.
            let mut selected = BTreeMap::new();
            for a in layer {
                if a.selectors
                    .iter()
                    .any(|(k, _)| k == "sdk" && sdk.is_empty() || k == "arch" && options.arch.is_none())
                {
                    needs.insert(a.key.clone());
                }
                if !a.matches(sdk, config, options) {
                    continue;
                }
                selected
                    .entry(&a.key)
                    .and_modify(|rank: &mut usize| *rank = (*rank).max(a.selectors.len()))
                    .or_insert(a.selectors.len());
            }
            for a in layer {
                let key = &a.key;
                if selected.get(key) != Some(&a.selectors.len()) || !a.matches(sdk, config, options) {
                    continue;
                }
                let prior = raw.get(key).map_or("", String::as_str);
                let mut value = a.value.clone();
                for name in ["inherited", key] {
                    for marker in [format!("$({name})"), format!("${{{name}}}")] {
                        let count = value.matches(&marker).count();
                        if count == 0 {
                            continue;
                        }
                        if !raw.contains_key(key) {
                            needs.insert(key.clone());
                        }
                        ensure!(
                            prior.len().saturating_mul(count) < 1024 * 1024,
                            "expanded setting {key} too large"
                        );
                        value = value.replace(&marker, prior);
                    }
                }
                if key == "SDKROOT" && value == "auto" && !sdk.is_empty() {
                    value = sdk.to_owned();
                }
                raw.insert(key.clone(), value.trim().to_owned());
            }
        }
        let mut resolved = Settings::new();
        for key in raw.keys() {
            expand(key, &raw, &mut resolved, &mut needs, &mut vec![])?;
        }
        // The SDK selector is useful on Linux. Its actual path, deployment defaults
        // and supported architectures must come from the selected installation.
        for key in [
            "SDK_DIR",
            "SDK_VERSION",
            "PLATFORM_NAME",
            "PLATFORM_DIR",
            "DEVELOPER_DIR",
            "TOOLCHAIN_DIR",
            "ARCHS",
            "SUPPORTED_PLATFORMS",
        ] {
            if !resolved.contains_key(key) {
                needs.insert(key.into());
            }
        }
        if target["productType"].as_str().is_some_and(|t| t.ends_with("-test")) {
            needs.extend(
                ["OTHER_SWIFT_FLAGS", "LD_RUNPATH_SEARCH_PATHS", "DEBUG_INFORMATION_FORMAT"]
                    .map(str::to_owned),
            );
        }
        if resolved.get("ENABLE_PREVIEWS").is_some_and(|s| s == "YES")
            && resolved.get("SWIFT_OPTIMIZATION_LEVEL").is_some_and(|s| s != "-Onone")
        {
            needs.insert("ENABLE_PREVIEWS".into());
        }
        Ok((resolved, needs))
    }
}

static VARIABLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\$\(([^()]+)\)|\$\{([^{}]+)\}").unwrap());

fn expand(
    key: &str,
    raw: &Settings,
    resolved: &mut Settings,
    needs: &mut BTreeSet<String>,
    stack: &mut Vec<String>,
) -> Result<String> {
    if let Some(s) = resolved.get(key) {
        return Ok(s.clone());
    }
    ensure!(stack.len() < 64 && !stack.iter().any(|s| s == key), "cyclic or too deeply nested setting {key}");
    stack.push(key.to_owned());
    let text = &raw[key];
    let mut result = String::new();
    let mut cursor = 0;
    for m in VARIABLE.captures_iter(text) {
        let token = m.get(0).unwrap();
        result.push_str(&text[cursor..token.start()]);
        let mut parts = m.get(1).or_else(|| m.get(2)).unwrap().as_str().split(':');
        let name = parts.next().unwrap();
        if raw.contains_key(name) {
            let mut value = expand(name, raw, resolved, needs, stack)?;
            for modifier in parts {
                value = match modifier {
                    "lower" => value.to_lowercase(),
                    "upper" => value.to_uppercase(),
                    "identifier" | "c99extidentifier" => value.replace(|c: char| !c.is_alphanumeric(), "_"),
                    "rfc1034identifier" => {
                        value.replace(|c: char| !c.is_ascii_alphanumeric() && c != '.', "-")
                    }
                    _ => bail!("unsupported modifier {modifier} in {key}"),
                };
            }
            result.push_str(&value);
        } else {
            needs.insert(name.to_owned());
            result.push_str(token.as_str());
        }
        ensure!(result.len() < 1024 * 1024, "expanded setting {key} too large");
        cursor = token.end();
    }
    result.push_str(&text[cursor..]);
    stack.pop();
    resolved.insert(key.to_owned(), result.clone());
    Ok(result)
}
