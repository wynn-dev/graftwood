//! `_CodeSignature/CodeResources`: the list of everything in a bundle besides its program.
//!
//! Which files count follows the rules that Apple's `codesign` writes into every Mac bundle.
//! TN3126 and the Code Signing Guide describe them; the text below is part of its output.

use std::collections::BTreeMap;

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use plist::Value;

use crate::error::{Error, Result};

const HEAD: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
";
const RULES: &str = include_str!("rules.txt");

/// How the seal treats a file or folder, by its path inside the bundle.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Place {
    /// Hashed. Translations are optional: people may delete them.
    File {
        optional: bool,
    },
    /// Must be code with a signature of its own.
    Nested,
    Omitted,
}

const NESTED_FOLDERS: [&str; 10] = [
    "Frameworks/",
    "SharedFrameworks/",
    "PlugIns/",
    "Plug-ins/",
    "XPCServices/",
    "Helpers/",
    "MacOS/",
    "Library/Automator/",
    "Library/Spotlight/",
    "Library/LoginItems/",
];

/// Applies the standard rules, strongest first. The numbers are their weights.
pub fn place(path: &str) -> Place {
    // 2000
    if path == ".DS_Store" || path.ends_with("/.DS_Store") {
        return Place::Omitted;
    }
    // 1100, 1010, 1000 and 20
    if path.starts_with("Resources/") {
        return if is_locversion(path) {
            Place::Omitted
        } else {
            Place::File { optional: is_translation(path) }
        };
    }
    match path {
        // 20
        "Info.plist" | "PkgInfo" => Place::Omitted,
        "embedded.provisionprofile" | "version.plist" => Place::File { optional: false },
        // 11
        _ if path.contains(".dSYM/") || path.ends_with(".dSYM") => Place::File { optional: false },
        // 10
        _ if !path.contains('/') || NESTED_FOLDERS.iter().any(|folder| path.starts_with(folder)) => {
            Place::Nested
        }
        _ => Place::File { optional: false },
    }
}

/// Matches `^Resources/.*\.lproj/locversion.plist$`, whose last dot stands for any character.
fn is_locversion(path: &str) -> bool {
    let mut stem = path.strip_suffix("plist").unwrap_or_default().chars();
    stem.next_back();
    path.starts_with("Resources/") && stem.as_str().ends_with(".lproj/locversion")
}

pub fn is_translation(path: &str) -> bool {
    path.strip_prefix("Resources/").is_some_and(|p| p.contains(".lproj/") && !p.starts_with("Base.lproj/"))
}

/// Whether the older list, for macOS before 10.9, has this file: resources only.
pub fn in_first_list(path: &str) -> bool {
    path == "version.plist" || path.starts_with("Resources/") && !is_locversion(path)
}

#[derive(Clone, Debug, PartialEq)]
pub enum Entry {
    File { sha1: Vec<u8>, sha256: Vec<u8>, optional: bool },
    Link(String),
    Nested { cdhash: Vec<u8>, requirement: String },
}

/// Writes the seal. `with_sha1` is for programs that also run before macOS 10.12.
pub fn write(first: &BTreeMap<String, Entry>, entries: &BTreeMap<String, Entry>, with_sha1: bool) -> Vec<u8> {
    let mut out = String::from(HEAD);
    let data = |out: &mut String, tabs: &str, key: &str, hash: &[u8]| {
        *out += &format!(
            "{tabs}<key>{key}</key>\n{tabs}<data>\n{tabs}{}\n{tabs}</data>\n",
            BASE64_STANDARD.encode(hash)
        );
    };
    let list = |out: &mut String, name: &str, empty: bool| {
        *out += &format!("\t<key>{name}</key>\n\t{}\n", if empty { "<dict/>" } else { "<dict>" });
    };
    list(&mut out, "files", first.is_empty());
    for (path, entry) in first {
        let Entry::File { sha1, optional, .. } = entry else { continue };
        if *optional {
            out += &format!("\t\t<key>{}</key>\n\t\t<dict>\n", escape(path));
            data(&mut out, "\t\t\t", "hash", sha1);
            out += "\t\t\t<key>optional</key>\n\t\t\t<true/>\n\t\t</dict>\n";
        } else {
            data(&mut out, "\t\t", &escape(path), sha1);
        }
    }
    if !first.is_empty() {
        out += "\t</dict>\n";
    }
    list(&mut out, "files2", entries.is_empty());
    for (path, entry) in entries {
        out += &format!("\t\t<key>{}</key>\n\t\t<dict>\n", escape(path));
        match entry {
            Entry::File { sha1, sha256, optional } => {
                if with_sha1 {
                    data(&mut out, "\t\t\t", "hash", sha1);
                }
                data(&mut out, "\t\t\t", "hash2", sha256);
                if *optional {
                    out += "\t\t\t<key>optional</key>\n\t\t\t<true/>\n";
                }
            }
            Entry::Link(to) => {
                out += &format!("\t\t\t<key>symlink</key>\n\t\t\t<string>{}</string>\n", escape(to));
            }
            Entry::Nested { cdhash, requirement } => {
                data(&mut out, "\t\t\t", "cdhash", cdhash);
                out += &format!(
                    "\t\t\t<key>requirement</key>\n\t\t\t<string>{}</string>\n",
                    escape(requirement)
                );
            }
        }
        out += "\t\t</dict>\n";
    }
    if !entries.is_empty() {
        out += "\t</dict>\n";
    }
    (out + RULES).into_bytes()
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Reads the list of sealed files back.
pub fn read(data: &[u8]) -> Result<BTreeMap<String, Entry>> {
    let broken = |what: &str| Error::signature(format!("broken seal (CodeResources): {what}"));
    let seal = Value::from_reader_xml(data).map_err(|_| broken("not a property list"))?;
    let seal = seal.as_dictionary().ok_or_else(|| broken("not a dictionary"))?;
    let standard = format!("{HEAD}{RULES}");
    let standard =
        Value::from_reader_xml(standard.as_bytes()).expect("the built-in rules are a property list");
    if seal.get("rules2") != standard.as_dictionary().and_then(|d| d.get("rules2")) {
        return Err(Error::unsupported("the bundle was signed with its own resource rules"));
    }
    let files =
        seal.get("files2").and_then(Value::as_dictionary).ok_or_else(|| broken("no list of files"))?;
    let mut out = BTreeMap::new();
    for (path, value) in files {
        let entry = value.as_dictionary().and_then(|value| {
            let text = |key: &str| value.get(key).and_then(Value::as_string).map(String::from);
            let data = |key: &str| value.get(key).and_then(Value::as_data).map(<[u8]>::to_vec);
            let optional = value.get("optional").and_then(Value::as_boolean).unwrap_or(false);
            match (data("hash2"), text("symlink"), data("cdhash"), text("requirement")) {
                (Some(sha256), None, None, None) => {
                    Some(Entry::File { sha1: data("hash").unwrap_or_default(), sha256, optional })
                }
                (None, Some(to), None, None) => Some(Entry::Link(to)),
                (None, None, Some(cdhash), Some(requirement)) => Some(Entry::Nested { cdhash, requirement }),
                _ => None,
            }
        });
        out.insert(path.clone(), entry.ok_or_else(|| broken(path))?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_place_files_as_codesign_does() {
        let file = Place::File { optional: false };
        for (path, want) in [
            ("Info.plist", Place::Omitted),
            ("Resources/Info.plist", file),
            ("Resources/en.lproj/a.strings", Place::File { optional: true }),
            ("Resources/Base.lproj/a.strings", file),
            ("Resources/en.lproj/locversion.plist", Place::Omitted),
            ("Resources/x/.DS_Store", Place::Omitted),
            ("Frameworks/A.framework", Place::Nested),
            ("Library/LoginItems/H.app", Place::Nested),
            ("Library/Other/x", file),
            ("Frameworks/A.dSYM/Contents/z", file),
            ("SharedSupport/x", file),
            ("notes.txt", Place::Nested),
            ("version.plist", file),
        ] {
            assert_eq!(place(path), want, "{path}");
        }
        assert!(in_first_list("Resources/sub/.DS_Store"));
        assert!(!in_first_list("Resources/en.lproj/locversion.plist"));
        assert!(!in_first_list("SharedSupport/x"));
    }

    #[test]
    fn seals_read_back_and_other_rules_are_refused() {
        let file = Entry::File { sha1: vec![1; 20], sha256: vec![2; 32], optional: true };
        let mut entries = BTreeMap::from([("Resources/en.lproj/ü &<b>".to_string(), file)]);
        entries.insert("MacOS/x".into(), Entry::Nested { cdhash: vec![3; 20], requirement: "always".into() });
        entries.insert("Resources/l".into(), Entry::Link("m".into()));
        let seal = write(&BTreeMap::new(), &entries, true);
        assert_eq!(read(&seal).unwrap(), entries);
        let other = String::from_utf8(seal).unwrap().replace("^PkgInfo$", "^Resources/secret$");
        assert_eq!(read(other.as_bytes()).unwrap_err().code, "unsupported");
        assert!(read(b"<plist/>").is_err());
    }
}
