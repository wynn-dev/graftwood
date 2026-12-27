//! Finds the parts of a Mac bundle: its program, its Info.plist, and the code nested in it.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use plist::Value;
use walkdir::WalkDir;

use crate::blob::Digest;
use crate::error::{Error, Result, read};
use crate::macho;
use crate::seal::{self, Entry, Place};

pub struct Bundle {
    /// The folder with the bundle's name.
    pub root: PathBuf,
    /// Where paths in the seal start: `Contents`, or a framework's `Versions/A`.
    pub contents: PathBuf,
    pub info_plist: PathBuf,
    pub program: PathBuf,
    pub identifier: Option<String>,
}

fn io(path: &Path) -> impl Fn(std::io::Error) -> Error {
    let path = path.display().to_string();
    move |e| Error::input(format!("{path}: {e}"))
}

pub fn list(folder: &Path) -> Result<Vec<PathBuf>> {
    let entries = fs::read_dir(folder).map_err(io(folder))?;
    let mut paths = entries.map(|e| Ok(e.map_err(io(folder))?.path())).collect::<Result<Vec<_>>>()?;
    paths.sort();
    Ok(paths)
}

fn is_real_dir(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|m| m.is_dir())
}

impl Bundle {
    pub fn open(root: &Path) -> Result<Bundle> {
        Self::open_inner(root).map_err(|e| e.at(root.display()))
    }

    fn open_inner(root: &Path) -> Result<Bundle> {
        let (contents, info_plist, programs) = if is_real_dir(&root.join("Contents")) {
            let contents = root.join("Contents");
            (contents.clone(), contents.join("Info.plist"), contents.join("MacOS"))
        } else if is_real_dir(&root.join("Versions")) {
            let versions: Vec<_> =
                list(&root.join("Versions"))?.into_iter().filter(|p| is_real_dir(p)).collect();
            let [version] = &versions[..] else {
                return Err(Error::unsupported("a framework must have exactly one version"));
            };
            (version.clone(), version.join("Resources/Info.plist"), version.clone())
        } else {
            return Err(Error::unsupported(
                "not a Mac app, bundle or framework (no Contents and no Versions folder)",
            ));
        };
        let info = read_info(&info_plist)?;
        let text = |key: &str| info.get(key).and_then(Value::as_string).map(String::from);
        let name = text("CFBundleExecutable").ok_or_else(|| {
            Error::unsupported(
                "its Info.plist names no program (CFBundleExecutable); bundles without code can't be signed",
            )
        })?;
        if Path::new(&name).components().ne([Component::Normal(name.as_ref())]) {
            return Err(Error::input("CFBundleExecutable must be a plain file name"));
        }
        let program = programs.join(&name);
        if !program.symlink_metadata().is_ok_and(|m| m.is_file()) {
            return Err(Error::input(format!("its program {name} is missing")));
        }
        Ok(Bundle {
            root: root.into(),
            contents,
            info_plist,
            program,
            identifier: text("CFBundleIdentifier"),
        })
    }

    pub fn seal_file(&self) -> PathBuf {
        self.contents.join("_CodeSignature/CodeResources")
    }

    pub fn ticket_file(&self) -> PathBuf {
        self.contents.join("CodeResources")
    }

    /// What `codesign --strict` asks for: nothing beside the sealed folder but links into it.
    pub fn check_root(&self) -> Result<()> {
        let versions = self.root.join("Versions");
        let framework = self.contents.starts_with(&versions);
        let mut entries = list(&self.root)?;
        if framework {
            entries.extend(list(&versions)?);
        }
        for path in entries {
            let link = framework && path.is_symlink() && path.exists();
            if !link && path != self.contents && !(framework && path == versions) {
                return Err(Error::signature(format!("{}: nothing may be beside Contents", path.display())));
            }
        }
        Ok(())
    }

    /// macOS can't start an app whose program lost its execute permission, as some archives cause.
    pub fn check_can_run(&self) -> Result<()> {
        let mode = self.program.metadata().map_err(io(&self.program))?.mode();
        if mode & 0o111 == 0 {
            let program = self.program.display();
            return Err(Error::input(format!("{program}: not executable (chmod +x); the app can't start")));
        }
        Ok(())
    }

    /// Everything the seal covers, by its path: the older list and the current one.
    ///
    /// `nested` says what to record for code that has its own signature.
    pub fn sealed(
        &self,
        nested: &mut dyn FnMut(&Path) -> Result<Entry>,
    ) -> Result<[BTreeMap<String, Entry>; 2]> {
        let (mut first, mut all) = (BTreeMap::new(), BTreeMap::new());
        let excluded = [
            &self.program,
            &self.contents.join("_CodeSignature"),
            &self.ticket_file(),
            &self.contents.join("_MASReceipt"),
        ];
        let mut walk = WalkDir::new(&self.contents).min_depth(1).sort_by_file_name().into_iter();
        while let Some(item) = walk.next() {
            let item = item.map_err(|e| Error::input(e.to_string()))?;
            let (path, kind) = (item.path(), item.file_type());
            if excluded.contains(&&path.to_path_buf()) {
                if kind.is_dir() {
                    walk.skip_current_dir();
                }
                continue;
            }
            let inside = path.strip_prefix(&self.contents).expect("found inside it");
            let name = inside
                .to_str()
                .ok_or_else(|| Error::input(format!("{}: its name isn't UTF-8", path.display())))?;
            let place = seal::place(name);
            if kind.is_symlink() {
                if place != Place::Omitted {
                    all.insert(name.into(), Entry::Link(self.link(path)?));
                }
            } else if kind.is_dir() {
                // Apple's tools take a folder with a dot in its name for a bundle.
                if place == Place::Nested && item.file_name().as_encoded_bytes().contains(&b'.') {
                    all.insert(name.into(), nested(path)?);
                    walk.skip_current_dir();
                }
            } else if kind.is_file() {
                let mut file = None;
                if place != Place::Nested && (place != Place::Omitted || seal::in_first_list(name)) {
                    let data = read(path)?;
                    let optional = seal::is_translation(name);
                    file = Some(Entry::File {
                        sha1: Digest::Sha1.of(&data),
                        sha256: Digest::Sha256.of(&data),
                        optional,
                    });
                }
                if seal::in_first_list(name) {
                    first.extend(file.clone().map(|f| (name.to_string(), f)));
                }
                match (place, file) {
                    (Place::Nested, _) => drop(all.insert(name.into(), nested(path)?)),
                    (Place::File { .. }, Some(file)) => drop(all.insert(name.into(), file)),
                    _ => {}
                }
            } else {
                return Err(Error::unsupported(format!(
                    "{}: neither a file, a folder nor a link",
                    path.display()
                )));
            }
        }
        Ok([first, all])
    }

    /// Where a link points, which must be inside the bundle.
    fn link(&self, path: &Path) -> Result<String> {
        let to = fs::read_link(path).map_err(io(path))?;
        let mut depth = path.strip_prefix(&self.root).expect("found inside it").components().count() - 1;
        for part in to.components() {
            let next = match part {
                Component::Normal(_) => Some(depth + 1),
                Component::CurDir => Some(depth),
                Component::ParentDir => depth.checked_sub(1),
                _ => None,
            };
            depth = next
                .ok_or_else(|| Error::signature(format!("{}: the link leaves the bundle", path.display())))?;
        }
        to.into_os_string()
            .into_string()
            .map_err(|_| Error::input(format!("{}: its target isn't UTF-8", path.display())))
    }

    /// All code inside that needs its own signature, innermost first. Folders are bundles.
    pub fn nested_code(&self) -> Result<Vec<PathBuf>> {
        let mut found = Vec::new();
        let mut walk = WalkDir::new(&self.contents).min_depth(1).sort_by_file_name().into_iter();
        while let Some(item) = walk.next() {
            let item = item.map_err(|e| Error::input(e.to_string()))?;
            let path = item.path();
            if item.file_type().is_dir() {
                let inside = path.strip_prefix(&self.contents).expect("found inside it").to_string_lossy();
                let dotted = item.file_name().as_encoded_bytes().contains(&b'.');
                let must = dotted && seal::place(&inside) == Place::Nested;
                if must || dotted && has_program(path) {
                    found.extend(Bundle::open(path)?.nested_code()?);
                    found.push(path.into());
                    walk.skip_current_dir();
                }
            } else if item.file_type().is_file() && path != self.program && starts_as_code(path)? {
                found.push(path.into());
            }
        }
        Ok(found)
    }
}

/// Whether a folder among resources is a bundle with code. Many hold only data.
fn has_program(folder: &Path) -> bool {
    folder.extension().is_none_or(|e| e != "dSYM") && Bundle::open(folder).is_ok()
}

fn starts_as_code(path: &Path) -> Result<bool> {
    use std::io::Read;
    let mut head = Vec::new();
    fs::File::open(path).and_then(|f| f.take(4).read_to_end(&mut head)).map_err(io(path))?;
    // Only then is the whole file worth reading.
    if !matches!(head[..], [0xca, 0xfe, 0xba, _] | [0xcf | 0xce, 0xfa, 0xed, 0xfe] | [0xfe, 0xed, 0xfa, _]) {
        return Ok(false);
    }
    Ok(macho::is_signable(&read(path)?))
}

fn read_info(path: &Path) -> Result<plist::Dictionary> {
    let data = read(path)?;
    match Value::from_reader(std::io::Cursor::new(data)) {
        Ok(Value::Dictionary(info)) => Ok(info),
        _ => Err(Error::input("its Info.plist can't be read")),
    }
}

/// The identifier in an Info.plist that a command-line tool carries inside.
pub fn identifier_in(info_plist: &[u8]) -> Result<Option<String>> {
    match Value::from_reader(std::io::Cursor::new(info_plist)) {
        Ok(Value::Dictionary(info)) => {
            Ok(info.get("CFBundleIdentifier").and_then(Value::as_string).map(String::from))
        }
        _ => Err(Error::input("the Info.plist inside the program can't be read")),
    }
}
