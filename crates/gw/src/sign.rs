//! `gw sign`: signs a tool, or a bundle with everything in it, innermost code first.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use serde_json::json;
use time::OffsetDateTime;

use crate::blob::{self, CodeDirectory, Digest, cdhash};
use crate::bundle::{self, Bundle};
use crate::cert;
use crate::cms;
use crate::entitlements::Entitlements;
use crate::error::{Error, Result, read};
use crate::identity::Identity;
use crate::macho::{CPU_ARM64, MachO, Slice};
use crate::report::Report;
use crate::requirement::{self, Expr, hex};
use crate::seal::{self, Entry};
use crate::verify;

const TIMESTAMP_URL: &str = "http://timestamp.apple.com/ts01";

#[derive(clap::Args)]
pub struct Options {
    /// The app, framework or command-line tool. It is replaced only when all of it is signed
    pub path: PathBuf,
    /// Certificate file with its private key (.p12). Without one, the signature is ad hoc
    #[arg(long, env = "GW_CERTIFICATE", value_name = "FILE")]
    pub certificate: Option<PathBuf>,
    /// File with the certificate's password. Or put the password in GW_CERTIFICATE_PASSWORD
    #[arg(long, env = "GW_CERTIFICATE_PASSWORD_FILE", value_name = "FILE", requires = "certificate")]
    pub password_file: Option<PathBuf>,
    /// File with the certificates above yours, when the .p12 doesn't have them. Repeatable
    #[arg(long, env = "GW_CERTIFICATE_CHAIN", value_name = "FILE", value_delimiter = ',')]
    pub chain: Vec<PathBuf>,
    /// Entitlements for the app or tool. Without this it keeps those it has
    #[arg(long, value_name = "FILE")]
    pub entitlements: Option<PathBuf>,
    /// Entitlements for a program inside the app, such as Contents/Helpers/x=x.plist. Repeatable
    #[arg(long, value_name = "PATH=FILE")]
    pub nested_entitlements: Vec<String>,
    /// Turn on the hardened runtime, which notarization needs
    #[arg(long)]
    pub runtime: bool,
    /// Identifier to use instead of the one in Info.plist or the file's name
    #[arg(long)]
    pub identifier: Option<String>,
    /// Timestamp server
    #[arg(long, env = "GW_TIMESTAMP_URL", value_name = "URL", default_value = TIMESTAMP_URL)]
    pub timestamp_url: String,
    /// Leave out the timestamp that a signature with a certificate gets
    #[arg(long)]
    pub no_timestamp: bool,
}

pub fn run(options: &Options, report: &mut Report) -> Result<String> {
    let path = fs::canonicalize(&options.path)
        .map_err(|e| Error::input(format!("{}: {e}", options.path.display())))?;
    let identity = match &options.certificate {
        Some(file) => Some(report.step("read certificate", || load_identity(file, options))?),
        None => None,
    };
    let entitlements = options.entitlements.as_deref().map(load_entitlements).transpose()?;
    let mut nested = BTreeMap::new();
    for pair in &options.nested_entitlements {
        let (inside, file) = pair.split_once('=').ok_or_else(|| {
            Error::new("usage", "--nested-entitlements wants PATH=FILE, with the path inside the app")
        })?;
        let inside: PathBuf = Path::new(inside).components().filter(|c| *c != Component::CurDir).collect();
        if nested.insert(inside, load_entitlements(Path::new(file))?).is_some() {
            return Err(Error::new("usage", "--nested-entitlements names the same path twice"));
        }
    }
    let mut signer = Signer {
        identity: identity.as_ref(),
        timestamp_url: (!options.no_timestamp).then_some(options.timestamp_url.as_str()),
        runtime: options.runtime,
        now: OffsetDateTime::now_utc(),
        root: PathBuf::new(),
        nested,
        signed: Vec::new(),
    };

    // All work happens on a copy beside the original, so a failure leaves the original as it was.
    let parent = path.parent().ok_or_else(|| Error::input("can't sign the root folder"))?;
    let name = path.file_name().expect("it has a parent");
    let work = tempfile::Builder::new().prefix(".gw-").tempdir_in(parent);
    let work = work.map_err(|e| Error::input(format!("{}: {e}", parent.display())))?;
    // Beside the place for the original, which may have any name.
    let new = work.path().join("new");
    fs::create_dir(&new).map_err(|e| Error::input(format!("{}: {e}", new.display())))?;
    let copy = new.join(name);
    report.step("copy", || clone_tree(&path, &copy))?;
    signer.root = copy.clone();
    let top = report.step("sign", || {
        let signed = if copy.is_dir() {
            signer.bundle(&copy, entitlements.as_ref(), options.identifier.as_deref())
        } else {
            signer.tool(&copy, entitlements.as_ref(), options.identifier.as_deref())
        };
        // Messages should name the file the caller knows, not the copy.
        let known = |e: Error| Error {
            message: e.message.replace(&*new.to_string_lossy(), &parent.to_string_lossy()),
            ..e
        };
        signed.map_err(known)
    })?;
    if let Some((unused, _)) = signer.nested.pop_first() {
        return Err(Error::input(format!("--nested-entitlements: no program at {}", unused.display())));
    }
    report.step("check the result", || verify::check(&copy, None))?;
    report.step("put in place", || {
        let old = work.path().join("old");
        fs::rename(&path, &old)
            .and_then(|()| {
                fs::rename(&copy, &path).inspect_err(|_| {
                    let _ = fs::rename(&old, &path);
                })
            })
            .map_err(|e| Error::input(format!("{}: {e}", path.display())))
    })?;

    report.fact("path", path.display().to_string());
    report.fact("identifier", top.identifier);
    report.fact(
        "cdhashes",
        top.cdhashes
            .iter()
            .map(|(cpu, hash)| json!({"cpu": cpu, "cdhash": hash.last().map(|h| hex(h))}))
            .collect::<Vec<_>>(),
    );
    let who = identity.as_ref().map_or("ad hoc".to_string(), |i| cert::name(&i.chain[0]));
    report.fact("signer", who);
    report.fact("team", identity.as_ref().and_then(|i| i.team.clone()));
    report.fact("timestamp", identity.is_some() && !options.no_timestamp);
    report.fact("runtime", options.runtime);
    report.fact("signed_parts", signer.signed.len());
    Ok("Signed".into())
}

fn load_identity(file: &Path, options: &Options) -> Result<Identity> {
    let password = match (&options.password_file, std::env::var("GW_CERTIFICATE_PASSWORD")) {
        (Some(file), _) => {
            let text =
                String::from_utf8(read(file)?).map_err(|_| Error::input("the password file isn't text"))?;
            text.trim_end_matches(['\r', '\n']).to_string()
        }
        (None, Ok(password)) => password,
        (None, Err(_)) => {
            return Err(Error::new(
                "certificate-password",
                "the certificate needs its password: set GW_CERTIFICATE_PASSWORD or use --password-file",
            ));
        }
    };
    let extra = options.chain.iter().map(|f| cert::load(f)).collect::<Result<Vec<_>>>()?.concat();
    Identity::load(file, &password, &extra)
}

fn load_entitlements(file: &Path) -> Result<Entitlements> {
    Entitlements::parse(&read(file)?).map_err(|e| e.at(file.display()))
}

/// Copies a tree with hard links. Files are never written in place, so the originals stay as they are.
fn clone_tree(from: &Path, to: &Path) -> Result<()> {
    for item in walkdir::WalkDir::new(from) {
        let item = item.map_err(|e| Error::input(e.to_string()))?;
        let path = item.path();
        let target = to.join(path.strip_prefix(from).expect("found inside it"));
        // Joining an empty path would add a slash, which a file's name can't have.
        let target = if path == from { to.to_path_buf() } else { target };
        let kind = item.file_type();
        let done = if kind.is_dir() {
            fs::create_dir(&target)
        } else if kind.is_symlink() {
            fs::read_link(path).and_then(|link| std::os::unix::fs::symlink(link, &target))
        } else if kind.is_file() {
            fs::hard_link(path, &target).or_else(|_| fs::copy(path, &target).map(drop))
        } else {
            return Err(Error::unsupported(format!(
                "{}: neither a file, a folder nor a link",
                path.display()
            )));
        };
        done.map_err(|e| Error::input(format!("{}: {e}", path.display())))?;
        if kind.is_dir() {
            // Writable while we work in it; its own mode comes back at the end of its copy.
            let mode = path.metadata().map_err(|e| Error::input(e.to_string()))?.permissions().mode();
            fs::set_permissions(&target, fs::Permissions::from_mode(mode | 0o700))
                .map_err(|e| Error::input(format!("{}: {e}", path.display())))?;
        }
    }
    Ok(())
}

/// Puts a new file where an old one may be, never changing the old one.
fn replace(path: &Path, data: &[u8]) -> Result<()> {
    let failed = |e: std::io::Error| Error::input(format!("{}: {e}", path.display()));
    let mode = path.metadata().map_or(0o644, |m| m.mode() & 0o7777);
    let temporary =
        tempfile::NamedTempFile::new_in(path.parent().expect("a file in the copy")).map_err(failed)?;
    fs::write(temporary.path(), data).map_err(failed)?;
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(mode)).map_err(failed)?;
    temporary.persist(path).map_err(|e| failed(e.error))?;
    Ok(())
}

struct Signer<'a> {
    identity: Option<&'a Identity>,
    timestamp_url: Option<&'a str>,
    runtime: bool,
    now: OffsetDateTime,
    root: PathBuf,
    /// Entitlements still to be given out, by path inside the root.
    nested: BTreeMap<PathBuf, Entitlements>,
    signed: Vec<(PathBuf, Signed)>,
}

/// What a signature is known by from outside.
#[derive(Clone)]
struct Signed {
    identifier: String,
    /// By CPU type, the strongest hash last.
    cdhashes: Vec<(&'static str, Vec<Vec<u8>>)>,
    requirement: Expr,
}

/// The parts of a bundle that its program's signature vouches for.
#[derive(Default)]
struct Context<'a> {
    info_plist: Option<&'a [u8]>,
    seal: Option<&'a [u8]>,
}

impl Signer<'_> {
    fn tool(
        &mut self,
        path: &Path,
        entitlements: Option<&Entitlements>,
        identifier: Option<&str>,
    ) -> Result<Signed> {
        let signed = self.program(path, None, entitlements, identifier, &Context::default());
        let signed = signed.map_err(|e| e.at(path.display()))?;
        self.signed.push((path.into(), signed.clone()));
        Ok(signed)
    }

    fn bundle(
        &mut self,
        root: &Path,
        entitlements: Option<&Entitlements>,
        identifier: Option<&str>,
    ) -> Result<Signed> {
        let bundle = Bundle::open(root)?;
        bundle.check_root()?;
        for path in bundle.nested_code()? {
            // Whatever a nested bundle holds comes before it in the list, and is signed already.
            let inside = path.strip_prefix(&self.root).expect("found inside it").to_path_buf();
            let own = self.nested.remove(&inside);
            if path.is_dir() {
                self.one_bundle(&path, own.as_ref(), None)?
            } else {
                self.tool(&path, own.as_ref(), None)?
            };
        }
        self.one_bundle(root, entitlements, identifier)
    }

    /// Signs a bundle whose nested code is signed.
    fn one_bundle(
        &mut self,
        root: &Path,
        entitlements: Option<&Entitlements>,
        identifier: Option<&str>,
    ) -> Result<Signed> {
        let bundle = Bundle::open(root)?;
        bundle.check_root()?;
        match fs::remove_file(bundle.ticket_file()) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(Error::input(e.to_string()).at(root.display()));
            }
            _ => {}
        }
        let [first, all] = bundle.sealed(&mut |path| {
            let signed = self.signed.iter().find(|(p, _)| p == path).map(|(_, signed)| signed);
            let signed = signed.ok_or_else(|| {
                Error::input(format!(
                    "{}: only code may be in this folder; move it to Resources",
                    path.display()
                ))
            })?;
            Ok(Entry::Nested {
                cdhash: signed.cdhashes[0].1.last().expect("at least one").clone(),
                requirement: signed.requirement.to_string(),
            })
        })?;
        let program = MachO::parse(&read(&bundle.program)?).map_err(|e| e.at(bundle.program.display()))?;
        if program.is_executable() {
            bundle.check_can_run()?;
        }
        let for_old_macos = needs_sha1(&program);
        let seal = seal::write(&first, &all, for_old_macos);
        let folder = bundle.contents.join("_CodeSignature");
        if folder.symlink_metadata().is_ok() {
            fs::remove_dir_all(&folder).map_err(|e| Error::input(format!("{}: {e}", folder.display())))?;
        }
        fs::create_dir(&folder).map_err(|e| Error::input(format!("{}: {e}", folder.display())))?;
        replace(&bundle.seal_file(), &seal)?;
        let info_plist = read(&bundle.info_plist)?;
        let context = Context { info_plist: Some(&info_plist), seal: Some(&seal) };
        let signed =
            self.program(&bundle.program, bundle.identifier.as_deref(), entitlements, identifier, &context);
        let signed = signed.map_err(|e| e.at(root.display()))?;
        self.signed.push((root.into(), signed.clone()));
        Ok(signed)
    }

    fn program(
        &self,
        path: &Path,
        own_identifier: Option<&str>,
        entitlements: Option<&Entitlements>,
        identifier: Option<&str>,
        context: &Context,
    ) -> Result<Signed> {
        let file = MachO::parse(&read(path)?)?;
        if entitlements.is_some() && !file.is_executable() {
            return Err(Error::input("entitlements only work for programs, not for libraries"));
        }
        let identifier = match identifier.or(own_identifier) {
            Some(identifier) => identifier.to_string(),
            None => default_identifier(path, &file)?,
        };
        if identifier.is_empty() || identifier.contains('\0') {
            return Err(Error::input("the identifier is empty or broken"));
        }
        let digests: &[Digest] =
            if needs_sha1(&file) { &[Digest::Sha1, Digest::Sha256] } else { &[Digest::Sha256] };
        let mut slices = Vec::new();
        let mut cdhashes = Vec::new();
        for slice in &file.slices {
            let kept = kept_entitlements(slice)?;
            let (data, hash) =
                self.slice(slice, &identifier, entitlements.or(kept.as_ref()), context, digests)?;
            slices.push((slice.cpu, slice.subcpu, data));
            cdhashes.push((slice.cpu_name(), hash));
        }
        // Apple's tools speak of a universal file by its part for Apple silicon.
        cdhashes.sort_by_key(|(cpu, _)| !cpu.starts_with("arm64"));
        replace(path, &MachO::join(file.universal, &slices)?)?;
        let requirement = match self.identity {
            Some(identity) => identity.requirement(&identifier)?,
            None => {
                let hashes = cdhashes.iter().flat_map(|(_, all)| all).map(|hash| Expr::CdHash(hash.clone()));
                hashes.reduce(Expr::or).expect("at least one slice")
            }
        };
        Ok(Signed { identifier, cdhashes, requirement })
    }

    fn slice(
        &self,
        slice: &Slice,
        identifier: &str,
        entitlements: Option<&Entitlements>,
        context: &Context,
        digests: &[Digest],
    ) -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
        let designated = self.identity.map(|i| i.requirement(identifier)).transpose()?;
        let mut parts = vec![(blob::SLOT_REQUIREMENTS, requirement::requirements_blob(designated.as_ref()))];
        if let Some(e) = entitlements {
            parts.push((blob::SLOT_ENTITLEMENTS, blob::wrap(blob::ENTITLEMENTS_MAGIC, &e.xml)));
            parts.push((blob::SLOT_ENTITLEMENTS_DER, blob::wrap(blob::ENTITLEMENTS_DER_MAGIC, &e.der)));
        }
        let text_flags =
            if slice.is_executable() { 1 | entitlements.map_or(0, Entitlements::program_flags) } else { 0 };
        let flags = if self.identity.is_none() { blob::FLAG_ADHOC } else { 0 }
            | if self.runtime { blob::FLAG_RUNTIME } else { 0 };
        let info_plist = context.info_plist.or(slice.info_plist());
        let page_bits = if slice.cpu == CPU_ARM64 { 14 } else { 12 };
        let directory = |digest: Digest, code: &[u8]| {
            let mut special = vec![vec![0; digest.of(b"").len()]; 7];
            let mut put = |slot: u32, data: &[u8]| special[slot as usize - 1] = digest.of(data);
            if let Some(data) = info_plist {
                put(blob::SLOT_INFO_PLIST, data)
            }
            if let Some(data) = context.seal {
                put(blob::SLOT_RESOURCES, data)
            }
            parts.iter().for_each(|(slot, data)| put(*slot, data));
            let used = special.iter().rposition(|hash| hash.iter().any(|b| *b != 0)).map_or(0, |i| i + 1);
            special.truncate(used);
            CodeDirectory {
                digest,
                flags,
                identifier: identifier.into(),
                team: self.identity.and_then(|i| i.team.clone()),
                page_bits,
                code_len: code.len() as u64,
                text: (slice.text.0, slice.text.1, text_flags),
                runtime: self.runtime.then_some(slice.sdk),
                special,
                pages: blob::hash_pages(digest, page_bits, code),
            }
            .encode()
        };
        let build = |code: &[u8], sign: bool| -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
            let directories: Vec<_> = digests.iter().map(|d| (*d, directory(*d, code))).collect();
            let hashes = directories.iter().map(|(digest, directory)| cdhash(*digest, directory)).collect();
            let cms = match self.identity {
                Some(identity) if sign => cms::sign(identity, &directories, self.now, self.timestamp_url)?,
                _ => Vec::new(),
            };
            let mut all = vec![(blob::SLOT_DIRECTORY, directories[0].1.clone())];
            all.extend(parts.iter().cloned());
            all.extend(directories.get(1).map(|(_, d)| (blob::SLOT_ALTERNATE_DIRECTORY, d.clone())));
            all.push((blob::SLOT_CMS, blob::wrap(blob::CMS_MAGIC, &cms)));
            Ok((blob::join(blob::SIGNATURE_MAGIC, &all), hashes))
        };
        // The code announces how long its signature is, so the length must be known before hashing it.
        // The CMS part's length can't be, so it gets the room that `codesign` gives it.
        let bare = build(&slice.with_room(16)?, false)?.0.len();
        let cms_room = self.identity.map_or(8, |identity| {
            let certificates: usize = identity.chain.iter().map(|c| c.to_der().map_or(0, |d| d.len())).sum();
            (16000 - 8).max(certificates + 12000)
        });
        let size = (bare + cms_room).next_multiple_of(16);
        let mut code = slice.with_room(size)?;
        let (signature, hashes) = build(&code, true)?;
        if signature.len() > size {
            return Err(Error::unsupported("the certificates and timestamp are too long for a signature"));
        }
        let end = code.len() + size;
        code.extend(signature);
        code.resize(end, 0);
        Ok((code, hashes))
    }
}

/// Programs that also run before macOS 10.12 carry SHA-1 hashes too (TN3126), in all their parts.
fn needs_sha1(file: &MachO) -> bool {
    file.slices.iter().any(|slice| slice.min_macos < 0x000a_0c00)
}

/// The entitlements of an earlier signature, which signing again keeps.
fn kept_entitlements(slice: &Slice) -> Result<Option<Entitlements>> {
    let Some(old) = slice.signature() else { return Ok(None) };
    let mut kept = None;
    for (slot, _, data) in blob::entries(old, blob::SIGNATURE_MAGIC)? {
        match slot {
            blob::SLOT_ENTITLEMENTS => kept = Some(Entitlements::parse(&data[8..])?),
            8..=11 => {
                return Err(Error::unsupported(
                    "the old signature has launch constraints, which gw can't keep",
                ));
            }
            _ => {}
        }
    }
    Ok(kept)
}

/// The identifier `codesign` would choose: from an Info.plist inside, or the file's name.
fn default_identifier(path: &Path, file: &MachO) -> Result<String> {
    if let Some(info) = file.slices[0].info_plist()
        && let Some(identifier) = bundle::identifier_in(info)?
    {
        return Ok(identifier);
    }
    let name =
        path.file_stem().and_then(|n| n.to_str()).ok_or_else(|| Error::input("its name isn't UTF-8"))?;
    if name.contains('.') {
        return Ok(name.into());
    }
    let uuid = file.slices.iter().min_by_key(|s| s.cpu != CPU_ARM64).and_then(|s| s.uuid);
    // The letters "UUID" in hexadecimal, then the program's own identifier from its linker.
    let uuid =
        uuid.ok_or_else(|| Error::input("it has no name of its own (UUID); choose one with --identifier"))?;
    Ok(format!("{name}-55554944{}", hex(&uuid)))
}
