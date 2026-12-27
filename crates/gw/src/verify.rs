//! `gw verify`: checks everything that `codesign --verify --deep --strict` checks, and the ticket.

use std::path::{Path, PathBuf};

use openssl::x509::X509;
use serde_json::{Value, json};

use crate::blob::{self, CodeDirectory, Digest, cdhash};
use crate::bundle::Bundle;
use crate::cert;
use crate::cms;
use crate::error::{Error, Result, read};
use crate::macho::{MachO, Slice};
use crate::report::Report;
use crate::requirement::{self, Expr, Signed, hex};
use crate::seal::{self, Entry};
use crate::ticket::{self, Ticket};

#[derive(clap::Args)]
pub struct Options {
    /// The app, framework or command-line tool
    pub path: PathBuf,
    /// Accept tickets under this root certificate too, for tests with a stand-in
    #[arg(long, env = "GW_TICKET_ROOT", value_name = "FILE", hide = true)]
    pub ticket_root: Option<PathBuf>,
}

pub fn run(options: &Options, report: &mut Report) -> Result<String> {
    let roots = ticket::extra_roots(options.ticket_root.as_deref())?;
    let checked = report.step("check", || check(&options.path, Some(&roots)))?;
    report.fact("path", options.path.display().to_string());
    for (key, value) in checked.facts() {
        report.fact(key, value);
    }
    Ok("Valid".into())
}

/// A signature that holds, and what it says.
pub struct Checked {
    pub identifier: String,
    pub slices: Vec<CheckedSlice>,
    /// Not a library.
    pub is_program: bool,
    pub designated: Expr,
    pub entitlements: Option<Vec<u8>>,
    pub ticket: Option<Ticket>,
    /// All code inside, checked too.
    pub nested: Vec<(PathBuf, Checked)>,
}

pub struct CheckedSlice {
    pub cpu: &'static str,
    /// The strongest directory's hash first.
    pub cdhashes: Vec<Vec<u8>>,
    pub flags: u32,
    pub team: Option<String>,
    pub cms: Option<cms::Signature>,
}

impl Checked {
    pub fn is_ad_hoc(&self) -> bool {
        self.slices[0].cms.is_none()
    }

    fn chain(&self) -> &[X509] {
        self.slices[0].cms.as_ref().map_or(&[], |s| &s.chain)
    }

    /// Who vouches for the signer: only Apple's root counts on other people's Macs.
    pub fn trust(&self) -> &'static str {
        match self.chain() {
            [] => "ad hoc",
            [leaf, .., root] if cert::is_apple_root(root).unwrap_or(false) => {
                let developer_id = cert::extension(leaf, cert::DEVELOPER_ID_APPLICATION);
                if developer_id.is_ok_and(|e| e.is_some()) { "Developer ID" } else { "Apple" }
            }
            _ => "own certificate, which other Macs don't trust",
        }
    }

    fn facts(&self) -> Vec<(&'static str, Value)> {
        let first = &self.slices[0];
        let time = |t: Option<time::OffsetDateTime>| t.map(cms::show_time);
        let cms = first.cms.as_ref();
        vec![
            ("identifier", self.identifier.clone().into()),
            ("trust", self.trust().into()),
            ("signers", self.chain().iter().map(|c| cert::name(c)).collect::<Vec<_>>().into()),
            ("team", first.team.clone().into()),
            (
                "cdhashes",
                self.slices.iter().map(|s| json!({"cpu": s.cpu, "cdhash": hex(&s.cdhashes[0])})).collect(),
            ),
            ("runtime", (first.flags & blob::FLAG_RUNTIME != 0).into()),
            ("entitlements", self.entitlements.is_some().into()),
            ("timestamp", time(cms.and_then(|c| c.timestamp.as_ref()).map(|t| t.time)).into()),
            ("claimed_signing_time", time(cms.and_then(|c| c.claimed_time)).into()),
            ("requirement", self.designated.to_string().into()),
            ("nested_parts", self.count().into()),
            ("notarization_ticket", self.ticket.as_ref().map(|t| cms::show_time(t.time)).into()),
        ]
    }

    fn count(&self) -> usize {
        self.nested.iter().map(|(_, c)| 1 + c.count()).sum()
    }
}

/// Checks a tool or bundle and all code in it. Without `ticket_roots` a ticket is left out.
pub fn check(path: &Path, ticket_roots: Option<&[X509]>) -> Result<Checked> {
    let kind = path.symlink_metadata().map_err(|e| Error::input(format!("{}: {e}", path.display())))?;
    if !kind.is_dir() {
        return check_program(path, None, None).map_err(|e| e.at(path.display()));
    }
    let bundle = Bundle::open(path)?;
    bundle.check_root()?;
    let seal_file = bundle.seal_file();
    if !seal_file.is_file() {
        return Err(Error::signature(format!("{}: not signed, or its seal is missing", path.display())));
    }
    let seal = read(&seal_file)?;
    let info_plist = read(&bundle.info_plist)?;
    let program = check_program(&bundle.program, Some(&info_plist), Some(&seal));
    let mut checked = program.map_err(|e| e.at(path.display()))?;

    let sealed = seal::read(&seal).map_err(|e| e.at(path.display()))?;
    let mut nested = Vec::new();
    let [_, found] = bundle.sealed(&mut |inside| {
        let name = inside.strip_prefix(&bundle.contents).expect("found inside it").to_string_lossy();
        let Some(Entry::Nested { cdhash, requirement }) = sealed.get(&*name) else {
            return Err(Error::signature(format!(
                "{}: added after signing, or not sealed as code",
                inside.display()
            )));
        };
        let code = check(inside, ticket_roots)?;
        for slice in &code.slices {
            let signed = Signed {
                identifier: &code.identifier,
                cdhashes: &code.slices.iter().flat_map(|s| s.cdhashes.clone()).collect::<Vec<_>>(),
                chain: slice.cms.as_ref().map_or(&[], |s| &s.chain),
                apple_issued: is_apple_issued(slice)?,
            };
            if !Expr::parse(requirement)?.holds(&signed)? {
                return Err(Error::signature(format!(
                    "{}: replaced after the app was signed",
                    inside.display()
                )));
            }
        }
        nested.push((inside.to_path_buf(), code));
        // The requirement decides, as it does for Apple's tools, so the hash isn't compared.
        Ok(Entry::Nested { cdhash: cdhash.clone(), requirement: requirement.clone() })
    })?;
    for (name, entry) in &found {
        let file = || bundle.contents.join(name);
        let same = match (sealed.get(name), entry) {
            (None, _) => return Err(Error::signature(format!("{}: added after signing", file().display()))),
            (Some(Entry::File { sha256, .. }), Entry::File { sha256: now, .. }) => sha256 == now,
            (Some(before), now) => before == now,
        };
        if !same {
            return Err(Error::signature(format!("{}: changed after signing", file().display())));
        }
    }
    for (name, entry) in &sealed {
        if !found.contains_key(name) && !matches!(entry, Entry::File { optional: true, .. }) {
            let file = bundle.contents.join(name);
            return Err(Error::signature(format!("{}: removed after signing", file.display())));
        }
    }
    let ticket_file = bundle.ticket_file();
    if let Some(roots) = ticket_roots.filter(|_| ticket_file.symlink_metadata().is_ok()) {
        let ticket = Ticket::parse(&read(&ticket_file)?, roots).and_then(|ticket| {
            ticket.check_covers(&checked)?;
            Ok(ticket)
        });
        checked.ticket = Some(ticket.map_err(|e| e.at(ticket_file.display()))?);
    }
    checked.nested = nested;
    Ok(checked)
}

fn check_program(path: &Path, info_plist: Option<&[u8]>, seal: Option<&[u8]>) -> Result<Checked> {
    let file = MachO::parse(&read(path)?)?;
    let mut slices = Vec::new();
    let mut first: Option<(String, Option<Vec<u8>>)> = None;
    let mut designated = None;
    for slice in &file.slices {
        let (checked, identifier, own, entitlements) = check_slice(slice, info_plist, seal)
            .map_err(|e| if file.universal { e.at(slice.cpu_name()) } else { e })?;
        if first.as_ref().is_some_and(|(id, _)| *id != identifier) {
            return Err(Error::signature("its parts for different CPU types have different identifiers"));
        }
        first.get_or_insert((identifier, entitlements));
        designated = designated.or(own);
        slices.push(checked);
    }
    slices.sort_by_key(|s| !s.cpu.starts_with("arm64"));
    let (identifier, entitlements) = first.expect("at least one slice");
    let designated = designated.unwrap_or_else(|| {
        let hashes =
            slices.iter().flat_map(|s| s.cdhashes.iter().rev()).map(|hash| Expr::CdHash(hash.clone()));
        hashes.reduce(Expr::or).expect("at least one slice")
    });
    Ok(Checked {
        identifier,
        slices,
        is_program: file.is_executable(),
        designated,
        entitlements,
        ticket: None,
        nested: Vec::new(),
    })
}

fn is_apple_issued(slice: &CheckedSlice) -> Result<bool> {
    slice.cms.as_ref().and_then(|s| s.chain.last()).map_or(Ok(false), |root| cert::is_apple_root(root))
}

type SliceFacts = (CheckedSlice, String, Option<Expr>, Option<Vec<u8>>);

fn check_slice(slice: &Slice, info_plist: Option<&[u8]>, seal: Option<&[u8]>) -> Result<SliceFacts> {
    let signature = slice.signature().ok_or_else(|| Error::new("not-signed", "it isn't signed"))?;
    let parts = blob::entries(signature, blob::SIGNATURE_MAGIC)?;
    let info_plist = info_plist.or(slice.info_plist());
    let mut directories: Vec<(Digest, Vec<u8>, CodeDirectory)> = Vec::new();
    for (slot, magic, data) in &parts {
        if *slot == blob::SLOT_CMS && *magic != blob::CMS_MAGIC {
            return Err(Error::signature("broken signature data"));
        }
        if *slot == blob::SLOT_DIRECTORY || (0x1000..0x1005).contains(slot) {
            let directory = CodeDirectory::parse(data)?;
            directories.push((directory.digest, data.to_vec(), directory));
        } else if !matches!(slot, 2 | 5 | 7..=11 | &blob::SLOT_CMS) {
            return Err(Error::unsupported(format!("signature with a part of type {slot:#x}")));
        }
    }
    if parts.first().is_none_or(|(slot, ..)| *slot != blob::SLOT_DIRECTORY) {
        return Err(Error::signature("the signature has no code directory"));
    }
    let main = directories[0].2.clone();
    let code = slice.code();
    for (digest, _, d) in &directories {
        if (&d.identifier, &d.team, d.flags) != (&main.identifier, &main.team, main.flags) {
            return Err(Error::signature("its code directories contradict each other"));
        }
        if d.code_len != code.len() as u64 || !(12..=16).contains(&d.page_bits) {
            return Err(Error::signature("the signature doesn't cover the whole program"));
        }
        if blob::hash_pages(*digest, d.page_bits, code) != d.pages {
            return Err(Error::signature("the program was changed after signing"));
        }
        let part = |wanted: u32| parts.iter().find(|(slot, ..)| *slot == wanted).map(|(.., data)| *data);
        for slot in 1..=(d.special.len() as u32).max(11) {
            let (content, name) = match slot {
                blob::SLOT_INFO_PLIST => (info_plist, "Info.plist"),
                blob::SLOT_RESOURCES => (seal, "seal (CodeResources)"),
                blob::SLOT_REQUIREMENTS => (part(slot), "code requirement"),
                blob::SLOT_ENTITLEMENTS | blob::SLOT_ENTITLEMENTS_DER => (part(slot), "entitlements"),
                _ => (part(slot), "signature data"),
            };
            match (d.slot(slot), content.map(|data| digest.of(data))) {
                (None, None) => {}
                (Some(sealed), Some(now)) if sealed == now => {}
                (Some(_), Some(_)) => {
                    return Err(Error::signature(format!("its {name} was changed after signing")));
                }
                (Some(_), None) => return Err(Error::signature(format!("its {name} is missing"))),
                (None, Some(_)) => {
                    return Err(Error::signature(format!("its {name} isn't covered by the signature")));
                }
            }
        }
    }
    let named: Vec<_> = directories.iter().map(|(digest, data, _)| (*digest, data.clone())).collect();
    let cms = parts.iter().find(|(slot, ..)| *slot == blob::SLOT_CMS).map(|(.., data)| &data[8..]);
    let cms = match (cms.filter(|data| !data.is_empty()), main.flags & blob::FLAG_ADHOC != 0) {
        (None, true) => None,
        (Some(data), false) => Some(cms::verify(data, &named)?),
        (None, false) => return Err(Error::signature("the cryptographic signature is missing")),
        (Some(_), true) => return Err(Error::signature("it says it is ad hoc, but has a certificate")),
    };
    // SHA-256 first: that is the hash that counts on every current macOS.
    directories.sort_by_key(|(digest, ..)| *digest != Digest::Sha256);
    let cdhashes = directories.iter().map(|(digest, data, _)| cdhash(*digest, data)).collect();
    let own = |wanted: u32| parts.iter().find(|(slot, ..)| *slot == wanted).map(|(.., data)| *data);
    let designated = own(blob::SLOT_REQUIREMENTS).map(requirement::designated).transpose()?.flatten();
    let entitlements = own(blob::SLOT_ENTITLEMENTS).map(|data| data[8..].to_vec());
    let checked =
        CheckedSlice { cpu: slice.cpu_name(), cdhashes, flags: main.flags, team: main.team.clone(), cms };
    if let Some(requirement) = &designated {
        let signed = Signed {
            identifier: &main.identifier,
            cdhashes: &checked.cdhashes,
            chain: checked.cms.as_ref().map_or(&[], |s| &s.chain),
            apple_issued: is_apple_issued(&checked)?,
        };
        if !requirement.holds(&signed)? {
            return Err(Error::signature("it doesn't meet its own code requirement"));
        }
    }
    let apple_timestamp = |s: &cms::Signature| -> Result<bool> {
        s.timestamp.as_ref().map_or(Ok(true), |t| cert::is_apple_root(t.chain.last().expect("never empty")))
    };
    if let Some(signature) = checked.cms.as_ref().filter(|_| is_apple_issued(&checked).unwrap_or(false))
        && !apple_timestamp(signature)?
    {
        return Err(Error::signature("its timestamp isn't Apple's"));
    }
    Ok((checked, main.identifier, designated, entitlements))
}
