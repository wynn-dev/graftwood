//! What the tests need: programs and apps made here, certificates made here, and stand-ins for
//! Apple's servers. Nothing in here comes from Apple, and no test leaves this machine.
#![allow(dead_code)]

pub mod servers;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkcs12::Pkcs12;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::stack::Stack;
use openssl::x509::extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage};
use openssl::x509::{X509, X509NameBuilder};
use serde_json::Value;

/// The password of every certificate file here. No output may ever contain it.
pub const PASSWORD: &str = "correct-horse-battery";

pub const ARM64: u32 = 0x0100_000c;
pub const X86_64: u32 = 0x0100_0007;
const EXECUTABLE: u32 = 2;
const LIBRARY: u32 = 6;

/// The smallest Mach-O file with everything a linker leaves for the signer. It doesn't run.
fn macho(cpu: u32, kind: u32, min_macos: u32) -> Vec<u8> {
    fn segment(name: &str, from: u64, size: u64, sections: u32) -> Vec<u8> {
        let mut out = [0x19, 72 + 80 * sections].map(u32::to_le_bytes).concat();
        out.extend(format!("{name:\0<16}").bytes());
        out.extend([0x1_0000_0000 + from, 0x4000, from, size].map(u64::to_le_bytes).concat());
        out.extend([5, 5, sections, 0].map(u32::to_le_bytes).concat());
        out
    }
    let mut text = segment("__TEXT", 0, 0x4000, 1);
    text.extend(format!("{:\0<16}{:\0<16}", "__text", "__TEXT").bytes());
    text.extend([0x1_0000_1000_u64, 0x3000].map(u64::to_le_bytes).concat());
    text.extend([0x1000_u32, 2, 0, 0, 0x8000_0400, 0, 0, 0].map(u32::to_le_bytes).concat());
    let version = [0x32, 24, 1, min_macos, 0x1b_0000, 0].map(u32::to_le_bytes).concat();
    let uuid = [&[0x1b, 24].map(u32::to_le_bytes).concat()[..], &[0xab; 16]].concat();
    let commands = [text, segment("__LINKEDIT", 0x4000, 40, 0), version, uuid].concat();
    let mut out =
        [0xfeed_facf, cpu, if cpu == X86_64 { 3 } else { 0 }, kind, 4, commands.len() as u32, 0x85, 0]
            .map(u32::to_le_bytes)
            .concat();
    out.extend(commands);
    out.resize(0x1000, 0);
    out.extend((0..0x3000_u32).map(|n| (n % 251) as u8));
    out.extend([7; 40]);
    out
}

pub fn thin() -> Vec<u8> {
    macho(ARM64, EXECUTABLE, 0xb_0000)
}

/// One program for two CPU types. The older one is from a time when macOS wanted SHA-1 too.
pub fn universal() -> Vec<u8> {
    join(&[old_thin(), thin()])
}

pub fn old_thin() -> Vec<u8> {
    macho(X86_64, EXECUTABLE, 0xa_0900)
}

/// Puts an x86-64 program and an arm64 one into one file, as they are.
pub fn join(parts: &[Vec<u8>; 2]) -> Vec<u8> {
    let starts = [0x4000, 0x4000 + parts[0].len().next_multiple_of(0x4000)];
    let mut out = [0xcafe_babe, 2].map(u32::to_be_bytes).concat();
    for (i, (cpu, subcpu)) in [(X86_64, 3), (ARM64, 0)].into_iter().enumerate() {
        let (start, size) = (starts[i] as u32, parts[i].len() as u32);
        out.extend([cpu, subcpu, start, size, 14].map(u32::to_be_bytes).concat());
    }
    for (start, data) in starts.into_iter().zip(parts) {
        out.resize(start, 0);
        out.extend(data);
    }
    out
}

/// The two programs in a file that `join` or `gw sign` made.
pub fn split(data: &[u8]) -> [Vec<u8>; 2] {
    let number = |at: usize| u32::from_be_bytes(data[at..at + 4].try_into().unwrap()) as usize;
    [8, 28].map(|entry| data[number(entry + 8)..][..number(entry + 12)].to_vec())
}

pub fn library() -> Vec<u8> {
    macho(ARM64, LIBRARY, 0xb_0000)
}

fn info(identifier: &str, program: &str, kind: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
         <key>CFBundleIdentifier</key><string>{identifier}</string>\
         <key>CFBundleExecutable</key><string>{program}</string>\
         <key>CFBundlePackageType</key><string>{kind}</string></dict></plist>\n"
    )
}

pub fn put(path: &Path, data: impl AsRef<[u8]>) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, data).unwrap();
}

pub fn put_program(path: &Path, data: impl AsRef<[u8]>) {
    put(path, data);
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// An app with a framework, a library, a helper tool, and resources, none of it signed.
pub fn app(folder: &Path) -> PathBuf {
    let app = folder.join("Test.app");
    let inside = app.join("Contents");
    put(&inside.join("Info.plist"), info("org.example.test", "Test", "APPL"));
    put_program(&inside.join("MacOS/Test"), universal());
    put_program(&inside.join("Helpers/helper"), thin());
    put_program(&inside.join("Frameworks/libplain.dylib"), library());
    put(&inside.join("Resources/note.txt"), "a resource\n");
    put(&inside.join("Resources/en.lproj/words.strings"), "\"a\" = \"b\";\n");
    symlink("note.txt", inside.join("Resources/link.txt")).unwrap();
    let framework = inside.join("Frameworks/Part.framework");
    put_program(&framework.join("Versions/A/Part"), library());
    put(&framework.join("Versions/A/Resources/Info.plist"), info("org.example.part", "Part", "FMWK"));
    symlink("A", framework.join("Versions/Current")).unwrap();
    symlink("Versions/Current/Part", framework.join("Part")).unwrap();
    symlink("Versions/Current/Resources", framework.join("Resources")).unwrap();
    app
}

pub fn ec_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

#[derive(Clone, Copy, PartialEq)]
pub enum Use {
    Authority,
    Code,
    Timestamps,
    Tickets,
}

pub type Issued = (X509, PKey<Private>);

pub fn certificate(name: &str, purpose: Use, key: PKey<Private>, issuer: Option<&Issued>) -> Issued {
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_nid(Nid::COMMONNAME, name).unwrap();
    subject.append_entry_by_nid(Nid::ORGANIZATIONNAME, "graftwood tests").unwrap();
    let subject = subject.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    let mut serial = BigNum::new().unwrap();
    serial.rand(100, openssl::bn::MsbOption::ONE, false).unwrap();
    cert.set_serial_number(&serial.to_asn1_integer().unwrap()).unwrap();
    cert.set_subject_name(&subject).unwrap();
    cert.set_issuer_name(issuer.map_or(&*subject, |(cert, _)| cert.subject_name())).unwrap();
    cert.set_not_before(&Asn1Time::from_unix(1_700_000_000).unwrap()).unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(30).unwrap()).unwrap();
    cert.set_pubkey(&key).unwrap();
    let mut constraints = BasicConstraints::new();
    constraints.critical();
    if purpose == Use::Authority {
        constraints.ca();
        cert.append_extension(KeyUsage::new().critical().key_cert_sign().build().unwrap()).unwrap();
    } else {
        cert.append_extension(KeyUsage::new().critical().digital_signature().build().unwrap()).unwrap();
    }
    cert.append_extension(constraints.build().unwrap()).unwrap();
    let mut usage = ExtendedKeyUsage::new();
    match purpose {
        Use::Code => drop(cert.append_extension(usage.critical().code_signing().build().unwrap())),
        Use::Timestamps => drop(cert.append_extension(usage.critical().time_stamping().build().unwrap())),
        Use::Authority | Use::Tickets => {}
    }
    cert.sign(issuer.map_or(&key, |(_, key)| key), MessageDigest::sha256()).unwrap();
    (cert.build(), key)
}

/// A certificate file as the person's Keychain would write it, and the root's PEM file.
pub struct Signer {
    pub file: PathBuf,
    pub root: PathBuf,
}

pub fn signer(folder: &Path, purpose: Use, rsa: bool, with_root: bool) -> Signer {
    let root = certificate("Test Root", Use::Authority, ec_key(), None);
    let key = if rsa { PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap() } else { ec_key() };
    let (cert, key) = certificate("Test Signer", purpose, key, Some(&root));
    let mut p12 = Pkcs12::builder();
    p12.name("Test Signer").pkey(&key).cert(&cert);
    if with_root {
        let mut others = Stack::new().unwrap();
        others.push(root.0.clone()).unwrap();
        p12.ca(others);
    }
    let made = Signer { file: folder.join("signer.p12"), root: folder.join("root.pem") };
    put(&made.file, p12.build2(PASSWORD).unwrap().to_der().unwrap());
    put(&made.root, root.0.to_pem().unwrap());
    made
}

pub struct Ran {
    pub code: i32,
    pub json: Value,
}

impl Ran {
    #[track_caller]
    pub fn ok(&self) -> &Value {
        assert_eq!((self.code, &self.json["ok"]), (0, &Value::Bool(true)), "{:#}", self.json);
        &self.json
    }

    /// Fails unless the command failed for this reason, with this exit code.
    #[track_caller]
    pub fn failed(&self, exit: i32, code: &str) -> &str {
        assert_eq!((self.code, &self.json["ok"]), (exit, &Value::Bool(false)), "{:#}", self.json);
        assert_eq!(self.json["error"]["code"], code, "{:#}", self.json);
        self.json["error"]["message"].as_str().unwrap()
    }
}

/// `gw` without the caller's settings.
pub fn gw(arguments: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gw"));
    for (name, _) in std::env::vars().filter(|(name, _)| name.starts_with("GW_")) {
        command.env_remove(name);
    }
    command.args(arguments).env("GW_CERTIFICATE_PASSWORD", PASSWORD);
    command
}

/// Runs `gw --json` and checks what holds for every run: one JSON object with steps, and no secret.
#[track_caller]
pub fn run(command: &mut Command) -> Ran {
    let out = command.arg("--json").output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let all = format!("{text}{}", String::from_utf8_lossy(&out.stderr));
    no_secrets(&all);
    assert_eq!(text.lines().count(), 1, "{all}");
    let json: Value = serde_json::from_str(&text).unwrap();
    assert!(json["steps"].is_array() && json["seconds"].is_number(), "{json:#}");
    Ran { code: out.status.code().unwrap(), json }
}

pub fn no_secrets(text: &str) {
    for secret in [PASSWORD, servers::SECRET_KEY, servers::SESSION_TOKEN, "PRIVATE KEY", "Bearer", "eyJ"] {
        assert!(!text.contains(secret), "{secret} in: {text}");
    }
}

pub fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// Every file, link and mode under a path, to show that a failure changed nothing.
pub fn snapshot(path: &Path) -> Vec<(PathBuf, u32, Vec<u8>)> {
    let list = walkdir::WalkDir::new(path).sort_by_file_name();
    list.into_iter()
        .map(|item| {
            let item = item.unwrap();
            let content = if item.file_type().is_symlink() {
                fs::read_link(item.path()).unwrap().into_os_string().into_encoded_bytes()
            } else {
                fs::read(item.path()).unwrap_or_default()
            };
            (item.path().into(), item.metadata().unwrap().permissions().mode(), content)
        })
        .collect()
}

pub fn sign_app(folder: &Path, server: &servers::Server) -> PathBuf {
    let app = app(folder);
    let signer = signer(folder, Use::Code, false, true);
    let url = server.url("/timestamp");
    let arguments =
        ["sign", text(&app), "--runtime", "--certificate", text(&signer.file), "--timestamp-url", &url];
    run(&mut gw(&arguments)).ok();
    app
}
