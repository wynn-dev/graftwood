#![forbid(unsafe_code)]

//! Pure-Rust Apple packaging library for Linux (and macOS).
//!
//! Creates and strictly verifies:
//! - macOS `ditto`-compatible `.zip` archives (symlinks, permissions, UTF-8 names, AppleDouble xattrs)
//! - iOS `.ipa` app packages (validating bundle layout, `Info.plist`, and Mach-O platform slices)
//! - macOS flat `.pkg` installer packages (XAR, Apple BOM, POSIX `odc` cpio `Payload`, `PackageInfo`, optional `Distribution`)
//! - macOS `.dmg` UDIF (UDZO) disk images wrapping a GPT-partitioned read-only HFS+ volume (with symlinks, POSIX modes, Unicode NFD names, and HFS+ Attributes B-Tree xattrs)
//! - Universal (fat) Mach-O binaries (`lipo` join/inspect/extract)
//!
//! All formats are deterministic (identical inputs produce identical bytes), require no
//! root privileges or loopback mounts, and refuse unsupported or corrupted inputs with
//! explicit errors. Signing hooks ([`DmgSigner`], [`attach_dmg_signature`], [`PkgSigner`])
//! allow external signing crates to attach DMG and PKG signatures without modifying the
//! packaging implementation.

pub mod appledouble;
pub mod bom;
pub mod cpio;
pub mod dmg;
pub mod error;
pub mod gpt;
pub mod hfsplus;
pub mod ipa;
pub mod macho;
pub mod pkg;
pub mod tree;
pub mod xar;
pub(crate) mod xml;
pub mod zip;

pub use dmg::{
    DmgInfo, DmgOptions, DmgSigner, KolyHeader, attach_dmg_signature, create_dmg_bytes,
    create_dmg_file, verify_dmg,
};
pub use error::{PackageError, Result};
pub use ipa::{IpaInfo, IpaOptions, create_ipa_bytes, create_ipa_file, verify_ipa};
pub use macho::{
    MachOInfo, MachOSliceInfo, create_universal, create_universal_file, extract_slice,
    inspect_macho,
};
pub use pkg::{PkgInfo, PkgOptions, create_pkg_bytes, create_pkg_file, verify_pkg};
pub use tree::{DEFAULT_TIMESTAMP, EntryKind, FileTree, TreeEntry};
pub use xar::{PkgSigner, XarChecksum};
pub use zip::{ZipOptions, create_zip_bytes, create_zip_file, extract_zip_file, read_zip};
