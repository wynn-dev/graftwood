use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use gw_package::bom::{build_bom, posix_cksum, verify_bom};
use gw_package::cpio::{decode_odc_cpio, encode_odc_cpio};
use gw_package::macho::{
    CPU_SUBTYPE_ARM64_ALL, CPU_SUBTYPE_X86_64_ALL, CPU_TYPE_ARM64, CPU_TYPE_X86_64, MH_MAGIC_64,
    PLATFORM_IOS, PLATFORM_IOSSIMULATOR, PLATFORM_MACOS,
};
use gw_package::{
    DEFAULT_TIMESTAMP, DmgOptions, DmgSigner, EntryKind, FileTree, IpaOptions, KolyHeader, PackageError,
    PkgOptions, PkgSigner, TreeEntry, XarChecksum, ZipOptions, attach_dmg_signature, create_dmg_bytes,
    create_dmg_file, create_ipa_bytes, create_ipa_file, create_pkg_bytes, create_pkg_file, create_universal,
    create_zip_bytes, create_zip_file, extract_slice, extract_zip_file, inspect_macho, read_zip, verify_dmg,
    verify_ipa, verify_pkg,
};

/// Build a valid minimal 64-bit little-endian thin Mach-O binary with an `LC_BUILD_VERSION`
/// load command so tests exercise real Mach-O parsing without any Apple binaries in the repo.
fn make_synthetic_macho(cputype: u32, cpusubtype: u32, platform: u32, payload_tag: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    // mach_header_64 (32 bytes)
    buf.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    buf.extend_from_slice(&cputype.to_le_bytes());
    buf.extend_from_slice(&cpusubtype.to_le_bytes());
    buf.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    buf.extend_from_slice(&1u32.to_le_bytes()); // ncmds = 1
    buf.extend_from_slice(&24u32.to_le_bytes()); // sizeofcmds = 24
    buf.extend_from_slice(&0u32.to_le_bytes()); // flags
    buf.extend_from_slice(&0u32.to_le_bytes()); // reserved

    // LC_BUILD_VERSION (24 bytes): cmd=0x32, cmdsize=24, platform, minos, sdk, ntools=0
    buf.extend_from_slice(&0x32u32.to_le_bytes());
    buf.extend_from_slice(&24u32.to_le_bytes());
    buf.extend_from_slice(&platform.to_le_bytes());
    buf.extend_from_slice(&0x000F_0000u32.to_le_bytes()); // minos 15.0.0
    buf.extend_from_slice(&0x001B_0000u32.to_le_bytes()); // sdk 27.0.0
    buf.extend_from_slice(&0u32.to_le_bytes()); // ntools

    buf.extend_from_slice(payload_tag);
    buf
}

fn set_test_xattr(path: &Path, name: &str, value: &[u8]) {
    xattr::set(path, name, value).expect("test filesystem must support user.* extended attributes");
}

/// Create a realistic self-made macOS `.app` bundle on disk containing symlinks,
/// permissions, extended attributes, non-ASCII UTF-8 names, and a nested versioned framework.
fn build_macos_test_app(root: &Path) -> std::path::PathBuf {
    let app = root.join("SampleMac.app");
    let contents = app.join("Contents");
    let macos = contents.join("MacOS");
    let resources = contents.join("Resources");
    let cjk_dir = resources.join("日本語");
    let umlaut_dir = resources.join("Über");
    let fw = contents.join("Frameworks/Helper.framework");
    let fw_a = fw.join("Versions/A");
    let fw_res = fw_a.join("Resources");

    fs::create_dir_all(&macos).unwrap();
    fs::create_dir_all(&cjk_dir).unwrap();
    fs::create_dir_all(&umlaut_dir).unwrap();
    fs::create_dir_all(&fw_res).unwrap();

    let info_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>org.graftwood.samplemac</string>
    <key>CFBundleExecutable</key>
    <string>SampleMac</string>
    <key>CFBundleVersion</key>
    <string>1.0.0</string>
</dict>
</plist>
"#;
    let info_path = contents.join("Info.plist");
    fs::write(&info_path, info_plist).unwrap();
    fs::set_permissions(&info_path, fs::Permissions::from_mode(0o644)).unwrap();

    // Universal binary main executable
    let arm64 = make_synthetic_macho(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, PLATFORM_MACOS, b"mac-arm64");
    let x86 = make_synthetic_macho(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, PLATFORM_MACOS, b"mac-x86_64");
    let universal = create_universal(&[&arm64, &x86]).unwrap();
    let bin_path = macos.join("SampleMac");
    fs::write(&bin_path, &universal).unwrap();
    fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).unwrap();
    set_test_xattr(&bin_path, "user.graftwood.role", b"main-executable");
    set_test_xattr(&bin_path, "user.graftwood.meta", &[0, 1, 2, 255]);

    // Non-ASCII files and directories with xattrs
    let cafe = resources.join("Café.txt");
    fs::write(&cafe, "Crème brûlée\n").unwrap();
    fs::set_permissions(&cafe, fs::Permissions::from_mode(0o644)).unwrap();
    set_test_xattr(&cafe, "user.graftwood.lang", b"fr-FR");

    let jp_file = cjk_dir.join("説明.txt");
    fs::write(&jp_file, "テストデータ\n").unwrap();
    fs::set_permissions(&jp_file, fs::Permissions::from_mode(0o640)).unwrap();
    set_test_xattr(&jp_file, "user.graftwood.script", b"ja");

    let naive = umlaut_dir.join("naïve.txt");
    fs::write(&naive, "Über naïve\n").unwrap();
    fs::set_permissions(&naive, fs::Permissions::from_mode(0o644)).unwrap();
    set_test_xattr(&umlaut_dir, "user.graftwood.dirtag", b"directory-xattr");

    // Nested framework with versioned symlinks
    let fw_bin = fw_a.join("Helper");
    fs::write(&fw_bin, &arm64).unwrap();
    fs::set_permissions(&fw_bin, fs::Permissions::from_mode(0o755)).unwrap();
    set_test_xattr(&fw_bin, "user.graftwood.fw", b"helper-dylib");

    let fw_plist = fw_res.join("Info.plist");
    fs::write(&fw_plist, info_plist).unwrap();
    fs::set_permissions(&fw_plist, fs::Permissions::from_mode(0o644)).unwrap();

    symlink("A", fw.join("Versions/Current")).unwrap();
    symlink("Versions/Current/Helper", fw.join("Helper")).unwrap();
    symlink("Versions/Current/Resources", fw.join("Resources")).unwrap();

    app
}

/// Create a self-made iOS `.app` bundle on disk with symlinks, permissions, xattrs,
/// non-ASCII names, and a nested framework.
fn build_ios_test_app(root: &Path) -> std::path::PathBuf {
    let app = root.join("SampleIOS.app");
    let fw = app.join("Frameworks/CoreKit.framework");
    let cjk = app.join("日本語");
    fs::create_dir_all(&fw).unwrap();
    fs::create_dir_all(&cjk).unwrap();

    let info_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>org.graftwood.sampleios</string>
    <key>CFBundleExecutable</key>
    <string>SampleIOS</string>
    <key>CFBundleVersion</key>
    <string>1</string>
</dict>
</plist>
"#;
    fs::write(app.join("Info.plist"), info_plist).unwrap();

    let ios_bin = make_synthetic_macho(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, PLATFORM_IOS, b"ios-arm64");
    let exe_path = app.join("SampleIOS");
    fs::write(&exe_path, &ios_bin).unwrap();
    fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o755)).unwrap();
    set_test_xattr(&exe_path, "user.graftwood.ios", b"device-bin");

    let cafe = app.join("Café.txt");
    fs::write(&cafe, "Bonjour\n").unwrap();
    fs::set_permissions(&cafe, fs::Permissions::from_mode(0o644)).unwrap();
    set_test_xattr(&cafe, "user.graftwood.tag", b"cafe");

    fs::write(cjk.join("説明.txt"), "アイウエオ\n").unwrap();

    let fw_bin = fw.join("CoreKit");
    fs::write(&fw_bin, &ios_bin).unwrap();
    fs::set_permissions(&fw_bin, fs::Permissions::from_mode(0o755)).unwrap();
    set_test_xattr(&fw_bin, "user.graftwood.fw", b"corekit");
    fs::write(fw.join("Info.plist"), info_plist).unwrap();
    symlink("CoreKit", fw.join("CoreKitLink")).unwrap();

    app
}

#[test]
fn posix_cksum_matches_standard_vectors() {
    assert_eq!(posix_cksum(b""), 4_294_967_295);
    assert_eq!(posix_cksum(b"123456789"), 930_766_865);
}

#[test]
fn zip_roundtrip_preserves_app_and_is_deterministic() {
    let tmp = tempfile::tempdir().unwrap();
    let app = build_macos_test_app(tmp.path());
    let original_tree = FileTree::from_path(&app, true).unwrap();

    let zip1 = tmp.path().join("out1.zip");
    let zip2 = tmp.path().join("out2.zip");
    create_zip_file(&app, &zip1, true, &ZipOptions::default()).unwrap();
    create_zip_file(&app, &zip2, true, &ZipOptions::default()).unwrap();

    let b1 = fs::read(&zip1).unwrap();
    let b2 = fs::read(&zip2).unwrap();
    assert_eq!(b1, b2, "ZIP output must be deterministic");

    let extracted_dir = tmp.path().join("extracted");
    extract_zip_file(&zip1, &extracted_dir).unwrap();
    let roundtrip_tree = FileTree::from_path(&extracted_dir.join("SampleMac.app"), true).unwrap();
    assert_eq!(original_tree, roundtrip_tree);
}

#[test]
fn ipa_roundtrip_preserves_app_and_is_deterministic() {
    let tmp = tempfile::tempdir().unwrap();
    let app = build_ios_test_app(tmp.path());
    let original_tree = FileTree::from_path(&app, true).unwrap();

    let ipa1 = tmp.path().join("out1.ipa");
    let ipa2 = tmp.path().join("out2.ipa");
    let info = create_ipa_file(&app, &ipa1, &IpaOptions::default()).unwrap();
    create_ipa_file(&app, &ipa2, &IpaOptions::default()).unwrap();

    assert_eq!(info.app_name, "SampleIOS.app");
    assert_eq!(info.bundle_identifier.as_deref(), Some("org.graftwood.sampleios"));
    assert_eq!(info.executable_name.as_deref(), Some("SampleIOS"));

    let b1 = fs::read(&ipa1).unwrap();
    let b2 = fs::read(&ipa2).unwrap();
    assert_eq!(b1, b2, "IPA output must be deterministic");

    let parsed = read_zip(&b1).unwrap();
    let expected = original_tree.with_prefix("Payload").unwrap();
    assert_eq!(expected, parsed);
}

#[test]
fn pkg_component_and_product_roundtrip_and_signer_hook() {
    let tmp = tempfile::tempdir().unwrap();
    let app = build_macos_test_app(tmp.path());
    let original_tree = FileTree::from_path(&app, true).unwrap();

    // Component PKG
    let opts = PkgOptions::new("org.graftwood.samplemac", "1.0.0", "/Applications");
    let pkg1 = tmp.path().join("comp1.pkg");
    let pkg2 = tmp.path().join("comp2.pkg");
    create_pkg_file(&app, &pkg1, true, &opts, None).unwrap();
    create_pkg_file(&app, &pkg2, true, &opts, None).unwrap();

    let b1 = fs::read(&pkg1).unwrap();
    let b2 = fs::read(&pkg2).unwrap();
    assert_eq!(b1, b2, "component PKG output must be deterministic");

    let verified = verify_pkg(&b1).unwrap();
    assert!(!verified.is_product_archive);
    assert!(!verified.has_signature);
    assert_eq!(verified.identifier, "org.graftwood.samplemac");
    assert_eq!(verified.version, "1.0.0");
    assert_eq!(verified.install_location, "/Applications");
    assert_eq!(verified.payload_tree, original_tree);

    // Product Distribution PKG with signing hook
    struct MockPkgSigner;
    impl PkgSigner for MockPkgSigner {
        fn reserved_signature_size(&self) -> usize {
            64
        }
        fn certificates_der(&self) -> gw_package::Result<Vec<Vec<u8>>> {
            Ok(vec![b"MOCK-CERT-DER".to_vec()])
        }
        fn sign_toc_digest(&self, toc_digest: &[u8], _alg: XarChecksum) -> gw_package::Result<Vec<u8>> {
            assert_eq!(toc_digest.len(), 32); // SHA-256 below
            let mut sig = b"MOCK-CMS:".to_vec();
            sig.extend_from_slice(toc_digest);
            Ok(sig)
        }
    }

    let mut prod_opts = PkgOptions::new("org.graftwood.samplemac", "1.0.0", "/Applications");
    prod_opts.checksum = XarChecksum::Sha256;
    prod_opts.product_title = Some("SampleMac Installer".to_string());
    let prod_bytes = create_pkg_bytes(&original_tree, &prod_opts, Some(&MockPkgSigner)).unwrap();
    let prod_verified = verify_pkg(&prod_bytes).unwrap();
    assert!(prod_verified.is_product_archive);
    assert!(prod_verified.has_signature);
    assert_eq!(prod_verified.payload_tree, original_tree);
}

#[test]
fn dmg_roundtrip_preserves_app_large_xattrs_and_signer_hooks() {
    let tmp = tempfile::tempdir().unwrap();
    let app = build_macos_test_app(tmp.path());
    let mut original_tree = FileTree::from_path(&app, true).unwrap();

    // Also verify fork-based HFS+ extended attribute (> 3802 bytes) survives DMG round-trip.
    let large_val = vec![0xAB; 5000];
    original_tree
        .entries
        .iter_mut()
        .find(|e| e.path == "SampleMac.app/Contents/Info.plist")
        .unwrap()
        .xattrs
        .insert("user.graftwood.large".to_string(), large_val.clone());

    let mut opts = DmgOptions::new("SampleMac");
    opts.include_applications_symlink = false;
    let b1 = create_dmg_bytes(&original_tree, &opts, None).unwrap();
    let b2 = create_dmg_bytes(&original_tree, &opts, None).unwrap();
    assert_eq!(b1, b2, "DMG output must be deterministic");

    let info = verify_dmg(&b1).unwrap();
    assert!(!info.has_code_signature);
    assert_eq!(info.hfs.volume_name, "SampleMac");
    assert_eq!(info.hfs.tree, original_tree);

    // Test post-packaging signature attachment hook
    let fake_sig = b"FAKE-DMG-CODE-SIGNATURE-SUPERBLOB";
    let signed_post = attach_dmg_signature(&b1, fake_sig).unwrap();
    let post_info = verify_dmg(&signed_post).unwrap();
    assert!(post_info.has_code_signature);
    assert_eq!(post_info.koly.code_signature_length, fake_sig.len() as u64);
    assert_eq!(post_info.hfs.tree, original_tree);

    // Test inline DmgSigner hook + Applications symlink
    struct MockDmgSigner;
    impl DmgSigner for MockDmgSigner {
        fn sign_dmg(&self, data_fork: &[u8], xml: &[u8], koly: &KolyHeader) -> gw_package::Result<Vec<u8>> {
            assert_eq!(koly.data_fork_length, data_fork.len() as u64);
            assert_eq!(koly.xml_length, xml.len() as u64);
            Ok(b"INLINE-MOCK-SIG".to_vec())
        }
    }
    let mut opts_apps = DmgOptions::new("SampleMac");
    opts_apps.include_applications_symlink = true;
    let signed_inline = create_dmg_bytes(&original_tree, &opts_apps, Some(&MockDmgSigner)).unwrap();
    let inline_info = verify_dmg(&signed_inline).unwrap();
    assert!(inline_info.has_code_signature);
    assert!(
        inline_info.hfs.tree.entries.iter().any(|e| {
            e.path == "Applications" && e.kind == EntryKind::Symlink("/Applications".to_string())
        })
    );

    // Verify file-based helper works too
    let dmg_path = tmp.path().join("SampleMac.dmg");
    create_dmg_file(&app, &dmg_path, true, &opts_apps, None).unwrap();
    let disk_info = verify_dmg(&fs::read(&dmg_path).unwrap()).unwrap();
    assert_eq!(disk_info.hfs.volume_name, "SampleMac");
}

#[test]
fn multi_leaf_bom_and_hfsplus_catalog_btrees_verify() {
    // 320 files forces multi-leaf B-Trees in BOTH BOM (>256 entries) and HFS+ Catalog (>4096B).
    let mut entries = Vec::new();
    entries.push(TreeEntry {
        path: "Many".to_string(),
        mode: 0o755,
        kind: EntryKind::Directory,
        xattrs: BTreeMap::new(),
    });
    for i in 0..320 {
        entries.push(TreeEntry {
            path: format!("Many/file_{i:04}.txt"),
            mode: 0o644,
            kind: EntryKind::File(format!("payload-{i}").into_bytes()),
            xattrs: BTreeMap::new(),
        });
    }
    entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let tree = FileTree { entries };

    let bom = build_bom(&tree, DEFAULT_TIMESTAMP).unwrap();
    let bom_info = verify_bom(&bom).unwrap();
    assert_eq!(bom_info.path_count, 322); // `.` + `Many` + 320 files

    let dmg = create_dmg_bytes(&tree, &DmgOptions::new("ManyFiles"), None).unwrap();
    let dmg_info = verify_dmg(&dmg).unwrap();
    assert_eq!(dmg_info.hfs.tree, tree);
}

#[test]
fn universal_macho_create_inspect_extract_and_order_determinism() {
    let arm64 = make_synthetic_macho(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, PLATFORM_MACOS, b"arm64-code");
    let x86 = make_synthetic_macho(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, PLATFORM_MACOS, b"x86-code");

    let u1 = create_universal(&[&arm64, &x86]).unwrap();
    let u2 = create_universal(&[&x86, &arm64]).unwrap();
    assert_eq!(u1, u2, "universal binary must be deterministic regardless of input order");

    let info = inspect_macho(&u1).unwrap();
    assert!(info.is_universal);
    let archs: Vec<String> = info.slices.iter().map(|s| s.arch_name()).collect();
    assert_eq!(archs, vec!["x86_64", "arm64"]);
    // Verify arm64 slice is 16 KiB aligned
    assert_eq!(info.slices[1].offset % 16384, 0);

    assert_eq!(extract_slice(&u1, "arm64").unwrap(), arm64);
    assert_eq!(extract_slice(&u1, "x86_64").unwrap(), x86);
}

// --- Negative / failing tests for EVERY format (done:2 & done:4) ---

#[test]
fn broken_and_truncated_zip_is_refused() {
    let tree = FileTree {
        entries: vec![TreeEntry {
            path: "hello.txt".to_string(),
            mode: 0o644,
            kind: EntryKind::File(b"hello world".to_vec()),
            xattrs: BTreeMap::new(),
        }],
    };
    let good = create_zip_bytes(&tree, &ZipOptions::default()).unwrap();

    // Truncated at multiple offsets
    assert!(read_zip(&[]).is_err());
    assert!(read_zip(&good[..good.len() / 2]).is_err());
    assert!(read_zip(&good[..good.len() - 1]).is_err());

    // Corrupted payload byte -> CRC32 mismatch
    let mut bad_crc = good.clone();
    let payload_idx = 30 + "hello.txt".len() + 9; // past local header + UT extra
    bad_crc[payload_idx] ^= 0xFF;
    let err = read_zip(&bad_crc).unwrap_err();
    assert!(
        err.to_string().contains("CRC32") || err.to_string().contains("deflate"),
        "unexpected error: {err}"
    );
}

#[test]
fn broken_and_invalid_ipa_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let good_app = build_ios_test_app(tmp.path());
    let good_ipa =
        create_ipa_bytes(&FileTree::from_path(&good_app, true).unwrap(), &IpaOptions::default()).unwrap();

    // Truncated IPA
    assert!(verify_ipa(&good_ipa[..good_ipa.len() / 2]).is_err());

    // macOS bundle layout rejected for IPA
    let mac_app = build_macos_test_app(tmp.path());
    let mac_tree = FileTree::from_path(&mac_app, true).unwrap();
    let err = create_ipa_bytes(&mac_tree, &IpaOptions::default()).unwrap_err();
    assert!(err.to_string().contains("Contents/Info.plist"), "unexpected error: {err}");

    // Simulator binary inside iOS app rejected for IPA
    let mut sim_tree = FileTree::from_path(&good_app, true).unwrap();
    let sim_bin = make_synthetic_macho(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, PLATFORM_IOSSIMULATOR, b"sim");
    sim_tree.entries.iter_mut().find(|e| e.path == "SampleIOS.app/SampleIOS").unwrap().kind =
        EntryKind::File(sim_bin);
    let err = create_ipa_bytes(&sim_tree, &IpaOptions::default()).unwrap_err();
    assert!(err.to_string().contains("simulator"), "unexpected error: {err}");

    // ZIP without Payload/ rejected by verify_ipa
    let plain_zip = create_zip_bytes(&mac_tree, &ZipOptions::default()).unwrap();
    assert!(verify_ipa(&plain_zip).is_err());
}

#[test]
fn broken_and_truncated_pkg_bom_cpio_is_refused() {
    let tree = FileTree {
        entries: vec![TreeEntry {
            path: "tool".to_string(),
            mode: 0o755,
            kind: EntryKind::File(b"#!/bin/sh\necho hi\n".to_vec()),
            xattrs: BTreeMap::new(),
        }],
    };
    let opts = PkgOptions::new("org.graftwood.tool", "1.0", "/usr/local/bin");
    let good_pkg = create_pkg_bytes(&tree, &opts, None).unwrap();

    // Truncated PKG
    assert!(verify_pkg(&[]).is_err());
    assert!(verify_pkg(&good_pkg[..good_pkg.len() / 2]).is_err());
    assert!(verify_pkg(&good_pkg[..good_pkg.len() - 4]).is_err());

    // Corrupted heap byte -> checksum mismatch
    let mut corrupted = good_pkg.clone();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0x55;
    assert!(verify_pkg(&corrupted).is_err());

    // Invalid options refused
    let bad_opts = PkgOptions::new("org.graftwood.tool", "1.0", "relative/path");
    assert!(create_pkg_bytes(&tree, &bad_opts, None).is_err());
    assert!(create_pkg_bytes(&FileTree::new(), &opts, None).is_err());

    // Truncated CPIO without TRAILER!!! refused
    let cpio = encode_odc_cpio(&tree, DEFAULT_TIMESTAMP, true).unwrap();
    assert!(decode_odc_cpio(&cpio[..cpio.len() - 10]).is_err());

    // Truncated BOM refused
    let bom = build_bom(&tree, DEFAULT_TIMESTAMP).unwrap();
    assert!(verify_bom(&bom[..bom.len() / 2]).is_err());
}

#[test]
fn broken_and_truncated_dmg_and_hfs_collision_are_refused() {
    let tree = FileTree {
        entries: vec![TreeEntry {
            path: "README.txt".to_string(),
            mode: 0o644,
            kind: EntryKind::File(b"hello dmg\n".to_vec()),
            xattrs: BTreeMap::new(),
        }],
    };
    let good_dmg = create_dmg_bytes(&tree, &DmgOptions::new("TestVol"), None).unwrap();

    // Truncated DMG
    assert!(verify_dmg(&[]).is_err());
    assert!(verify_dmg(&good_dmg[..good_dmg.len() - 1]).is_err());
    assert!(verify_dmg(&good_dmg[..good_dmg.len() / 2]).is_err());

    // Corrupted data fork byte -> CRC32 mismatch
    let mut bad_dmg = good_dmg.clone();
    bad_dmg[16] ^= 0xFF;
    let err = verify_dmg(&bad_dmg).unwrap_err();
    assert!(err.to_string().contains("CRC32"), "unexpected error: {err}");

    // Case-insensitive filename collision in HFS+ must error, never silently overwrite
    let colliding = FileTree {
        entries: vec![
            TreeEntry {
                path: "File.txt".to_string(),
                mode: 0o644,
                kind: EntryKind::File(b"upper".to_vec()),
                xattrs: BTreeMap::new(),
            },
            TreeEntry {
                path: "file.txt".to_string(),
                mode: 0o644,
                kind: EntryKind::File(b"lower".to_vec()),
                xattrs: BTreeMap::new(),
            },
        ],
    };
    let err = create_dmg_bytes(&colliding, &DmgOptions::new("Collide"), None).unwrap_err();
    assert!(
        matches!(err, PackageError::Unsupported { .. }) && err.to_string().contains("collision"),
        "unexpected error: {err}"
    );
}

#[test]
fn broken_and_invalid_macho_is_refused() {
    let arm64 = make_synthetic_macho(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, PLATFORM_MACOS, b"a");
    let x86 = make_synthetic_macho(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, PLATFORM_MACOS, b"x");
    let universal = create_universal(&[&arm64, &x86]).unwrap();

    // Truncated thin and truncated universal
    assert!(inspect_macho(&[]).is_err());
    assert!(inspect_macho(&arm64[..16]).is_err());
    assert!(inspect_macho(&universal[..universal.len() / 2]).is_err());

    // Java .class file (also 0xCAFEBABE!) must be rejected
    let java_class = [0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x34, 0, 0, 0, 0];
    assert!(inspect_macho(&java_class).is_err());

    // Duplicate architectures refused
    assert!(create_universal(&[&arm64, &arm64]).is_err());

    // Single slice refused
    assert!(create_universal(&[&arm64]).is_err());

    // Mixing iOS device + iOS simulator slices refused
    let ios_dev = make_synthetic_macho(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, PLATFORM_IOS, b"dev");
    let ios_sim =
        make_synthetic_macho(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, PLATFORM_IOSSIMULATOR, b"sim");
    let err = create_universal(&[&ios_dev, &ios_sim]).unwrap_err();
    assert!(err.to_string().contains("simulator"), "unexpected error: {err}");
}

#[test]
fn unsupported_special_file_fifo_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let fifo = tmp.path().join("pipe");
    let status =
        std::process::Command::new("mkfifo").arg(&fifo).status().expect("mkfifo available on Linux/macOS");
    assert!(status.success());

    let err = FileTree::from_path(tmp.path(), false).unwrap_err();
    assert!(matches!(err, PackageError::Unsupported { .. }));
}

// --- Regression tests for edge cases and strict validation ---

/// Helper to build a minimal binary plist (`bplist00`) dictionary of string -> string pairs.
fn make_bplist00_dict(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"bplist00");
    let count = pairs.len();
    // Object 0: root dict; objects 1..=count: keys; objects count+1..=2*count: values.
    let mut offsets: Vec<u32> = Vec::with_capacity(1 + 2 * count);

    offsets.push(out.len() as u32);
    assert!(count < 15);
    out.push(0xD0 | (count as u8));
    for i in 0..count {
        out.push((1 + i) as u8);
    }
    for i in 0..count {
        out.push((1 + count + i) as u8);
    }

    for &(k, _) in pairs {
        offsets.push(out.len() as u32);
        write_bplist_ascii(&mut out, k);
    }
    for &(_, v) in pairs {
        offsets.push(out.len() as u32);
        write_bplist_ascii(&mut out, v);
    }

    let offset_table_offset = out.len() as u64;
    for off in &offsets {
        out.extend_from_slice(&off.to_be_bytes());
    }

    // 32-byte trailer: 6 unused, offset_int_size=4, object_ref_size=1, num_objects, top_object=0, offset_table_offset
    out.extend_from_slice(&[0u8; 6]);
    out.push(4); // offset_int_size
    out.push(1); // object_ref_size
    out.extend_from_slice(&(offsets.len() as u64).to_be_bytes());
    out.extend_from_slice(&0u64.to_be_bytes()); // top_object
    out.extend_from_slice(&offset_table_offset.to_be_bytes());
    out
}

fn write_bplist_ascii(out: &mut Vec<u8>, s: &str) {
    assert!(s.is_ascii());
    if s.len() < 15 {
        out.push(0x50 | (s.len() as u8));
    } else {
        out.push(0x5F);
        out.push(0x10); // 1-byte int
        out.push(s.len() as u8);
    }
    out.extend_from_slice(s.as_bytes());
}

fn make_synthetic_macho_with_filetype(
    cputype: u32,
    cpusubtype: u32,
    filetype: u32,
    platform: u32,
    payload_tag: &[u8],
) -> Vec<u8> {
    let mut buf = make_synthetic_macho(cputype, cpusubtype, platform, payload_tag);
    buf[12..16].copy_from_slice(&filetype.to_le_bytes());
    buf
}

fn make_synthetic_macho_with_segment(
    cputype: u32,
    cpusubtype: u32,
    platform: u32,
    fileoff: u64,
    filesize: u64,
    actual_len: usize,
) -> Vec<u8> {
    let mut buf = Vec::new();
    // mach_header_64 (32 bytes): 2 commands (LC_BUILD_VERSION 24B + LC_SEGMENT_64 72B = 96B)
    buf.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    buf.extend_from_slice(&cputype.to_le_bytes());
    buf.extend_from_slice(&cpusubtype.to_le_bytes());
    buf.extend_from_slice(&gw_package::macho::MH_EXECUTE.to_le_bytes());
    buf.extend_from_slice(&2u32.to_le_bytes());
    buf.extend_from_slice(&96u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    // LC_BUILD_VERSION (24 bytes)
    buf.extend_from_slice(&0x32u32.to_le_bytes());
    buf.extend_from_slice(&24u32.to_le_bytes());
    buf.extend_from_slice(&platform.to_le_bytes());
    buf.extend_from_slice(&0x000F_0000u32.to_le_bytes());
    buf.extend_from_slice(&0x001B_0000u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    // LC_SEGMENT_64 (72 bytes)
    buf.extend_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
    buf.extend_from_slice(&72u32.to_le_bytes());
    let mut segname = [0u8; 16];
    segname[..6].copy_from_slice(b"__TEXT");
    buf.extend_from_slice(&segname);
    buf.extend_from_slice(&0x1_0000_0000u64.to_le_bytes()); // vmaddr
    buf.extend_from_slice(&filesize.to_le_bytes()); // vmsize
    buf.extend_from_slice(&fileoff.to_le_bytes()); // fileoff
    buf.extend_from_slice(&filesize.to_le_bytes()); // filesize
    buf.extend_from_slice(&5u32.to_le_bytes()); // maxprot
    buf.extend_from_slice(&5u32.to_le_bytes()); // initprot
    buf.extend_from_slice(&0u32.to_le_bytes()); // nsects
    buf.extend_from_slice(&0u32.to_le_bytes()); // flags

    if buf.len() < actual_len {
        buf.resize(actual_len, 0);
    }
    buf
}

#[test]
fn zip_extraction_does_not_follow_existing_symlinks_or_conflicting_tree() {
    let tmp = tempfile::tempdir().unwrap();
    let outside_file = tmp.path().join("outside.txt");
    fs::write(&outside_file, b"untouched").unwrap();
    let outside_dir = tmp.path().join("outside_dir");
    fs::create_dir_all(&outside_dir).unwrap();

    // Case 1: replacing an existing symlink with a regular file must unlink the symlink,
    // never writing through it to outside_file.
    let dest1 = tmp.path().join("dest1");
    fs::create_dir_all(dest1.join("App")).unwrap();
    symlink(&outside_file, dest1.join("App/data.txt")).unwrap();

    let tree1 = FileTree {
        entries: vec![
            TreeEntry {
                path: "App".to_string(),
                mode: 0o755,
                kind: EntryKind::Directory,
                xattrs: BTreeMap::new(),
            },
            TreeEntry {
                path: "App/data.txt".to_string(),
                mode: 0o600,
                kind: EntryKind::File(b"new-content".to_vec()),
                xattrs: BTreeMap::new(),
            },
        ],
    };
    let zip1 = tmp.path().join("replace_link.zip");
    fs::write(&zip1, create_zip_bytes(&tree1, &ZipOptions::default()).unwrap()).unwrap();
    extract_zip_file(&zip1, &dest1).unwrap();
    assert_eq!(fs::read(&outside_file).unwrap(), b"untouched");
    assert_eq!(fs::read(dest1.join("App/data.txt")).unwrap(), b"new-content");
    assert!(!fs::symlink_metadata(dest1.join("App/data.txt")).unwrap().file_type().is_symlink());

    // Case 2: a symlinked parent directory in destination must be refused, never traversed.
    let dest2 = tmp.path().join("dest2");
    fs::create_dir_all(dest2.join("App")).unwrap();
    symlink(&outside_dir, dest2.join("App/sub")).unwrap();

    let tree2 = FileTree {
        entries: vec![
            TreeEntry {
                path: "App".to_string(),
                mode: 0o755,
                kind: EntryKind::Directory,
                xattrs: BTreeMap::new(),
            },
            TreeEntry {
                path: "App/sub".to_string(),
                mode: 0o755,
                kind: EntryKind::Directory,
                xattrs: BTreeMap::new(),
            },
            TreeEntry {
                path: "App/sub/pwn.txt".to_string(),
                mode: 0o644,
                kind: EntryKind::File(b"nope".to_vec()),
                xattrs: BTreeMap::new(),
            },
        ],
    };
    let zip2 = tmp.path().join("link_parent.zip");
    fs::write(&zip2, create_zip_bytes(&tree2, &ZipOptions::default()).unwrap()).unwrap();
    assert!(extract_zip_file(&zip2, &dest2).is_err());
    assert!(!outside_dir.join("pwn.txt").exists());

    // Case 3: FileTree::validate refuses conflicting ancestor types (file as parent).
    let bad_tree = FileTree {
        entries: vec![
            TreeEntry {
                path: "a".to_string(),
                mode: 0o644,
                kind: EntryKind::File(b"x".to_vec()),
                xattrs: BTreeMap::new(),
            },
            TreeEntry {
                path: "a/b".to_string(),
                mode: 0o644,
                kind: EntryKind::File(b"y".to_vec()),
                xattrs: BTreeMap::new(),
            },
        ],
    };
    assert!(bad_tree.validate().is_err());
}

#[test]
fn xar_sha256_uses_standard_algorithm_id_3_and_rejects_md5_id_2() {
    let tree = FileTree {
        entries: vec![TreeEntry {
            path: "hello.txt".to_string(),
            mode: 0o644,
            kind: EntryKind::File(b"hello".to_vec()),
            xattrs: BTreeMap::new(),
        }],
    };
    let mut opts = PkgOptions::new("org.graftwood.sha256", "1.0", "/Applications");
    opts.checksum = XarChecksum::Sha256;
    let pkg = create_pkg_bytes(&tree, &opts, None).unwrap();

    // XAR header offset 24..28 holds cksum_alg: 1=SHA1, 2=MD5, 3=SHA256.
    let header_alg = u32::from_be_bytes(pkg[24..28].try_into().unwrap());
    assert_eq!(header_alg, 3, "XAR SHA-256 header algorithm ID must be 3");
    assert!(verify_pkg(&pkg).is_ok());

    // Header algorithm ID 2 (MD5) must be rejected.
    let mut md5_pkg = pkg.clone();
    md5_pkg[24..28].copy_from_slice(&2u32.to_be_bytes());
    assert!(verify_pkg(&md5_pkg).is_err());
}

#[test]
fn truncated_macho_segment_and_incompatible_slices_are_refused() {
    // M3: thin Mach-O truncated after load commands but before LC_SEGMENT_64 filesize
    let full_arm = make_synthetic_macho_with_segment(
        CPU_TYPE_ARM64,
        CPU_SUBTYPE_ARM64_ALL,
        PLATFORM_MACOS,
        0,
        16384,
        16384,
    );
    let full_x86 = make_synthetic_macho_with_segment(
        CPU_TYPE_X86_64,
        CPU_SUBTYPE_X86_64_ALL,
        PLATFORM_MACOS,
        0,
        16384,
        16384,
    );
    assert!(inspect_macho(&full_arm).is_ok());
    assert!(create_universal(&[&full_arm, &full_x86]).is_ok());

    let cut_arm = &full_arm[..1024];
    assert!(inspect_macho(cut_arm).is_err());
    assert!(create_universal(&[cut_arm, &full_x86]).is_err());

    // M4: combining MH_OBJECT + MH_EXECUTE must fail
    let obj_x86 = make_synthetic_macho_with_filetype(
        CPU_TYPE_X86_64,
        CPU_SUBTYPE_X86_64_ALL,
        gw_package::macho::MH_OBJECT,
        PLATFORM_MACOS,
        b"obj",
    );
    let exe_arm = make_synthetic_macho_with_filetype(
        CPU_TYPE_ARM64,
        CPU_SUBTYPE_ARM64_ALL,
        gw_package::macho::MH_EXECUTE,
        PLATFORM_MACOS,
        b"exe",
    );
    assert!(create_universal(&[&obj_x86, &exe_arm]).is_err());

    // M4: combining macOS x86_64 + iOS arm64 executables must fail
    let mac_x86 = make_synthetic_macho(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, PLATFORM_MACOS, b"mac");
    let ios_arm = make_synthetic_macho(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, PLATFORM_IOS, b"ios");
    assert!(create_universal(&[&mac_x86, &ios_arm]).is_err());
}

#[test]
fn ipa_parses_bplist_and_xml_entities_and_validates_all_macho_binaries() {
    let ios_exe = make_synthetic_macho(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, PLATFORM_IOS, b"ios-exe");
    let mac_exe = make_synthetic_macho(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, PLATFORM_MACOS, b"mac-exe");
    let sim_exe =
        make_synthetic_macho(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, PLATFORM_IOSSIMULATOR, b"sim-exe");
    let ios_dylib = make_synthetic_macho_with_filetype(
        CPU_TYPE_ARM64,
        CPU_SUBTYPE_ARM64_ALL,
        gw_package::macho::MH_DYLIB,
        PLATFORM_IOS,
        b"ios-dylib",
    );

    // M5: valid bplist00 with existing executable succeeds, missing executable fails.
    let bplist =
        make_bplist00_dict(&[("CFBundleIdentifier", "org.graftwood.bplist"), ("CFBundleExecutable", "Demo")]);
    let bplist_ok_tree = FileTree {
        entries: vec![
            TreeEntry {
                path: "Demo.app".to_string(),
                mode: 0o755,
                kind: EntryKind::Directory,
                xattrs: BTreeMap::new(),
            },
            TreeEntry {
                path: "Demo.app/Demo".to_string(),
                mode: 0o755,
                kind: EntryKind::File(ios_exe.clone()),
                xattrs: BTreeMap::new(),
            },
            TreeEntry {
                path: "Demo.app/Info.plist".to_string(),
                mode: 0o644,
                kind: EntryKind::File(bplist.clone()),
                xattrs: BTreeMap::new(),
            },
        ],
    };
    let ipa = create_ipa_bytes(&bplist_ok_tree, &IpaOptions::default()).unwrap();
    let info = verify_ipa(&ipa).unwrap();
    assert_eq!(info.executable_name.as_deref(), Some("Demo"));
    assert_eq!(info.bundle_identifier.as_deref(), Some("org.graftwood.bplist"));

    let bplist_missing_exe = FileTree {
        entries: vec![
            TreeEntry {
                path: "Demo.app".to_string(),
                mode: 0o755,
                kind: EntryKind::Directory,
                xattrs: BTreeMap::new(),
            },
            TreeEntry {
                path: "Demo.app/Info.plist".to_string(),
                mode: 0o644,
                kind: EntryKind::File(bplist),
                xattrs: BTreeMap::new(),
            },
        ],
    };
    assert!(create_ipa_bytes(&bplist_missing_exe, &IpaOptions::default()).is_err());

    // M5: truncated XML plist is refused.
    let trunc_xml_tree = FileTree {
        entries: vec![
            TreeEntry {
                path: "Demo.app".to_string(),
                mode: 0o755,
                kind: EntryKind::Directory,
                xattrs: BTreeMap::new(),
            },
            TreeEntry {
                path: "Demo.app/Info.plist".to_string(),
                mode: 0o644,
                kind: EntryKind::File(b"<plist><dict>".to_vec()),
                xattrs: BTreeMap::new(),
            },
        ],
    };
    assert!(create_ipa_bytes(&trunc_xml_tree, &IpaOptions::default()).is_err());

    // M5: XML-escaped executable name A&amp;B resolves to file A&B.
    let escaped_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>org.graftwood.amp</string>
<key>CFBundleExecutable</key><string>A&amp;B</string>
</dict></plist>"#;
    let escaped_tree = FileTree {
        entries: vec![
            TreeEntry {
                path: "Demo.app".to_string(),
                mode: 0o755,
                kind: EntryKind::Directory,
                xattrs: BTreeMap::new(),
            },
            TreeEntry {
                path: "Demo.app/A&B".to_string(),
                mode: 0o755,
                kind: EntryKind::File(ios_exe.clone()),
                xattrs: BTreeMap::new(),
            },
            TreeEntry {
                path: "Demo.app/Info.plist".to_string(),
                mode: 0o644,
                kind: EntryKind::File(escaped_plist.as_bytes().to_vec()),
                xattrs: BTreeMap::new(),
            },
        ],
    };
    let escaped_ipa = create_ipa_bytes(&escaped_tree, &IpaOptions::default()).unwrap();
    let escaped_info = verify_ipa(&escaped_ipa).unwrap();
    assert_eq!(escaped_info.executable_name.as_deref(), Some("A&B"));

    // M6: 1-byte non-Mach-O, non-executable mode 0o644, macOS binary, and MH_DYLIB are refused.
    let make_demo = |mode: u16, bin: Vec<u8>| {
        FileTree {
        entries: vec![
            TreeEntry {
                path: "Demo.app".to_string(),
                mode: 0o755,
                kind: EntryKind::Directory,
                xattrs: BTreeMap::new(),
            },
            TreeEntry {
                path: "Demo.app/Demo".to_string(),
                mode,
                kind: EntryKind::File(bin),
                xattrs: BTreeMap::new(),
            },
            TreeEntry {
                path: "Demo.app/Info.plist".to_string(),
                mode: 0o644,
                kind: EntryKind::File(
                    b"<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>Demo</string></dict></plist>"
                        .to_vec(),
                ),
                xattrs: BTreeMap::new(),
            },
        ],
    }
    };
    assert!(create_ipa_bytes(&make_demo(0o755, b"!".to_vec()), &IpaOptions::default()).is_err());
    assert!(create_ipa_bytes(&make_demo(0o644, ios_exe.clone()), &IpaOptions::default()).is_err());
    assert!(create_ipa_bytes(&make_demo(0o755, mac_exe), &IpaOptions::default()).is_err());
    assert!(create_ipa_bytes(&make_demo(0o755, ios_dylib), &IpaOptions::default()).is_err());

    // M7: embedded simulator framework binary inside iOS app is refused.
    let mut embedded_sim = make_demo(0o755, ios_exe);
    embedded_sim.entries.push(TreeEntry {
        path: "Demo.app/Frameworks".to_string(),
        mode: 0o755,
        kind: EntryKind::Directory,
        xattrs: BTreeMap::new(),
    });
    embedded_sim.entries.push(TreeEntry {
        path: "Demo.app/Frameworks/F.framework".to_string(),
        mode: 0o755,
        kind: EntryKind::Directory,
        xattrs: BTreeMap::new(),
    });
    embedded_sim.entries.push(TreeEntry {
        path: "Demo.app/Frameworks/F.framework/F".to_string(),
        mode: 0o755,
        kind: EntryKind::File(sim_exe),
        xattrs: BTreeMap::new(),
    });
    embedded_sim.entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    assert!(create_ipa_bytes(&embedded_sim, &IpaOptions::default()).is_err());
}

#[test]
fn zip_preserves_readonly_xattrs_zero_mode_and_validates_macosx_and_lfh() {
    let tmp = tempfile::tempdir().unwrap();

    // M8: read-only 0o444 file with xattr extracts cleanly as non-root.
    let mut xattrs = BTreeMap::new();
    xattrs.insert("user.graftwood.ro".to_string(), b"val".to_vec());
    let ro_tree = FileTree {
        entries: vec![TreeEntry {
            path: "readonly.txt".to_string(),
            mode: 0o444,
            kind: EntryKind::File(b"immutable".to_vec()),
            xattrs,
        }],
    };
    let ro_zip = tmp.path().join("ro.zip");
    fs::write(&ro_zip, create_zip_bytes(&ro_tree, &ZipOptions::default()).unwrap()).unwrap();
    let ro_out = tmp.path().join("ro_out");
    extract_zip_file(&ro_zip, &ro_out).unwrap();
    let roundtrip_ro = FileTree::from_path(&ro_out.join("readonly.txt"), true).unwrap();
    assert_eq!(roundtrip_ro, ro_tree);

    // M9: explicit 0o0000 permissions survive ZIP round-trip.
    let zero_tree = FileTree {
        entries: vec![
            TreeEntry {
                path: "locked_dir".to_string(),
                mode: 0o0000,
                kind: EntryKind::Directory,
                xattrs: BTreeMap::new(),
            },
            TreeEntry {
                path: "locked_dir/secret.bin".to_string(),
                mode: 0o0000,
                kind: EntryKind::File(b"zero-perm".to_vec()),
                xattrs: BTreeMap::new(),
            },
        ],
    };
    let zero_zip = create_zip_bytes(&zero_tree, &ZipOptions::default()).unwrap();
    let parsed_zero = read_zip(&zero_zip).unwrap();
    assert_eq!(parsed_zero, zero_tree);

    // M10: __MACOSX input paths are refused by create_zip_bytes.
    let macosx_tree = FileTree {
        entries: vec![
            TreeEntry {
                path: "__MACOSX".to_string(),
                mode: 0o755,
                kind: EntryKind::Directory,
                xattrs: BTreeMap::new(),
            },
            TreeEntry {
                path: "__MACOSX/hidden.txt".to_string(),
                mode: 0o644,
                kind: EntryKind::File(b"dropped?".to_vec()),
                xattrs: BTreeMap::new(),
            },
        ],
    };
    assert!(create_zip_bytes(&macosx_tree, &ZipOptions::default()).is_err());

    // M11: tampering with local file header comp_size/crc32/uncomp_size is refused.
    let simple_tree = FileTree {
        entries: vec![TreeEntry {
            path: "a.txt".to_string(),
            mode: 0o644,
            kind: EntryKind::File(b"hello world".to_vec()),
            xattrs: BTreeMap::new(),
        }],
    };
    let good_zip = create_zip_bytes(&simple_tree, &ZipOptions::default()).unwrap();
    let mut bad_lfh_crc = good_zip.clone();
    bad_lfh_crc[14] ^= 0x01; // LFH CRC32
    assert!(read_zip(&bad_lfh_crc).is_err());

    let mut bad_lfh_comp = good_zip.clone();
    bad_lfh_comp[18] ^= 0x01; // LFH compressed size
    assert!(read_zip(&bad_lfh_comp).is_err());

    let mut bad_lfh_uncomp = good_zip;
    bad_lfh_uncomp[22] ^= 0x01; // LFH uncompressed size
    assert!(read_zip(&bad_lfh_uncomp).is_err());
}

#[test]
fn dmg_detects_combining_mark_collision_preserves_distinct_xattrs_and_checks_xml() {
    // M12: canonically equivalent combining mark orderings must collide in HFS+.
    let mut comb_entries = vec![
        TreeEntry {
            path: "a\u{0301}\u{0323}".to_string(),
            mode: 0o644,
            kind: EntryKind::File(b"first".to_vec()),
            xattrs: BTreeMap::new(),
        },
        TreeEntry {
            path: "a\u{0323}\u{0301}".to_string(),
            mode: 0o644,
            kind: EntryKind::File(b"second".to_vec()),
            xattrs: BTreeMap::new(),
        },
    ];
    comb_entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let comb_tree = FileTree { entries: comb_entries };
    let err = create_dmg_bytes(&comb_tree, &DmgOptions::new("Comb"), None).unwrap_err();
    assert!(err.to_string().contains("collision"), "expected HFS+ collision error, got: {err}");

    // M13: distinct NFC vs NFD extended attribute names survive DMG round-trip without colliding.
    let mut xattrs = BTreeMap::new();
    xattrs.insert("user.caf\u{00e9}".to_string(), b"nfc-val".to_vec());
    xattrs.insert("user.cafe\u{0301}".to_string(), b"nfd-val".to_vec());
    let xattr_tree = FileTree {
        entries: vec![TreeEntry {
            path: "item.txt".to_string(),
            mode: 0o644,
            kind: EntryKind::File(b"data".to_vec()),
            xattrs,
        }],
    };
    let dmg = create_dmg_bytes(&xattr_tree, &DmgOptions::new("Xattrs"), None).unwrap();
    let verified = verify_dmg(&dmg).unwrap();
    assert_eq!(verified.hfs.tree, xattr_tree);

    // M14: corrupting </plist> to </plisX> in UDIF XML must be refused by verify_dmg.
    let mut bad_xml_dmg = dmg;
    let needle = b"</plist>";
    let pos =
        bad_xml_dmg.windows(needle.len()).position(|w| w == needle).expect("UDIF XML contains </plist>");
    bad_xml_dmg[pos + 6] = b'X'; // </plisX>
    assert!(verify_dmg(&bad_xml_dmg).is_err());
}

#[test]
fn pkg_rejects_appledouble_collision_mismatched_bom_and_invalid_xml_chars() {
    // M15: input containing both `data` (with xattr) and `._data` must be refused.
    let mut xattrs = BTreeMap::new();
    xattrs.insert("user.tag".to_string(), b"v".to_vec());
    let mut dup_entries = vec![
        TreeEntry {
            path: "Dup.app".to_string(),
            mode: 0o755,
            kind: EntryKind::Directory,
            xattrs: BTreeMap::new(),
        },
        TreeEntry {
            path: "Dup.app/data".to_string(),
            mode: 0o644,
            kind: EntryKind::File(b"payload".to_vec()),
            xattrs,
        },
        TreeEntry {
            path: "Dup.app/._data".to_string(),
            mode: 0o644,
            kind: EntryKind::File(b"preexisting".to_vec()),
            xattrs: BTreeMap::new(),
        },
    ];
    dup_entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let dup_tree = FileTree { entries: dup_entries };
    let opts = PkgOptions::new("org.graftwood.dup", "1.0", "/Applications");
    assert!(create_pkg_bytes(&dup_tree, &opts, None).is_err());

    // M16: swapping Bom for a different BOM with the same entry count must be refused by verify_pkg.
    let tree_a = FileTree {
        entries: vec![TreeEntry {
            path: "alpha.txt".to_string(),
            mode: 0o644,
            kind: EntryKind::File(b"aaa".to_vec()),
            xattrs: BTreeMap::new(),
        }],
    };
    let tree_b = FileTree {
        entries: vec![TreeEntry {
            path: "beta.txt".to_string(),
            mode: 0o644,
            kind: EntryKind::File(b"bbb".to_vec()),
            xattrs: BTreeMap::new(),
        }],
    };
    let pkg_a = create_pkg_bytes(&tree_a, &opts, None).unwrap();
    let xar_a = gw_package::xar::read_xar(&pkg_a).unwrap();
    let bom_b = build_bom(&tree_b, DEFAULT_TIMESTAMP).unwrap();
    let swapped_xar = gw_package::xar::write_xar(
        &[
            gw_package::xar::XarNode::File { name: "Bom".to_string(), data: bom_b },
            gw_package::xar::XarNode::File {
                name: "PackageInfo".to_string(),
                data: xar_a.files["PackageInfo"].clone(),
            },
            gw_package::xar::XarNode::File {
                name: "Payload".to_string(),
                data: xar_a.files["Payload"].clone(),
            },
        ],
        XarChecksum::Sha1,
        "2026-01-01T00:00:00Z",
        None,
    )
    .unwrap();
    assert!(verify_pkg(&swapped_xar).is_err());

    // M17: XML 1.0 forbidden control characters in product_title / options are refused.
    let mut bad_title_opts = PkgOptions::new("org.graftwood.xml", "1.0", "/Applications");
    bad_title_opts.product_title = Some("Bad\u{0001}Title".to_string());
    assert!(create_pkg_bytes(&tree_a, &bad_title_opts, None).is_err());

    // M17: malformed Distribution XML in an incoming product archive is refused by verify_pkg.
    let bad_dist_xar = gw_package::xar::write_xar(
        &[
            gw_package::xar::XarNode::File {
                name: "Distribution".to_string(),
                data: b"<?xml version=\"1.0\"?><installer-gui-script><title>Bad\x01</title></installer-gui-script>".to_vec(),
            },
            gw_package::xar::XarNode::Directory {
                name: "xml.pkg".to_string(),
                children: vec![
                    gw_package::xar::XarNode::File {
                        name: "Bom".to_string(),
                        data: xar_a.files["Bom"].clone(),
                    },
                    gw_package::xar::XarNode::File {
                        name: "PackageInfo".to_string(),
                        data: xar_a.files["PackageInfo"].clone(),
                    },
                    gw_package::xar::XarNode::File {
                        name: "Payload".to_string(),
                        data: xar_a.files["Payload"].clone(),
                    },
                ],
            },
        ],
        XarChecksum::Sha1,
        "2026-01-01T00:00:00Z",
        None,
    )
    .unwrap();
    assert!(verify_pkg(&bad_dist_xar).is_err());
}

#[test]
fn trailing_slash_symlink_destination_is_refused_during_zip_extraction() {
    let tmp = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("O");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("data"), b"old").unwrap();

    let out_link = tmp.path().join("out");
    symlink(&outside, &out_link).unwrap();

    let tree = FileTree {
        entries: vec![TreeEntry {
            path: "data".to_string(),
            mode: 0o644,
            kind: EntryKind::File(b"new".to_vec()),
            xattrs: BTreeMap::new(),
        }],
    };
    let zip_path = tmp.path().join("z.zip");
    fs::write(&zip_path, create_zip_bytes(&tree, &ZipOptions::default()).unwrap()).unwrap();

    // Trailing slash on symlink destination (e.g. `out/` or `out/.`) must still be rejected.
    let trailing_slash = std::path::PathBuf::from(format!("{}/", out_link.display()));
    assert!(extract_zip_file(&zip_path, &trailing_slash).is_err());
    assert_eq!(fs::read(outside.join("data")).unwrap(), b"old");

    let trailing_dot = out_link.join(".");
    assert!(extract_zip_file(&zip_path, &trailing_dot).is_err());
    assert_eq!(fs::read(outside.join("data")).unwrap(), b"old");

    let sub_under_link = out_link.join("newsub");
    assert!(extract_zip_file(&zip_path, &sub_under_link).is_err());
    assert!(!outside.join("newsub").exists());
}

#[test]
fn macho_zero_offset_nonempty_section_and_legacy_intel_simulator_are_handled() {
    // M19: nonempty file-backed section with offset=0 and size > file length must fail.
    let mut bad_sec = Vec::new();
    // mach_header_64 (32B): 2 cmds -> LC_BUILD_VERSION (24B) + LC_SEGMENT_64 (72B + 1*80B = 152B) = 176B
    bad_sec.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    bad_sec.extend_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
    bad_sec.extend_from_slice(&CPU_SUBTYPE_ARM64_ALL.to_le_bytes());
    bad_sec.extend_from_slice(&gw_package::macho::MH_EXECUTE.to_le_bytes());
    bad_sec.extend_from_slice(&2u32.to_le_bytes());
    bad_sec.extend_from_slice(&176u32.to_le_bytes());
    bad_sec.extend_from_slice(&0u32.to_le_bytes());
    bad_sec.extend_from_slice(&0u32.to_le_bytes());

    // LC_BUILD_VERSION (24B)
    bad_sec.extend_from_slice(&0x32u32.to_le_bytes());
    bad_sec.extend_from_slice(&24u32.to_le_bytes());
    bad_sec.extend_from_slice(&PLATFORM_MACOS.to_le_bytes());
    bad_sec.extend_from_slice(&0x000F_0000u32.to_le_bytes());
    bad_sec.extend_from_slice(&0x001B_0000u32.to_le_bytes());
    bad_sec.extend_from_slice(&0u32.to_le_bytes());

    // LC_SEGMENT_64 (72B) + 1 section_64 (80B) = 152B
    bad_sec.extend_from_slice(&0x19u32.to_le_bytes());
    bad_sec.extend_from_slice(&152u32.to_le_bytes());
    let mut segname = [0u8; 16];
    segname[..6].copy_from_slice(b"__TEXT");
    bad_sec.extend_from_slice(&segname);
    bad_sec.extend_from_slice(&0x1_0000_0000u64.to_le_bytes()); // vmaddr
    bad_sec.extend_from_slice(&4096u64.to_le_bytes()); // vmsize
    bad_sec.extend_from_slice(&0u64.to_le_bytes()); // fileoff
    bad_sec.extend_from_slice(&4096u64.to_le_bytes()); // filesize
    bad_sec.extend_from_slice(&5u32.to_le_bytes());
    bad_sec.extend_from_slice(&5u32.to_le_bytes());
    bad_sec.extend_from_slice(&1u32.to_le_bytes()); // nsects = 1
    bad_sec.extend_from_slice(&0u32.to_le_bytes());

    // section_64 (80B): __text with offset=0 and size=8192 (> 4096 file length)
    let mut sectname = [0u8; 16];
    sectname[..6].copy_from_slice(b"__text");
    bad_sec.extend_from_slice(&sectname);
    bad_sec.extend_from_slice(&segname);
    bad_sec.extend_from_slice(&0x1_0000_0000u64.to_le_bytes()); // addr
    bad_sec.extend_from_slice(&8192u64.to_le_bytes()); // size (twice file length!)
    bad_sec.extend_from_slice(&0u32.to_le_bytes()); // offset = 0
    bad_sec.extend_from_slice(&2u32.to_le_bytes()); // align
    bad_sec.extend_from_slice(&0u32.to_le_bytes()); // reloff
    bad_sec.extend_from_slice(&0u32.to_le_bytes()); // nreloc
    bad_sec.extend_from_slice(&0u32.to_le_bytes()); // flags (S_REGULAR, file-backed)
    bad_sec.extend_from_slice(&[0u8; 12]); // reserved1..3
    bad_sec.resize(4096, 0);

    let good_x86 = make_synthetic_macho(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, PLATFORM_MACOS, b"x86");
    assert!(inspect_macho(&bad_sec).is_err());
    assert!(create_universal(&[&bad_sec, &good_x86]).is_err());

    // M20: LC_VERSION_MIN_IPHONEOS (0x25) on x86_64 must classify as PLATFORM_IOSSIMULATOR.
    let mut legacy_intel_sim = Vec::new();
    legacy_intel_sim.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    legacy_intel_sim.extend_from_slice(&CPU_TYPE_X86_64.to_le_bytes());
    legacy_intel_sim.extend_from_slice(&CPU_SUBTYPE_X86_64_ALL.to_le_bytes());
    legacy_intel_sim.extend_from_slice(&gw_package::macho::MH_EXECUTE.to_le_bytes());
    legacy_intel_sim.extend_from_slice(&1u32.to_le_bytes()); // ncmds
    legacy_intel_sim.extend_from_slice(&16u32.to_le_bytes()); // sizeofcmds
    legacy_intel_sim.extend_from_slice(&0u32.to_le_bytes());
    legacy_intel_sim.extend_from_slice(&0u32.to_le_bytes());
    // LC_VERSION_MIN_IPHONEOS (16B): cmd=0x25, cmdsize=16, version=10.0, sdk=10.0
    legacy_intel_sim.extend_from_slice(&0x25u32.to_le_bytes());
    legacy_intel_sim.extend_from_slice(&16u32.to_le_bytes());
    legacy_intel_sim.extend_from_slice(&0x000A_0000u32.to_le_bytes());
    legacy_intel_sim.extend_from_slice(&0x000A_0000u32.to_le_bytes());

    let info = inspect_macho(&legacy_intel_sim).unwrap();
    assert_eq!(info.slices[0].platform, Some(PLATFORM_IOSSIMULATOR));

    let arm64_ios_dev = make_synthetic_macho(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, PLATFORM_IOS, b"ios-dev");
    let arm64_ios_sim =
        make_synthetic_macho(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, PLATFORM_IOSSIMULATOR, b"ios-sim");
    // Mixing legacy Intel simulator + arm64 device fails; joining two simulator slices succeeds.
    assert!(create_universal(&[&arm64_ios_dev, &legacy_intel_sim]).is_err());
    assert!(create_universal(&[&arm64_ios_sim, &legacy_intel_sim]).is_ok());

    // IPA must reject legacy Intel simulator binary as main executable.
    let sim_ipa_tree = FileTree {
        entries: vec![
            TreeEntry {
                path: "Demo.app".to_string(),
                mode: 0o755,
                kind: EntryKind::Directory,
                xattrs: BTreeMap::new(),
            },
            TreeEntry {
                path: "Demo.app/Demo".to_string(),
                mode: 0o755,
                kind: EntryKind::File(legacy_intel_sim),
                xattrs: BTreeMap::new(),
            },
            TreeEntry {
                path: "Demo.app/Info.plist".to_string(),
                mode: 0o644,
                kind: EntryKind::File(
                    b"<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>Demo</string></dict></plist>"
                        .to_vec(),
                ),
                xattrs: BTreeMap::new(),
            },
        ],
    };
    assert!(create_ipa_bytes(&sim_ipa_tree, &IpaOptions::default()).is_err());
}

#[test]
fn ipa_handles_xml_comments_corrupt_bplist_refs_4byte_macho_and_java_class_assets() {
    let ios_exe = make_synthetic_macho(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, PLATFORM_IOS, b"ios-exe");

    // M21: commented-out <dict> must be ignored; real <dict> points to Missing -> rejected.
    let commented_plist = b"<plist version=\"1.0\"><!--<dict><key>CFBundleExecutable</key><string>Demo</string></dict>--><dict><key>CFBundleExecutable</key><string>Missing</string></dict></plist>";
    let commented_tree = FileTree {
        entries: vec![
            TreeEntry {
                path: "Test.app".to_string(),
                mode: 0o755,
                kind: EntryKind::Directory,
                xattrs: BTreeMap::new(),
            },
            TreeEntry {
                path: "Test.app/Demo".to_string(),
                mode: 0o755,
                kind: EntryKind::File(ios_exe.clone()),
                xattrs: BTreeMap::new(),
            },
            TreeEntry {
                path: "Test.app/Info.plist".to_string(),
                mode: 0o644,
                kind: EntryKind::File(commented_plist.to_vec()),
                xattrs: BTreeMap::new(),
            },
        ],
    };
    assert!(create_ipa_bytes(&commented_tree, &IpaOptions::default()).is_err());

    // M21: root <array> wrapping a <dict> must be rejected.
    let array_root_plist = b"<plist version=\"1.0\"><array><dict><key>CFBundleExecutable</key><string>Demo</string></dict></array></plist>";
    let mut array_tree = commented_tree.clone();
    array_tree.entries.iter_mut().find(|e| e.path == "Test.app/Info.plist").unwrap().kind =
        EntryKind::File(array_root_plist.to_vec());
    assert!(create_ipa_bytes(&array_tree, &IpaOptions::default()).is_err());

    // M21: valid comment between <key> and <string> must succeed.
    let comment_between_plist = b"<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><!-- main binary --><string>Demo</string></dict></plist>";
    let mut comment_ok_tree = commented_tree.clone();
    comment_ok_tree.entries.iter_mut().find(|e| e.path == "Test.app/Info.plist").unwrap().kind =
        EntryKind::File(comment_between_plist.to_vec());
    let ok_ipa = create_ipa_bytes(&comment_ok_tree, &IpaOptions::default()).unwrap();
    assert_eq!(verify_ipa(&ok_ipa).unwrap().executable_name.as_deref(), Some("Demo"));

    // M22: broken bplist00 object reference on an unrelated key (CFBundleVersion) must fail.
    let mut bad_bplist = make_bplist00_dict(&[("CFBundleExecutable", "Demo"), ("CFBundleVersion", "1")]);
    // Root dict at byte 8: [0xD2, key0=1, key1=2, val0=3, val1=4]; corrupt val1 at index 12 to 255.
    bad_bplist[12] = 255;
    let mut bad_bplist_tree = commented_tree.clone();
    bad_bplist_tree.entries.iter_mut().find(|e| e.path == "Test.app/Info.plist").unwrap().kind =
        EntryKind::File(bad_bplist);
    assert!(create_ipa_bytes(&bad_bplist_tree, &IpaOptions::default()).is_err());

    // M23: 4-byte truncated Mach-O inside Frameworks/F.framework/F must be refused.
    let mut trunc_fw = comment_ok_tree.clone();
    trunc_fw.entries.push(TreeEntry {
        path: "Test.app/Frameworks".to_string(),
        mode: 0o755,
        kind: EntryKind::Directory,
        xattrs: BTreeMap::new(),
    });
    trunc_fw.entries.push(TreeEntry {
        path: "Test.app/Frameworks/F.framework".to_string(),
        mode: 0o755,
        kind: EntryKind::Directory,
        xattrs: BTreeMap::new(),
    });
    trunc_fw.entries.push(TreeEntry {
        path: "Test.app/Frameworks/F.framework/F".to_string(),
        mode: 0o755,
        kind: EntryKind::File(MH_MAGIC_64.to_le_bytes().to_vec()),
        xattrs: BTreeMap::new(),
    });
    trunc_fw.entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    assert!(create_ipa_bytes(&trunc_fw, &IpaOptions::default()).is_err());

    // M24: Java 8 .class resource (CAFEBABE + version 52.0) must NOT be misclassified as universal Mach-O.
    let mut java_asset_tree = comment_ok_tree;
    let java8_class = vec![0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x34, 0x00, 0x01];
    java_asset_tree.entries.push(TreeEntry {
        path: "Test.app/Example.class".to_string(),
        mode: 0o644,
        kind: EntryKind::File(java8_class),
        xattrs: BTreeMap::new(),
    });
    java_asset_tree.entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let asset_ipa = create_ipa_bytes(&java_asset_tree, &IpaOptions::default()).unwrap();
    assert!(verify_ipa(&asset_ipa).is_ok());
}

#[test]
fn dmg_hfs_u20d0_collision_xml_decl_dup_attrs_and_pkg_raw_appledouble_without_xattrs() {
    // M25: canonical combining-class reordering across U+20D0 (ccc=230) and U+0323 (ccc=220).
    let mut u20d0_entries = vec![
        TreeEntry {
            path: "a\u{20D0}\u{0323}".to_string(),
            mode: 0o644,
            kind: EntryKind::File(b"one".to_vec()),
            xattrs: BTreeMap::new(),
        },
        TreeEntry {
            path: "a\u{0323}\u{20D0}".to_string(),
            mode: 0o644,
            kind: EntryKind::File(b"two".to_vec()),
            xattrs: BTreeMap::new(),
        },
    ];
    u20d0_entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let u20d0_tree = FileTree { entries: u20d0_entries };
    let err = create_dmg_bytes(&u20d0_tree, &DmgOptions::new("U20D0"), None).unwrap_err();
    assert!(err.to_string().contains("collision"), "expected HFS+ collision error, got: {err}");

    // M26: malformed XML declaration (`<?xml versioX=`) in DMG UDIF XML must fail verify_dmg.
    let single = FileTree {
        entries: vec![TreeEntry {
            path: "f.txt".to_string(),
            mode: 0o644,
            kind: EntryKind::File(b"ok".to_vec()),
            xattrs: BTreeMap::new(),
        }],
    };
    let mut bad_decl_dmg = create_dmg_bytes(&single, &DmgOptions::new("Vol"), None).unwrap();
    let decl_needle = b"<?xml version=";
    let pos = bad_decl_dmg
        .windows(decl_needle.len())
        .position(|w| w == decl_needle)
        .expect("DMG XML contains <?xml version=");
    bad_decl_dmg[pos + 12] = b'X'; // <?xml versioX=
    assert!(verify_dmg(&bad_decl_dmg).is_err());

    // M26: duplicate attribute & bad XML declaration in Distribution XML must fail verify_pkg.
    let opts = PkgOptions::new("org.graftwood.xml2", "1.0", "/Applications");
    let base_pkg = create_pkg_bytes(&single, &opts, None).unwrap();
    let xar = gw_package::xar::read_xar(&base_pkg).unwrap();
    for bad_dist in [
        b"<?xml version=\"1.0\"?><installer-gui-script minSpecVersion=\"2\" minSpecVersion=\"1\"></installer-gui-script>".as_slice(),
        b"<?xml versioX=\"1.0\"?><installer-gui-script minSpecVersion=\"2\"></installer-gui-script>".as_slice(),
    ] {
        let repacked = gw_package::xar::write_xar(
            &[
                gw_package::xar::XarNode::File {
                    name: "Distribution".to_string(),
                    data: bad_dist.to_vec(),
                },
                gw_package::xar::XarNode::Directory {
                    name: "xml2.pkg".to_string(),
                    children: vec![
                        gw_package::xar::XarNode::File {
                            name: "Bom".to_string(),
                            data: xar.files["Bom"].clone(),
                        },
                        gw_package::xar::XarNode::File {
                            name: "PackageInfo".to_string(),
                            data: xar.files["PackageInfo"].clone(),
                        },
                        gw_package::xar::XarNode::File {
                            name: "Payload".to_string(),
                            data: xar.files["Payload"].clone(),
                        },
                    ],
                },
            ],
            XarChecksum::Sha1,
            "2026-01-01T00:00:00Z",
            None,
        )
        .unwrap();
        assert!(verify_pkg(&repacked).is_err());
    }

    // M27: raw AppleDouble `._data` must be rejected even when preserve_xattrs is false.
    let mut ad_map = BTreeMap::new();
    ad_map.insert("user.tag".to_string(), b"v".to_vec());
    let ad_bytes = gw_package::appledouble::encode_appledouble(&ad_map).unwrap();
    let mut raw_ad_entries = vec![
        TreeEntry {
            path: "data".to_string(),
            mode: 0o644,
            kind: EntryKind::File(b"hello".to_vec()),
            xattrs: BTreeMap::new(),
        },
        TreeEntry {
            path: "._data".to_string(),
            mode: 0o644,
            kind: EntryKind::File(ad_bytes),
            xattrs: BTreeMap::new(),
        },
    ];
    raw_ad_entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let raw_ad_tree = FileTree { entries: raw_ad_entries };
    let mut no_xattr_opts = PkgOptions::new("org.graftwood.rawad", "1.0", "/Applications");
    no_xattr_opts.preserve_xattrs = false;
    assert!(create_pkg_bytes(&raw_ad_tree, &no_xattr_opts, None).is_err());
}

#[test]
fn zip_rejects_absolute_symlinked_parent_and_trailing_slash_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("Z2");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("data"), b"new").unwrap();
    let zip_path = dir.path().join("z2.zip");
    create_zip_file(&src, &zip_path, false, &ZipOptions::default()).unwrap();

    // M28: absolute destination whose parent is a symlink pointing to an existing subdir.
    let target_dir = dir.path().join("O2");
    fs::create_dir_all(target_dir.join("sub")).unwrap();
    fs::write(target_dir.join("sub/data"), b"old").unwrap();
    let link = dir.path().join("out2");
    std::os::unix::fs::symlink(&target_dir, &link).unwrap();

    let abs_symlinked_sub = std::path::PathBuf::from(format!("{}/sub/", link.display()));
    assert!(extract_zip_file(&zip_path, &abs_symlinked_sub).is_err());
    assert_eq!(fs::read(target_dir.join("sub/data")).unwrap(), b"old");

    // Also reject when the child under the symlinked parent does not yet exist.
    let abs_symlinked_new = std::path::PathBuf::from(format!("{}/newsub/", link.display()));
    assert!(extract_zip_file(&zip_path, &abs_symlinked_new).is_err());
    assert!(!target_dir.join("newsub").exists());

    // M18: trailing slash directly on a symlinked destination.
    let abs_trailing_slash = std::path::PathBuf::from(format!("{}/", link.display()));
    assert!(extract_zip_file(&zip_path, &abs_trailing_slash).is_err());
}

#[test]
fn ipa_and_dmg_strict_plist_bplist_fat_macho_and_xml_encoding_checks() {
    let ios_exe = make_synthetic_macho(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, PLATFORM_IOS, b"ios-exe");
    let make_app = |plist_bytes: Vec<u8>| FileTree {
        entries: vec![
            TreeEntry {
                path: "T.app".to_string(),
                mode: 0o755,
                kind: EntryKind::Directory,
                xattrs: BTreeMap::new(),
            },
            TreeEntry {
                path: "T.app/Demo".to_string(),
                mode: 0o755,
                kind: EntryKind::File(ios_exe.clone()),
                xattrs: BTreeMap::new(),
            },
            TreeEntry {
                path: "T.app/Info.plist".to_string(),
                mode: 0o644,
                kind: EntryKind::File(plist_bytes),
                xattrs: BTreeMap::new(),
            },
        ],
    };

    // M29: damaged fat Mach-O with nfat_arch = 34 (and 0, 44) in Frameworks/ must be rejected.
    let dylib_a = make_synthetic_macho(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, PLATFORM_IOS, b"fw-a");
    let dylib_b = make_synthetic_macho(0x0000_000C, 9, PLATFORM_IOS, b"fw-b");
    let fat_base = create_universal(&[dylib_a.as_slice(), dylib_b.as_slice()]).unwrap();
    for bad_nfat in [0u8, 34u8, 44u8] {
        let mut damaged_fat = fat_base.clone();
        damaged_fat[7] = bad_nfat;
        let mut tree = make_app(
            b"<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>Demo</string></dict></plist>"
                .to_vec(),
        );
        tree.entries.push(TreeEntry {
            path: "T.app/Frameworks".to_string(),
            mode: 0o755,
            kind: EntryKind::Directory,
            xattrs: BTreeMap::new(),
        });
        tree.entries.push(TreeEntry {
            path: "T.app/Frameworks/F.framework".to_string(),
            mode: 0o755,
            kind: EntryKind::Directory,
            xattrs: BTreeMap::new(),
        });
        tree.entries.push(TreeEntry {
            path: "T.app/Frameworks/F.framework/F".to_string(),
            mode: 0o755,
            kind: EntryKind::File(damaged_fat),
            xattrs: BTreeMap::new(),
        });
        tree.entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
        assert!(
            create_ipa_bytes(&tree, &IpaOptions::default()).is_err(),
            "expected damaged fat Mach-O with nfat_arch={bad_nfat} to fail IPA packaging"
        );
    }

    // M30: invalid nested XML plist values and ambiguous/duplicate CFBundleExecutable must fail.
    for bad_plist in [
        // Nested dict missing value
        b"<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>Demo</string><key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key></dict></dict></plist>".as_slice(),
        // Invalid integer NaN
        b"<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>Demo</string><key>Count</key><integer>NaN</integer></dict></plist>".as_slice(),
        // Duplicate CFBundleExecutable with trailing false
        b"<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>Demo</string><key>CFBundleExecutable</key><false/></dict></plist>".as_slice(),
        // Non-string CFBundleExecutable
        b"<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><false/></dict></plist>".as_slice(),
        // Unknown XML plist element
        b"<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>Demo</string><key>X</key><bogus/></dict></plist>".as_slice(),
        // Bad base64 in <data>
        b"<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>Demo</string><key>D</key><data>!!!</data></dict></plist>".as_slice(),
        // Bad date
        b"<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>Demo</string><key>T</key><date>not-a-date</date></dict></plist>".as_slice(),
        // M35: impossible calendar dates (non-leap Feb 29, Apr 31, year 0000)
        b"<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>Demo</string><key>T</key><date>2025-02-29T00:00:00Z</date></dict></plist>".as_slice(),
        b"<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>Demo</string><key>T</key><date>2100-02-29T00:00:00Z</date></dict></plist>".as_slice(),
        b"<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>Demo</string><key>T</key><date>2025-04-31T00:00:00Z</date></dict></plist>".as_slice(),
        // M36: sign after 0x prefix in hex integer
        b"<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>Demo</string><key>N</key><integer>0x+1</integer></dict></plist>".as_slice(),
        b"<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>Demo</string><key>N</key><integer>0x-1</integer></dict></plist>".as_slice(),
    ] {
        assert!(
            create_ipa_bytes(&make_app(bad_plist.to_vec()), &IpaOptions::default()).is_err(),
            "expected invalid XML Info.plist to fail: {}",
            String::from_utf8_lossy(bad_plist)
        );
    }

    // M30 + M32: valid rich XML plist with all plist value types and legal whitespace in closing tags must succeed.
    let rich_spaced_plist = concat!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
        "<plist version=\"1.0\"><dict>",
        "<key>CFBundleExecutable</key><string>Demo</string >",
        "<key>CFBundleIdentifier</key><string>test.demo</string>",
        "<key>BuildNum</key><integer>42</integer>",
        "<key>Scale</key><real>2.5</real>",
        "<key>Enabled</key><true/>",
        "<key>Disabled</key><false/>",
        "<key>Blob</key><data>SGVsbG8=</data>",
        "<key>Built</key><date>2024-02-29T12:00:00Z</date>",
        "<key>HexNum</key><integer>0x1F</integer>",
        "<key>URLTypes</key><array><dict><key>Schemes</key><array><string>demo</string></array></dict></array>",
        "</dict ></plist >"
    );
    let ok_ipa =
        create_ipa_bytes(&make_app(rich_spaced_plist.as_bytes().to_vec()), &IpaOptions::default()).unwrap();
    let verified = verify_ipa(&ok_ipa).unwrap();
    assert_eq!(verified.executable_name.as_deref(), Some("Demo"));
    assert_eq!(verified.bundle_identifier.as_deref(), Some("test.demo"));

    // M31: bplist00 with a nested dictionary whose key ref points to an array (not a string).
    let build_nested_bplist = |nested_key_ref: u8| -> Vec<u8> {
        let mut buf = b"bplist00".to_vec();
        let mut offsets = Vec::new();
        // 0: root dict { key 1 -> val 2, key 3 -> val 4 }
        offsets.push(buf.len() as u8);
        buf.extend_from_slice(&[0xD2, 1, 3, 2, 4]);
        // 1: "CFBundleExecutable"
        offsets.push(buf.len() as u8);
        let k1 = b"CFBundleExecutable";
        buf.extend_from_slice(&[0x5F, 0x10, k1.len() as u8]);
        buf.extend_from_slice(k1);
        // 2: "Demo"
        offsets.push(buf.len() as u8);
        buf.push(0x54);
        buf.extend_from_slice(b"Demo");
        // 3: "CFBundleURLTypes"
        offsets.push(buf.len() as u8);
        let k3 = b"CFBundleURLTypes";
        buf.extend_from_slice(&[0x5F, 0x10, k3.len() as u8]);
        buf.extend_from_slice(k3);
        // 4: array [5]
        offsets.push(buf.len() as u8);
        buf.extend_from_slice(&[0xA1, 5]);
        // 5: nested dict { nested_key_ref -> 7 }
        offsets.push(buf.len() as u8);
        buf.extend_from_slice(&[0xD1, nested_key_ref, 7]);
        // 6: "CFBundleURLSchemes"
        offsets.push(buf.len() as u8);
        let k6 = b"CFBundleURLSchemes";
        buf.extend_from_slice(&[0x5F, 0x10, k6.len() as u8]);
        buf.extend_from_slice(k6);
        // 7: array [8]
        offsets.push(buf.len() as u8);
        buf.extend_from_slice(&[0xA1, 8]);
        // 8: "demo"
        offsets.push(buf.len() as u8);
        buf.push(0x54);
        buf.extend_from_slice(b"demo");

        let offset_table_offset = buf.len() as u64;
        buf.extend_from_slice(&offsets);
        let mut trailer = [0u8; 32];
        trailer[6] = 1; // offset_int_size
        trailer[7] = 1; // object_ref_size
        trailer[8..16].copy_from_slice(&(offsets.len() as u64).to_be_bytes());
        trailer[16..24].copy_from_slice(&0u64.to_be_bytes()); // top_object
        trailer[24..32].copy_from_slice(&offset_table_offset.to_be_bytes());
        buf.extend_from_slice(&trailer);
        buf
    };
    // Valid nested string key (ref 6) succeeds.
    let valid_nested_ipa =
        create_ipa_bytes(&make_app(build_nested_bplist(6)), &IpaOptions::default()).unwrap();
    assert!(verify_ipa(&valid_nested_ipa).is_ok());
    // Invalid nested array key (ref 7) fails.
    assert!(create_ipa_bytes(&make_app(build_nested_bplist(7)), &IpaOptions::default()).is_err());

    // M33: DMG XML declaring UTF-16 while containing UTF-8 bytes must fail verify_dmg.
    let single = FileTree {
        entries: vec![TreeEntry {
            path: "f.txt".to_string(),
            mode: 0o644,
            kind: EntryKind::File(b"ok".to_vec()),
            xattrs: BTreeMap::new(),
        }],
    };
    let mut utf16_dmg = create_dmg_bytes(&single, &DmgOptions::new("Vol"), None).unwrap();
    let needle = b"UTF-8\"?>\n";
    let repl = b"UTF-16\"?>";
    let pos = utf16_dmg
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("DMG XML contains UTF-8 declaration");
    utf16_dmg[pos..pos + needle.len()].copy_from_slice(repl);
    assert!(verify_dmg(&utf16_dmg).is_err());

    // M33: IPA XML Info.plist declaring UTF-16 while UTF-8 must also fail.
    let utf16_plist =
        b"<?xml version=\"1.0\" encoding=\"UTF-16\"?><plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>Demo</string></dict></plist>";
    assert!(create_ipa_bytes(&make_app(utf16_plist.to_vec()), &IpaOptions::default()).is_err());

    // M34: Java class version 52.1 (minor=1, major=52; valid per JVMS §4.1) must be skipped as a resource.
    let java_52_1: Vec<u8> = vec![
        0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x01, 0x00, 0x34, 0x00, 0x05, 0x07, 0x00, 0x02, 0x01, 0x00, 0x01, 0x45,
        0x07, 0x00, 0x04, 0x01, 0x00, 0x10, 0x6A, 0x61, 0x76, 0x61, 0x2F, 0x6C, 0x61, 0x6E, 0x67, 0x2F, 0x4F,
        0x62, 0x6A, 0x65, 0x63, 0x74, 0x00, 0x21, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ];
    let mut java_tree = make_app(
        b"<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>Demo</string></dict></plist>"
            .to_vec(),
    );
    java_tree.entries.push(TreeEntry {
        path: "T.app/E.class".to_string(),
        mode: 0o644,
        kind: EntryKind::File(java_52_1),
        xattrs: BTreeMap::new(),
    });
    java_tree.entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let java_ipa = create_ipa_bytes(&java_tree, &IpaOptions::default()).unwrap();
    assert!(verify_ipa(&java_ipa).is_ok());
}
