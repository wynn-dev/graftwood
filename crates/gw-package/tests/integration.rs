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
    DEFAULT_TIMESTAMP, DmgOptions, DmgSigner, EntryKind, FileTree, IpaOptions, KolyHeader,
    PackageError, PkgOptions, PkgSigner, TreeEntry, XarChecksum, ZipOptions, attach_dmg_signature,
    create_dmg_bytes, create_dmg_file, create_ipa_bytes, create_ipa_file, create_pkg_bytes,
    create_pkg_file, create_universal, create_zip_bytes, create_zip_file, extract_slice,
    extract_zip_file, inspect_macho, read_zip, verify_dmg, verify_ipa, verify_pkg,
};

/// Build a valid minimal 64-bit little-endian thin Mach-O binary with an `LC_BUILD_VERSION`
/// load command so tests exercise real Mach-O parsing without any Apple binaries in the repo.
fn make_synthetic_macho(
    cputype: u32,
    cpusubtype: u32,
    platform: u32,
    payload_tag: &[u8],
) -> Vec<u8> {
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
    let arm64 = make_synthetic_macho(
        CPU_TYPE_ARM64,
        CPU_SUBTYPE_ARM64_ALL,
        PLATFORM_MACOS,
        b"mac-arm64",
    );
    let x86 = make_synthetic_macho(
        CPU_TYPE_X86_64,
        CPU_SUBTYPE_X86_64_ALL,
        PLATFORM_MACOS,
        b"mac-x86_64",
    );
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

    let ios_bin = make_synthetic_macho(
        CPU_TYPE_ARM64,
        CPU_SUBTYPE_ARM64_ALL,
        PLATFORM_IOS,
        b"ios-arm64",
    );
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
    assert_eq!(
        info.bundle_identifier.as_deref(),
        Some("org.graftwood.sampleios")
    );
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
        fn sign_toc_digest(
            &self,
            toc_digest: &[u8],
            _alg: XarChecksum,
        ) -> gw_package::Result<Vec<u8>> {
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
        fn sign_dmg(
            &self,
            data_fork: &[u8],
            xml: &[u8],
            koly: &KolyHeader,
        ) -> gw_package::Result<Vec<u8>> {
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
    assert!(inline_info.hfs.tree.entries.iter().any(|e| {
        e.path == "Applications" && e.kind == EntryKind::Symlink("/Applications".to_string())
    }));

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
    let arm64 = make_synthetic_macho(
        CPU_TYPE_ARM64,
        CPU_SUBTYPE_ARM64_ALL,
        PLATFORM_MACOS,
        b"arm64-code",
    );
    let x86 = make_synthetic_macho(
        CPU_TYPE_X86_64,
        CPU_SUBTYPE_X86_64_ALL,
        PLATFORM_MACOS,
        b"x86-code",
    );

    let u1 = create_universal(&[&arm64, &x86]).unwrap();
    let u2 = create_universal(&[&x86, &arm64]).unwrap();
    assert_eq!(
        u1, u2,
        "universal binary must be deterministic regardless of input order"
    );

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
    let good_ipa = create_ipa_bytes(
        &FileTree::from_path(&good_app, true).unwrap(),
        &IpaOptions::default(),
    )
    .unwrap();

    // Truncated IPA
    assert!(verify_ipa(&good_ipa[..good_ipa.len() / 2]).is_err());

    // macOS bundle layout rejected for IPA
    let mac_app = build_macos_test_app(tmp.path());
    let mac_tree = FileTree::from_path(&mac_app, true).unwrap();
    let err = create_ipa_bytes(&mac_tree, &IpaOptions::default()).unwrap_err();
    assert!(
        err.to_string().contains("Contents/Info.plist"),
        "unexpected error: {err}"
    );

    // Simulator binary inside iOS app rejected for IPA
    let mut sim_tree = FileTree::from_path(&good_app, true).unwrap();
    let sim_bin = make_synthetic_macho(
        CPU_TYPE_ARM64,
        CPU_SUBTYPE_ARM64_ALL,
        PLATFORM_IOSSIMULATOR,
        b"sim",
    );
    sim_tree
        .entries
        .iter_mut()
        .find(|e| e.path == "SampleIOS.app/SampleIOS")
        .unwrap()
        .kind = EntryKind::File(sim_bin);
    let err = create_ipa_bytes(&sim_tree, &IpaOptions::default()).unwrap_err();
    assert!(
        err.to_string().contains("simulator"),
        "unexpected error: {err}"
    );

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
    let x86 = make_synthetic_macho(
        CPU_TYPE_X86_64,
        CPU_SUBTYPE_X86_64_ALL,
        PLATFORM_MACOS,
        b"x",
    );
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
    let ios_sim = make_synthetic_macho(
        CPU_TYPE_X86_64,
        CPU_SUBTYPE_X86_64_ALL,
        PLATFORM_IOSSIMULATOR,
        b"sim",
    );
    let err = create_universal(&[&ios_dev, &ios_sim]).unwrap_err();
    assert!(
        err.to_string().contains("simulator"),
        "unexpected error: {err}"
    );
}

#[test]
fn unsupported_special_file_fifo_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let fifo = tmp.path().join("pipe");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo available on Linux/macOS");
    assert!(status.success());

    let err = FileTree::from_path(tmp.path(), false).unwrap_err();
    assert!(matches!(err, PackageError::Unsupported { .. }));
}
