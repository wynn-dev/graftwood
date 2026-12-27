use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use gw_package::{
    DmgOptions, IpaOptions, PkgOptions, ZipOptions, create_dmg_file, create_ipa_file,
    create_pkg_file, create_universal_file, create_zip_file, extract_zip_file, inspect_macho,
    verify_dmg, verify_ipa, verify_pkg,
};

fn usage() -> &'static str {
    "Usage:
  gw_package zip <input> <output.zip> [--no-root]
  gw_package unzip <input.zip> <dest-dir>
  gw_package ipa <input.app> <output.ipa>
  gw_package verify-ipa <input.ipa>
  gw_package dmg <input> <output.dmg> --volume-name <name> [--applications-symlink] [--no-root]
  gw_package verify-dmg <input.dmg>
  gw_package pkg <input> <output.pkg> --id <bundle-id> --version <ver> [--install-location </Applications>] [--product-title <title>] [--no-root]
  gw_package verify-pkg <input.pkg>
  gw_package lipo-create <output> <input1> <input2> [input3...]
  gw_package lipo-info <binary>"
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        println!("{}", usage());
        return Ok(());
    }

    match args[0].as_str() {
        "zip" => {
            if args.len() < 3 {
                return Err(usage().to_string());
            }
            let include_root = !args.iter().any(|a| a == "--no-root");
            create_zip_file(
                Path::new(&args[1]),
                Path::new(&args[2]),
                include_root,
                &ZipOptions::default(),
            )
            .map_err(|e| e.to_string())?;
            println!("wrote ZIP {}", args[2]);
        }
        "unzip" => {
            if args.len() != 3 {
                return Err(usage().to_string());
            }
            let tree = extract_zip_file(Path::new(&args[1]), Path::new(&args[2]))
                .map_err(|e| e.to_string())?;
            println!("extracted {} entries to {}", tree.entries.len(), args[2]);
        }
        "ipa" => {
            if args.len() != 3 {
                return Err(usage().to_string());
            }
            let info = create_ipa_file(
                Path::new(&args[1]),
                Path::new(&args[2]),
                &IpaOptions::default(),
            )
            .map_err(|e| e.to_string())?;
            println!(
                "wrote IPA {} (app={}, entries={})",
                args[2], info.app_name, info.entry_count
            );
        }
        "verify-ipa" => {
            if args.len() != 2 {
                return Err(usage().to_string());
            }
            let bytes = fs::read(&args[1]).map_err(|e| e.to_string())?;
            let info = verify_ipa(&bytes).map_err(|e| e.to_string())?;
            println!(
                "ok IPA: app={} id={} entries={}",
                info.app_name,
                info.bundle_identifier.as_deref().unwrap_or("-"),
                info.entry_count
            );
        }
        "dmg" => {
            if args.len() < 3 {
                return Err(usage().to_string());
            }
            let mut volume_name = None;
            let mut include_apps = false;
            let mut include_root = true;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--volume-name" => {
                        i += 1;
                        volume_name = args.get(i).cloned();
                    }
                    "--applications-symlink" => include_apps = true,
                    "--no-root" => include_root = false,
                    other => return Err(format!("unknown flag: {other}")),
                }
                i += 1;
            }
            let mut opts = DmgOptions::new(volume_name.unwrap_or_else(|| "Graftwood".to_string()));
            opts.include_applications_symlink = include_apps;
            create_dmg_file(
                Path::new(&args[1]),
                Path::new(&args[2]),
                include_root,
                &opts,
                None,
            )
            .map_err(|e| e.to_string())?;
            println!("wrote DMG {}", args[2]);
        }
        "verify-dmg" => {
            if args.len() != 2 {
                return Err(usage().to_string());
            }
            let bytes = fs::read(&args[1]).map_err(|e| e.to_string())?;
            let info = verify_dmg(&bytes).map_err(|e| e.to_string())?;
            println!(
                "ok DMG: volume={} files={} folders={} signed={}",
                info.hfs.volume_name,
                info.hfs.file_count,
                info.hfs.folder_count,
                info.has_code_signature
            );
        }
        "pkg" => {
            if args.len() < 3 {
                return Err(usage().to_string());
            }
            let mut id = None;
            let mut version = None;
            let mut install_loc = "/Applications".to_string();
            let mut product_title = None;
            let mut include_root = true;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--id" => {
                        i += 1;
                        id = args.get(i).cloned();
                    }
                    "--version" => {
                        i += 1;
                        version = args.get(i).cloned();
                    }
                    "--install-location" => {
                        i += 1;
                        install_loc = args
                            .get(i)
                            .cloned()
                            .ok_or_else(|| "--install-location requires a value".to_string())?;
                    }
                    "--product-title" => {
                        i += 1;
                        product_title = args.get(i).cloned();
                    }
                    "--no-root" => include_root = false,
                    other => return Err(format!("unknown flag: {other}")),
                }
                i += 1;
            }
            let mut opts = PkgOptions::new(
                id.ok_or_else(|| "--id is required".to_string())?,
                version.ok_or_else(|| "--version is required".to_string())?,
                install_loc,
            );
            opts.product_title = product_title;
            create_pkg_file(
                Path::new(&args[1]),
                Path::new(&args[2]),
                include_root,
                &opts,
                None,
            )
            .map_err(|e| e.to_string())?;
            println!("wrote PKG {}", args[2]);
        }
        "verify-pkg" => {
            if args.len() != 2 {
                return Err(usage().to_string());
            }
            let bytes = fs::read(&args[1]).map_err(|e| e.to_string())?;
            let info = verify_pkg(&bytes).map_err(|e| e.to_string())?;
            println!(
                "ok PKG: id={} version={} product={} bom_paths={} signed={}",
                info.identifier,
                info.version,
                info.is_product_archive,
                info.bom.path_count,
                info.has_signature
            );
        }
        "lipo-create" => {
            if args.len() < 4 {
                return Err(usage().to_string());
            }
            let out = Path::new(&args[1]);
            let inputs: Vec<&Path> = args[2..].iter().map(Path::new).collect();
            let info = create_universal_file(&inputs, out).map_err(|e| e.to_string())?;
            let archs: Vec<String> = info.slices.iter().map(|s| s.arch_name()).collect();
            println!("wrote universal binary {} ({})", args[1], archs.join(" "));
        }
        "lipo-info" => {
            if args.len() != 2 {
                return Err(usage().to_string());
            }
            let bytes = fs::read(&args[1]).map_err(|e| e.to_string())?;
            let info = inspect_macho(&bytes).map_err(|e| e.to_string())?;
            let archs: Vec<String> = info.slices.iter().map(|s| s.arch_name()).collect();
            let kind = if info.is_universal {
                "universal"
            } else {
                "thin"
            };
            println!("{kind} Mach-O: {}", archs.join(" "));
        }
        other => return Err(format!("unknown subcommand: {other}\n\n{}", usage())),
    }

    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
