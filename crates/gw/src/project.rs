//! `gw project`: inspect build inputs without running project scripts.

use std::path::PathBuf;

use crate::error::{Error, Result};
use crate::report::Report;

#[derive(clap::Args)]
pub struct Options {
    /// An .xcodeproj, .xcworkspace or .xctestplan
    path: PathBuf,
    /// Resolve settings for this configuration instead of the project default
    #[arg(long, value_name = "NAME")]
    configuration: Option<String>,
    /// Architecture for conditional settings
    #[arg(long)]
    arch: Option<String>,
    /// SDK for targets without an explicit SDKROOT
    #[arg(long, value_name = "SDK")]
    default_sdk: Option<String>,
    /// Look for shared schemes in existing package checkouts
    #[arg(long, value_name = "DIR")]
    checkouts: Option<PathBuf>,
    /// Override build settings, e.g. SDKROOT=iphoneos
    #[arg(value_name = "KEY=VALUE", value_parser = setting)]
    overrides: Vec<(String, String)>,
}

fn setting(arg: &str) -> std::result::Result<(String, String), &'static str> {
    let (key, value) = arg.split_once('=').ok_or("expected KEY=VALUE")?;
    if key.is_empty() || !key.chars().all(|c| c.is_alphanumeric() || c == '_') {
        return Err("expected a build setting name before '='");
    }
    Ok((key.into(), value.into()))
}

pub fn run(options: &Options, report: &mut Report) -> Result<String> {
    let path = &options.path;
    if path.extension().is_some_and(|ext| ext == "xctestplan") {
        let plan = report.step("read test plan", || {
            gw_project::read_test_plan(path).map_err(|e| Error::input(format!("{e:#}")))
        })?;
        report.fact("test_plan", plan);
    } else {
        let settings = gw_project::Options {
            configuration: options.configuration.clone(),
            arch: options.arch.clone(),
            default_sdk: options.default_sdk.clone(),
            checkouts: options.checkouts.clone(),
            overrides: options.overrides.iter().cloned().collect(),
        };
        let workspace = report.step("read project", || {
            gw_project::read(path, &settings).map_err(|e| Error::input(format!("{e:#}")))
        })?;
        if report.is_json() {
            let value = serde_json::to_value(workspace).map_err(|e| Error::input(e.to_string()))?;
            report.fact("workspace", value);
        } else {
            print!("{workspace}");
        }
    }
    Ok(format!("Read {}", path.display()))
}
