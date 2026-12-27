use anyhow::{Context, Result};
use gw_project::{Options, read, read_test_plan};
use std::path::PathBuf;

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let path = PathBuf::from(args.next().context(
        "usage: project PATH [--json] [--configuration NAME] [--arch ARCH] [--default-sdk SDK] [--checkouts DIR] [KEY=VALUE...]"
    )?);
    let mut options = Options::default();
    let mut json = false;
    while let Some(arg) = args.next() {
        let mut next = || args.next().with_context(|| format!("missing value for {arg}"));
        match arg.as_str() {
            "--configuration" => options.configuration = Some(next()?),
            "--arch" => options.arch = Some(next()?),
            "--default-sdk" => options.default_sdk = Some(next()?),
            "--checkouts" => options.checkouts = Some(next()?.into()),
            "--json" => json = true,
            _ => {
                let (k, v) = arg.split_once('=').context("expected KEY=VALUE")?;
                options.overrides.insert(k.into(), v.into());
            }
        }
    }
    if path.extension().is_some_and(|s| s == "xctestplan") {
        let plan = read_test_plan(&path)?;
        if json {
            println!("{}", serde_json::to_string_pretty(&plan)?);
        } else {
            println!("test plan {}", path.display());
            for config in plan["configurations"].as_array().unwrap() {
                println!("  configuration {}  {}", config["name"], config["options"]);
            }
            for test in plan["testTargets"].as_array().unwrap() {
                println!("  target {}  {}", test["target"]["name"], test);
            }
        }
    } else {
        let workspace = read(path, &options)?;
        if json {
            println!("{}", serde_json::to_string_pretty(&workspace)?);
        } else {
            print!("{workspace}");
        }
    }
    Ok(())
}
