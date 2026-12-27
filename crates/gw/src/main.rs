use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use gw::error::Error;
use gw::report::Report;
use gw::{notarize, sign, staple, verify};

/// Sign, notarize, staple and verify Mac apps from Linux.
#[derive(Parser)]
#[command(version, arg_required_else_help = true)]
struct Cli {
    /// Print one JSON object instead of plain lines
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Sign a Mac app, framework or command-line tool in place
    Sign(sign::Options),
    /// Send a signed app or tool to Apple's notary service and wait for the answer
    Notarize(notarize::Options),
    /// Attach the notarization ticket to an app
    Staple(staple::Options),
    /// Check a signature, everything it covers, and a stapled ticket
    Verify {
        /// The app, framework or command-line tool
        path: PathBuf,
        #[command(flatten)]
        options: verify::Options,
    },
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            // Asked for JSON, so a wrong option is answered in JSON too.
            if e.use_stderr() && std::env::args().any(|a| a == "--json") {
                let line = e.to_string().lines().next().unwrap_or_default().replacen("error: ", "", 1);
                return Report::new("gw", true).finish(Err(Error::new("usage", line))).into();
            }
            let _ = e.print();
            return if e.use_stderr() { 2 } else { 0 }.into();
        }
    };
    let name = match cli.command {
        Command::Sign(_) => "sign",
        Command::Notarize(_) => "notarize",
        Command::Staple(_) => "staple",
        Command::Verify { .. } => "verify",
    };
    let mut report = Report::new(name, cli.json);
    let result = match &cli.command {
        Command::Sign(options) => sign::run(options, &mut report),
        Command::Notarize(options) => notarize::run(options, &mut report),
        Command::Staple(options) => staple::run(options, &mut report),
        Command::Verify { path, options } => verify::run(path, options, &mut report),
    };
    report.finish(result).into()
}
