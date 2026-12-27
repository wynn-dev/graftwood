use std::path::PathBuf;

use crate::error::{Error, Result};
use crate::report::Report;

#[derive(clap::Args)]
pub struct Options {
    /// The app or command-line tool
    pub path: PathBuf,
}

pub fn run(options: &Options, _report: &mut Report) -> Result<String> {
    Err(Error::unsupported("not built yet").at(options.path.display()))
}
