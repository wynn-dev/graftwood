use std::path::Path;

use crate::error::{Error, Result};
use crate::report::Report;

#[derive(clap::Args, Default)]
pub struct Options {}

pub fn run(path: &Path, _options: &Options, _report: &mut Report) -> Result<String> {
    Err(Error::unsupported("not built yet").at(path.display()))
}
