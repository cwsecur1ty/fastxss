use anyhow::Result;
use serde::Serialize;
use std::path::Path;

use crate::reporter::finding::FindingCollection;
use crate::scanner::blind::BlindInjection;
use crate::scanner::traits::Finding;

/// The JSON report FastXSS writes to `--output-file` and to stdout in
/// `--quiet --output-format json`. A top-level object so blind injections can
/// ride alongside the findings; `findings` is the array integrators already
/// read (see INTEGRATION.md).
#[derive(Serialize)]
pub struct JsonReport<'a> {
    pub findings: &'a [Finding],
    /// Every blind-XSS injection this run made, so an orchestrator polling the
    /// OAST server can match a callback (by canary) to its injection. Empty
    /// when blind scanning was disabled.
    pub blind_injections: &'a [BlindInjection],
}

impl<'a> JsonReport<'a> {
    pub fn new(collection: &'a FindingCollection, blind_injections: &'a [BlindInjection]) -> Self {
        Self {
            findings: collection.as_slice(),
            blind_injections,
        }
    }
}

pub fn write_json_report(
    collection: &FindingCollection,
    blind_injections: &[BlindInjection],
    output_path: &Path,
) -> Result<()> {
    let json = serde_json::to_string_pretty(&JsonReport::new(collection, blind_injections))?;
    std::fs::write(output_path, json)?;
    Ok(())
}

pub fn to_json_string(
    collection: &FindingCollection,
    blind_injections: &[BlindInjection],
) -> Result<String> {
    Ok(serde_json::to_string_pretty(&JsonReport::new(
        collection,
        blind_injections,
    ))?)
}
