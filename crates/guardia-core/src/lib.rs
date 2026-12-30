//! Motore di scansione. Sola lettura: non modifica mai nulla e non legge
//! il contenuto dei segreti oltre quanto serve a classificarli.

pub mod finding;
pub mod rules;

pub use finding::{Finding, Severity};

use std::path::Path;

/// Esegue tutte le regole disponibili sulla radice indicata.
pub fn scan(root: &Path) -> Vec<Finding> {
    let mut out = Vec::new();
    out.extend(rules::env_permissions::run(root));
    out.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.path.cmp(&b.path)));
    out
}
