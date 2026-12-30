//! The closed list of changes guardia can make. There is deliberately no
//! "run this command" variant: adding a new kind of change means writing and
//! testing it here, together with its undo.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// One change, with everything needed to check that the target is still what
/// was scanned, and to put it back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Action {
    /// Remove access for other accounts from one file.
    RestrictPermissions { path: PathBuf, device: u64, inode: u64, from_mode: u32, to_mode: u32 },
    /// Move an autostart file out of the folder the system reads at login.
    SetAsideAutostartFile { path: PathBuf, sha256: String },
}
