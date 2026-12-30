//! What a scan produces. Findings hold structured evidence, not sentences:
//! the wording lives in [`crate::text`], once per language.

use crate::action::Action;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleId {
    EnvPermissions,
    SshKeyPermissions,
    SuspiciousAutostart,
    MacosFilevault,
    MacosFirewall,
    MacosGatekeeper,
    MacosSip,
    MacosAutoUpdates,
}

impl RuleId {
    pub const ALL: [RuleId; 8] = [
        RuleId::EnvPermissions,
        RuleId::SshKeyPermissions,
        RuleId::SuspiciousAutostart,
        RuleId::MacosFilevault,
        RuleId::MacosFirewall,
        RuleId::MacosGatekeeper,
        RuleId::MacosSip,
        RuleId::MacosAutoUpdates,
    ];

    /// Stable identifier, also the name of the page in `docs/rules/`.
    pub fn as_str(self) -> &'static str {
        match self {
            RuleId::EnvPermissions => "env-permissions",
            RuleId::SshKeyPermissions => "ssh-key-permissions",
            RuleId::SuspiciousAutostart => "suspicious-autostart",
            RuleId::MacosFilevault => "macos-filevault",
            RuleId::MacosFirewall => "macos-firewall",
            RuleId::MacosGatekeeper => "macos-gatekeeper",
            RuleId::MacosSip => "macos-sip",
            RuleId::MacosAutoUpdates => "macos-auto-updates",
        }
    }

    pub fn parse(s: &str) -> Option<RuleId> {
        RuleId::ALL.into_iter().find(|r| r.as_str() == s)
    }
}

/// serde refuses paths that are not valid text: one of them must not make the
/// whole report fail.
fn lossy_path<S: serde::Serializer>(path: &Path, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&path.to_string_lossy())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Location {
    File {
        #[serde(serialize_with = "lossy_path")]
        path: PathBuf,
    },
    System,
}

impl Location {
    /// For humans, already safe to print.
    pub fn display(&self) -> String {
        match self {
            Location::File { path } => crate::sanitize::path(path),
            Location::System => String::new(),
        }
    }
}

/// Why an autostart entry deserves a look.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    /// Downloads something and runs it straight away.
    DownloadAndRun,
    /// The command is encoded, so it cannot be read at a glance.
    EncodedCommand,
    /// The program is in a temporary or shared folder.
    TemporaryLocation,
    /// The program is in a hidden folder that common tools do not use.
    HiddenLocation,
    /// The program no longer exists.
    MissingProgram,
}

impl Reason {
    pub fn severity(self) -> Severity {
        match self {
            Reason::DownloadAndRun | Reason::EncodedCommand => Severity::High,
            Reason::TemporaryLocation => Severity::Medium,
            Reason::HiddenLocation | Reason::MissingProgram => Severity::Low,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scope {
    /// Belongs to the current user; guardia can disable it.
    User,
    /// Applies to every user; changing it needs an administrator.
    AllUsers,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Evidence {
    Permissions {
        mode: u32,
        /// Another account could open it today, given the folders above it.
        reachable: bool,
        /// The file also has an access control list, which guardia does not evaluate.
        has_acl: bool,
    },
    Autostart {
        command: String,
        reasons: Vec<Reason>,
        scope: Scope,
    },
    Setting {
        state: SettingState,
    },
}

/// What the user can do about a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Remedy {
    /// guardia can do it, after approval, and undo it.
    Fix { action: Action },
    /// The user does it; guardia only shows the steps.
    Manual,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Stable across scans while rule and location stay the same.
    pub id: String,
    pub rule: RuleId,
    pub severity: Severity,
    pub location: Location,
    pub evidence: Evidence,
    pub remedy: Remedy,
}

impl Finding {
    pub fn new(
        rule: RuleId,
        severity: Severity,
        location: Location,
        evidence: Evidence,
        remedy: Remedy,
    ) -> Self {
        let mut hash = Sha256::new();
        hash.update(rule.as_str());
        hash.update([0]);
        hash.update(format!("{location:?}"));
        let id = hex(&hash.finalize()[..5]);
        Finding { id, rule, severity, location, evidence, remedy }
    }

    pub fn action(&self) -> Option<&Action> {
        match &self.remedy {
            Remedy::Fix { action } => Some(action),
            Remedy::Manual => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SettingState {
    /// The protection is on.
    Good,
    /// The protection is off.
    Off,
    /// On, but only in part (for example updates are found but not installed).
    Partial,
    /// guardia could not tell. Neither good nor bad.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SettingStatus {
    pub rule: RuleId,
    pub state: SettingState,
}

/// Things the scan could not cover. Always shown: an incomplete scan must not
/// look like a clean one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Note {
    FoldersUnreadable {
        count: usize,
    },
    ScanTruncated,
    FilesUnreadable {
        count: usize,
    },
    AutostartUnreadable {
        count: usize,
    },
    /// A folder guardia needs is a symbolic link, which it does not follow.
    LinkedFolderSkipped {
        #[serde(serialize_with = "lossy_path")]
        path: PathBuf,
    },
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub findings: Vec<Finding>,
    pub settings: Vec<SettingStatus>,
    pub autostart_checked: usize,
    pub notes: Vec<Note>,
}

impl Report {
    /// Adds a note, joining counts of the same kind into one line.
    pub(crate) fn note(&mut self, new: Note) {
        for old in &mut self.notes {
            match (old, &new) {
                (Note::FoldersUnreadable { count: a }, Note::FoldersUnreadable { count: b })
                | (Note::FilesUnreadable { count: a }, Note::FilesUnreadable { count: b })
                | (
                    Note::AutostartUnreadable { count: a },
                    Note::AutostartUnreadable { count: b },
                ) => {
                    *a += b;
                    return;
                }
                (old, new) if old == new => return,
                _ => {}
            }
        }
        self.notes.push(new);
    }

    /// False when something guardia normally checks could not be checked this
    /// time.
    pub fn is_complete(&self) -> bool {
        self.notes.is_empty() && self.settings.iter().all(|s| s.state != SettingState::Unknown)
    }

    /// Records a setting and, when it is not in good order, the finding for it.
    pub(crate) fn setting(&mut self, rule: RuleId, state: SettingState, severity: Severity) {
        self.settings.push(SettingStatus { rule, state });
        if matches!(state, SettingState::Off | SettingState::Partial) {
            self.findings.push(Finding::new(
                rule,
                severity,
                Location::System,
                Evidence::Setting { state },
                Remedy::Manual,
            ));
        }
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}
