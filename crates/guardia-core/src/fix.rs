//! Applying and undoing changes.
//!
//! Every change follows the same steps: check that the target is still exactly
//! what was scanned, write the journal, check again and change it, verify the
//! result, run the rule again.

use crate::action::Action;
use crate::finding::{Finding, RuleId};
use crate::journal::{Entry, EntryState, Journal};
use crate::{fsafe, rules, Context};
use std::io;
use std::path::{Path, PathBuf};

/// Largest autostart file guardia reads or moves.
pub const MAX_AUTOSTART_BYTES: u64 = 1024 * 1024;

#[derive(Debug)]
pub enum FixError {
    /// The finding has no automatic fix.
    NoFix,
    /// The target is not what was scanned (or, for undo, not what guardia left).
    Changed,
    /// The target no longer exists.
    Missing,
    /// Undo would overwrite something that now occupies the original place.
    Occupied,
    /// The entry asks for something guardia never does.
    NotAllowed,
    /// The journal entry is damaged, altered or does not exist.
    BadJournal,
    AlreadyUndone,
    /// guardia is running with administrator rights, which it does not want.
    RunningAsRoot,
    /// Another copy of guardia is making a change.
    Busy,
    Unsupported,
    Io(io::Error),
}

impl std::fmt::Display for FixError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&crate::text::fix_error(self, crate::Lang::En))
    }
}

impl std::error::Error for FixError {}

impl From<io::Error> for FixError {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::NotFound => FixError::Missing,
            io::ErrorKind::Unsupported => FixError::Unsupported,
            _ => FixError::Io(e),
        }
    }
}

type Result<T> = std::result::Result<T, FixError>;

#[derive(Debug)]
pub struct Applied {
    pub entry: Entry,
    /// The rule was run again and no longer reports the problem.
    pub resolved: bool,
}

/// Applies the fix of `finding`. Call only after the user has seen the preview
/// and approved this specific change.
pub fn apply(ctx: &Context, finding: &Finding) -> Result<Applied> {
    let action = finding.action().ok_or(FixError::NoFix)?;
    refuse_root()?;
    validate(ctx, finding.rule, action)?;
    check_before(action)?;

    let journal = open_journal(ctx)?;
    let mut entry = journal.begin(finding.rule, action.clone())?;
    match perform(ctx, &entry) {
        Ok(()) => {
            // The change is made, so a failure here must not be reported as a
            // failed change. The entry stays Pending, which undo handles.
            let _ = journal.set_state(&mut entry, EntryState::Applied);
            let resolved = !rules::still_reported(ctx, finding);
            Ok(Applied { entry, resolved })
        }
        Err(e) => {
            // Record "failed" only when the target is verifiably untouched.
            if check_before(action).is_ok() {
                let _ = journal.set_state(&mut entry, EntryState::Failed);
            }
            Err(e)
        }
    }
}

/// Puts back what the change with this id modified.
pub fn undo(ctx: &Context, id: &str) -> Result<Entry> {
    refuse_root()?;
    let journal = open_journal(ctx)?;
    let mut entry = journal.load(id).map_err(|_| FixError::BadJournal)?;
    if !entry.can_undo() {
        return Err(FixError::AlreadyUndone);
    }
    validate(ctx, entry.rule, &entry.action)?;
    let mut outcome = EntryState::Undone;
    if check_before(&entry.action).is_ok() {
        // Already as it was. Either guardia stopped before changing anything, or
        // it was put back and guardia stopped before writing that down.
        if entry.state == EntryState::Pending {
            outcome = EntryState::Failed;
        }
    } else {
        revert(ctx, &entry)?;
    }
    // Not an error: if this is lost, the next undo ends up in the case above.
    let _ = journal.set_state(&mut entry, outcome);
    Ok(entry)
}

fn open_journal(ctx: &Context) -> Result<Journal> {
    Journal::open(ctx).map_err(|e| match e.kind() {
        io::ErrorKind::WouldBlock => FixError::Busy,
        _ => FixError::Io(e),
    })
}

fn refuse_root() -> Result<()> {
    if fsafe::current_uid() == 0 {
        return Err(FixError::RunningAsRoot);
    }
    Ok(())
}

/// Limits what any action, including one read back from the journal, may touch.
fn validate(ctx: &Context, rule: RuleId, action: &Action) -> Result<()> {
    let ok = match action {
        Action::RestrictPermissions { path, from_mode, to_mode, .. } => {
            let right_file = match rule {
                RuleId::EnvPermissions => rules::env_permissions::is_env_path(path),
                RuleId::SshKeyPermissions => path.starts_with(ctx.home.join(".ssh")),
                _ => false,
            };
            right_file
                && is_plain_absolute(path)
                && from_mode & !0o777 == 0
                && *to_mode == from_mode & 0o700
                && to_mode != from_mode
        }
        Action::SetAsideAutostartFile { path, .. } => {
            rule == RuleId::SuspiciousAutostart
                && is_plain_absolute(path)
                && path.parent() == Some(ctx.user_autostart.as_path())
        }
    };
    if ok {
        Ok(())
    } else {
        Err(FixError::NotAllowed)
    }
}

fn is_plain_absolute(path: &Path) -> bool {
    use std::path::Component;
    path.is_absolute()
        && path.to_str().is_some()
        && !path.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir))
}

/// Succeeds only if the target is in the state recorded before the change.
fn check_before(action: &Action) -> Result<()> {
    match action {
        Action::RestrictPermissions { path, device, inode, from_mode, .. } => {
            open_checked(path, *device, *inode, *from_mode).map(drop)
        }
        Action::SetAsideAutostartFile { path, sha256 } => check_content(path, sha256),
    }
}

/// Where a disabled autostart file is kept. Derived from the id, never read
/// from the journal. The extension keeps the system from treating it as active.
fn set_aside_path(ctx: &Context, id: &str) -> PathBuf {
    ctx.set_aside_dir().join(format!("{id}.disabled"))
}

fn perform(ctx: &Context, entry: &Entry) -> Result<()> {
    match &entry.action {
        Action::RestrictPermissions { path, device, inode, from_mode, to_mode } => {
            change_mode(path, *device, *inode, *from_mode, *to_mode)
        }
        Action::SetAsideAutostartFile { path, sha256 } => {
            check_content(path, sha256)?;
            let kept = set_aside_path(ctx, &entry.id);
            fsafe::move_no_replace(path, &kept)?;
            // Someone may have swapped the file between the check and the move.
            if check_content(&kept, sha256).is_err() {
                fsafe::move_no_replace(&kept, path)?;
                return Err(FixError::Changed);
            }
            Ok(())
        }
    }
}

fn revert(ctx: &Context, entry: &Entry) -> Result<()> {
    match &entry.action {
        Action::RestrictPermissions { path, device, inode, from_mode, to_mode } => {
            change_mode(path, *device, *inode, *to_mode, *from_mode)
        }
        Action::SetAsideAutostartFile { path, sha256 } => {
            let kept = set_aside_path(ctx, &entry.id);
            check_content(&kept, sha256)?;
            // The folder may have been removed since, for example because empty.
            match std::fs::create_dir(&ctx.user_autostart) {
                Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e.into()),
                _ => {}
            }
            if fsafe::is_symlink(&ctx.user_autostart) {
                return Err(FixError::Changed);
            }
            fsafe::move_no_replace(&kept, path).map_err(|e| match e.kind() {
                io::ErrorKind::AlreadyExists => FixError::Occupied,
                _ => e.into(),
            })
        }
    }
}

fn check_content(path: &Path, sha256: &str) -> Result<()> {
    let mut f = open_target(path)?;
    let data = fsafe::read_limited(&mut f, MAX_AUTOSTART_BYTES).map_err(|_| FixError::Changed)?;
    if fsafe::sha256_hex(&data) == sha256 {
        Ok(())
    } else {
        Err(FixError::Changed)
    }
}

/// Anything other than "it is gone" or "access denied" means the path no longer
/// leads to the plain file that was scanned.
fn open_target(path: &Path) -> Result<std::fs::File> {
    fsafe::open_regular(path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => FixError::Missing,
        io::ErrorKind::PermissionDenied => FixError::Io(e),
        _ => FixError::Changed,
    })
}

fn open_checked(path: &Path, device: u64, inode: u64, mode: u32) -> Result<std::fs::File> {
    use std::os::unix::fs::MetadataExt;
    let f = open_target(path)?;
    let m = f.metadata()?;
    let same = m.dev() == device
        && m.ino() == inode
        && m.mode() & 0o7777 == mode
        && m.uid() == fsafe::current_uid()
        && m.nlink() == 1;
    if same {
        Ok(f)
    } else {
        Err(FixError::Changed)
    }
}

fn change_mode(path: &Path, device: u64, inode: u64, from: u32, to: u32) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    // The change goes through the open file, so it cannot land on another one
    // even if the path is swapped in the meantime.
    let f = open_checked(path, device, inode, from)?;
    f.set_permissions(std::fs::Permissions::from_mode(to))?;
    if f.metadata()?.mode() & 0o7777 == to {
        Ok(())
    } else {
        Err(FixError::Changed)
    }
}
