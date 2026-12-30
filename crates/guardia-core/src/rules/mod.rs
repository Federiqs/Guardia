pub mod autostart;
pub mod env_permissions;
pub mod heuristics;
pub mod macos_settings;
pub mod ssh_keys;

use crate::finding::{Finding, Location, Report, RuleId};
use crate::Context;

/// Runs the rule behind `finding` again, on the same target.
pub fn still_reported(ctx: &Context, finding: &Finding) -> bool {
    let mut report = Report::default();
    match (finding.rule, &finding.location) {
        (RuleId::EnvPermissions, Location::File { path }) => {
            env_permissions::check(ctx, path, &mut report)
        }
        (RuleId::SshKeyPermissions, Location::File { path }) => {
            ssh_keys::check(ctx, path, &mut report)
        }
        (RuleId::SuspiciousAutostart, _) => autostart::run(ctx, &mut report),
        _ => return true,
    }
    report.findings.iter().any(|f| f.id == finding.id)
}

/// Facts about who can open a file, shared by the two permission rules.
pub(crate) struct Access {
    pub mode: u32,
    pub reachable: bool,
    pub has_acl: bool,
    /// Present when guardia can safely restrict the file.
    pub action: Option<crate::Action>,
}

/// Returns `None` for anything that is not a plain file of any owner.
pub(crate) fn access(
    ctx: &Context,
    path: &std::path::Path,
) -> std::io::Result<Option<(std::fs::File, Access)>> {
    use std::os::unix::fs::MetadataExt;
    let file = match crate::fsafe::open_regular(path) {
        Ok(f) => f,
        // "Other" and link errors: not a plain file, nothing to say about it.
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::NotFound
            ) =>
        {
            return Err(e)
        }
        Err(_) => return Ok(None),
    };
    let m = file.metadata()?;
    let mode = m.mode() & 0o7777;
    let has_acl = crate::fsafe::has_acl(&file);
    // With an access list, changing the mode does not guarantee "only you".
    let safe_to_change = !has_acl
        && m.uid() == crate::fsafe::current_uid()
        && m.nlink() == 1
        && mode & 0o7000 == 0
        && mode & 0o077 != 0
        && path.to_str().is_some();
    let action = safe_to_change.then(|| crate::Action::RestrictPermissions {
        path: path.to_path_buf(),
        device: m.dev(),
        inode: m.ino(),
        from_mode: mode,
        to_mode: mode & 0o700,
    });
    let access = Access {
        mode,
        reachable: reachable_by_others(path, mode, ctx.reach_base.as_deref()),
        has_acl,
        action,
    };
    Ok(Some((file, access)))
}

/// Could another account get to the file, given the folders above it? Looks at
/// permission bits only. When a folder cannot be inspected, assumes yes.
fn reachable_by_others(path: &std::path::Path, mode: u32, base: Option<&std::path::Path>) -> bool {
    use std::os::unix::fs::MetadataExt;
    if mode & 0o077 == 0 {
        return false;
    }
    let (mut group, mut other) = (mode & 0o070 != 0, mode & 0o007 != 0);
    for dir in path.ancestors().skip(1) {
        if base == Some(dir) {
            break;
        }
        if let Ok(m) = std::fs::symlink_metadata(dir) {
            // Each folder may have a different group, so be cautious: a member
            // of the file's group may pass through either class of a folder.
            let (g, o) = (m.mode() & 0o010 != 0, m.mode() & 0o001 != 0);
            group &= g || o;
            other &= g || o;
        }
    }
    group || other
}
