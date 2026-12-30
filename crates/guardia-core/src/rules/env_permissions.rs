//! `.env` files that other accounts on this computer could open.
//! Only names and permissions are looked at; the content is never read.

use crate::finding::{Evidence, Finding, Location, Note, Remedy, Report, RuleId, Severity};
use crate::Context;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

fn is_env_name(name: &str) -> bool {
    let sample = [".example", ".template", ".sample", ".dist"].iter().any(|s| name.ends_with(s));
    !sample && (name == ".env" || name.starts_with(".env."))
}

pub(crate) fn is_env_path(path: &Path) -> bool {
    path.file_name().and_then(|n| n.to_str()).is_some_and(is_env_name)
}

/// Folders that hold installed packages, caches or system data.
const SKIP_ANYWHERE: &[&str] =
    &["node_modules", ".git", "target", "Library", ".cache", ".npm", ".Trash"];
/// Media folders directly in the home folder: no `.env` there, and macOS
/// would ask the user for permission to open them.
const SKIP_IN_HOME: &[&str] = &["Pictures", "Music", "Movies"];
const MAX_DEPTH: usize = 8;
const MAX_ENTRIES: usize = 1_000_000;
const MAX_TIME: Duration = Duration::from_secs(60);

struct Walk<'a> {
    ctx: &'a Context,
    report: &'a mut Report,
    device: u64,
    started: Instant,
    entries: usize,
    unreadable: usize,
    truncated: bool,
}

pub fn run(ctx: &Context, report: &mut Report) {
    let Ok(root) = fs::symlink_metadata(&ctx.search_root) else {
        report.note(Note::FoldersUnreadable { count: 1 });
        return;
    };
    let mut walk = Walk {
        ctx,
        report,
        device: root.dev(),
        started: Instant::now(),
        entries: 0,
        unreadable: 0,
        truncated: false,
    };
    walk.dir(&ctx.search_root, 0);
    let (unreadable, truncated) = (walk.unreadable, walk.truncated);
    if unreadable > 0 {
        report.note(Note::FoldersUnreadable { count: unreadable });
    }
    if truncated {
        report.note(Note::ScanTruncated);
    }
}

impl Walk<'_> {
    fn dir(&mut self, dir: &Path, depth: usize) {
        let Ok(entries) = fs::read_dir(dir) else {
            self.unreadable += 1;
            return;
        };
        let mut closed = false;
        for entry in entries {
            let Ok(entry) = entry else {
                self.unreadable += 1;
                continue;
            };
            self.entries += 1;
            if self.entries > MAX_ENTRIES || self.started.elapsed() > MAX_TIME {
                self.truncated = true;
                return;
            }
            let path = entry.path();
            // Does not follow links, so the walk cannot leave the root.
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => {
                    // The folder can be listed but not entered: count it once.
                    self.unreadable += usize::from(!closed);
                    closed = true;
                    continue;
                }
            };
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if meta.is_dir() {
                if self.skip(dir, &name, &meta) {
                    continue;
                }
                if depth == MAX_DEPTH {
                    self.truncated = true;
                } else {
                    self.dir(&path, depth + 1);
                }
            } else if meta.is_file() && is_env_name(&name) {
                check(self.ctx, &path, self.report);
            }
            if self.truncated && self.entries > MAX_ENTRIES {
                return;
            }
        }
    }

    fn skip(&self, parent: &Path, name: &str, meta: &fs::Metadata) -> bool {
        SKIP_ANYWHERE.contains(&name)
            || (parent == self.ctx.home && SKIP_IN_HOME.contains(&name))
            || meta.dev() != self.device
            || is_cloud_placeholder(meta)
    }
}

/// Folders kept only in iCloud: listing them would start a download.
fn is_cloud_placeholder(meta: &fs::Metadata) -> bool {
    use std::os::macos::fs::MetadataExt;
    const SF_DATALESS: u32 = 0x4000_0000;
    meta.st_flags() & SF_DATALESS != 0
}

pub(crate) fn check(ctx: &Context, path: &Path, report: &mut Report) {
    let access = match crate::rules::access(ctx, path) {
        Ok(Some((_, a))) => a,
        Ok(None) => return,
        Err(_) => {
            report.note(Note::FilesUnreadable { count: 1 });
            return;
        }
    };
    // The permissions look closed, but the access list may say otherwise.
    if access.mode & 0o077 == 0 && access.has_acl {
        report.note(Note::FilesUnreadable { count: 1 });
    }
    // A folder above already keeps other accounts out: nothing to report.
    if !access.reachable {
        return;
    }
    // Being readable matters little on a computer with one user. Being
    // writable by others is worse: they could change what programs load.
    let severity = if access.mode & 0o022 != 0 { Severity::Medium } else { Severity::Low };
    report.findings.push(Finding::new(
        RuleId::EnvPermissions,
        severity,
        Location::File { path: path.to_path_buf() },
        Evidence::Permissions { mode: access.mode, reachable: true, has_acl: access.has_acl },
        access.action.map_or(Remedy::Manual, |action| Remedy::Fix { action }),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for yes in [".env", ".env.local", ".env.production"] {
            assert!(is_env_name(yes), "{yes}");
        }
        for no in ["env", ".envrc", ".env.example", ".env.local.sample", "x.env", ".environment"] {
            assert!(!is_env_name(no), "{no}");
        }
    }
}
