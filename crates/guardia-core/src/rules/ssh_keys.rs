//! SSH private keys in `~/.ssh` that are not reserved to their owner.
//! Only the first bytes of each file are read, to recognise a private key by
//! its header line.

use crate::finding::{Evidence, Finding, Location, Note, Remedy, Report, RuleId, Severity};
use crate::fsafe;
use crate::Context;
use std::fs;
use std::io::Read;
use std::path::Path;

pub fn is_private_key_header(start: &[u8]) -> bool {
    let line = start.split(|&b| b == b'\n').next().unwrap_or_default();
    let line = String::from_utf8_lossy(line);
    let line = line.trim();
    line.starts_with("-----BEGIN ") && line.ends_with("PRIVATE KEY-----")
}

const MAX_FILES: usize = 1000;

pub fn run(ctx: &Context, report: &mut Report) {
    let dir = ctx.home.join(".ssh");
    if fsafe::is_symlink(&dir) {
        report.note(Note::LinkedFolderSkipped { path: dir });
        return;
    }
    let mut budget = MAX_FILES;
    walk(ctx, &dir, 0, &mut budget, report);
    if budget == 0 {
        report.note(Note::ScanTruncated);
    }
}

fn walk(ctx: &Context, dir: &Path, depth: usize, budget: &mut usize, report: &mut Report) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(_) => {
            report.note(Note::FoldersUnreadable { count: 1 });
            return;
        }
    };
    let mut closed = false;
    for entry in entries.flatten() {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                if !closed {
                    report.note(Note::FoldersUnreadable { count: 1 });
                }
                closed = true;
                continue;
            }
        };
        if meta.is_dir() {
            if depth < 3 {
                walk(ctx, &path, depth + 1, budget, report);
            } else {
                report.note(Note::ScanTruncated);
            }
        } else if meta.is_file() {
            check(ctx, &path, report);
        }
    }
}

pub(crate) fn check(ctx: &Context, path: &Path, report: &mut Report) {
    let (file, access) = match crate::rules::access(ctx, path) {
        Ok(Some(x)) => x,
        Ok(None) => return,
        Err(_) => {
            report.note(Note::FilesUnreadable { count: 1 });
            return;
        }
    };
    if access.mode & 0o077 == 0 && !access.has_acl {
        return;
    }
    let mut start = Vec::with_capacity(64);
    if file.take(64).read_to_end(&mut start).is_err() || !is_private_key_header(&start) {
        return;
    }
    // The permissions look closed, but the access list may say otherwise.
    if access.mode & 0o077 == 0 {
        report.note(Note::FilesUnreadable { count: 1 });
        return;
    }
    // Even when a closed folder protects it, ssh refuses to use such a key.
    let severity = if access.reachable { Severity::Medium } else { Severity::Low };
    report.findings.push(Finding::new(
        RuleId::SshKeyPermissions,
        severity,
        Location::File { path: path.to_path_buf() },
        Evidence::Permissions {
            mode: access.mode,
            reachable: access.reachable,
            has_acl: access.has_acl,
        },
        access.action.map_or(Remedy::Manual, |action| Remedy::Fix { action }),
    ));
}

#[cfg(test)]
mod tests {
    use super::is_private_key_header as key;

    #[test]
    fn recognises_headers() {
        assert!(key(b"-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA"));
        assert!(key(b"-----BEGIN RSA PRIVATE KEY-----\r\nAAAA"));
        assert!(key(b"-----BEGIN PRIVATE KEY-----"));
        assert!(!key(b"-----BEGIN PUBLIC KEY-----\n"));
        assert!(!key(b"-----BEGIN CERTIFICATE-----\n"));
        assert!(!key(b"ssh-ed25519 AAAA comment"));
        assert!(!key(b"Host x # -----BEGIN RSA PRIVATE KEY-----"));
        assert!(!key(b""));
    }
}
