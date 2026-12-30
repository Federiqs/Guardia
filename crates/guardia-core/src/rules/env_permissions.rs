//! Regola: i file `.env` leggibili da altri utenti.
//! Non apre i file: guarda solo nome e permessi.

use crate::{Finding, Severity};
use std::fs;
use std::path::Path;

const SKIP_DIRS: &[&str] = &["node_modules", ".git", "target", "Library", ".cache", ".npm"];

fn is_env_name(name: &str) -> bool {
    if name.ends_with(".example") || name.ends_with(".template") || name.ends_with(".sample") {
        return false;
    }
    name == ".env" || name.starts_with(".env.")
}

pub fn run(root: &Path) -> Vec<Finding> {
    let mut out = Vec::new();
    walk(root, 0, &mut out);
    out
}

fn walk(dir: &Path, depth: usize, out: &mut Vec<Finding>) {
    if depth > 6 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        // symlink_metadata: non seguiamo i link simbolici (evita uscite dal perimetro).
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        let name = entry.file_name().to_string_lossy().into_owned();
        if meta.is_dir() {
            if !SKIP_DIRS.contains(&name.as_str()) {
                walk(&path, depth + 1, out);
            }
        } else if meta.is_file() && is_env_name(&name) {
            check(&path, &meta, out);
        }
    }
}

#[cfg(unix)]
fn check(path: &Path, meta: &fs::Metadata, out: &mut Vec<Finding>) {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        out.push(Finding {
            rule: "env-permissions",
            severity: Severity::Medium,
            path: path.to_path_buf(),
            message: format!("File di ambiente leggibile da altri utenti (permessi {mode:o})"),
            fix: format!("chmod 600 '{}'", path.display()),
        });
    }
}

#[cfg(not(unix))]
fn check(_: &Path, _: &fs::Metadata, _: &mut Vec<Finding>) {}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn flags_world_readable_env_only() {
        let dir = std::env::temp_dir().join(format!("guardia-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let bad = dir.join(".env");
        let good = dir.join(".env.local");
        let example = dir.join(".env.example");
        for p in [&bad, &good, &example] {
            fs::write(p, "X=1").unwrap();
        }
        fs::set_permissions(&bad, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&good, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&example, fs::Permissions::from_mode(0o644)).unwrap();

        let found = run(&dir);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, bad);
        fs::remove_dir_all(&dir).unwrap();
    }
}
