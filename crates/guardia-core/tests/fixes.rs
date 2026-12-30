//! Scan, apply and undo on temporary folders only.

use guardia_core::fix::{apply, undo, FixError};
use guardia_core::journal::{history, EntryState};
use guardia_core::{scan, Action, Context, Finding, Note, RuleId, Severity};
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nnot a real key\n";

fn setup() -> (TempDir, Context) {
    let dir = tempfile::tempdir().unwrap();
    let ctx = Context::sandboxed(dir.path());
    fs::create_dir(ctx.home.join(".ssh")).unwrap();
    fs::create_dir(&ctx.user_autostart).unwrap();
    (dir, ctx)
}

fn write(path: &Path, content: &str, mode: u32) -> PathBuf {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    path.to_path_buf()
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

fn agent(program: &str) -> String {
    format!(
        "<plist version=\"1.0\"><dict><key>Label</key><string>org.example</string>\
         <key>ProgramArguments</key><array><string>{program}</string></array></dict></plist>"
    )
}

/// File findings only: machine settings vary from one computer to another.
fn findings(ctx: &Context, rule: RuleId) -> Vec<Finding> {
    scan(ctx).findings.into_iter().filter(|f| f.rule == rule).collect()
}

fn only(ctx: &Context, rule: RuleId) -> Finding {
    let mut f = findings(ctx, rule);
    assert_eq!(f.len(), 1, "{f:?}");
    f.remove(0)
}

fn journal_file(ctx: &Context, id: &str) -> PathBuf {
    ctx.data_dir.join("journal").join(format!("{id}.json"))
}

#[test]
fn env_positive_and_negative_cases() {
    let (_d, ctx) = setup();
    let bad = write(&ctx.home.join(".env"), "X=1", 0o644);
    write(&ctx.home.join(".env.local"), "X=1", 0o600);
    write(&ctx.home.join(".env.example"), "X=1", 0o644);
    fs::create_dir(ctx.home.join("node_modules")).unwrap();
    write(&ctx.home.join("node_modules/.env"), "X=1", 0o644);
    fs::create_dir(ctx.home.join("closed")).unwrap();
    write(&ctx.home.join("closed/.env"), "X=1", 0o644);
    fs::set_permissions(ctx.home.join("closed"), fs::Permissions::from_mode(0o700)).unwrap();

    let f = only(&ctx, RuleId::EnvPermissions);
    assert_eq!(f.location.display(), bad.display().to_string());
    assert_eq!(f.severity, Severity::Low);

    fs::set_permissions(&bad, fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(only(&ctx, RuleId::EnvPermissions).severity, Severity::Medium);
}

#[test]
fn ssh_positive_and_negative_cases() {
    let (_d, ctx) = setup();
    let ssh = ctx.home.join(".ssh");
    write(&ssh.join("id_a"), KEY, 0o644);
    write(&ssh.join("id_b"), KEY, 0o600);
    write(&ssh.join("id_a.pub"), "ssh-ed25519 AAAA x", 0o644);
    write(&ssh.join("config"), "Host x", 0o644);
    assert_eq!(only(&ctx, RuleId::SshKeyPermissions).severity, Severity::Medium);
    // Behind a closed folder the key is still unusable for ssh, but less urgent.
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(only(&ctx, RuleId::SshKeyPermissions).severity, Severity::Low);
}

#[test]
fn permissions_apply_then_undo() {
    let (_d, ctx) = setup();
    for (rule, path, content) in [
        (RuleId::EnvPermissions, ctx.home.join(".env"), "X=1"),
        (RuleId::SshKeyPermissions, ctx.home.join(".ssh/id_a"), KEY),
    ] {
        write(&path, content, 0o644);
        let done = apply(&ctx, &only(&ctx, rule)).unwrap();
        assert!(done.resolved);
        assert_eq!(mode(&path), 0o600);
        assert_eq!(fs::read_to_string(&path).unwrap(), content);
        assert!(findings(&ctx, rule).is_empty());

        assert_eq!(undo(&ctx, &done.entry.id).unwrap().state, EntryState::Undone);
        assert_eq!(mode(&path), 0o644);
        assert!(matches!(undo(&ctx, &done.entry.id), Err(FixError::AlreadyUndone)));
    }
}

#[test]
fn hostile_names_are_data_not_commands() {
    let (_d, ctx) = setup();
    let names = [
        ".env.x'; touch pwned;'",
        ".env.$(touch pwned)",
        ".env.`touch pwned`",
        ".env.\x1b[2J\r\nfake",
        ".env.\u{202e}gpj",
        ".env.-rf",
    ];
    for n in names {
        write(&ctx.home.join(n), "X=1", 0o644);
    }
    let found = findings(&ctx, RuleId::EnvPermissions);
    assert_eq!(found.len(), names.len());
    for f in &found {
        let shown = f.location.display();
        assert!(!shown.chars().any(guardia_core::sanitize::is_deceptive), "{shown}");
        assert!(apply(&ctx, f).unwrap().resolved);
    }
    for n in names {
        assert_eq!(mode(&ctx.home.join(n)), 0o600);
    }
    assert!(!Path::new("pwned").exists() && !ctx.home.join("pwned").exists());
    for e in history(&ctx).unwrap().entries {
        undo(&ctx, &e.id).unwrap();
    }
    for n in names {
        assert_eq!(mode(&ctx.home.join(n)), 0o644);
    }
}

#[test]
fn symlinks_are_not_followed() {
    let (_d, ctx) = setup();
    let outside = tempfile::tempdir().unwrap();
    let target = write(&outside.path().join("target"), KEY, 0o644);
    symlink(&target, ctx.home.join(".env")).unwrap();
    symlink(&target, ctx.home.join(".ssh/id_a")).unwrap();
    symlink(outside.path(), ctx.home.join("linked")).unwrap();
    write(&outside.path().join(".env"), "X=1", 0o644);
    assert!(findings(&ctx, RuleId::EnvPermissions).is_empty());
    assert!(findings(&ctx, RuleId::SshKeyPermissions).is_empty());
}

#[test]
fn target_swapped_after_the_scan_is_refused() {
    let (_d, ctx) = setup();
    let env = write(&ctx.home.join(".env"), "X=1", 0o644);
    let f = only(&ctx, RuleId::EnvPermissions);
    let victim = write(&ctx.home.join("victim"), "v", 0o644);

    // Replaced by a link.
    fs::rename(&env, ctx.home.join("moved")).unwrap();
    symlink(&victim, &env).unwrap();
    assert!(matches!(apply(&ctx, &f), Err(FixError::Changed)));
    // Replaced by another file.
    fs::remove_file(&env).unwrap();
    write(&env, "X=2", 0o644);
    assert!(matches!(apply(&ctx, &f), Err(FixError::Changed)));
    // Same file, other permissions.
    fs::remove_file(&env).unwrap();
    fs::rename(ctx.home.join("moved"), &env).unwrap();
    fs::set_permissions(&env, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(matches!(apply(&ctx, &f), Err(FixError::Changed)));
    // Gone.
    fs::remove_file(&env).unwrap();
    assert!(matches!(apply(&ctx, &f), Err(FixError::Missing)));

    assert_eq!(mode(&victim), 0o644);
    assert!(history(&ctx).unwrap().entries.is_empty(), "nothing was changed");
}

#[test]
fn a_parent_folder_swapped_for_a_link_is_refused() {
    let (_d, ctx) = setup();
    fs::create_dir(ctx.home.join("project")).unwrap();
    write(&ctx.home.join("project/.env"), "X=1", 0o644);
    let f = only(&ctx, RuleId::EnvPermissions);
    fs::rename(ctx.home.join("project"), ctx.home.join("real")).unwrap();
    symlink(ctx.home.join("real"), ctx.home.join("project")).unwrap();
    assert!(matches!(apply(&ctx, &f), Err(FixError::Changed)));
    assert_eq!(mode(&ctx.home.join("real/.env")), 0o644);
}

#[test]
fn files_with_several_names_or_special_bits_have_no_automatic_fix() {
    let (_d, ctx) = setup();
    let env = write(&ctx.home.join(".env"), "X=1", 0o644);
    fs::hard_link(&env, ctx.home.join("other-name")).unwrap();
    let f = only(&ctx, RuleId::EnvPermissions);
    assert!(f.action().is_none());
    assert!(matches!(apply(&ctx, &f), Err(FixError::NoFix)));
}

#[test]
fn undo_refuses_if_the_file_changed_since() {
    let (_d, ctx) = setup();
    let env = write(&ctx.home.join(".env"), "X=1", 0o644);
    let id = apply(&ctx, &only(&ctx, RuleId::EnvPermissions)).unwrap().entry.id;
    fs::set_permissions(&env, fs::Permissions::from_mode(0o400)).unwrap();
    assert!(matches!(undo(&ctx, &id), Err(FixError::Changed)));
    assert_eq!(mode(&env), 0o400);
    fs::remove_file(&env).unwrap();
    write(&env, "X=2", 0o600);
    assert!(matches!(undo(&ctx, &id), Err(FixError::Changed)));
    assert_eq!(mode(&env), 0o600);
}

#[test]
fn autostart_positive_and_negative_cases() {
    let (_d, ctx) = setup();
    let dir = &ctx.user_autostart;
    write(&dir.join("good.plist"), &agent("/bin/ls"), 0o644);
    write(&dir.join("notes.txt"), "ignored", 0o644);
    assert!(findings(&ctx, RuleId::SuspiciousAutostart).is_empty());
    write(&dir.join("gone.plist"), &agent("/Applications/No Such App/x"), 0o644);
    assert_eq!(only(&ctx, RuleId::SuspiciousAutostart).severity, Severity::Low);
    write(&dir.join("gone.plist"), "broken", 0o644);
    let report = scan(&ctx);
    assert!(report.notes.contains(&Note::AutostartUnreadable { count: 1 }));
    assert_eq!(report.autostart_checked, 1);
}

#[test]
fn shared_and_linked_autostart_entries_are_read_only() {
    let (_d, ctx) = setup();
    fs::create_dir(&ctx.shared_autostart[0]).unwrap();
    write(&ctx.shared_autostart[0].join("a.plist"), &agent("/tmp/no-such-x"), 0o644);
    let real = write(&ctx.home.join("real.plist"), &agent("/tmp/no-such-y"), 0o644);
    symlink(real, ctx.user_autostart.join("b.plist")).unwrap();
    let found = findings(&ctx, RuleId::SuspiciousAutostart);
    assert_eq!(found.len(), 2);
    assert!(found.iter().all(|f| f.action().is_none()));
}

#[test]
fn autostart_apply_then_undo() {
    let (_d, ctx) = setup();
    let file = ctx.user_autostart.join("org.example.plist");
    let text = agent("/tmp/no-such-x");
    write(&file, &text, 0o644);
    let done = apply(&ctx, &only(&ctx, RuleId::SuspiciousAutostart)).unwrap();
    assert!(done.resolved && !file.exists());
    undo(&ctx, &done.entry.id).unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), text);
    assert_eq!(mode(&file), 0o644);
}

#[test]
fn autostart_refuses_changed_content_and_never_overwrites() {
    let (_d, ctx) = setup();
    let file = ctx.user_autostart.join("org.example.plist");
    write(&file, &agent("/tmp/no-such-x"), 0o644);
    let f = only(&ctx, RuleId::SuspiciousAutostart);
    write(&file, &agent("/tmp/no-such-z"), 0o644);
    assert!(matches!(apply(&ctx, &f), Err(FixError::Changed)));
    assert!(file.exists());

    let id = apply(&ctx, &only(&ctx, RuleId::SuspiciousAutostart)).unwrap().entry.id;
    write(&file, "new", 0o644);
    assert!(matches!(undo(&ctx, &id), Err(FixError::Occupied)));
    assert_eq!(fs::read_to_string(&file).unwrap(), "new");
    // Once the way is clear, undo still works.
    fs::remove_file(&file).unwrap();
    undo(&ctx, &id).unwrap();
}

#[test]
fn altered_set_aside_file_is_not_restored() {
    let (_d, ctx) = setup();
    let file = ctx.user_autostart.join("org.example.plist");
    write(&file, &agent("/tmp/no-such-x"), 0o644);
    let id = apply(&ctx, &only(&ctx, RuleId::SuspiciousAutostart)).unwrap().entry.id;
    write(&ctx.data_dir.join("disabled").join(format!("{id}.disabled")), "evil", 0o644);
    assert!(matches!(undo(&ctx, &id), Err(FixError::Changed)));
    assert!(!file.exists());
}

#[test]
fn damaged_journal_is_not_used() {
    let (_d, ctx) = setup();
    let env = write(&ctx.home.join(".env"), "X=1", 0o644);
    let id = apply(&ctx, &only(&ctx, RuleId::EnvPermissions)).unwrap().entry.id;
    let path = journal_file(&ctx, &id);
    let good = fs::read_to_string(&path).unwrap();
    for bad in [
        String::new(),
        "{}".into(),
        good[..good.len() / 2].into(),
        good.replace("420", "511"),   // from_mode 0644 -> 0777
        good.replace(".env", ".ssh"), // another target
        good.replace("\"version\": 1", "\"version\": 2"),
        good.replace("\"rule\"", "\"extra\": 1, \"rule\""),
    ] {
        assert_ne!(bad, good);
        fs::write(&path, bad).unwrap();
        assert!(matches!(undo(&ctx, &id), Err(FixError::BadJournal)));
        let h = history(&ctx).unwrap();
        assert_eq!((h.entries.len(), h.damaged), (0, 1));
    }
    assert_eq!(mode(&env), 0o600);
    for id in ["../../x", "", "zzzzzzzzzzzzzzzz", "0000000000000000"] {
        assert!(matches!(undo(&ctx, id), Err(FixError::BadJournal)));
    }
    fs::write(&path, good).unwrap();
    undo(&ctx, &id).unwrap();
}

/// Someone who recomputes the checksum still cannot make undo touch anything
/// outside what guardia is allowed to change.
#[test]
fn forged_journal_with_valid_checksum_stays_within_limits() {
    let (_d, ctx) = setup();
    let env = write(&ctx.home.join(".env"), "X=1", 0o644);
    let victim = write(&ctx.home.join("victim"), "v", 0o600);
    let entry = apply(&ctx, &only(&ctx, RuleId::EnvPermissions)).unwrap().entry;
    let meta = fs::metadata(&victim).unwrap();
    let restrict = |path: &Path, from_mode, to_mode| Action::RestrictPermissions {
        path: path.to_path_buf(),
        device: meta.dev(),
        inode: meta.ino(),
        from_mode,
        to_mode,
    };
    let aside = |path: PathBuf| Action::SetAsideAutostartFile { path, sha256: "00".into() };
    let env_rule = RuleId::EnvPermissions;
    let start_rule = RuleId::SuspiciousAutostart;
    for (rule, action) in [
        (env_rule, restrict(&victim, 0o666, 0o600)),
        (env_rule, restrict(&env, 0o4755, 0o700)),
        (env_rule, restrict(&ctx.home.join("x/../.env"), 0o644, 0o600)),
        (env_rule, restrict(Path::new(".env"), 0o644, 0o600)),
        (RuleId::MacosSip, restrict(&env, 0o644, 0o600)),
        (start_rule, aside(ctx.home.join("elsewhere.plist"))),
        (start_rule, aside(ctx.user_autostart.join("../x.plist"))),
        (env_rule, aside(ctx.user_autostart.join("x.plist"))),
    ] {
        let mut forged = entry.clone();
        forged.rule = rule;
        forged.action = action;
        let sum = guardia_core::fsafe::sha256_hex(&serde_json::to_vec(&forged).unwrap());
        let file = serde_json::json!({ "entry": forged, "sha256": sum });
        fs::write(journal_file(&ctx, &entry.id), file.to_string()).unwrap();
        assert_eq!(history(&ctx).unwrap().damaged, 0, "the forgery itself is well formed");
        let r = undo(&ctx, &entry.id);
        assert!(matches!(r, Err(FixError::NotAllowed)), "{:?} {r:?}", forged.action);
    }
    assert_eq!(mode(&victim), 0o600);
}

#[test]
fn interrupted_change_is_recognised() {
    let (_d, ctx) = setup();
    let env = write(&ctx.home.join(".env"), "X=1", 0o644);
    let mut entry = apply(&ctx, &only(&ctx, RuleId::EnvPermissions)).unwrap().entry;
    entry.state = EntryState::Pending;
    let sum = guardia_core::fsafe::sha256_hex(&serde_json::to_vec(&entry).unwrap());
    let file = serde_json::json!({ "entry": entry, "sha256": sum }).to_string();

    // Interrupted after the change: undo puts it back.
    fs::write(journal_file(&ctx, &entry.id), &file).unwrap();
    assert_eq!(undo(&ctx, &entry.id).unwrap().state, EntryState::Undone);
    assert_eq!(mode(&env), 0o644);
    // Interrupted before the change: there is nothing to put back.
    fs::write(journal_file(&ctx, &entry.id), &file).unwrap();
    assert_eq!(undo(&ctx, &entry.id).unwrap().state, EntryState::Failed);
    assert_eq!(mode(&env), 0o644);
}

#[test]
fn own_folder_is_private_and_never_a_link() {
    let (_d, ctx) = setup();
    write(&ctx.home.join(".env"), "X=1", 0o644);
    let f = only(&ctx, RuleId::EnvPermissions);
    let elsewhere = tempfile::tempdir().unwrap();
    symlink(elsewhere.path(), &ctx.data_dir).unwrap();
    assert!(matches!(apply(&ctx, &f), Err(FixError::Io(_))));
    assert_eq!(fs::read_dir(elsewhere.path()).unwrap().count(), 0);
    fs::remove_file(&ctx.data_dir).unwrap();
    let id = apply(&ctx, &f).unwrap().entry.id;
    assert_eq!(mode(&ctx.data_dir), 0o700);
    assert_eq!(mode(&journal_file(&ctx, &id)), 0o600);
}

#[test]
fn only_one_copy_changes_things_at_a_time() {
    let (_d, ctx) = setup();
    write(&ctx.home.join(".env"), "X=1", 0o644);
    let f = only(&ctx, RuleId::EnvPermissions);
    let held = guardia_core::journal::Journal::open(&ctx).unwrap();
    assert!(matches!(apply(&ctx, &f), Err(FixError::Busy)));
    drop(held);
    apply(&ctx, &f).unwrap();
}

/// Undoing from the history while a check is running must not report "busy".
#[test]
fn changes_work_while_a_scan_starts_system_tools() {
    let (_d, ctx) = setup();
    write(&ctx.home.join(".env"), "X=1", 0o644);
    let finding = only(&ctx, RuleId::EnvPermissions);
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = std::process::Command::new("/usr/bin/true").status();
            }
        });
        let results: Vec<bool> = (0..100)
            .map(|_| {
                let done = apply(&ctx, &finding);
                done.is_ok_and(|d| undo(&ctx, &d.entry.id).is_ok())
            })
            .collect();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(results.iter().all(|ok| *ok));
    });
}

#[test]
fn history_is_newest_first() {
    let (_d, ctx) = setup();
    let mut ids = vec![];
    for i in 0..5 {
        write(&ctx.home.join(format!(".env.{i}")), "X=1", 0o644);
        ids.insert(0, apply(&ctx, &only(&ctx, RuleId::EnvPermissions)).unwrap().entry.id);
    }
    let listed: Vec<_> = history(&ctx).unwrap().entries.into_iter().map(|e| e.id).collect();
    assert_eq!(listed, ids);
}

#[test]
fn every_rule_has_a_page() {
    let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/rules");
    for rule in RuleId::ALL {
        assert!(docs.join(format!("{}.md", rule.as_str())).is_file(), "{}", rule.as_str());
    }
    assert_eq!(fs::read_dir(docs).unwrap().count(), RuleId::ALL.len());
}

#[test]
fn scanning_writes_nothing() {
    let (_d, ctx) = setup();
    write(&ctx.home.join(".env"), "X=1", 0o644);
    scan(&ctx);
    history(&ctx).unwrap();
    assert!(!ctx.data_dir.exists());
}

#[test]
fn unreadable_folder_is_declared() {
    let (_d, ctx) = setup();
    let closed = ctx.home.join("closed");
    fs::create_dir(&closed).unwrap();
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
    let report = scan(&ctx);
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(report.notes.contains(&Note::FoldersUnreadable { count: 1 }));
}

#[test]
fn additional_access_list_is_declared() {
    let (_d, ctx) = setup();
    let env = write(&ctx.home.join(".env"), "X=1", 0o644);
    let ok = std::process::Command::new("/bin/chmod")
        .args(["+a", "everyone deny delete"])
        .arg(&env)
        .status()
        .unwrap();
    assert!(ok.success());
    let f = only(&ctx, RuleId::EnvPermissions);
    assert!(matches!(f.evidence, guardia_core::Evidence::Permissions { has_acl: true, .. }));
}

fn access_rule(path: &Path, rule: &str) {
    let ok = std::process::Command::new("/bin/chmod").args(["+a", rule]).arg(path).status();
    assert!(ok.unwrap().success());
}

/// Permission bits alone would say "only you", which an access list can make false.
#[test]
fn an_access_list_is_never_presented_as_only_you() {
    let (_d, ctx) = setup();
    for (rule, path, content) in [
        (RuleId::EnvPermissions, ctx.home.join(".env"), "X=1"),
        (RuleId::SshKeyPermissions, ctx.home.join(".ssh/id_a"), KEY),
    ] {
        write(&path, content, 0o644);
        access_rule(&path, "everyone allow read");
        assert!(only(&ctx, rule).action().is_none());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let report = scan(&ctx);
        assert!(report.notes.contains(&Note::FilesUnreadable { count: 1 }), "{:?}", report.notes);
        fs::remove_file(&path).unwrap();
    }
}

#[test]
fn a_folder_that_lists_but_does_not_open_is_declared() {
    let (_d, ctx) = setup();
    for dir in [ctx.home.join("project"), ctx.home.join(".ssh/more")] {
        fs::create_dir(&dir).unwrap();
        write(&dir.join(".env"), KEY, 0o644);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o400)).unwrap();
        let report = scan(&ctx);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        let declared = report
            .notes
            .iter()
            .any(|n| matches!(n, Note::FoldersUnreadable { count } if *count > 0));
        assert!(declared, "{}: {:?}", dir.display(), report.notes);
    }
}

#[test]
fn keys_too_deep_to_check_are_declared() {
    let (_d, ctx) = setup();
    let deep = ctx.home.join(".ssh/1/2/3/4");
    fs::create_dir_all(&deep).unwrap();
    write(&deep.join("id_a"), KEY, 0o644);
    assert!(scan(&ctx).notes.contains(&Note::ScanTruncated));
}

/// If undo could not read the record back, the change must not happen at all.
#[test]
fn no_change_without_a_record_that_undo_can_read() {
    let (_d, mut ctx) = setup();
    let env = write(&ctx.home.join(".env"), "X=1", 0o644);
    let f = only(&ctx, RuleId::EnvPermissions);
    fs::create_dir(ctx.home.join("real")).unwrap();
    symlink(ctx.home.join("real"), ctx.home.join("linked")).unwrap();
    ctx.data_dir = ctx.home.join("linked/guardia");
    match apply(&ctx, &f) {
        Ok(done) => {
            undo(&ctx, &done.entry.id).expect("a change that was made can be undone");
        }
        Err(_) => assert!(history(&ctx).unwrap().entries.is_empty()),
    }
    assert_eq!(mode(&env), 0o644);
}

/// Closes the journal folder as soon as the record appears, so that the outcome
/// cannot be written. The change did happen, and must be reported as such.
#[test]
fn a_change_whose_outcome_cannot_be_recorded_is_not_called_a_failure() {
    let (_d, ctx) = setup();
    let env = write(&ctx.home.join(".env"), "X=1", 0o644);
    let f = only(&ctx, RuleId::EnvPermissions);
    let journal = ctx.data_dir.join("journal");
    let result = std::thread::scope(|s| {
        s.spawn(|| loop {
            let recorded = fs::read_dir(&journal).is_ok_and(|d| {
                d.flatten().any(|e| e.path().extension().is_some_and(|x| x == "json"))
            });
            if recorded {
                fs::set_permissions(&journal, fs::Permissions::from_mode(0o500)).unwrap();
                break;
            }
        });
        apply(&ctx, &f)
    });
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(mode(&env), 0o600);
    let id = result.expect("the change was made").entry.id;
    undo(&ctx, &id).unwrap();
    assert_eq!(mode(&env), 0o644);
}

/// guardia stopped after putting things back, before writing it down.
#[test]
fn interrupted_undo_is_recognised() {
    let (_d, ctx) = setup();
    let env = write(&ctx.home.join(".env"), "X=1", 0o644);
    let id = apply(&ctx, &only(&ctx, RuleId::EnvPermissions)).unwrap().entry.id;
    let applied = fs::read(journal_file(&ctx, &id)).unwrap();
    undo(&ctx, &id).unwrap();
    fs::write(journal_file(&ctx, &id), applied).unwrap();
    assert_eq!(undo(&ctx, &id).unwrap().state, EntryState::Undone);
    assert_eq!(mode(&env), 0o644);
    assert!(!history(&ctx).unwrap().entries[0].can_undo());
}

#[test]
fn undo_recreates_a_missing_autostart_folder() {
    let (_d, ctx) = setup();
    let file = ctx.user_autostart.join("org.example.plist");
    write(&file, &agent("/tmp/no-such-x"), 0o644);
    let id = apply(&ctx, &only(&ctx, RuleId::SuspiciousAutostart)).unwrap().entry.id;
    fs::remove_dir(&ctx.user_autostart).unwrap();
    undo(&ctx, &id).unwrap();
    assert!(file.exists());
}
