//! Runs the real program with a temporary home folder. Settings and shared
//! autostart entries are the machine's own, read only, so they are not checked.

use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn guardia(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_guardia"))
        .args(args)
        .env("HOME", home)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn home_with_open_key(name: &str) -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    let ssh = home.path().join(".ssh");
    fs::create_dir(&ssh).unwrap();
    let key = ssh.join(name);
    fs::write(&key, "-----BEGIN OPENSSH PRIVATE KEY-----\nnot a real key\n").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    home
}

#[test]
fn json_is_valid_and_keeps_hostile_names_harmless() {
    let name = "id'; id;'\x1b[2J\u{202e}x";
    let home = home_with_open_key(name);
    let out = guardia(home.path(), &["scan", "--json", "--lang", "en"]);
    assert_eq!(out.status.code(), Some(1));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains(['\x1b', '\u{202e}']));
    assert!(!text.contains("not a real key"));
    let v: Value = serde_json::from_str(&text).unwrap();
    let f = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "ssh-key-permissions")
        .unwrap();
    assert!(f["location"]["path"].as_str().unwrap().ends_with(name));
    assert_eq!(f["fixable"], true);
}

#[test]
fn printed_scan_has_no_control_characters_and_says_what_it_is_not() {
    let home = home_with_open_key("id\x1b[2J\r");
    for (lang, sentence) in [("it", "non è un antivirus"), ("en", "is not an antivirus")] {
        let out = guardia(home.path(), &["scan", "--lang", lang]);
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(!text.contains(['\x1b', '\r']));
        assert!(text.contains(sentence));
        assert!(!text.contains("chmod"));
    }
}

#[test]
fn json_says_when_the_check_is_incomplete() {
    let home = tempfile::tempdir().unwrap();
    let closed = home.path().join("closed");
    fs::create_dir(&closed).unwrap();
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
    let out = guardia(home.path(), &["scan", "--json"]);
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["complete"], false);
    assert_ne!(out.status.code(), Some(0));
}

#[test]
fn changes_need_a_terminal() {
    let home = home_with_open_key("id_x");
    for args in [&["fix"][..], &["undo"]] {
        assert_eq!(guardia(home.path(), args).status.code(), Some(2));
    }
    let mode = fs::metadata(home.path().join(".ssh/id_x")).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o644);
}

#[test]
fn explain_knows_every_rule() {
    let home = tempfile::tempdir().unwrap();
    let list = guardia(home.path(), &["explain"]);
    let list = String::from_utf8(list.stdout).unwrap();
    assert_eq!(list.lines().count(), 8);
    for line in list.lines() {
        let rule = line.split_whitespace().next().unwrap();
        assert!(guardia(home.path(), &["explain", rule]).status.success());
    }
    assert_eq!(guardia(home.path(), &["explain", "nope"]).status.code(), Some(2));
}

/// A terminal: what is written to the first end is typed, the second is the
/// program's screen and keyboard.
fn terminal() -> (fs::File, fs::File) {
    use std::os::fd::FromRawFd;
    let (mut ours, mut theirs) = (0, 0);
    let null = std::ptr::null_mut();
    // SAFETY: both outputs are valid; the optional arguments may be null. The
    // two descriptors are new and owned by the returned files only.
    unsafe {
        assert_eq!(libc::openpty(&mut ours, &mut theirs, null, null.cast(), null.cast()), 0);
        (fs::File::from_raw_fd(ours), fs::File::from_raw_fd(theirs))
    }
}

/// A "yes" typed before the question appears must not approve anything.
#[test]
fn answers_typed_in_advance_do_not_count() {
    use std::io::{Read, Write};
    let home = home_with_open_key("id_x");
    let (mut keyboard, screen) = terminal();
    keyboard.write_all(b"y\ny\ny\n").unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_guardia"))
        .args(["fix", "--lang", "en"])
        .env("HOME", home.path())
        .stdin(screen.try_clone().unwrap())
        .stdout(screen)
        .spawn()
        .unwrap();
    let mut shown: Vec<u8> = vec![];
    while !shown.windows(5).any(|w| w == b"[y/N]") {
        let mut buf = [0; 4096];
        let n = keyboard.read(&mut buf).unwrap();
        assert!(n > 0, "the question never appeared");
        shown.extend(&buf[..n]);
    }
    std::thread::sleep(std::time::Duration::from_millis(300));
    let mode = fs::metadata(home.path().join(".ssh/id_x")).unwrap().permissions().mode();
    let waiting = child.try_wait().unwrap().is_none();
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(mode & 0o777, 0o644);
    assert!(waiting, "it must wait for a real answer");
}
