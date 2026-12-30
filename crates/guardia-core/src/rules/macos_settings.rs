//! Status of macOS protections. Each parser accepts only the exact answers it
//! knows; anything else is "unknown".

use crate::finding::{Report, SettingState};
use SettingState::{Good, Off, Partial, Unknown};

/// `fdesetup status`
pub fn parse_filevault(out: &str) -> SettingState {
    let lines: Vec<&str> = out.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    match lines.as_slice() {
        ["FileVault is On."] => Good,
        ["FileVault is Off."] => Off,
        // Encryption in progress, pending restart, deferred activation...
        _ => Unknown,
    }
}

/// `socketfilterfw --getglobalstate`: 0 off, 1 on, 2 on and blocking everything.
pub fn parse_firewall(out: &str) -> SettingState {
    let Some((_, rest)) = out.split_once("(State = ") else { return Unknown };
    match rest.split_once(')').map(|(n, _)| n.trim()) {
        Some("0") => Off,
        Some("1" | "2") => Good,
        _ => Unknown,
    }
}

/// `spctl --status`
pub fn parse_gatekeeper(out: &str) -> SettingState {
    match out.lines().next().map(str::trim) {
        Some("assessments enabled") => Good,
        Some("assessments disabled") => Off,
        _ => Unknown,
    }
}

/// `csrutil status`. A custom configuration is unknown, not off.
pub fn parse_sip(out: &str) -> SettingState {
    match out.lines().next().map(str::trim) {
        Some("System Integrity Protection status: enabled.") => Good,
        Some("System Integrity Protection status: disabled.") => Off,
        _ => Unknown,
    }
}

/// Software Update preferences, most authoritative first (a file managed by an
/// organisation, then the normal one). Missing keys stay unknown because their
/// default changes between macOS versions.
pub fn parse_updates(files: &[&[u8]]) -> SettingState {
    let values: Vec<plist::Value> = files
        .iter()
        .filter_map(|d| plist::Value::from_reader(std::io::Cursor::new(d)).ok())
        .collect();
    if values.len() != files.len() {
        return Unknown;
    }
    let get = |key: &str| {
        values.iter().filter_map(|v| v.as_dictionary()?.get(key)).next().and_then(|v| {
            v.as_boolean().or_else(|| match v.as_signed_integer() {
                Some(0) => Some(false),
                Some(1) => Some(true),
                _ => None,
            })
        })
    };
    let check = get("AutomaticCheckEnabled");
    let security = get("CriticalUpdateInstall");
    // Data for the built-in malware protection, part of the same switch.
    let data = get("ConfigDataInstall");
    let download = get("AutomaticDownload");
    let system = get("AutomaticallyInstallMacOSUpdates");
    if [check, security, data].contains(&Some(false)) {
        Off
    } else if system == Some(false) || download == Some(false) {
        Partial
    } else if security == Some(true) && system == Some(true) {
        Good
    } else {
        Unknown
    }
}

pub fn run(report: &mut Report) {
    use crate::finding::{RuleId, Severity};
    let ask = |program: &str, args: &[&str], parse: fn(&str) -> SettingState| {
        run_tool(program, args).map_or(Unknown, |out| parse(&out))
    };
    report.setting(
        RuleId::MacosFilevault,
        ask("/usr/bin/fdesetup", &["status"], parse_filevault),
        Severity::Medium,
    );
    report.setting(
        RuleId::MacosFirewall,
        ask(
            "/usr/libexec/ApplicationFirewall/socketfilterfw",
            &["--getglobalstate"],
            parse_firewall,
        ),
        Severity::Low,
    );
    report.setting(
        RuleId::MacosGatekeeper,
        ask("/usr/sbin/spctl", &["--status"], parse_gatekeeper),
        Severity::High,
    );
    report.setting(
        RuleId::MacosSip,
        ask("/usr/bin/csrutil", &["status"], parse_sip),
        Severity::High,
    );
    let updates = read_update_preferences();
    let severity = if updates == Partial { Severity::Low } else { Severity::Medium };
    report.setting(RuleId::MacosAutoUpdates, updates, severity);
}

fn read_update_preferences() -> SettingState {
    const FILES: [&str; 2] = [
        "/Library/Managed Preferences/com.apple.SoftwareUpdate.plist",
        "/Library/Preferences/com.apple.SoftwareUpdate.plist",
    ];
    let mut data = vec![];
    for path in FILES {
        match crate::fsafe::open_regular(std::path::Path::new(path))
            .and_then(|mut f| crate::fsafe::read_limited(&mut f, 4 * 1024 * 1024))
        {
            Ok(d) => data.push(d),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Unknown,
        }
    }
    parse_updates(&data.iter().map(Vec::as_slice).collect::<Vec<_>>())
}

/// Runs one fixed system tool, without a shell and with an empty environment.
/// `None` if it cannot start, takes too long or prints too much.
fn run_tool(program: &str, args: &[&str]) -> Option<String> {
    run_tool_for(program, args, std::time::Duration::from_secs(10))
}

fn run_tool_for(program: &str, args: &[&str], limit: std::time::Duration) -> Option<String> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const MAX_OUTPUT: u64 = 64 * 1024;

    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut s = String::new();
        let read = stdout.take(MAX_OUTPUT + 1).read_to_string(&mut s);
        let _ = tx.send(read.is_ok_and(|n| n as u64 <= MAX_OUTPUT).then_some(s));
    });
    let deadline = Instant::now() + limit;
    // Some of these tools use the exit code for "off", so only the text counts.
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    // Something the tool started may still hold its output open: do not wait for it.
    let left = deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(100));
    rx.recv_timeout(left).ok()?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filevault() {
        assert_eq!(parse_filevault("FileVault is On.\n"), Good);
        assert_eq!(parse_filevault("FileVault is Off.\n"), Off);
        for unclear in [
            "",
            "FileVault is Off, but will be enabled after the next restart.\n",
            "FileVault is On.\nDecryption in progress: Percent completed = 12\n",
            "FileVault is Off.\nDeferred enablement appears to be active for user 'x'.\n",
            "Error: something\n",
        ] {
            assert_eq!(parse_filevault(unclear), Unknown, "{unclear}");
        }
    }

    #[test]
    fn firewall() {
        assert_eq!(parse_firewall("Firewall is disabled. (State = 0)\n"), Off);
        assert_eq!(parse_firewall("Firewall is enabled. (State = 1)\n"), Good);
        assert_eq!(parse_firewall("Firewall is blocking all (State = 2)\n"), Good);
        for unclear in ["", "Firewall is enabled.", "(State = 9)", "(State = 1"] {
            assert_eq!(parse_firewall(unclear), Unknown, "{unclear}");
        }
    }

    #[test]
    fn gatekeeper_and_sip() {
        assert_eq!(parse_gatekeeper("assessments enabled\n"), Good);
        assert_eq!(parse_gatekeeper("assessments disabled\n"), Off);
        assert_eq!(parse_gatekeeper("not enabled"), Unknown);
        assert_eq!(parse_gatekeeper(""), Unknown);
        assert_eq!(parse_sip("System Integrity Protection status: enabled.\n"), Good);
        assert_eq!(parse_sip("System Integrity Protection status: disabled.\n"), Off);
        assert_eq!(
            parse_sip("System Integrity Protection status: unknown (Custom Configuration).\n"),
            Unknown
        );
    }

    #[test]
    fn updates() {
        let file = |pairs: &[(&str, &str)]| {
            let body: String = pairs.iter().map(|(k, v)| format!("<key>{k}</key>{v}")).collect();
            format!("<plist version=\"1.0\"><dict>{body}</dict></plist>").into_bytes()
        };
        let (yes, no) = ("<true/>", "<false/>");
        let on = file(&[("CriticalUpdateInstall", yes), ("AutomaticallyInstallMacOSUpdates", yes)]);
        assert_eq!(parse_updates(&[&on]), Good);
        let ints = file(&[
            ("CriticalUpdateInstall", "<integer>1</integer>"),
            ("AutomaticallyInstallMacOSUpdates", "<integer>0</integer>"),
        ]);
        assert_eq!(parse_updates(&[&ints]), Partial);
        let off = file(&[("CriticalUpdateInstall", no)]);
        assert_eq!(parse_updates(&[&off]), Off);
        assert_eq!(parse_updates(&[&file(&[("AutomaticCheckEnabled", no)])]), Off);
        // Installing is on, but one of the steps it depends on is off.
        let all = [("CriticalUpdateInstall", yes), ("AutomaticallyInstallMacOSUpdates", yes)];
        let data = file(&[all[0], all[1], ("ConfigDataInstall", no)]);
        assert_eq!(parse_updates(&[&data]), Off);
        let download = file(&[all[0], all[1], ("AutomaticDownload", no)]);
        assert_eq!(parse_updates(&[&download]), Partial);
        // Managed settings win over the user's.
        assert_eq!(parse_updates(&[&off, &on]), Off);
        // Not enough information.
        assert_eq!(parse_updates(&[&file(&[("CriticalUpdateInstall", yes)])]), Unknown);
        assert_eq!(parse_updates(&[&file(&[])]), Unknown);
        assert_eq!(parse_updates(&[]), Unknown);
        assert_eq!(parse_updates(&[b"garbage", &on]), Unknown);
    }

    #[test]
    fn tools_run_without_a_shell() {
        assert_eq!(run_tool("/bin/echo", &["$HOME; `id`"]).as_deref(), Some("$HOME; `id`\n"));
        assert_eq!(run_tool("/nonexistent", &[]), None);
    }

    #[test]
    fn tools_cannot_hang_or_flood() {
        let start = std::time::Instant::now();
        let limit = std::time::Duration::from_millis(300);
        assert_eq!(run_tool_for("/bin/sh", &["-c", "sleep 4 & echo x"], limit), None);
        assert!(start.elapsed().as_secs() < 3);
        assert_eq!(run_tool("/usr/bin/yes", &[]), None);
    }
}
