//! Programs that start by themselves at login, when something about them is
//! unusual: LaunchAgents and LaunchDaemons.

use crate::finding::{
    Evidence, Finding, Location, Note, Reason, Remedy, Report, RuleId, Scope, Severity,
};
use crate::fix::MAX_AUTOSTART_BYTES;
use crate::rules::heuristics;
use crate::{fsafe, Action, Context};
use std::fs;
use std::io;
use std::path::Path;

/// What a launchd file runs.
#[derive(Debug, PartialEq, Eq)]
pub struct LaunchItem {
    pub program: String,
    pub args: Vec<String>,
}

/// The file is not a valid launchd property list.
#[derive(Debug, PartialEq, Eq)]
pub struct Malformed;

/// Input for the property list reader that gives up after a fixed amount of
/// work. A binary list can refer to the same object many times, so a tiny file
/// could otherwise unfold into more values than fit in memory.
struct Bounded<'a> {
    data: io::Cursor<&'a [u8]>,
    left: u64,
}

impl Bounded<'_> {
    fn spend(&mut self, n: u64) -> io::Result<()> {
        self.left = self.left.checked_sub(n).ok_or_else(|| io::Error::other("too much work"))?;
        Ok(())
    }
}

impl io::Read for Bounded<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.data.read(buf)?;
        self.spend(n as u64)?;
        Ok(n)
    }
}

impl io::Seek for Bounded<'_> {
    /// The reader seeks once for every object, however small.
    fn seek(&mut self, to: io::SeekFrom) -> io::Result<u64> {
        self.spend(16)?;
        self.data.seek(to)
    }
}

/// Parses an XML or binary property list. `Ok(None)`: valid, but it does not
/// name a program (for example a bundled service).
pub fn parse_launch_plist(data: &[u8]) -> Result<Option<LaunchItem>, Malformed> {
    let input = Bounded { data: io::Cursor::new(data), left: 4 * MAX_AUTOSTART_BYTES };
    let value = plist::Value::from_reader(input).map_err(|_| Malformed)?;
    let dict = value.as_dictionary().ok_or(Malformed)?;
    let argv: Vec<String> = match dict.get("ProgramArguments") {
        None => vec![],
        Some(v) => v
            .as_array()
            .ok_or(Malformed)?
            .iter()
            .map(|a| a.as_string().map(str::to_owned).ok_or(Malformed))
            .collect::<Result<_, _>>()?,
    };
    let program = match dict.get("Program") {
        Some(p) => Some(p.as_string().ok_or(Malformed)?.to_owned()),
        None => argv.first().cloned(),
    };
    Ok(program.map(|program| LaunchItem { program, args: argv.into_iter().skip(1).collect() }))
}

pub fn run(ctx: &Context, report: &mut Report) {
    let mut unreadable = 0;
    folder(ctx, &ctx.user_autostart, Scope::User, report, &mut unreadable);
    for dir in &ctx.shared_autostart {
        folder(ctx, dir, Scope::AllUsers, report, &mut unreadable);
    }
    if unreadable > 0 {
        report.note(Note::AutostartUnreadable { count: unreadable });
    }
}

fn folder(ctx: &Context, dir: &Path, scope: Scope, report: &mut Report, unreadable: &mut usize) {
    if fsafe::is_symlink(dir) {
        report.note(Note::LinkedFolderSkipped { path: dir.to_path_buf() });
        return;
    }
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(_) => {
            *unreadable += 1;
            return;
        }
    };
    for entry in entries {
        match entry {
            Ok(e) => file(ctx, &e.path(), scope, report, unreadable),
            Err(_) => *unreadable += 1,
        }
    }
}

struct Assessment {
    command: String,
    reasons: Vec<Reason>,
}

fn file(ctx: &Context, path: &Path, scope: Scope, report: &mut Report, unreadable: &mut usize) {
    let name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
    if !name.ends_with(".plist") || path.is_dir() {
        return;
    }
    let linked = fsafe::is_symlink(path);
    // launchd follows links, so a linked file is read too, but never changed.
    let content = fs::canonicalize(path)
        .and_then(|real| fsafe::open_regular(&real))
        .and_then(|mut f| fsafe::read_limited(&mut f, MAX_AUTOSTART_BYTES));
    let Ok(data) = content else {
        *unreadable += 1;
        return;
    };
    let Some(a) = launch_item(ctx, &data) else {
        *unreadable += 1;
        return;
    };
    report.autostart_checked += 1;
    if a.reasons.is_empty() {
        return;
    }
    let fixable = scope == Scope::User && !linked && path.to_str().is_some();
    let remedy = if fixable {
        Remedy::Fix {
            action: Action::SetAsideAutostartFile {
                path: path.to_path_buf(),
                sha256: fsafe::sha256_hex(&data),
            },
        }
    } else {
        Remedy::Manual
    };
    push(report, Location::File { path: path.to_path_buf() }, a, scope, remedy);
}

fn push(report: &mut Report, location: Location, a: Assessment, scope: Scope, remedy: Remedy) {
    let severity = a.reasons.iter().map(|r| r.severity()).max().unwrap_or(Severity::Low);
    report.findings.push(Finding::new(
        RuleId::SuspiciousAutostart,
        severity,
        location,
        Evidence::Autostart { command: a.command, reasons: a.reasons, scope },
        remedy,
    ));
}

fn launch_item(ctx: &Context, data: &[u8]) -> Option<Assessment> {
    let Some(item) = parse_launch_plist(data).ok()? else {
        return Some(Assessment { command: String::new(), reasons: vec![] });
    };
    let mut reasons = heuristics::assess(&item.program, &item.args, &ctx.home.to_string_lossy());
    if is_missing(&item.program) {
        reasons.push(Reason::MissingProgram);
    }
    let command =
        std::iter::once(&item.program).chain(&item.args).cloned().collect::<Vec<_>>().join(" ");
    Some(Assessment { command, reasons })
}

/// Only a clear "does not exist" counts: an external disk may be unplugged and
/// a folder may be closed to us.
fn is_missing(program: &str) -> bool {
    program.starts_with('/')
        && !program.starts_with("/Volumes/")
        && matches!(fs::symlink_metadata(program), Err(e) if e.kind() == io::ErrorKind::NotFound)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plist(body: &str) -> Vec<u8> {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>{body}</dict></plist>"#
        )
        .into_bytes()
    }

    #[test]
    fn parses_launch_files() {
        let p = plist(
            "<key>ProgramArguments</key><array><string>/bin/a</string><string>-x</string></array>",
        );
        let item = parse_launch_plist(&p).unwrap().unwrap();
        assert_eq!((item.program.as_str(), item.args.as_slice()), ("/bin/a", &["-x".into()][..]));

        // Program wins over the first argument, as launchd does.
        let p = plist(
            "<key>Program</key><string>/tmp/b</string>\
             <key>ProgramArguments</key><array><string>harmless</string></array>",
        );
        assert_eq!(parse_launch_plist(&p).unwrap().unwrap().program, "/tmp/b");

        assert_eq!(parse_launch_plist(&plist("<key>Label</key><string>x</string>")), Ok(None));
    }

    #[test]
    fn rejects_malformed_files() {
        assert!(parse_launch_plist(b"").is_err());
        assert!(parse_launch_plist(b"<plist><dict>").is_err());
        assert!(parse_launch_plist(b"bplist00garbage").is_err());
        assert!(
            parse_launch_plist(&plist("<key>ProgramArguments</key><string>x</string>")).is_err()
        );
        assert!(parse_launch_plist(&plist("<key>Program</key><integer>1</integer>")).is_err());
    }

    /// Each array holds the next one twice: a few hundred bytes that would
    /// unfold into 2^`levels` values.
    fn unfolding(levels: u8) -> Vec<u8> {
        let mut d = b"bplist00".to_vec();
        let mut offsets = vec![];
        let mut object = |d: &mut Vec<u8>, bytes: &[u8]| {
            offsets.push(d.len() as u16);
            d.extend(bytes);
        };
        object(&mut d, &[0xd2, 1, 3, 2, 4]); // { Program: "/bin/a", x: [...] }
        object(&mut d, b"\x57Program");
        object(&mut d, b"\x56/bin/a");
        object(&mut d, b"\x51x");
        for i in 0..levels {
            object(&mut d, &[0xa2, 5 + i, 5 + i]);
        }
        object(&mut d, &[0x08]);
        let table = d.len() as u64;
        d.extend(offsets.iter().flat_map(|o| o.to_be_bytes()));
        d.extend([0, 0, 0, 0, 0, 0, 2, 1]);
        d.extend([offsets.len() as u64, 0, table].iter().flat_map(|n| n.to_be_bytes()));
        d
    }

    #[test]
    fn small_file_that_unfolds_into_a_huge_one_is_refused() {
        assert_eq!(parse_launch_plist(&unfolding(3)).unwrap().unwrap().program, "/bin/a");
        assert!(parse_launch_plist(&unfolding(18)).is_err());
    }
}
