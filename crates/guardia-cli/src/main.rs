//! Command line. Reads and prints; every decision is made in `guardia-core`.

mod render;
mod session;

use clap::{Parser, Subcommand, ValueEnum};
use guardia_core::{journal, Context, Lang, Report, RuleId};
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

/// A security checkup in plain language. It is not an antivirus.
///
/// Exit codes of a check: 0 nothing to report, 1 something to look at, 2 error,
/// 3 nothing found but the check is incomplete.
#[derive(Parser)]
#[command(name = "guardia", version)]
struct Cli {
    /// Language (default: the system language).
    #[arg(long, global = true, value_enum)]
    lang: Option<LangArg>,
    #[command(subcommand)]
    command: Option<Cmd>,
}

#[derive(Clone, Copy, ValueEnum)]
enum LangArg {
    It,
    En,
}

#[derive(Subcommand)]
enum Cmd {
    /// Check this computer. Changes nothing. This is the default.
    Scan {
        /// Folder in which to look for .env files (default: your home folder).
        #[arg(long)]
        path: Option<PathBuf>,
        /// Print JSON for other programs.
        #[arg(long)]
        json: bool,
    },
    /// Explain a rule, or list all rules.
    Explain { rule: Option<String> },
    /// Go through the available fixes, asking before each one.
    Fix {
        /// Only the finding with this id, as shown by `scan`.
        id: Option<String>,
        /// Folder in which to look for .env files (default: your home folder).
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// Put back a change made by guardia, asking first.
    Undo {
        /// Id shown by `history` (default: the most recent change).
        id: Option<String>,
    },
    /// List the changes made by guardia.
    History {
        /// Print JSON for other programs.
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let lang = match cli.lang {
        Some(LangArg::It) => Lang::It,
        Some(LangArg::En) => Lang::En,
        None => Lang::detect(),
    };
    match run(cli.command.unwrap_or(Cmd::Scan { path: None, json: false }), lang) {
        Ok(code) => code,
        // The reader went away, for example `guardia | head`.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("guardia: {}", guardia_core::sanitize::text(&e.to_string()));
            ExitCode::from(2)
        }
    }
}

fn context(path: Option<PathBuf>) -> io::Result<Context> {
    let mut ctx = Context::for_current_user()?;
    if let Some(p) = path {
        ctx.search_root = std::fs::canonicalize(p)?;
    }
    Ok(ctx)
}

fn run(cmd: Cmd, lang: Lang) -> io::Result<ExitCode> {
    let mut out = io::stdout().lock();
    match cmd {
        Cmd::Scan { path, json } => {
            let report = guardia_core::scan(&context(path)?);
            if json {
                writeln!(out, "{}", render::report_json(&report, lang)?)?;
            } else {
                render::report(&mut out, &report, lang)?;
            }
            Ok(ExitCode::from(scan_code(&report)))
        }
        Cmd::Explain { rule: None } => {
            render::rules(&mut out, lang)?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Explain { rule: Some(name) } => match RuleId::parse(&name) {
            Some(rule) => {
                render::rule(&mut out, rule, lang)?;
                Ok(ExitCode::SUCCESS)
            }
            None => Err(io::Error::other(lang.pick(
                "regola sconosciuta; \"guardia explain\" le elenca tutte",
                "unknown rule; \"guardia explain\" lists them all",
            ))),
        },
        Cmd::Fix { id, path } => {
            require_person(lang)?;
            session::fix(&context(path)?, lang, id.as_deref(), &mut io::stdin().lock(), &mut out)
        }
        Cmd::Undo { id } => {
            require_person(lang)?;
            session::undo(&context(None)?, lang, id.as_deref(), &mut io::stdin().lock(), &mut out)
        }
        Cmd::History { json } => {
            let history = journal::history(&context(None)?)?;
            if json {
                writeln!(out, "{}", render::history_json(&history)?)?;
            } else {
                render::history(&mut out, &history, lang)?;
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// "Nothing found" and "could not look" must be different answers for a script.
fn scan_code(report: &Report) -> u8 {
    match (report.findings.is_empty(), report.is_complete()) {
        (false, _) => 1,
        (true, true) => 0,
        (true, false) => 3,
    }
}

/// Changes need a person who reads the preview and answers. There is
/// deliberately no `--yes`.
fn require_person(lang: Lang) -> io::Result<()> {
    if io::stdin().is_terminal() && io::stdout().is_terminal() {
        return Ok(());
    }
    Err(io::Error::other(lang.pick(
        "questo comando chiede conferma a una persona, quindi funziona solo in un terminale",
        "this command asks a person to confirm, so it only works in a terminal",
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardia_core::{
        Evidence, Finding, Location, Note, Remedy, SettingState, SettingStatus, Severity,
    };

    #[test]
    fn an_incomplete_check_is_not_a_clean_one() {
        let setting = |state| SettingStatus { rule: RuleId::MacosSip, state };
        let mut clean = Report::default();
        clean.settings.push(setting(SettingState::Good));
        assert_eq!(scan_code(&clean), 0);

        let mut skipped = clean.clone();
        skipped.notes.push(Note::FoldersUnreadable { count: 1 });
        assert_eq!(scan_code(&skipped), 3);

        let mut unknown = clean.clone();
        unknown.settings.push(setting(SettingState::Unknown));
        assert_eq!(scan_code(&unknown), 3);

        // Something to look at comes first, complete or not.
        skipped.findings.push(Finding::new(
            RuleId::MacosSip,
            Severity::High,
            Location::System,
            Evidence::Setting { state: SettingState::Off },
            Remedy::Manual,
        ));
        assert_eq!(scan_code(&skipped), 1);
    }
}
