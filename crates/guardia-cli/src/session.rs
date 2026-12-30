//! The two conversations that change something: fix and undo.

use crate::render;
use guardia_core::fix::{self, FixError};
use guardia_core::journal::{self, EntryState};
use guardia_core::{text, Context, Finding, Lang};
use std::io::{self, BufRead, Write};
use std::process::ExitCode;

/// Forgets what was typed before the question was on screen: it cannot be an
/// answer to it. Does nothing when the input is not a terminal.
fn discard_early_answers() {
    // SAFETY: takes no pointers; on anything but a terminal it returns an error.
    unsafe {
        libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH);
    }
}

/// Anything but a clear yes, including end of input, is a no.
fn approved(
    question: &str,
    lang: Lang,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> io::Result<bool> {
    discard_early_answers();
    write!(out, "{question} {} ", lang.pick("[s/N]", "[y/N]"))?;
    out.flush()?;
    let mut answer = String::new();
    input.read_line(&mut answer)?;
    let answer = answer.trim().to_lowercase();
    Ok(match lang {
        Lang::It => matches!(answer.as_str(), "s" | "si" | "sì"),
        Lang::En => matches!(answer.as_str(), "y" | "yes"),
    })
}

fn failed(out: &mut dyn Write, e: &FixError, lang: Lang) -> io::Result<()> {
    writeln!(out, "{}\n", text::fix_error(e, lang))
}

pub fn fix(
    ctx: &Context,
    lang: Lang,
    id: Option<&str>,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> io::Result<ExitCode> {
    let report = guardia_core::scan(ctx);
    let chosen: Vec<&Finding> =
        report.findings.iter().filter(|f| id.is_none_or(|id| f.id == id)).collect();
    if chosen.is_empty() && id.is_some() {
        writeln!(
            out,
            "{}",
            lang.pick(
                "Non c'è (più) nessuna segnalazione con questo codice.",
                "There is no (longer a) finding with this id."
            )
        )?;
        return Ok(ExitCode::from(2));
    }
    let mut code = ExitCode::SUCCESS;
    let mut offered = 0;
    for f in chosen {
        let Some(action) = f.action() else {
            if id.is_some() {
                render::finding(out, f, false, lang)?;
            }
            continue;
        };
        offered += 1;
        render::finding(out, f, false, lang)?;
        render::preview(out, &text::preview(action, lang), lang)?;
        writeln!(out)?;
        let question = lang.pick("Faccio questa modifica?", "Make this change?");
        if !approved(question, lang, input, out)? {
            writeln!(
                out,
                "{}\n",
                lang.pick("Va bene, non ho toccato nulla.", "All right, nothing was touched.")
            )?;
            continue;
        }
        match fix::apply(ctx, f) {
            Ok(done) => {
                let line = if done.resolved {
                    lang.pick(
                        "Fatto e verificato. Per tornare indietro:",
                        "Done and verified. To go back:",
                    )
                } else {
                    lang.pick(
                        "Modifica fatta, ma il controllo segnala ancora qualcosa. Per tornare indietro:",
                        "Change made, but the check still reports something. To go back:",
                    )
                };
                writeln!(out, "{line} guardia undo {}\n", done.entry.id)?;
            }
            Err(e) => {
                failed(out, &e, lang)?;
                code = ExitCode::from(2);
            }
        }
    }
    if offered == 0 && id.is_none() {
        writeln!(
            out,
            "{}",
            lang.pick(
                "Non c'è nulla che guardia possa correggere da solo. \"guardia scan\" mostra il resto.",
                "There is nothing guardia can fix itself. \"guardia scan\" shows the rest."
            )
        )?;
    }
    Ok(code)
}

pub fn undo(
    ctx: &Context,
    lang: Lang,
    id: Option<&str>,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> io::Result<ExitCode> {
    let history = journal::history(ctx)?;
    let entry = match id {
        Some(id) => history.entries.iter().find(|e| e.id == id),
        None => history.entries.iter().find(|e| e.can_undo()),
    };
    let Some(entry) = entry else {
        if id.is_some() {
            failed(out, &FixError::BadJournal, lang)?;
            return Ok(ExitCode::from(2));
        }
        writeln!(out, "{}", lang.pick("Non c'è nulla da annullare.", "There is nothing to undo."))?;
        return Ok(ExitCode::SUCCESS);
    };
    let mut p = text::preview(&entry.action, lang);
    std::mem::swap(&mut p.before, &mut p.after);
    writeln!(
        out,
        "{} \"{}\" ({})",
        lang.pick("Annullo la modifica", "Undo the change"),
        p.summary,
        text::ago(entry.time(), text::now(), lang)
    )?;
    writeln!(out, "    {}", p.target)?;
    writeln!(out, "    {} {}", lang.pick("Adesso:", "Now:  "), p.before)?;
    writeln!(out, "    {} {}\n", lang.pick("Dopo:  ", "After:"), p.after)?;
    let question = lang.pick("Rimetto tutto com'era?", "Put it back as it was?");
    if !approved(question, lang, input, out)? {
        writeln!(
            out,
            "{}",
            lang.pick("Va bene, non ho toccato nulla.", "All right, nothing was touched.")
        )?;
        return Ok(ExitCode::SUCCESS);
    }
    match fix::undo(ctx, &entry.id) {
        Ok(e) if e.state == EntryState::Failed => writeln!(
            out,
            "{}",
            lang.pick(
                "La modifica non era mai avvenuta: non c'era nulla da annullare.",
                "The change had never happened: there was nothing to undo."
            )
        )?,
        Ok(_) => writeln!(
            out,
            "{}",
            lang.pick("Fatto: è tornato com'era.", "Done: it is back as it was.")
        )?,
        Err(e) => {
            failed(out, &e, lang)?;
            return Ok(ExitCode::from(2));
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn setup() -> (tempfile::TempDir, Context, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Context::sandboxed(dir.path());
        let env = ctx.home.join(".env");
        fs::write(&env, "SECRET=hunter2").unwrap();
        fs::set_permissions(&env, fs::Permissions::from_mode(0o644)).unwrap();
        (dir, ctx, env)
    }

    fn mode(p: &std::path::Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    fn talk(f: impl FnOnce(&mut dyn BufRead, &mut dyn Write), answer: &str) -> String {
        let mut out = vec![];
        f(&mut answer.as_bytes(), &mut out);
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn only_a_clear_yes_changes_anything() {
        let (_d, ctx, env) = setup();
        for no in ["", "\n", "n\n", "no\n", "yess\n", "ok\n", "s\n"] {
            let out = talk(
                |i, o| {
                    let _ = fix(&ctx, Lang::En, None, i, o).unwrap();
                },
                no,
            );
            assert!(out.contains("rw-r--r-- (644)") && out.contains("rw------- (600)"), "{out}");
            assert!(!out.contains("hunter2"));
            assert_eq!(mode(&env), 0o644, "{no:?}");
        }
        assert!(!ctx.data_dir.exists());
    }

    #[test]
    fn fix_then_undo() {
        let (_d, ctx, env) = setup();
        let out = talk(
            |i, o| {
                let _ = fix(&ctx, Lang::It, None, i, o).unwrap();
            },
            "sì\n",
        );
        assert!(out.contains("Fatto e verificato"), "{out}");
        assert_eq!(mode(&env), 0o600);
        talk(
            |i, o| {
                let _ = undo(&ctx, Lang::It, None, i, o).unwrap();
            },
            "n\n",
        );
        assert_eq!(mode(&env), 0o600);
        let out = talk(
            |i, o| {
                let _ = undo(&ctx, Lang::It, None, i, o).unwrap();
            },
            "s\n",
        );
        assert!(out.contains("tornato com'era"), "{out}");
        assert_eq!(mode(&env), 0o644);
    }

    #[test]
    fn unknown_id_changes_nothing() {
        let (_d, ctx, env) = setup();
        talk(
            |i, o| {
                let _ = fix(&ctx, Lang::En, Some("nope"), i, o).unwrap();
            },
            "y\n",
        );
        assert_eq!(mode(&env), 0o644);
    }
}
