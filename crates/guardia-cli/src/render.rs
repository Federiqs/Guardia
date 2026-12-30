use guardia_core::journal::History;
use guardia_core::text::{self, Preview};
use guardia_core::{sanitize, Finding, Lang, Report, RuleId, SettingState};
use serde_json::{json, Value};
use std::io::{self, Write};

fn wrapped(out: &mut dyn Write, indent: &str, s: &str) -> io::Result<()> {
    hanging(out, indent, indent, s)
}

fn hanging(out: &mut dyn Write, first: &str, rest: &str, s: &str) -> io::Result<()> {
    let mut indent = first;
    let mut line = String::new();
    for word in s.split(' ') {
        if !line.is_empty() && line.chars().count() + word.chars().count() + 1 > 76 {
            writeln!(out, "{indent}{line}")?;
            indent = rest;
            line.clear();
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    writeln!(out, "{indent}{line}")
}

/// `repeated`: the same rule was just explained, so show only what differs.
pub fn finding(out: &mut dyn Write, f: &Finding, repeated: bool, lang: Lang) -> io::Result<()> {
    let t = text::rule(f.rule, lang);
    writeln!(out, "* {}  [{}]", t.title, text::severity(f.severity, lang))?;
    let place = f.location.display();
    if !place.is_empty() {
        // On its own line and not wrapped, so it can be copied.
        writeln!(out, "  {place}")?;
    }
    if !repeated {
        writeln!(out)?;
        wrapped(out, "  ", t.what)?;
    }
    for d in text::details(f, lang) {
        hanging(out, "  - ", "    ", &d)?;
    }
    if !repeated {
        writeln!(out)?;
        let label = lang.pick("Perché può essere normale:", "Why it may be normal:");
        wrapped(out, "  ", &format!("{label} {}", t.why_normal))?;
    }
    let label = lang.pick("Che cosa puoi fare:", "What you can do:");
    if f.action().is_some() {
        writeln!(out, "  {label} guardia fix {}", f.id)?;
    } else {
        wrapped(out, "  ", &format!("{label} {}", t.manual))?;
    }
    writeln!(out)
}

pub fn report(out: &mut dyn Write, r: &Report, lang: Lang) -> io::Result<()> {
    if r.findings.is_empty() {
        writeln!(out, "{}.\n", text::nothing_found(r.is_complete(), lang))?;
    } else {
        let n = r.findings.len();
        let line = match (lang, n) {
            (Lang::It, 1) => "C'è 1 cosa da guardare. Niente è stato modificato.".into(),
            (Lang::It, _) => format!("Ci sono {n} cose da guardare. Niente è stato modificato."),
            (Lang::En, 1) => "There is 1 thing to look at. Nothing was changed.".into(),
            (Lang::En, _) => format!("There are {n} things to look at. Nothing was changed."),
        };
        writeln!(out, "{line}\n")?;
        let mut explained = vec![];
        for f in &r.findings {
            finding(out, f, explained.contains(&f.rule), lang)?;
            explained.push(f.rule);
        }
    }
    if !r.settings.is_empty() {
        writeln!(out, "{}", lang.pick("Impostazioni di sicurezza", "Security settings"))?;
        for s in &r.settings {
            writeln!(
                out,
                "  {}: {}",
                text::setting_name(s.rule, lang),
                text::setting_state(s.state, lang)
            )?;
            if s.state == SettingState::Unknown {
                wrapped(out, "    ", text::rule(s.rule, lang).manual)?;
            }
        }
        writeln!(out)?;
    }
    writeln!(
        out,
        "{} {}",
        lang.pick("Voci di avvio automatico controllate:", "Autostart entries checked:"),
        r.autostart_checked
    )?;
    for n in &r.notes {
        wrapped(out, "", &text::note(n, lang))?;
    }
    writeln!(out)?;
    wrapped(out, "", text::disclaimer(lang))
}

pub fn preview(out: &mut dyn Write, p: &Preview, lang: Lang) -> io::Result<()> {
    writeln!(out, "  {}", p.summary)?;
    writeln!(out, "    {}", p.target)?;
    writeln!(out, "    {} {}", lang.pick("Adesso:", "Now:  "), p.before)?;
    writeln!(out, "    {} {}", lang.pick("Dopo:  ", "After:"), p.after)?;
    wrapped(out, "  ", &p.effect)?;
    wrapped(out, "  ", &p.undo)
}

pub fn rules(out: &mut dyn Write, lang: Lang) -> io::Result<()> {
    for r in RuleId::ALL {
        writeln!(out, "{:<26}{}", r.as_str(), text::rule(r, lang).title)?;
    }
    Ok(())
}

pub fn rule(out: &mut dyn Write, r: RuleId, lang: Lang) -> io::Result<()> {
    let t = text::rule(r, lang);
    writeln!(out, "{}\n", t.title)?;
    wrapped(out, "", t.what)?;
    writeln!(out, "\n{}", lang.pick("Perché può essere normale", "Why it may be normal"))?;
    wrapped(out, "  ", t.why_normal)?;
    writeln!(
        out,
        "\n{}",
        lang.pick("Quando guardia non può farlo per te", "When guardia cannot do it for you")
    )?;
    wrapped(out, "  ", t.manual)
}

pub fn history(out: &mut dyn Write, h: &History, lang: Lang) -> io::Result<()> {
    if h.entries.is_empty() {
        writeln!(
            out,
            "{}",
            lang.pick(
                "guardia non ha ancora modificato nulla.",
                "guardia has not changed anything yet."
            )
        )?;
    }
    for e in &h.entries {
        let p = text::preview(&e.action, lang);
        let when = text::ago(e.time(), text::now(), lang);
        writeln!(out, "{}  {} ({})", e.id, text::entry_state(e.state, lang), when)?;
        writeln!(out, "  {}\n  {}", p.summary, p.target)?;
    }
    if h.damaged > 0 {
        writeln!(
            out,
            "{} {}",
            lang.pick("Registrazioni danneggiate, ignorate:", "Damaged records, ignored:"),
            h.damaged
        )?;
    }
    Ok(())
}

/// Bump when a field is renamed, removed or changes meaning.
const JSON_SCHEMA: u32 = 1;

pub fn report_json(r: &Report, lang: Lang) -> io::Result<String> {
    let findings: Vec<Value> = r
        .findings
        .iter()
        .map(|f| {
            let t = text::rule(f.rule, lang);
            json!({
                "id": f.id,
                "rule": f.rule,
                "severity": f.severity,
                "location": f.location,
                "evidence": f.evidence,
                "fixable": f.action().is_some(),
                "title": t.title,
                "explanation": t.what,
                "details": text::details(f, lang),
                "why_normal": t.why_normal,
                "manual_steps": f.action().is_none().then_some(t.manual),
            })
        })
        .collect();
    to_json(&json!({
        "schema": JSON_SCHEMA,
        "version": env!("CARGO_PKG_VERSION"),
        "complete": r.is_complete(),
        "findings": findings,
        "settings": r.settings,
        "autostart_checked": r.autostart_checked,
        "notes": r.notes,
        "disclaimer": text::disclaimer(lang),
    }))
}

pub fn history_json(h: &History) -> io::Result<String> {
    to_json(&json!({ "schema": JSON_SCHEMA, "entries": h.entries, "damaged": h.damaged }))
}

fn to_json(v: &Value) -> io::Result<String> {
    Ok(sanitize::json(&serde_json::to_string_pretty(v)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardia_core::{Evidence, Location, Note, Reason, Remedy, Scope, Severity};
    use std::os::unix::ffi::OsStrExt;

    /// One badly named file must not hide every other result.
    #[test]
    fn json_survives_names_that_are_not_text() {
        let path = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(b"/x/a\xff.plist"));
        let evidence = Evidence::Autostart {
            command: String::new(),
            reasons: vec![Reason::HiddenLocation],
            scope: Scope::User,
        };
        let mut r = Report::default();
        r.notes.push(Note::LinkedFolderSkipped { path: path.clone() });
        r.findings.push(Finding::new(
            RuleId::SuspiciousAutostart,
            Severity::Low,
            Location::File { path },
            evidence,
            Remedy::Manual,
        ));
        let v: Value = serde_json::from_str(&report_json(&r, Lang::En).unwrap()).unwrap();
        assert_eq!(v["findings"][0]["location"]["path"], "/x/a\u{fffd}.plist");
    }
}
