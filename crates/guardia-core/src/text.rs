//! Every sentence shown to the user, in Italian and English. Shared by the
//! command line and the window, so both say the same thing.
//!
//! Tone: say what was seen, why it may be harmless, what can be done. No alarm.

use crate::action::Action;
use crate::finding::{Evidence, Finding, Note, Reason, RuleId, Scope, SettingState, Severity};
use crate::fix::FixError;
use crate::journal::EntryState;
use crate::sanitize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    It,
    En,
}

impl Lang {
    /// System language: Italian if it is Italian, English otherwise.
    pub fn detect() -> Lang {
        sys_locale::get_locale().map_or(Lang::En, |l| Lang::from_tag(&l))
    }

    fn from_tag(tag: &str) -> Lang {
        let primary = tag.split(['-', '_', '.']).next().unwrap_or("");
        if primary.eq_ignore_ascii_case("it") {
            Lang::It
        } else {
            Lang::En
        }
    }

    /// Picks the sentence in this language.
    pub fn pick<'a>(self, it: &'a str, en: &'a str) -> &'a str {
        match self {
            Lang::It => it,
            Lang::En => en,
        }
    }
}

pub struct RuleText {
    pub title: &'static str,
    /// What the problem is and why it matters.
    pub what: &'static str,
    pub why_normal: &'static str,
    /// Steps when guardia cannot, or should not, make the change itself.
    pub manual: &'static str,
}

pub fn rule(rule: RuleId, lang: Lang) -> RuleText {
    let t = |title: (&'static str, &'static str),
             what: (&'static str, &'static str),
             why_normal: (&'static str, &'static str),
             manual: (&'static str, &'static str)| RuleText {
        title: lang.pick(title.0, title.1),
        what: lang.pick(what.0, what.1),
        why_normal: lang.pick(why_normal.0, why_normal.1),
        manual: lang.pick(manual.0, manual.1),
    };
    match rule {
        RuleId::EnvPermissions => t(
            (
                "Un file di configurazione è aperto ad altri account",
                "A settings file is open to other accounts",
            ),
            (
                "I file .env contengono spesso password o chiavi di accesso usate dai programmi. Questo può essere aperto anche da altri account di questo computer.",
                "Files named .env often hold passwords or access keys used by programs. Other accounts on this computer can open this one too.",
            ),
            (
                "È il valore predefinito per i file nuovi. Se usi il computer solo tu, il rischio è basso. A volte un programma che gira con un altro account ha bisogno di leggere il file.",
                "New files are created this way by default. If you are the only person using this computer, the risk is low. Sometimes a program running under another account needs to read the file.",
            ),
            (
                "Il file appartiene a un altro account, ha più nomi o ha permessi particolari: guardia non lo modifica. Chiedi a chi lo ha creato se altri devono poterlo leggere.",
                "The file belongs to another account, has more than one name or has special permissions, so guardia will not change it. Ask whoever created it whether others need to read it.",
            ),
        ),
        RuleId::SshKeyPermissions => t(
            ("Una chiave SSH non è riservata a te", "An SSH key is not reserved to you"),
            (
                "Una chiave privata SSH è come una chiave di casa: serve per entrare in altri computer o servizi. Dovrebbe poterla aprire solo il tuo account. Con questi permessi, di solito, il programma ssh si rifiuta di usarla.",
                "A private SSH key works like a house key: it opens other computers or services. Only your account should be able to open it. With these permissions ssh usually refuses to use it.",
            ),
            (
                "Succede spesso dopo aver copiato la chiave da una chiavetta, da un archivio o da un altro computer.",
                "This often happens after copying the key from a USB stick, an archive or another computer.",
            ),
            (
                "Il file appartiene a un altro account, ha più nomi o ha permessi particolari: guardia non lo modifica. Chiedi aiuto a chi ha preparato la chiave.",
                "The file belongs to another account, has more than one name or has special permissions, so guardia will not change it. Ask whoever set up the key for help.",
            ),
        ),
        RuleId::SuspiciousAutostart => t(
            (
                "Un programma che parte da solo merita un'occhiata",
                "A program that starts by itself deserves a look",
            ),
            (
                "Molti programmi si avviano da soli, ed è normale. In questo c'è qualcosa di insolito. Non significa che sia dannoso: significa che conviene capire che cos'è.",
                "Many programs start by themselves, and that is normal. Something about this one is unusual. It does not mean it is harmful: it means it is worth finding out what it is.",
            ),
            (
                "Strumenti per sviluppatori, script fatti in casa e resti di programmi disinstallati possono avere questo aspetto. Se riconosci il nome, probabilmente va bene così.",
                "Developer tools, home-made scripts and leftovers of removed programs can look like this. If you recognise the name, it is probably fine.",
            ),
            (
                "guardia non modifica questa voce, perché riguarda tutti gli utenti o è un collegamento a un altro file. Se non riconosci il programma, chiedi a chi gestisce il computer. Puoi vedere gli elementi in Impostazioni di Sistema > Generali > Elementi login ed estensioni.",
                "guardia does not change this entry, because it applies to all users or is a link to another file. If you do not recognise the program, ask whoever manages the computer. You can see these items in System Settings > General > Login Items & Extensions.",
            ),
        ),
        RuleId::MacosFilevault => t(
            ("Il disco non è cifrato", "The disk is not encrypted"),
            (
                "FileVault è spento. Se il Mac viene perso o rubato, FileVault rende molto più difficile leggere i tuoi file senza la password.",
                "FileVault is off. If the Mac is lost or stolen, FileVault makes it much harder to read your files without the password.",
            ),
            (
                "Alcune persone lo lasciano spento di proposito, per esempio su un Mac fisso che si riavvia senza nessuno davanti.",
                "Some people leave it off on purpose, for example on a desktop Mac that restarts unattended.",
            ),
            (
                "Impostazioni di Sistema > Privacy e sicurezza > FileVault > Attiva. Conserva la chiave di recupero in un posto sicuro fuori dal Mac: senza password e senza chiave i file non si recuperano.",
                "System Settings > Privacy & Security > FileVault > Turn On. Keep the recovery key somewhere safe away from the Mac: without the password and the key, the files cannot be recovered.",
            ),
        ),
        RuleId::MacosFirewall => t(
            ("Il firewall del Mac è spento", "The Mac firewall is off"),
            (
                "Il firewall limita le connessioni in arrivo da altri dispositivi. È utile soprattutto sulle reti pubbliche, come quelle di bar, hotel e aeroporti.",
                "The firewall limits incoming connections from other devices. It helps most on public networks, such as cafes, hotels and airports.",
            ),
            (
                "Su molti Mac è spento in partenza, e a casa il router offre già una certa protezione.",
                "On many Macs it is off from the start, and at home the router already gives some protection.",
            ),
            (
                "Impostazioni di Sistema > Rete > Firewall > attiva l'interruttore.",
                "System Settings > Network > Firewall > turn the switch on.",
            ),
        ),
        RuleId::MacosGatekeeper => t(
            (
                "Il controllo sulle app scaricate è spento",
                "The check on downloaded apps is off",
            ),
            (
                "Gatekeeper controlla le app scaricate da internet prima del primo avvio. Ora è disattivato, quindi quell'avviso non comparirà.",
                "Gatekeeper checks apps downloaded from the internet before they first run. It is now turned off, so that warning will not appear.",
            ),
            (
                "Di solito qualcuno lo ha spento di proposito, per esempio per installare un programma non firmato, e poi non lo ha riacceso.",
                "Usually someone turned it off on purpose, for example to install an unsigned program, and did not turn it back on.",
            ),
            (
                "Impostazioni di Sistema > Privacy e sicurezza > sezione Sicurezza: per le app consentite scegli \"App Store e sviluppatori identificati\" (il nome può variare).",
                "System Settings > Privacy & Security > Security section: for allowed apps choose \"App Store & Known Developers\" (the wording may vary).",
            ),
        ),
        RuleId::MacosSip => t(
            (
                "La protezione dei file di sistema è spenta",
                "The protection of system files is off",
            ),
            (
                "La Protezione dell'integrità di sistema (SIP) impedisce ai programmi di modificare le parti fondamentali di macOS. Ora è disattivata.",
                "System Integrity Protection (SIP) stops programs from changing the core parts of macOS. It is now turned off.",
            ),
            (
                "Si spegne solo di proposito, con una procedura apposita. Alcuni sviluppatori lo fanno per il loro lavoro.",
                "It can only be turned off on purpose, with a special procedure. Some developers do it for their work.",
            ),
            (
                "Per riattivarla: avvia il Mac in modalità recupero, apri Utility > Terminale, scrivi csrutil enable, premi Invio e riavvia. Se non ti senti sicuro, fatti aiutare.",
                "To turn it back on: start the Mac in recovery mode, open Utilities > Terminal, type csrutil enable, press Return and restart. If you are unsure, ask someone to help.",
            ),
        ),
        RuleId::MacosAutoUpdates => t(
            (
                "Gli aggiornamenti automatici non sono completi",
                "Automatic updates are not fully on",
            ),
            (
                "Gli aggiornamenti correggono problemi di sicurezza già noti. Una parte degli aggiornamenti automatici è disattivata, quindi potresti riceverli in ritardo.",
                "Updates fix security problems that are already known. Part of the automatic updates is turned off, so you may get them late.",
            ),
            (
                "Va bene così se preferisci installarli a mano e lo fai davvero, oppure se il Mac è gestito dal tuo lavoro o dalla scuola.",
                "This is fine if you prefer to install them yourself and really do so, or if your workplace or school manages the Mac.",
            ),
            (
                "Impostazioni di Sistema > Generali > Aggiornamento Software > pulsante (i) accanto ad Aggiornamenti automatici: attiva le voci.",
                "System Settings > General > Software Update > (i) button next to Automatic Updates: turn the items on.",
            ),
        ),
    }
}

pub fn severity(s: Severity, lang: Lang) -> &'static str {
    match s {
        Severity::Low => lang.pick("Poco urgente", "Not urgent"),
        Severity::Medium => lang.pick("Da sistemare con calma", "Worth fixing"),
        Severity::High => lang.pick("Da guardare presto", "Look at this soon"),
    }
}

pub fn setting_name(rule: RuleId, lang: Lang) -> &'static str {
    match rule {
        RuleId::MacosFilevault => {
            lang.pick("Cifratura del disco (FileVault)", "Disk encryption (FileVault)")
        }
        RuleId::MacosFirewall => "Firewall",
        RuleId::MacosGatekeeper => lang.pick(
            "Controllo delle app scaricate (Gatekeeper)",
            "Check on downloaded apps (Gatekeeper)",
        ),
        RuleId::MacosSip => {
            lang.pick("Protezione dei file di sistema (SIP)", "Protection of system files (SIP)")
        }
        RuleId::MacosAutoUpdates => lang.pick("Aggiornamenti automatici", "Automatic updates"),
        RuleId::EnvPermissions | RuleId::SshKeyPermissions | RuleId::SuspiciousAutostart => {
            rule_title(rule, lang)
        }
    }
}

fn rule_title(r: RuleId, lang: Lang) -> &'static str {
    rule(r, lang).title
}

pub fn setting_state(s: SettingState, lang: Lang) -> &'static str {
    match s {
        SettingState::Good => lang.pick("attivo", "on"),
        SettingState::Off => lang.pick("da controllare", "needs a look"),
        SettingState::Partial => lang.pick("attivo in parte", "partly on"),
        SettingState::Unknown => lang.pick("non determinato", "could not tell"),
    }
}

pub fn reason(r: Reason, lang: Lang) -> &'static str {
    match r {
        Reason::DownloadAndRun => lang.pick(
            "Scarica qualcosa da internet e lo esegue subito.",
            "It downloads something from the internet and runs it straight away.",
        ),
        Reason::EncodedCommand => lang.pick(
            "Il comando è codificato, quindi non si capisce a prima vista che cosa fa.",
            "The command is encoded, so you cannot see at a glance what it does.",
        ),
        Reason::TemporaryLocation => lang.pick(
            "Il programma sta in una cartella temporanea o condivisa, dove di solito non si installa nulla.",
            "The program is in a temporary or shared folder, where programs are not normally installed.",
        ),
        Reason::HiddenLocation => lang.pick(
            "Il programma sta in una cartella nascosta.",
            "The program is in a hidden folder.",
        ),
        Reason::MissingProgram => lang.pick(
            "Il programma da avviare non esiste più: probabilmente è un resto di qualcosa che hai rimosso.",
            "The program to start no longer exists: this is probably left over from something you removed.",
        ),
    }
}

/// The specific facts of one finding, one sentence each.
pub fn details(f: &Finding, lang: Lang) -> Vec<String> {
    match &f.evidence {
        Evidence::Permissions { mode, reachable, has_acl } => {
            let mut out = vec![];
            if mode & 0o022 != 0 {
                out.push(lang.pick(
                    "I permessi del file consentono ad altri account anche di modificarlo.",
                    "The file's permissions also let other accounts change it.",
                ));
            }
            if !reachable {
                out.push(lang.pick(
                    "Al momento una cartella che lo contiene è chiusa agli altri account, quindi in pratica è protetto.",
                    "Right now a folder that contains it is closed to other accounts, so in practice it is protected.",
                ));
            }
            if *has_acl {
                out.push(lang.pick(
                    "Il file ha anche una lista di accesso aggiuntiva, che guardia non valuta e non modifica.",
                    "The file also has an additional access list, which guardia does not evaluate or change.",
                ));
            }
            out.into_iter().map(str::to_owned).collect()
        }
        Evidence::Autostart { command, reasons, scope } => {
            let mut out: Vec<String> =
                reasons.iter().map(|r| reason(*r, lang).to_owned()).collect();
            if *scope == Scope::AllUsers {
                out.push(
                    lang.pick("Riguarda tutti gli utenti del computer.", "It applies to every user of the computer.")
                        .to_owned(),
                );
            }
            out.push(format!("{} {}", lang.pick("Comando:", "Command:"), sanitize::text(command)));
            out
        }
        Evidence::Setting { state: SettingState::Partial } => vec![lang.pick(
                "Le correzioni di sicurezza urgenti non risultano bloccate, ma le nuove versioni di macOS vanno installate a mano.",
                "Urgent security fixes do not appear to be blocked, but new macOS versions must be installed by hand.",
            ).to_owned()],
        Evidence::Setting { .. } => vec![],
    }
}

/// Exactly what a change does, shown before asking for approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preview {
    pub summary: String,
    pub target: String,
    pub before: String,
    pub after: String,
    pub effect: String,
    pub undo: String,
}

/// `rw-r--r--`, the notation used by `ls`.
fn mode_text(mode: u32) -> String {
    let bits: String = (0..9)
        .map(|i| if mode & (0o400 >> i) != 0 { b"rwx"[i % 3] as char } else { '-' })
        .collect();
    format!("{bits} ({mode:03o})")
}

pub fn preview(action: &Action, lang: Lang) -> Preview {
    let s = str::to_owned;
    match action {
        Action::RestrictPermissions { path, from_mode, to_mode, .. } => Preview {
            summary: s(lang.pick(
                "Riserva questo file al tuo account",
                "Reserve this file to your account",
            )),
            target: sanitize::path(path),
            before: format!(
                "{} {}",
                lang.pick("aperto ad altri account:", "open to other accounts:"),
                mode_text(*from_mode)
            ),
            after: format!("{} {}", lang.pick("solo tu:", "only you:"), mode_text(*to_mode)),
            effect: s(lang.pick(
                "Il contenuto del file non cambia. Un programma che gira con un altro account non potrà più leggerlo.",
                "The content of the file does not change. A program running under another account will no longer be able to read it.",
            )),
            undo: s(lang.pick(
                "Puoi ripristinare i permessi di prima, se nel frattempo il file non viene sostituito.",
                "You can restore the previous permissions, unless the file is replaced in the meantime.",
            )),
        },
        Action::SetAsideAutostartFile { path, .. } => Preview {
            summary: s(lang.pick(
                "Non avviare più questo programma da solo",
                "Stop this program from starting by itself",
            )),
            target: sanitize::path(path),
            before: s(lang.pick(
                "il file è nella cartella di avvio automatico",
                "the file is in the autostart folder",
            )),
            after: s(lang.pick(
                "il file è spostato, intatto, nella cartella di guardia",
                "the file is moved, unchanged, to guardia's folder",
            )),
            effect: s(lang.pick(
                "Vale dal prossimo accesso. Il programma non viene cancellato e, se è aperto adesso, resta aperto fino a quando esci o riavvii.",
                "It takes effect at your next login. The program is not deleted and, if it is running now, it keeps running until you log out or restart.",
            )),
            undo: s(lang.pick(
                "Puoi rimettere il file al suo posto, se nel frattempo non ne viene creato un altro con lo stesso nome.",
                "You can put the file back, unless another one with the same name is created in the meantime.",
            )),
        },
    }
}

pub fn note(n: &Note, lang: Lang) -> String {
    match n {
        Note::FoldersUnreadable { count } => format!(
            "{} {count}",
            lang.pick(
                "Cartelle che non è stato possibile aprire, quindi non controllate:",
                "Folders that could not be opened, so were not checked:"
            )
        ),
        Note::FilesUnreadable { count } => format!(
            "{} {count}",
            lang.pick("File che non è stato possibile controllare:", "Files that could not be checked:")
        ),
        Note::ScanTruncated => lang
            .pick(
                "Ci sono troppi file o cartelle troppo profonde: una parte non è stata controllata.",
                "There are too many files or very deep folders: some were not checked.",
            )
            .to_owned(),
        Note::AutostartUnreadable { count } => format!(
            "{} {count}",
            lang.pick(
                "Voci di avvio automatico che non è stato possibile leggere:",
                "Autostart entries that could not be read:"
            )
        ),
        Note::LinkedFolderSkipped { path } => format!(
            "{} {}",
            lang.pick(
                "Cartella non controllata perché è un collegamento:",
                "Folder not checked because it is a link:"
            ),
            sanitize::path(path)
        ),
    }
}

/// Title of a check without findings. An incomplete one must not look clean.
pub fn nothing_found(complete: bool, lang: Lang) -> &'static str {
    if complete {
        lang.pick(
            "Nessun problema trovato tra le cose controllate",
            "No problems found among the things checked",
        )
    } else {
        lang.pick(
            "Nessun problema trovato, ma il controllo è incompleto: leggi qui sotto",
            "No problems found, but the check is incomplete: see below",
        )
    }
}

/// Shown at the end of every scan.
pub fn disclaimer(lang: Lang) -> &'static str {
    lang.pick(
        "guardia non è un antivirus. Controlla solo alcune impostazioni e alcuni file: se non trova nulla, non significa che il computer sia privo di problemi.",
        "guardia is not an antivirus. It checks only some settings and files: finding nothing does not mean the computer is free of problems.",
    )
}

pub fn fix_error(e: &FixError, lang: Lang) -> String {
    let s = match e {
        FixError::NoFix => lang.pick(
            "guardia non può fare questa modifica da solo. Segui le istruzioni.",
            "guardia cannot make this change itself. Follow the instructions.",
        ),
        FixError::Changed => lang.pick(
            "L'elemento è cambiato rispetto a quando guardia lo ha controllato, quindi guardia si è fermato. Ripeti il controllo.",
            "The item has changed since guardia checked it, so guardia stopped. Run the check again.",
        ),
        FixError::Missing => lang.pick(
            "L'elemento non c'è più. Non c'è niente da modificare.",
            "The item is no longer there. There is nothing to change.",
        ),
        FixError::Occupied => lang.pick(
            "Al suo posto ora c'è un altro elemento con lo stesso nome. guardia non lo sovrascrive.",
            "Another item with the same name is now in its place. guardia will not overwrite it.",
        ),
        FixError::NotAllowed => lang.pick(
            "Questa modifica non rientra tra quelle che guardia può fare.",
            "This change is not one guardia is allowed to make.",
        ),
        FixError::BadJournal => lang.pick(
            "La registrazione di questa modifica manca, è danneggiata o è stata alterata. Per sicurezza guardia non la usa.",
            "The record of this change is missing, damaged or was altered. To be safe, guardia will not use it.",
        ),
        FixError::AlreadyUndone => lang.pick(
            "Questa modifica è già stata annullata o non è mai avvenuta.",
            "This change was already undone or never happened.",
        ),
        FixError::RunningAsRoot => lang.pick(
            "guardia è stato avviato come amministratore (root). Riavvialo normalmente: non ne ha bisogno.",
            "guardia was started as administrator (root). Start it normally: it does not need this.",
        ),
        FixError::Busy => lang.pick(
            "Un'altra copia di guardia sta facendo una modifica. Riprova tra poco.",
            "Another copy of guardia is making a change. Try again shortly.",
        ),
        FixError::Unsupported => lang.pick(
            "Questa modifica non è disponibile su questo sistema.",
            "This change is not available on this system.",
        ),
        FixError::Io(e) => {
            return format!(
                "{} {}",
                lang.pick("Il sistema non ha permesso l'operazione:", "The system did not allow the operation:"),
                sanitize::text(&e.to_string())
            )
        }
    };
    s.to_owned()
}

pub fn entry_state(s: EntryState, lang: Lang) -> &'static str {
    match s {
        EntryState::Pending => lang.pick("interrotta", "interrupted"),
        EntryState::Applied => lang.pick("fatta", "done"),
        EntryState::Undone => lang.pick("annullata", "undone"),
        EntryState::Failed => lang.pick("non avvenuta", "did not happen"),
    }
}

/// "5 minutes ago". Avoids time zones, and is easier to recognise than a date.
pub fn ago(then: u64, now: u64, lang: Lang) -> String {
    let secs = now.saturating_sub(then);
    let (n, one, many) = match secs {
        0..=59 => return lang.pick("poco fa", "just now").to_owned(),
        60..=3599 => (secs / 60, ("minuto", "minute"), ("minuti", "minutes")),
        3600..=86_399 => (secs / 3600, ("ora", "hour"), ("ore", "hours")),
        _ => (secs / 86_400, ("giorno", "day"), ("giorni", "days")),
    };
    let unit = if n == 1 { one } else { many };
    format!("{n} {} {}", lang.pick(unit.0, unit.1), lang.pick("fa", "ago"))
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn language_from_tag() {
        assert_eq!(Lang::from_tag("it-IT"), Lang::It);
        assert_eq!(Lang::from_tag("it_CH.UTF-8"), Lang::It);
        assert_eq!(Lang::from_tag("en-US"), Lang::En);
        assert_eq!(Lang::from_tag("ita"), Lang::En);
        assert_eq!(Lang::from_tag(""), Lang::En);
    }

    #[test]
    fn every_rule_is_explained_in_both_languages() {
        for r in RuleId::ALL {
            let (it, en) = (rule(r, Lang::It), rule(r, Lang::En));
            for (a, b) in
                [(it.what, en.what), (it.why_normal, en.why_normal), (it.manual, en.manual)]
            {
                assert!(a.len() > 20 && b.len() > 20 && a != b, "{r:?}");
            }
        }
    }

    #[test]
    fn preview_shows_exact_permissions_and_safe_names() {
        let a = Action::RestrictPermissions {
            path: PathBuf::from("/x/.env.'; id;'\x1b[2J"),
            device: 1,
            inode: 1,
            from_mode: 0o644,
            to_mode: 0o600,
        };
        let p = preview(&a, Lang::En);
        assert!(p.before.contains("rw-r--r-- (644)"));
        assert!(p.after.contains("rw------- (600)"));
        assert!(!p.target.contains('\x1b'));
    }

    #[test]
    fn elapsed_time() {
        assert_eq!(ago(100, 100, Lang::It), "poco fa");
        assert_eq!(ago(200, 100, Lang::En), "just now");
        assert_eq!(ago(0, 60, Lang::En), "1 minute ago");
        assert_eq!(ago(0, 7200, Lang::It), "2 ore fa");
        assert_eq!(ago(0, 86_400, Lang::It), "1 giorno fa");
    }
}
