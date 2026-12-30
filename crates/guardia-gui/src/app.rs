use eframe::egui::{
    self, Align, Button, CentralPanel, Color32, CornerRadius, Frame, Layout, Margin, Modal, Panel,
    RichText, ScrollArea, Stroke, TextStyle, Ui,
};
use guardia_core::fix::{self, FixError};
use guardia_core::journal::{self, Entry, EntryState, History};
use guardia_core::text::{self, Preview};
use guardia_core::{Context, Finding, Lang, Report, SettingState, Severity};
use std::sync::mpsc::{channel, Receiver, TryRecvError};

const COLUMN: f32 = 700.0;

pub struct App {
    ctx: Context,
    lang: Lang,
    page: Page,
    check: Check,
    history: Option<History>,
    dialog: Option<Dialog>,
    banner: Option<Banner>,
    /// Findings fixed in this session, by journal id, so undo can show them again.
    fixed: Vec<(String, Finding)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Check,
    History,
}

enum Check {
    NotStarted,
    Running(Receiver<Report>),
    Done(Report),
    Failed,
}

/// Nothing changes unless the person approves one of these.
enum Dialog {
    Fix(Box<Finding>),
    Undo(Box<Entry>),
}

struct Banner {
    text: String,
    good: bool,
    undo: Option<String>,
}

pub fn style(ctx: &egui::Context) {
    ctx.all_styles_mut(|s| {
        for (style, size) in [
            (TextStyle::Heading, 26.0),
            (TextStyle::Body, 16.0),
            (TextStyle::Button, 16.0),
            (TextStyle::Monospace, 14.0),
            (TextStyle::Small, 13.0),
        ] {
            if let Some(font) = s.text_styles.get_mut(&style) {
                font.size = size;
            }
        }
        // The default grey is hard to read for long texts.
        let text = if s.visuals.dark_mode { 225 } else { 30 };
        s.visuals.widgets.noninteractive.fg_stroke.color = Color32::from_gray(text);
        s.spacing.item_spacing = egui::vec2(10.0, 8.0);
        s.spacing.button_padding = egui::vec2(14.0, 8.0);
    });
}

fn accent(ui: &Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(28, 120, 130)
    } else {
        Color32::from_rgb(20, 104, 114)
    }
}

/// Calm colours on purpose: no red.
fn severity_color(ui: &Ui, s: Severity) -> Color32 {
    let dark = ui.visuals().dark_mode;
    match s {
        Severity::Low if dark => Color32::from_rgb(150, 190, 215),
        Severity::Low => Color32::from_rgb(45, 90, 125),
        Severity::Medium if dark => Color32::from_rgb(235, 195, 110),
        Severity::Medium => Color32::from_rgb(130, 85, 0),
        Severity::High if dark => Color32::from_rgb(245, 160, 110),
        Severity::High => Color32::from_rgb(165, 65, 10),
    }
}

fn primary(ui: &mut Ui, label: &str) -> bool {
    let fill = accent(ui);
    ui.add(Button::new(RichText::new(label).color(Color32::WHITE)).fill(fill)).clicked()
}

fn card(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .stroke(Stroke::new(1.0, ui.visuals().widgets.noninteractive.bg_stroke.color))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui);
        });
}

impl App {
    pub fn new(ctx: Context, lang: Lang) -> App {
        App {
            ctx,
            lang,
            page: Page::Check,
            check: Check::NotStarted,
            history: None,
            dialog: None,
            banner: None,
            fixed: vec![],
        }
    }

    fn start_check(&mut self, egui_ctx: &egui::Context) {
        let (tx, rx) = channel();
        let (ctx, egui_ctx) = (self.ctx.clone(), egui_ctx.clone());
        std::thread::spawn(move || {
            let _ = tx.send(guardia_core::scan(&ctx));
            egui_ctx.request_repaint();
        });
        self.banner = None;
        self.fixed.clear();
        self.check = Check::Running(rx);
    }

    fn receive(&mut self) {
        if let Check::Running(rx) = &self.check {
            match rx.try_recv() {
                Ok(report) => self.check = Check::Done(report),
                Err(TryRecvError::Disconnected) => self.check = Check::Failed,
                Err(TryRecvError::Empty) => {}
            }
        }
    }

    fn approve(&mut self, dialog: Dialog) {
        let lang = self.lang;
        self.banner = Some(match dialog {
            Dialog::Fix(f) => match fix::apply(&self.ctx, &f) {
                Ok(done) => {
                    if done.resolved {
                        if let Check::Done(r) = &mut self.check {
                            r.findings.retain(|x| x.id != f.id);
                        }
                        self.fixed.push((done.entry.id.clone(), *f));
                    }
                    Banner {
                        text: if done.resolved {
                            lang.pick("Fatto e verificato.", "Done and verified.")
                        } else {
                            lang.pick(
                                "Modifica fatta, ma il controllo segnala ancora qualcosa.",
                                "Change made, but the check still reports something.",
                            )
                        }
                        .into(),
                        good: done.resolved,
                        undo: Some(done.entry.id),
                    }
                }
                Err(e) => self.problem(&e),
            },
            Dialog::Undo(entry) => match fix::undo(&self.ctx, &entry.id) {
                Ok(e) => {
                    if let Some(i) = self.fixed.iter().position(|(id, _)| *id == e.id) {
                        let (_, finding) = self.fixed.remove(i);
                        if let Check::Done(r) = &mut self.check {
                            r.findings.push(finding);
                        }
                    } else if e.state == EntryState::Undone {
                        // The results on screen, or on their way, do not know this.
                        self.check = Check::NotStarted;
                    }
                    let text = if e.state == EntryState::Failed {
                        lang.pick(
                            "La modifica non era mai avvenuta: non c'era nulla da annullare.",
                            "The change had never happened: there was nothing to undo.",
                        )
                    } else {
                        lang.pick("Fatto: è tornato com'era.", "Done: it is back as it was.")
                    };
                    Banner { text: text.into(), good: true, undo: None }
                }
                Err(e) => self.problem(&e),
            },
        });
        self.history = None;
    }

    fn problem(&self, e: &FixError) -> Banner {
        Banner { text: text::fix_error(e, self.lang), good: false, undo: None }
    }

    fn load_history(&mut self) -> &History {
        let ctx = &self.ctx;
        self.history.get_or_insert_with(|| {
            journal::history(ctx).unwrap_or(History { entries: vec![], damaged: 1 })
        })
    }

    pub fn show(&mut self, ui: &mut Ui) {
        self.receive();
        self.top_bar(ui);
        Panel::bottom("limits").show(ui, |ui| {
            ui.add_space(6.0);
            ui.vertical_centered(|ui| {
                ui.set_max_width(COLUMN);
                ui.small(text::disclaimer(self.lang));
            });
            ui.add_space(6.0);
        });
        CentralPanel::default().show(ui, |ui| {
            ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                let width = (ui.available_width() - 24.0).min(COLUMN);
                let side = (ui.available_width() - width) / 2.0;
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    ui.add_space(side);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        ui.set_width(width);
                        ui.add_space(12.0);
                        self.show_banner(ui);
                        match self.page {
                            Page::Check => self.check_page(ui),
                            Page::History => self.history_page(ui),
                        }
                        ui.add_space(12.0);
                    });
                });
            });
        });
        self.show_dialog(ui);
    }

    fn top_bar(&mut self, ui: &mut Ui) {
        Panel::top("top").show(ui, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.set_min_height(36.0);
                ui.label(RichText::new("guardia").strong().size(20.0));
                ui.add_space(12.0);
                for (page, label) in [
                    (Page::Check, self.lang.pick("Controllo", "Check")),
                    (Page::History, self.lang.pick("Modifiche fatte", "Changes made")),
                ] {
                    if ui.selectable_label(self.page == page, label).clicked() {
                        self.page = page;
                        self.banner = None;
                        self.history = None;
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    for (lang, label) in [(Lang::En, "English"), (Lang::It, "Italiano")] {
                        if ui.selectable_label(self.lang == lang, label).clicked() {
                            self.lang = lang;
                            self.banner = None;
                        }
                    }
                });
            });
            ui.add_space(6.0);
        });
    }

    fn show_banner(&mut self, ui: &mut Ui) {
        let Some(banner) = &self.banner else { return };
        let mut undo = None;
        card(ui, |ui| {
            let color = if banner.good {
                ui.visuals().strong_text_color()
            } else {
                severity_color(ui, Severity::Medium)
            };
            ui.label(RichText::new(&banner.text).color(color).strong());
            if let Some(id) = &banner.undo {
                if ui.button(self.lang.pick("Torna indietro", "Go back")).clicked() {
                    undo = Some(id.clone());
                }
            }
        });
        ui.add_space(8.0);
        if let Some(id) = undo {
            self.history = None;
            let entry = self.load_history().entries.iter().find(|e| e.id == id).cloned();
            match entry {
                Some(e) => self.dialog = Some(Dialog::Undo(Box::new(e))),
                None => self.banner = Some(self.problem(&FixError::BadJournal)),
            }
        }
    }

    fn check_page(&mut self, ui: &mut Ui) {
        let lang = self.lang;
        let mut start = false;
        let mut chosen = None;
        match &self.check {
            Check::NotStarted => {
                ui.add_space(32.0);
                ui.heading(
                    lang.pick("Diamo un'occhiata a questo computer", "Let's look at this computer"),
                );
                ui.label(lang.pick(
                    "guardia controlla alcune impostazioni di sicurezza, i programmi che partono da soli e i file con password lasciati aperti ad altri account. Ti spiega ogni cosa con parole semplici.",
                    "guardia checks some security settings, the programs that start by themselves and files with passwords left open to other accounts. It explains everything in plain words.",
                ));
                ui.label(lang.pick(
                    "Il controllo non modifica nulla e non invia nulla su internet. Le modifiche si fanno una alla volta, solo se le approvi.",
                    "The check changes nothing and sends nothing over the internet. Changes are made one at a time, only if you approve them.",
                ));
                ui.label(lang.pick(
                        "macOS potrebbe chiederti se guardia può aprire Scrivania, Documenti o Download. Puoi dire di no: quelle cartelle verranno saltate e te lo dirà.",
                        "macOS may ask whether guardia can open Desktop, Documents or Downloads. You can say no: those folders will be skipped, and guardia will tell you so.",
                    ));
                ui.add_space(16.0);
                start = primary(ui, lang.pick("Controlla il computer", "Check this computer"));
            }
            Check::Running(_) => {
                ui.add_space(48.0);
                ui.vertical_centered(|ui| {
                    ui.spinner();
                    ui.label(lang.pick(
                        "Controllo in corso. Può richiedere fino a un paio di minuti.",
                        "Checking. This can take up to a couple of minutes.",
                    ));
                });
            }
            Check::Failed => {
                ui.heading(lang.pick("Il controllo si è interrotto", "The check stopped"));
                ui.label(lang.pick(
                    "Qualcosa è andato storto. Niente è stato modificato.",
                    "Something went wrong. Nothing was changed.",
                ));
                start = primary(ui, lang.pick("Riprova", "Try again"));
            }
            Check::Done(report) => {
                results(ui, report, lang, &mut chosen);
                ui.add_space(8.0);
                start = ui.button(lang.pick("Controlla di nuovo", "Check again")).clicked();
            }
        }
        if start {
            self.start_check(&ui.ctx().clone());
        }
        if let Some(f) = chosen {
            self.dialog = Some(Dialog::Fix(Box::new(f)));
        }
    }

    fn history_page(&mut self, ui: &mut Ui) {
        let lang = self.lang;
        let mut chosen = None;
        let history = self.load_history();
        ui.heading(lang.pick("Modifiche fatte da guardia", "Changes made by guardia"));
        if history.entries.is_empty() {
            ui.label(lang.pick(
                "guardia non ha ancora modificato nulla.",
                "guardia has not changed anything yet.",
            ));
        }
        let now = text::now();
        for e in &history.entries {
            let p = text::preview(&e.action, lang);
            card(ui, |ui| {
                ui.strong(&p.summary);
                ui.label(RichText::new(&p.target).monospace());
                ui.label(format!(
                    "{}, {}",
                    text::entry_state(e.state, lang),
                    text::ago(e.time(), now, lang)
                ));
                if e.can_undo() && ui.button(lang.pick("Torna indietro", "Go back")).clicked() {
                    chosen = Some(e.clone());
                }
            });
        }
        if history.damaged > 0 {
            ui.label(format!(
                "{} {}",
                lang.pick(
                    "Registrazioni danneggiate o illeggibili, ignorate:",
                    "Damaged or unreadable records, ignored:"
                ),
                history.damaged
            ));
        }
        if let Some(e) = chosen {
            self.dialog = Some(Dialog::Undo(Box::new(e)));
        }
    }

    fn show_dialog(&mut self, ui: &mut Ui) {
        let lang = self.lang;
        let Some(dialog) = &self.dialog else { return };
        let (question, preview, yes) = match dialog {
            Dialog::Fix(f) => {
                let Some(action) = f.action() else {
                    self.dialog = None;
                    return;
                };
                (
                    lang.pick("Vuoi fare questa modifica?", "Make this change?"),
                    text::preview(action, lang),
                    lang.pick("Fai questa modifica", "Make this change"),
                )
            }
            Dialog::Undo(e) => {
                let mut p = text::preview(&e.action, lang);
                std::mem::swap(&mut p.before, &mut p.after);
                p.effect = lang
                    .pick(
                        "guardia rimette tutto com'era prima della sua modifica. Se nel frattempo l'elemento è stato sostituito o i suoi permessi sono cambiati, si ferma senza toccare nulla.",
                        "guardia puts everything back as it was before its change. If the item was replaced or its permissions were changed in the meantime, it stops without touching anything.",
                    )
                    .into();
                p.undo.clear();
                (
                    lang.pick("Vuoi tornare indietro?", "Go back?"),
                    p,
                    lang.pick("Rimetti com'era", "Put it back"),
                )
            }
        };
        let (mut approved, mut closed) = (false, false);
        let frame = Frame::popup(ui.style()).inner_margin(Margin::same(20));
        let modal = Modal::new(egui::Id::unique("guardia-dialog")).frame(frame);
        let modal = modal.show(ui.ctx(), |ui| {
            ui.set_width((ui.ctx().content_rect().width() - 80.0).min(560.0));
            ui.heading(question);
            show_preview(ui, &preview, lang);
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                approved = primary(ui, yes);
                closed = ui.button(lang.pick("Non ora", "Not now")).clicked();
            });
        });
        // Esc or a click outside means "no".
        if approved {
            if let Some(d) = self.dialog.take() {
                self.approve(d);
            }
        } else if closed || modal.should_close() {
            self.dialog = None;
        }
    }
}

fn show_preview(ui: &mut Ui, p: &Preview, lang: Lang) {
    ui.strong(&p.summary);
    ui.label(RichText::new(&p.target).monospace());
    ui.add_space(4.0);
    for (label, value) in
        [(lang.pick("Adesso", "Now"), &p.before), (lang.pick("Dopo", "After"), &p.after)]
    {
        ui.small(label);
        ui.label(RichText::new(value).monospace());
    }
    ui.add_space(4.0);
    ui.label(&p.effect);
    if !p.undo.is_empty() {
        ui.label(&p.undo);
    }
}

fn results(ui: &mut Ui, report: &Report, lang: Lang, chosen: &mut Option<Finding>) {
    let n = report.findings.len();
    ui.heading(match (lang, n) {
        (_, 0) => text::nothing_found(report.is_complete(), lang).to_owned(),
        (Lang::It, 1) => "C'è una cosa da guardare".to_owned(),
        (Lang::En, 1) => "There is one thing to look at".to_owned(),
        (Lang::It, _) => format!("Ci sono {n} cose da guardare"),
        (Lang::En, _) => format!("There are {n} things to look at"),
    });
    for f in &report.findings {
        finding_card(ui, f, lang, chosen);
    }
    ui.add_space(8.0);
    if !report.settings.is_empty() {
        card(ui, |ui| {
            ui.strong(lang.pick("Impostazioni di sicurezza", "Security settings"));
            for s in &report.settings {
                ui.label(format!(
                    "{}: {}",
                    text::setting_name(s.rule, lang),
                    text::setting_state(s.state, lang)
                ));
                if s.state == SettingState::Unknown {
                    ui.small(text::rule(s.rule, lang).manual);
                }
            }
        });
    }
    ui.label(format!(
        "{} {}",
        lang.pick("Voci di avvio automatico controllate:", "Autostart entries checked:"),
        report.autostart_checked
    ));
    for note in &report.notes {
        ui.label(text::note(note, lang));
    }
}

fn finding_card(ui: &mut Ui, f: &Finding, lang: Lang, chosen: &mut Option<Finding>) {
    let t = text::rule(f.rule, lang);
    card(ui, |ui| {
        ui.label(
            RichText::new(text::severity(f.severity, lang))
                .small()
                .strong()
                .color(severity_color(ui, f.severity)),
        );
        ui.label(RichText::new(t.title).strong().size(18.0));
        let place = f.location.display();
        if !place.is_empty() {
            ui.label(RichText::new(place).monospace());
        }
        ui.label(t.what);
        for d in text::details(f, lang) {
            ui.label(d);
        }
        egui::CollapsingHeader::new(lang.pick("Perché può essere normale", "Why it may be normal"))
            .id_salt((&f.id, "normal"))
            .show(ui, |ui| ui.label(t.why_normal));
        if f.action().is_some() {
            if primary(ui, lang.pick("Vedi che cosa cambia", "See what would change")) {
                *chosen = Some(f.clone());
            }
        } else {
            egui::CollapsingHeader::new(lang.pick("Che cosa puoi fare", "What you can do"))
                .id_salt((&f.id, "manual"))
                .default_open(true)
                .show(ui, |ui| ui.label(t.manual));
        }
    });
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        self.show(ui);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::kittest::Queryable;
    use egui_kittest::Harness;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    /// The whole window, on a temporary folder that contains one open `.env`.
    fn window(lang: Lang) -> (tempfile::TempDir, PathBuf, Harness<'static, App>) {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Context::sandboxed(dir.path());
        let env = ctx.home.join(".env");
        fs::write(&env, "X=1").unwrap();
        fs::set_permissions(&env, fs::Permissions::from_mode(0o644)).unwrap();
        let harness = Harness::builder()
            // Tall, so that nothing to click is ever outside the visible part.
            .with_size([820.0, 2400.0])
            .with_theme(match std::env::var_os("GUARDIA_LIGHT") {
                Some(_) => egui::Theme::Light,
                None => egui::Theme::Dark,
            })
            .with_context_setup(style)
            .build_ui_state(|ui, app: &mut App| app.show(ui), App::new(ctx, lang));
        (dir, env, harness)
    }

    fn wait_for_results(h: &mut Harness<'static, App>) {
        let start = Instant::now();
        while !matches!(h.state().check, Check::Done(_)) {
            assert!(start.elapsed() < Duration::from_secs(60), "check did not finish");
            std::thread::sleep(Duration::from_millis(20));
            h.step();
        }
        h.run();
    }

    /// Set GUARDIA_SCREENSHOTS to a folder to save what each step looks like.
    fn picture(h: &mut Harness<'static, App>, name: &str) {
        if let Some(dir) = std::env::var_os("GUARDIA_SCREENSHOTS") {
            h.render().unwrap().save(Path::new(&dir).join(format!("{name}.png"))).unwrap();
        }
    }

    #[test]
    fn check_preview_approve_undo() {
        let (_d, env, mut h) = window(Lang::It);
        h.run();
        picture(&mut h, "1-start");
        h.get_by_label("Controlla il computer").click();
        h.step();
        wait_for_results(&mut h);
        picture(&mut h, "2-results");
        assert_eq!(mode(&env), 0o644);

        // Looking at the preview and saying no changes nothing.
        h.get_by_label("Vedi che cosa cambia").click();
        h.run();
        h.get_by_label_contains("rw-r--r-- (644)");
        h.get_by_label_contains("rw------- (600)");
        picture(&mut h, "3-preview");
        h.get_by_label("Non ora").click();
        h.run();
        assert_eq!(mode(&env), 0o644);

        h.get_by_label("Vedi che cosa cambia").click();
        h.run();
        h.get_by_label("Fai questa modifica").click();
        h.run();
        assert_eq!(mode(&env), 0o600);
        h.get_by_label("Fatto e verificato.");
        assert!(h.query_by_label("Vedi che cosa cambia").is_none());
        picture(&mut h, "4-done");

        h.get_by_label("Modifiche fatte").click();
        h.run();
        picture(&mut h, "5-history");
        h.get_by_label("Torna indietro").click();
        h.run();
        assert_eq!(mode(&env), 0o600, "undo also asks first");
        picture(&mut h, "6-undo");
        h.get_by_label("Rimetti com'era").click();
        h.run();
        assert_eq!(mode(&env), 0o644);

        h.get_by_label("Controllo").click();
        h.run();
        h.get_by_label("Vedi che cosa cambia");
    }

    /// After undoing a change the last check did not know about, its results
    /// ("no problems") would no longer be true.
    #[test]
    fn undo_does_not_leave_old_results_on_screen() {
        let (_d, env, mut h) = window(Lang::En);
        h.run();
        for _ in 0..2 {
            let label = if matches!(h.state().check, Check::Done(_)) {
                "Check again"
            } else {
                "Check this computer"
            };
            h.get_by_label(label).click();
            h.step();
            wait_for_results(&mut h);
            if h.query_by_label("See what would change").is_some() {
                h.get_by_label("See what would change").click();
                h.run();
                h.get_by_label("Make this change").click();
                h.run();
            }
        }
        assert_eq!(mode(&env), 0o600);
        h.get_by_label("Changes made").click();
        h.run();
        h.get_by_label("Go back").click();
        h.run();
        h.get_by_label("Put it back").click();
        h.run();
        assert_eq!(mode(&env), 0o644);
        h.get_by_label("Check").click();
        h.run();
        h.get_by_label("Check this computer");
    }

    #[test]
    fn refusal_is_explained() {
        let (_d, env, mut h) = window(Lang::En);
        h.run();
        h.get_by_label("Check this computer").click();
        h.step();
        wait_for_results(&mut h);
        h.get_by_label("See what would change").click();
        h.run();
        fs::remove_file(&env).unwrap();
        fs::write(&env, "X=2").unwrap();
        fs::set_permissions(&env, fs::Permissions::from_mode(0o644)).unwrap();
        h.get_by_label("Make this change").click();
        h.run();
        h.get_by_label_contains("has changed since guardia checked it");
        assert_eq!(mode(&env), 0o644);
    }

    #[test]
    fn language_switch() {
        let (_d, _env, mut h) = window(Lang::It);
        h.run();
        h.get_by_label("English").click();
        h.run();
        h.get_by_label("Check this computer");
        h.get_by_label_contains("is not an antivirus");
        h.get_by_label("Italiano").click();
        h.run();
        h.get_by_label("Controlla il computer");
    }

    /// A result made of invented data: pictures must not show a real computer.
    fn invented_report() -> Report {
        use guardia_core::*;
        let setting = |rule, state| SettingStatus { rule, state };
        let mut r = Report { autostart_checked: 12, ..Report::default() };
        r.findings.push(Finding::new(
            RuleId::SuspiciousAutostart,
            Severity::Medium,
            Location::File { path: "/Users/anna/Library/LaunchAgents/org.example.plist".into() },
            Evidence::Autostart {
                command: "/Users/Shared/example-helper --quiet".into(),
                reasons: vec![Reason::TemporaryLocation],
                scope: Scope::User,
            },
            Remedy::Fix {
                action: Action::SetAsideAutostartFile {
                    path: "/Users/anna/Library/LaunchAgents/org.example.plist".into(),
                    sha256: String::new(),
                },
            },
        ));
        for rule in [
            RuleId::MacosFilevault,
            RuleId::MacosFirewall,
            RuleId::MacosGatekeeper,
            RuleId::MacosSip,
            RuleId::MacosAutoUpdates,
        ] {
            r.settings.push(setting(rule, SettingState::Good));
        }
        r
    }

    /// Draws the pictures used by the documentation:
    /// `cargo test -p guardia-gui -- --ignored documentation_pictures`
    #[test]
    #[ignore = "writes to docs/images"]
    fn documentation_pictures() {
        let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/images");
        fs::create_dir_all(&folder).unwrap();
        for (lang, name) in [(Lang::En, "en"), (Lang::It, "it")] {
            let dir = tempfile::tempdir().unwrap();
            let mut app = App::new(Context::sandboxed(dir.path()), lang);
            app.check = Check::Done(invented_report());
            let mut h = Harness::builder()
                .with_size([820.0, 860.0])
                .with_pixels_per_point(2.0)
                .with_theme(egui::Theme::Light)
                .with_context_setup(style)
                .build_ui_state(|ui, app: &mut App| app.show(ui), app);
            h.run();
            h.render().unwrap().save(folder.join(format!("results-{name}.png"))).unwrap();
            let finding = invented_report().findings.remove(0);
            h.state_mut().dialog = Some(Dialog::Fix(Box::new(finding)));
            h.run();
            h.render().unwrap().save(folder.join(format!("preview-{name}.png"))).unwrap();
        }
    }
}
