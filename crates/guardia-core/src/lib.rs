//! Core of guardia: read-only checks, a closed set of reversible fixes, and
//! the journal that makes undo possible.
//!
//! Rules for this crate:
//! * no network access;
//! * scanning never modifies anything;
//! * no shell is ever invoked, and no command line is ever built from a path;
//! * when something cannot be determined, it is reported as unknown.

#[cfg(not(target_os = "macos"))]
compile_error!("this project is for macOS only");

pub mod action;
pub mod context;
pub mod finding;
pub mod fix;
pub mod fsafe;
pub mod journal;
pub mod rules;
pub mod sanitize;
pub mod text;

pub use action::Action;
pub use context::Context;
pub use finding::{
    Evidence, Finding, Location, Note, Reason, Remedy, Report, RuleId, Scope, SettingState,
    SettingStatus, Severity,
};
pub use text::Lang;

/// Runs every check available on this operating system. Read-only.
pub fn scan(ctx: &Context) -> Report {
    let mut report = Report::default();
    rules::env_permissions::run(ctx, &mut report);
    rules::ssh_keys::run(ctx, &mut report);
    rules::autostart::run(ctx, &mut report);
    rules::macos_settings::run(&mut report);
    report.findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule.as_str().cmp(b.rule.as_str()))
            .then_with(|| a.location.display().cmp(&b.location.display()))
    });
    report
}
