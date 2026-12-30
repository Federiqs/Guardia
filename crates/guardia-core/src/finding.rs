use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Low => "BASSA",
            Severity::Medium => "MEDIA",
            Severity::High => "ALTA",
        }
    }
}

/// Un problema rilevato. Non contiene mai il valore di un segreto.
#[derive(Debug, Clone)]
pub struct Finding {
    pub rule: &'static str,
    pub severity: Severity,
    pub path: PathBuf,
    pub message: String,
    pub fix: String,
}
