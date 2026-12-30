use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let root = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));

    let findings = guardia_core::scan(&root);
    if findings.is_empty() {
        println!("Nessun problema trovato in {}", root.display());
        return ExitCode::SUCCESS;
    }
    for f in &findings {
        println!("[{}] {}", f.severity.label(), f.rule);
        println!("  {}", f.path.display());
        println!("  {}", f.message);
        println!("  Correzione suggerita: {}\n", f.fix);
    }
    println!("{} problemi trovati (sola lettura, nulla è stato modificato)", findings.len());
    ExitCode::from(1)
}
