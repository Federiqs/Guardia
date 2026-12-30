//! Window for people who do not use a terminal. Draws and asks; every decision
//! is made in `guardia-core`.

mod app;
mod icon;

use eframe::egui;
use guardia_core::{Context, Lang};

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("guardia")
            .with_inner_size([820.0, 760.0])
            .with_min_inner_size([520.0, 480.0])
            .with_icon(icon::shield(256)),
        persist_window: false,
        ..Default::default()
    };
    eframe::run_native(
        "guardia",
        options,
        Box::new(|cc| {
            app::style(&cc.egui_ctx);
            Ok(Box::new(app::App::new(Context::for_current_user()?, Lang::detect())))
        }),
    )
}
