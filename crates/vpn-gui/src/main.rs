//! vpn-gui: small Sophos Connect window. Follows the Windows theme and accent color.

#![windows_subsystem = "windows"]

mod app;
mod theme;
mod win;
mod worker;

use std::sync::Arc;

use eframe::egui;

fn main() {
    if win::focus_existing(app::TITLE) {
        return;
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(app::TITLE)
            .with_inner_size([360.0, 330.0])
            .with_min_inner_size([320.0, 280.0])
            .with_maximize_button(false)
            .with_icon(Arc::new(egui::IconData {
                rgba: vpn_core::icon::rgba(64, vpn_core::icon::BLUE),
                width: 64,
                height: 64,
            })),
        centered: true,
        ..Default::default()
    };
    if let Err(e) = eframe::run_native(app::TITLE, options, Box::new(|cc| Ok(Box::new(app::App::new(cc))))) {
        win::error_box(
            app::TITLE,
            &format!("The window could not be opened: {e}\n\nThe command line still works: vpn help"),
        );
    }
}
