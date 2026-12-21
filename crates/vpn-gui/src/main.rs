//! vpn-gui: small Sophos Connect window. Follows the Windows theme and accent color.

#![windows_subsystem = "windows"]

mod app;
mod theme;
mod win;
mod worker;

use std::sync::Arc;

use eframe::{egui, egui_wgpu};
use windows_sys::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories};

fn main() {
    // DLLs loaded at run time (dxgi, d3d12, dcomp, ...) only from System32, not exe's dir
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
    // no console: panics would close a window silently
    std::panic::set_hook(Box::new(|info| {
        let text =
            format!("HST-vpn stopped after an internal error.\n\n{info}\n\nThe command line still works: vpn help");
        // from its own thread: a box on UI thread would run the window's message handling
        if let Ok(t) = std::thread::Builder::new().spawn(move || win::error_box(app::TITLE, &text)) {
            let _ = t.join();
        }
        std::process::exit(1);
    }));
    if win::focus_existing(app::TITLE) {
        return;
    }
    // While the window is resized Windows shows the last frame until the next one arrives.
    // The whole content wobbles on every resize frame.
    // DirectComposition swap chain shows it unscaled and
    // WGPU_DX12_PRESENTATION_SYSTEM=hwnd still selects the old way.
    let mut setup = egui_wgpu::WgpuSetupCreateNew::without_display_handle();
    setup.instance_descriptor.backend_options.dx12.presentation_system =
        wgpu::Dx12SwapchainKind::from_env().unwrap_or(wgpu::Dx12SwapchainKind::DxgiFromVisual);
    let options = eframe::NativeOptions {
        wgpu_options: egui_wgpu::WgpuConfiguration {
            // a frame waits for one vsync, not two: less lag while resizing
            surface: egui_wgpu::SurfaceConfig::LOW_LATENCY,
            wgpu_setup: setup.into(),
            ..Default::default()
        },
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
