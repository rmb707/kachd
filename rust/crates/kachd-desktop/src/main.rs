//! Kachd desktop entry point.

use eframe::egui;
use kachd_desktop::app::{window_icon, KachdApp};
use tracing_subscriber::EnvFilter;

fn main() -> eframe::Result {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("kachd_desktop=info,warn")))
        .init();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("kachd-net")
        .enable_all()
        .build()
        .expect("failed to start the network runtime");

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("Kachd")
        .with_app_id("com.kachd.desktop")
        .with_inner_size([1240.0, 800.0])
        .with_min_inner_size([680.0, 520.0])
        .with_drag_and_drop(true);
    if let Some(icon) = window_icon() {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions { viewport, ..Default::default() };

    eframe::run_native("Kachd", options, Box::new(move |cc| Ok(Box::new(KachdApp::new(cc, rt)))))
}
