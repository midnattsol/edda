//! Edda — fast, native-feeling Rust terminal manager built on `rio-vt` and GPUI.

mod app;
mod config;
mod gpu;
mod keys;
mod pane;
mod pty;
mod selection;
mod theme;
mod ui;

use gpui::{
    App, AppContext, Bounds, TitlebarOptions, WindowBounds, WindowDecorations, WindowOptions, px,
    size,
};

use crate::app::EddaApp;
use crate::config::EddaConfig;

/// Opens a new Edda terminal window using the current `~/.config/edda/config.toml` and saved size.
pub fn open_window(cx: &mut App) {
    let config = EddaConfig::load_or_create();
    let (win_w, win_h) = config.load_window_size();
    let bounds = Bounds::centered(None, size(px(win_w), px(win_h)), cx);

    cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_decorations: Some(WindowDecorations::Client),
            titlebar: Some(TitlebarOptions {
                title: Some("Edda".into()),
                appears_transparent: true,
                traffic_light_position: None,
            }),
            app_id: Some("edda".to_owned()),
            ..Default::default()
        },
        move |window, cx| {
            let app = cx.new(|cx| EddaApp::new(config, cx));
            window.on_window_should_close(cx, move |window, _| {
                let sz = window.viewport_size();
                EddaConfig::save_window_size(f32::from(sz.width), f32::from(sz.height));
                true
            });
            let focus = app.read(cx).focus_handle();
            window.focus(&focus, cx);
            app
        },
    )
    .expect("failed to open Edda window");

    cx.activate(true);
}

fn boot(cx: &mut App) {
    cx.on_window_closed(|cx, _| {
        if cx.windows().is_empty() {
            cx.quit();
        }
    })
    .detach();
    open_window(cx);
}

fn main() {
    gpu::prefer_integrated_vulkan_icd();
    gpui_platform::application().run(boot);
}
