//! Edda — fast, native-feeling Rust terminal manager built on `alacritty_terminal` and GPUI.

mod app;
mod config;
mod gpu;
mod keys;
mod pane;
mod pty;
mod theme;

use gpui::{
    App, AppContext, Bounds, TitlebarOptions, WindowBounds, WindowDecorations, WindowOptions, px,
    size,
};

use crate::app::EddaApp;
use crate::config::EddaConfig;

fn open_main_window(cx: &mut App) {
    cx.on_window_closed(|cx, _| {
        if cx.windows().is_empty() {
            cx.quit();
        }
    })
    .detach();

    let config = EddaConfig::load_or_create();
    let bounds = Bounds::centered(
        None,
        size(px(config.window_width), px(config.window_height)),
        cx,
    );

    cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_decorations: Some(WindowDecorations::Client),
            titlebar: Some(TitlebarOptions {
                title: Some("Edda".into()),
                appears_transparent: true,
                traffic_light_position: None,
            }),
            ..Default::default()
        },
        move |window, cx| {
            let app = cx.new(|cx| EddaApp::new(config, cx));
            let focus = app.read(cx).focus_handle();
            window.focus(&focus, cx);
            app
        },
    )
    .expect("failed to open Edda window");

    cx.activate(true);
}

fn main() {
    gpu::prefer_integrated_vulkan_icd();
    gpui_platform::application().run(open_main_window);
}
