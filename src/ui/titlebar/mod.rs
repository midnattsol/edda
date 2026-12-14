//! Custom frameless window titlebar combining the tab strip, status pills, and window controls.

mod actions;
mod progress;
mod tab_strip;

use gpui::{Context, Div, ParentElement, Styled, div, px};

use crate::app::EddaApp;
use crate::theme::Theme;
use crate::ui::ds::TITLEBAR_HEIGHT;

use actions::render_status_and_actions;
use tab_strip::render_tab_strip_and_spacer;

pub fn render(app: &EddaApp, width: f32, t: Theme, cx: &mut Context<EddaApp>) -> Div {
    let op = app.window_opacity();
    let (tabs_row, new_tab_btn, drag_spacer) = render_tab_strip_and_spacer(app, t, cx);
    let (status_pills, actions, sep, win_controls) = render_status_and_actions(app, width, t, cx);

    let mut bar = div()
        .h(px(TITLEBAR_HEIGHT))
        .w_full()
        .flex_shrink_0()
        .flex()
        .items_center();
    if op >= 1.0 {
        bar = bar.bg(t.bar_hsla());
    }

    // Reserve space for native macOS traffic-light window controls on the left.
    #[cfg(target_os = "macos")]
    {
        let mut mac_spacer = div()
            .w(px(76.0))
            .h_full()
            .flex_shrink_0()
            .border_b_1()
            .border_color(t.border_hsla());
        if op < 1.0 {
            mac_spacer = mac_spacer.bg(t.bar_hsla().opacity(op));
        }
        bar = bar.child(mac_spacer);
    }

    bar = bar
        .child(tabs_row)
        .child(new_tab_btn)
        .child(drag_spacer)
        .child(status_pills)
        .child(actions);

    #[cfg(not(target_os = "macos"))]
    {
        bar = bar.child(sep).child(win_controls);
    }
    #[cfg(target_os = "macos")]
    let _ = (sep, win_controls);

    bar
}
