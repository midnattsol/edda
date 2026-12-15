//! Custom frameless window titlebar combining the tab strip, status pills, and window controls.

mod actions;
mod activity;
pub(crate) mod icons;
mod progress;
mod tab_strip;

use gpui::{Context, Div, ParentElement, Styled, div, px};

use crate::app::EddaApp;
use crate::theme::Theme;
use crate::ui::ds::TITLEBAR_HEIGHT;

use actions::render_status_and_actions;
pub(crate) use tab_strip::drag_space;
#[cfg(not(target_os = "macos"))]
pub(crate) use actions::window_controls;
use tab_strip::render_tab_strip_and_spacer;

pub fn render(app: &mut EddaApp, width: f32, t: Theme, cx: &mut Context<EddaApp>) -> Div {
    let op = app.window_opacity();
    let (tabs_row, new_tab_btn, drag_spacer) = render_tab_strip_and_spacer(app, width, t, cx);
    let (status_pills, actions, sep, win_controls) = render_status_and_actions(app, width, t, cx);

    let mut bar = div()
        .h(px(TITLEBAR_HEIGHT))
        .w_full()
        .bg(t.bar_hsla().blend(t.bg_hsla().opacity(0.3)).opacity(op))
        .flex_shrink_0()
        .flex()
        .items_center();

    #[cfg(target_os = "macos")]
    {
        bar = bar.child(div().w(px(78.0)).h_full().flex_shrink_0());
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
