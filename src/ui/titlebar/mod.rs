//! Custom frameless window titlebar combining the tab strip, status pills, and window controls.

mod actions;
mod tab_strip;

use gpui::{Context, Div, ParentElement, Styled, div, px};

use crate::app::EddaApp;
use crate::theme::Theme;
use crate::ui::ds::TITLEBAR_HEIGHT;

use actions::render_status_and_actions;
use tab_strip::render_tab_strip_and_spacer;

pub fn render(app: &EddaApp, t: Theme, cx: &mut Context<EddaApp>) -> Div {
    let (tabs_row, new_tab_btn, drag_spacer) = render_tab_strip_and_spacer(app, t, cx);
    let (status_pills, actions, sep, win_controls) = render_status_and_actions(app, t, cx);

    div()
        .h(px(TITLEBAR_HEIGHT))
        .w_full()
        .flex_shrink_0()
        .bg(t.bar_hsla())
        .flex()
        .items_center()
        .child(tabs_row)
        .child(new_tab_btn)
        .child(drag_spacer)
        .child(status_pills)
        .child(actions)
        .child(sep)
        .child(win_controls)
}
