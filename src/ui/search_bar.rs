//! Floating scrollback search bar (`Ctrl+Shift+F`).

use gpui::{
    BoxShadow, Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement,
    SharedString, Styled, div, hsla, point, px,
};

use crate::app::{EddaApp, TITLEBAR_HEIGHT};
use crate::pty::SearchMatch;
use crate::theme::Theme;

type SearchNavAction = Box<dyn Fn(&mut EddaApp, &mut Context<EddaApp>)>;

#[derive(Debug, Clone, Default)]
pub struct SearchState {
    pub query: String,
    pub matches: Vec<SearchMatch>,
    pub current: usize,
}

pub fn render(state: &SearchState, t: Theme, cx: &mut Context<EddaApp>) -> impl IntoElement {
    let count_label = if state.query.is_empty() {
        "Escribe para buscar".to_owned()
    } else if state.matches.is_empty() {
        "0/0".to_owned()
    } else {
        format!("{}/{}", state.current + 1, state.matches.len())
    };

    let query_display = if state.query.is_empty() {
        "Buscar en scrollback...".to_owned()
    } else {
        format!("{}│", state.query)
    };

    let nav_btn = |id: &'static str, glyph: &'static str, on_click: SearchNavAction| {
        div()
            .id(id)
            .w(px(24.0))
            .h(px(24.0))
            .rounded(px(5.0))
            .flex()
            .items_center()
            .justify_center()
            .cursor_pointer()
            .text_size(px(12.0))
            .text_color(t.fg_hsla().opacity(0.8))
            .hover(move |s| s.bg(t.border_hsla()).text_color(t.fg_hsla()))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    on_click(this, cx);
                }),
            )
            .child(glyph)
    };

    div()
        .id("edda-search-bar")
        .absolute()
        .top(px(TITLEBAR_HEIGHT + 10.0))
        .right(px(14.0))
        .w(px(340.0))
        .h(px(38.0))
        .px(px(10.0))
        .rounded(px(9.0))
        .bg(t.tab_active_hsla())
        .border_1()
        .border_color(t.accent_hsla())
        .shadow(vec![BoxShadow {
            color: hsla(0.0, 0.0, 0.0, 0.42),
            offset: point(px(0.0), px(6.0)),
            blur_radius: px(18.0),
            spread_radius: px(0.0),
            inset: false,
        }])
        .flex()
        .items_center()
        .gap(px(8.0))
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .child(
            div()
                .flex_1()
                .min_w_0()
                .overflow_hidden()
                .whitespace_nowrap()
                .text_size(px(13.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(if state.query.is_empty() {
                    t.muted_hsla()
                } else {
                    t.fg_hsla()
                })
                .child(SharedString::from(query_display)),
        )
        .child(
            div()
                .flex_shrink_0()
                .text_size(px(11.0))
                .text_color(if !state.query.is_empty() && state.matches.is_empty() {
                    t.danger_hsla()
                } else {
                    t.muted_hsla()
                })
                .child(SharedString::from(count_label)),
        )
        .child(nav_btn(
            "search-prev",
            "↑",
            Box::new(|this, cx| this.search_step(false, cx)),
        ))
        .child(nav_btn(
            "search-next",
            "↓",
            Box::new(|this, cx| this.search_step(true, cx)),
        ))
        .child(nav_btn(
            "search-close",
            "×",
            Box::new(|this, cx| {
                this.search = None;
                cx.notify();
            }),
        ))
}
