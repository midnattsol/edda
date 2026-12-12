//! Floating scrollback search bar (`Ctrl+Shift+F`).

use gpui::{
    BoxShadow, Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement,
    SharedString, Styled, div, hsla, point, px,
};

use crate::app::{EddaApp, TITLEBAR_HEIGHT};
use crate::pane::PaneId;
use crate::pty::{SearchMatch, TermLine};
use crate::theme::Theme;
use crate::ui::text_input::TextInput;

type SearchNavAction = Box<dyn Fn(&mut EddaApp, &mut Context<EddaApp>)>;

#[derive(Debug, Clone, Default)]
pub struct SearchState {
    pub input: TextInput,
    pub matches: Vec<SearchMatch>,
    pub current: usize,
}

#[derive(Debug, Clone)]
pub struct LiveFilterState {
    pub pane_id: PaneId,
    pub input: TextInput,
    pub matched_lines: Vec<TermLine>,
    pub total_lines: usize,
}

impl LiveFilterState {
    pub fn new(pane_id: PaneId) -> Self {
        Self {
            pane_id,
            input: TextInput::default(),
            matched_lines: Vec::new(),
            total_lines: 0,
        }
    }
}

pub fn render(state: &SearchState, t: Theme, cx: &mut Context<EddaApp>) -> impl IntoElement {
    let query_empty = state.input.text.is_empty();
    let count_label = if query_empty {
        "Escribe para buscar".to_owned()
    } else if state.matches.is_empty() {
        "0/0".to_owned()
    } else {
        format!("{}/{}", state.current + 1, state.matches.len())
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
        .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
        .child(
            div()
                .flex_1()
                .min_w_0()
                .overflow_hidden()
                .text_size(px(13.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.fg_hsla())
                .child(state.input.render_styled(Some("Buscar en scrollback..."), false, t)),
        )
        .child(
            div()
                .flex_shrink_0()
                .text_size(px(11.0))
                .text_color(if !query_empty && state.matches.is_empty() {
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

pub fn render_live_filter(
    state: &LiveFilterState,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let query_empty = state.input.text.trim().is_empty();
    let count_label = if query_empty {
        "Live Filter".to_owned()
    } else {
        format!("{}/{}", state.matched_lines.len(), state.total_lines)
    };
    let accent = gpui::rgb(t.ansi[2]);

    div()
        .id("edda-live-filter-bar")
        .absolute()
        .top(px(TITLEBAR_HEIGHT + 10.0))
        .right(px(14.0))
        .w(px(360.0))
        .h(px(38.0))
        .px(px(10.0))
        .rounded(px(9.0))
        .bg(t.tab_active_hsla())
        .border_1()
        .border_color(accent)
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
        .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
        .child(
            div()
                .px(px(5.0))
                .py(px(1.5))
                .rounded(px(4.0))
                .bg(gpui::Hsla::from(accent).opacity(0.18))
                .text_size(px(10.0))
                .font_weight(FontWeight::BOLD)
                .text_color(accent)
                .child("FILTER"),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .overflow_hidden()
                .text_size(px(13.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.fg_hsla())
                .child(state.input.render_styled(Some("Filtrar líneas en vivo..."), false, t)),
        )
        .child(
            div()
                .flex_shrink_0()
                .text_size(px(11.0))
                .text_color(if !query_empty && state.matched_lines.is_empty() {
                    t.danger_hsla()
                } else {
                    t.muted_hsla()
                })
                .child(SharedString::from(count_label)),
        )
        .child(
            div()
                .id("filter-close")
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
                    cx.listener(|this, _, _, cx| {
                        cx.stop_propagation();
                        this.live_filter = None;
                        cx.notify();
                    }),
                )
                .child("×"),
        )
}
