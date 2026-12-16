//! Searchable command, snippet, history and host pickers.
use super::{backdrop, controls, modal_shell, radius, space, text};
use crate::theme::Theme;
use gpui::{
    AnimationExt, Div, ElementId, FontWeight, InteractiveElement, IntoElement, ParentElement,
    Pixels, SharedString, Stateful, Styled, div, px, svg,
};

const SEARCH_ICON: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="black" stroke-width="1.5" stroke-linecap="round"><circle cx="7" cy="7" r="5"/><path d="m11 11 3 3"/></svg>"#;

pub fn backdrop(id: &'static str, top: Pixels) -> Stateful<Div> {
    super::modal_backdrop(id, false)
        .items_start()
        .justify_center()
        .pt(top)
}

pub fn panel(id: &'static str, width: Pixels, t: Theme) -> Stateful<Div> {
    modal_shell(id, width, t)
        .p(space::md())
        .border_color(backdrop::transparent())
        .gap(space::md())
}

pub fn search(t: Theme) -> Div {
    div()
        .h(px(36.))
        .px(space::md())
        .flex()
        .items_center()
        .gap(space::md())
        .overflow_hidden()
        .child(
            svg()
                .data(SEARCH_ICON)
                .size(space::xl())
                .flex_shrink_0()
                .text_color(t.muted_hsla()),
        )
        .text_size(text::xl())
        .font_weight(FontWeight::MEDIUM)
        .text_color(t.fg_hsla())
}

pub fn list() -> Div {
    div().flex().flex_col().gap(space::xxs()).overflow_hidden()
}

pub fn row(id: impl Into<ElementId>) -> Stateful<Div> {
    div()
        .id(id)
        .px(space::md())
        .rounded(radius::md())
        .flex()
        .items_center()
        .justify_between()
        .gap(space::md())
        .cursor_pointer()
}

/// Key the transition by result identity so filtering does not animate an unrelated row.
pub fn selection(
    row: Stateful<Div>,
    id: impl Into<ElementId>,
    selected: bool,
    t: Theme,
) -> impl IntoElement {
    let row = if selected {
        row
    } else {
        row.hover(move |s| s.bg(t.row_hover_hsla()))
    };
    row.with_spring(id, controls::transition(selected), move |row, level| {
        row.bg(t.row_selected_hsla().opacity(level.clamp(0., 1.)))
    })
}

pub fn footer(label: String, t: Theme) -> Div {
    div()
        .py(space::xs())
        .px(space::md())
        .text_size(text::xs())
        .text_color(t.muted_hsla())
        .child(SharedString::from(label))
}
