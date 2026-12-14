//! Keyboard-accessible switches, segmented buttons and dropdowns.
use super::{backdrop, radius, space, text};
use crate::theme::Theme;
use gpui::prelude::FluentBuilder;
use gpui::{
    AnyElement, Div, FontWeight, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, px,
};
pub(crate) fn seg_group(t: Theme) -> Div {
    div()
        .p(space::xxs())
        .rounded(radius::md())
        .bg(t.bar_hsla())
        .border_1()
        .border_color(t.border_hsla().opacity(0.75))
        .flex()
        .items_center()
        .gap(space::xxs())
}

pub(crate) fn seg_btn(
    row: isize,
    id: impl Into<gpui::ElementId>,
    label: impl Into<SharedString>,
    active: bool,
    t: Theme,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .h(px(24.0))
        .px(space::md())
        .rounded(radius::sm())
        .bg(if active {
            t.tab_active_hsla()
        } else {
            backdrop::transparent()
        })
        .border_1()
        .border_color(if active {
            t.border_hsla().opacity(0.9)
        } else {
            backdrop::transparent()
        })
        .cursor_pointer()
        .flex()
        .items_center()
        .text_size(text::xs())
        .font_weight(if active {
            FontWeight::SEMIBOLD
        } else {
            FontWeight::MEDIUM
        })
        .text_color(if active {
            t.fg_hsla()
        } else {
            t.fg_hsla().opacity(0.70)
        })
        .hover(move |s| if active { s } else { s.text_color(t.fg_hsla()) })
        .tab_index(row)
        .focus(move |s| {
            s.border_color(t.accent_hsla())
                .bg(t.accent_hsla().opacity(0.35))
        })
        .on_click(on_click)
        .child(label.into())
}

pub(crate) fn toggle_btn(
    row: isize,
    id: &'static str,
    enabled: bool,
    t: Theme,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> AnyElement {
    let accent = t.accent_hsla();
    div()
        .id(id)
        .w(px(40.0))
        .h(px(22.0))
        .px(px(3.0))
        .rounded(radius::pill())
        .bg(if enabled {
            accent.opacity(0.85)
        } else {
            t.bar_hsla()
        })
        .border_1()
        .border_color(if enabled { accent } else { t.border_hsla() })
        .cursor_pointer()
        .flex()
        .items_center()
        .justify_end()
        .when(!enabled, |d| d.justify_start())
        .tab_index(row)
        .focus(move |s| {
            s.border_color(t.accent_hsla())
                .bg(t.accent_hsla().opacity(0.35))
        })
        .on_click(on_click)
        .child(
            div()
                .w(px(14.0))
                .h(px(14.0))
                .rounded(radius::pill())
                .bg(if enabled {
                    t.bar_hsla()
                } else {
                    t.muted_hsla()
                }),
        )
        .into_any_element()
}

pub(crate) const DROPDOWN_WIDTH: f32 = 200.0;

pub fn dropdown(
    row: isize,
    id: &'static str,
    content: AnyElement,
    is_open: bool,
    t: Theme,
    click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> gpui::Stateful<Div> {
    div()
        .id(id)
        .tab_index(row)
        .w(px(DROPDOWN_WIDTH))
        .h(px(30.))
        .px(space::md())
        .rounded(radius::md())
        .bg(t.bar_hsla())
        .border_1()
        .border_color(if is_open {
            t.accent_hsla()
        } else {
            t.border_hsla()
        })
        .hover(move |s| s.border_color(t.muted_hsla()))
        .focus(move |s| s.border_color(t.accent_hsla()).bg(t.tab_hover_hsla()))
        .cursor_pointer()
        .flex()
        .items_center()
        .gap(space::sm())
        .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_click(click)
        .child(
            div()
                .flex_1()
                .min_w_0()
                .overflow_hidden()
                .flex()
                .justify_center()
                .child(content),
        )
        .child(
            div()
                .text_size(text::xs())
                .text_color(t.muted_hsla())
                .child(if is_open { "▴" } else { "▾" }),
        )
}

/// Common focused input surface for command, history and SSH dialogs.
pub fn text_field(t: Theme) -> Div {
    div()
        .h(px(36.))
        .flex_shrink_0()
        .px(space::md())
        .rounded(radius::md())
        .bg(t.bar_hsla())
        .border_1()
        .border_color(t.accent_hsla().opacity(0.75))
        .flex()
        .items_center()
        .gap(space::md())
        .overflow_hidden()
        .text_size(text::lg())
        .text_color(t.fg_hsla())
}
