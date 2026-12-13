//! Compact Mission Control toolbar/filter pills, keycap hints, and status badges.

use gpui::{
    FontWeight, Hsla, InteractiveElement, IntoElement, MouseButton, ParentElement, SharedString,
    Styled, div, px,
};

use crate::theme::Theme;
use crate::ui::ds::backdrop;

pub(super) fn kbd_chip(key: &'static str, mono_font: SharedString, t: Theme) -> impl IntoElement {
    div()
        .px(px(5.0))
        .py(px(1.5))
        .rounded(px(4.0))
        .bg(t.tab_active_hsla().opacity(0.95))
        .border_1()
        .border_color(t.border_hsla().opacity(0.75))
        .font_family(mono_font)
        .text_size(px(10.0))
        .font_weight(FontWeight::MEDIUM)
        .text_color(t.fg_hsla().opacity(0.82))
        .child(key)
}

pub(super) fn shortcut_hint(
    key: &'static str,
    label: &'static str,
    mono_font: SharedString,
    t: Theme,
) -> impl IntoElement {
    div()
        .flex()
        .items_center()
        .gap(px(5.0))
        .child(kbd_chip(key, mono_font, t))
        .child(
            div()
                .text_size(px(10.5))
                .text_color(t.muted_hsla().opacity(0.9))
                .child(label),
        )
}

pub(super) fn toolbar_toggle(
    id: impl Into<gpui::ElementId>,
    label: String,
    active: bool,
    t: Theme,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    let accent = t.accent_hsla();
    div()
        .id(id)
        .h(px(22.0))
        .px(px(8.0))
        .rounded(px(5.0))
        .bg(if active {
            accent.opacity(0.20)
        } else {
            backdrop::transparent()
        })
        .hover(move |s| {
            s.bg(if active {
                accent.opacity(0.26)
            } else {
                t.fg_hsla().opacity(0.08)
            })
        })
        .cursor_pointer()
        .flex()
        .items_center()
        .text_size(px(10.5))
        .font_weight(if active {
            FontWeight::SEMIBOLD
        } else {
            FontWeight::MEDIUM
        })
        .text_color(if active {
            accent
        } else {
            t.muted_hsla()
        })
        .on_mouse_down(MouseButton::Left, on_click)
        .child(SharedString::from(label))
}

pub(super) fn filter_pill(
    id: impl Into<gpui::ElementId>,
    label: String,
    dot_color: Option<Hsla>,
    color: Hsla,
    active: bool,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    let mut pill = div()
        .id(id)
        .px(px(8.5))
        .py(px(3.0))
        .rounded(px(999.0))
        .bg(if active {
            color.opacity(0.20)
        } else {
            color.opacity(0.08)
        })
        .border_1()
        .border_color(if active {
            color.opacity(0.65)
        } else {
            color.opacity(0.22)
        })
        .hover(move |s| {
            s.bg(color.opacity(if active { 0.25 } else { 0.15 }))
                .border_color(color.opacity(if active { 0.80 } else { 0.42 }))
        })
        .cursor_pointer()
        .flex()
        .items_center()
        .gap(px(5.0))
        .text_size(px(10.5))
        .font_weight(if active {
            FontWeight::SEMIBOLD
        } else {
            FontWeight::MEDIUM
        })
        .text_color(if active { color } else { color.opacity(0.9) })
        .on_mouse_down(MouseButton::Left, on_click);

    if let Some(dot) = dot_color {
        pill = pill.child(div().w(px(6.0)).h(px(6.0)).rounded_full().bg(dot));
    }

    pill.child(SharedString::from(label))
}

pub(super) fn status_badge(label: String, color: Hsla) -> impl IntoElement {
    div()
        .px(px(7.5))
        .py(px(2.0))
        .rounded(px(999.0))
        .bg(color.opacity(0.15))
        .border_1()
        .border_color(color.opacity(0.45))
        .flex()
        .items_center()
        .gap(px(5.0))
        .text_size(px(10.0))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(color)
        .child(div().w(px(5.5)).h(px(5.5)).rounded_full().bg(color))
        .child(SharedString::from(label))
}

