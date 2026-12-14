//! Compact Mission Control toolbar/filter pills, keycap hints, and status badges.

use gpui::{
    FontWeight, Hsla, InteractiveElement, IntoElement, MouseButton, ParentElement, SharedString,
    Styled, div, px,
};

use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::backdrop;

pub(super) fn kbd_chip(key: &'static str, mono_font: SharedString, t: Theme) -> impl IntoElement {
    ds::shortcut_badge(key, mono_font, true, t)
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
        .gap(ds::space::xs())
        .child(kbd_chip(key, mono_font, t))
        .child(
            div()
                .text_size(ds::text::xs())
                .text_color(t.muted_hsla())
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
        .px(ds::space::md())
        .rounded(ds::radius::md())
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
        .text_size(ds::text::xs())
        .font_weight(if active {
            FontWeight::SEMIBOLD
        } else {
            FontWeight::MEDIUM
        })
        .text_color(if active { accent } else { t.muted_hsla() })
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
        .px(ds::space::md())
        .py(ds::space::xs())
        .rounded(ds::radius::pill())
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
        .gap(ds::space::xs())
        .text_size(ds::text::xs())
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
    ds::tinted_badge(label, color).rounded(ds::radius::pill())
}
