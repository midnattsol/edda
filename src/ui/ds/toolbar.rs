//! Compact toolbar/filter pills, keycap hints, and status badges.

use gpui::{
    FontWeight, Hsla, InteractiveElement, IntoElement, MouseButton, ParentElement, SharedString,
    Styled, div, px,
};

use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::backdrop;

pub(crate) fn kbd_chip(key: &'static str, mono_font: SharedString, t: Theme) -> impl IntoElement {
    ds::shortcut_badge(key, mono_font, true, t)
}

/// Inline hint for a quiet footer, with the key slightly brighter than its label.
pub fn shortcut_hint(key: &'static str, label: &'static str, t: Theme) -> gpui::Div {
    div()
        .flex()
        .flex_shrink_0()
        .items_center()
        .gap(ds::space::sm())
        .text_size(ds::text::xs())
        .whitespace_nowrap()
        .child(
            div()
                .text_color(t.fg_hsla())
                .font_weight(FontWeight::MEDIUM)
                .child(key),
        )
        .child(div().text_color(t.muted_hsla()).child(label))
}

/// Aligned label and shortcut columns in a keyboard reference.
pub fn shortcut_group(
    title: &'static str,
    items: &[(&'static str, &'static str)],
    t: Theme,
) -> gpui::Div {
    let mut group = div().flex().flex_col().flex_shrink_0().min_w_0().child(
        div()
            .pb(ds::space::sm())
            .text_size(ds::text::xs())
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(t.muted_hsla())
            .child(title),
    );
    for &(key, label) in items {
        group = group.child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(ds::space::md())
                .h(px(26.))
                .text_size(ds::text::base())
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .text_color(t.fg_hsla())
                        .child(label),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .text_size(ds::text::xs())
                        .text_color(t.muted_hsla())
                        .font_weight(FontWeight::MEDIUM)
                        .child(key),
                ),
        );
    }
    group
}

pub fn toggle(
    id: impl Into<gpui::ElementId>,
    active: bool,
    accent: Hsla,
    t: Theme,
) -> gpui::Stateful<gpui::Div> {
    div()
        .id(id)
        .h(px(22.))
        .px(ds::space::sm())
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
        .justify_center()
        .text_size(ds::text::xs())
        .font_weight(if active {
            FontWeight::SEMIBOLD
        } else {
            FontWeight::MEDIUM
        })
        .text_color(if active { accent } else { t.muted_hsla() })
}

pub fn toolbar_toggle(
    id: impl Into<gpui::ElementId>,
    label: String,
    active: bool,
    t: Theme,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    toggle(id, active, t.accent_hsla(), t)
        .px(ds::space::md())
        .on_mouse_down(MouseButton::Left, on_click)
        .child(SharedString::from(label))
}

pub(crate) fn filter_pill(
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
        pill = pill.child(ds::status_dot(dot, 6.));
    }

    pill.child(SharedString::from(label))
}

pub(crate) fn status_badge(label: String, color: Hsla) -> impl IntoElement {
    ds::tinted_badge(label, color).rounded(ds::radius::pill())
}
