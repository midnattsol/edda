//! Reusable badge, status dot, and keycap primitives for Edda's Design System.

use gpui::{Div, FontWeight, Hsla, IntoElement, ParentElement, SharedString, Styled, div, px};

use crate::theme::Theme;

use super::tokens::{radius, space, text};

/// Low-emphasis metadata on panel and selection backgrounds.
pub fn subtle_badge(label: impl Into<SharedString>, t: Theme) -> Div {
    div()
        .px(space::xs())
        .py(space::hairline())
        .rounded(radius::sm())
        .bg(t.keycap_hsla())
        .text_size(text::xxs())
        .text_color(t.muted_hsla())
        .child(label.into())
}

/// Shared monospace keycap for pickers and toolbar hints.
pub fn shortcut_badge(
    shortcut: impl Into<SharedString>,
    mono_font: SharedString,
    enabled: bool,
    t: Theme,
) -> impl IntoElement {
    let fg = if enabled {
        t.muted_hsla()
    } else {
        t.fg_hsla().opacity(0.25)
    };
    subtle_badge(shortcut, t)
        .px(space::sm())
        .py(space::xxs())
        .flex_shrink_0()
        .font_family(mono_font)
        .text_size(text::xs())
        .font_weight(FontWeight::NORMAL)
        .text_color(fg)
}

/// Compact tinted pill badge (used for AI grants, broadcast groups, diff baselines, status tags).
pub fn tinted_badge(label: impl Into<SharedString>, color: Hsla) -> Div {
    div()
        .px(space::sm())
        .py(space::xxs())
        .rounded(radius::sm())
        .bg(color.opacity(0.18))
        .border_1()
        .border_color(color.opacity(0.55))
        .text_size(text::xxs())
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(color)
        .whitespace_nowrap()
        .child(label.into())
}

/// Small circular status indicator dot.
pub fn status_dot(color: Hsla, size_px: f32) -> Div {
    div()
        .w(px(size_px))
        .h(px(size_px))
        .rounded(radius::pill())
        .flex_shrink_0()
        .bg(color)
}
