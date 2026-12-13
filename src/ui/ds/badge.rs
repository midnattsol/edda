//! Reusable badge, status dot, and keycap primitives for Edda's Design System.

#![allow(dead_code)]

use gpui::{Div, FontWeight, Hsla, IntoElement, ParentElement, SharedString, Styled, div, px};

use crate::theme::Theme;

use super::tokens::{radius, space, text};

/// Shared monospace keycap badge used across context menus, command palette, and overlays.
pub fn shortcut_badge(
    shortcut: impl Into<SharedString>,
    mono_font: SharedString,
    enabled: bool,
    t: Theme,
) -> impl IntoElement {
    let fg = if enabled {
        t.fg_hsla().opacity(0.66)
    } else {
        t.fg_hsla().opacity(0.25)
    };
    div()
        .px(space::sm())
        .py(space::xxs())
        .rounded(radius::sm())
        .bg(t.bar_hsla().opacity(0.75))
        .font_family(mono_font)
        .text_size(text::xs())
        .font_weight(FontWeight::NORMAL)
        .text_color(fg)
        .child(shortcut.into())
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
