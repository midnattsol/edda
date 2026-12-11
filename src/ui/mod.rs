//! Modular GPUI UI components for Edda.

pub mod context_menu;
pub mod palette;
pub mod search_bar;
pub mod terminal_view;
pub mod titlebar;

use gpui::{FontWeight, IntoElement, ParentElement, SharedString, Styled, div, px};

use crate::theme::Theme;

/// Shared monospace keycap badge used consistently across context menu and command palette.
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
        .px(px(6.0))
        .py(px(2.0))
        .rounded(px(4.0))
        .bg(t.bar_hsla().opacity(0.75))
        .font_family(mono_font)
        .text_size(px(11.0))
        .font_weight(FontWeight::NORMAL)
        .text_color(fg)
        .child(shortcut.into())
}
