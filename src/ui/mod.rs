//! Modular GPUI UI components for Edda.

pub mod context_menu;
pub mod history;
pub mod mission_control;
pub mod palette;
pub mod search_bar;
pub mod ssh;
pub mod terminal_view;
pub mod text_input;
pub mod titlebar;

use gpui::{FontWeight, IntoElement, ParentElement, ScrollDelta, SharedString, Styled, div, px};

use crate::theme::Theme;

/// Converts a GPUI mouse-wheel / trackpad `ScrollDelta` into discrete list-navigation steps
/// (positive = scroll down / next item, negative = scroll up / previous item).
pub fn scroll_delta_steps(delta: ScrollDelta) -> isize {
    match delta {
        ScrollDelta::Lines(pt) => {
            if pt.y == 0.0 {
                0
            } else {
                let rounded = -pt.y.round() as isize;
                if rounded == 0 {
                    if pt.y > 0.0 { -1 } else { 1 }
                } else {
                    rounded
                }
            }
        }
        ScrollDelta::Pixels(pt) => {
            let py = f32::from(pt.y);
            if py.abs() < 4.0 {
                0
            } else {
                let steps = -(py / 20.0).round() as isize;
                if steps == 0 {
                    if py > 0.0 { -1 } else { 1 }
                } else {
                    steps
                }
            }
        }
    }
}

/// Formats a configured shortcut spec (e.g. `"ctrl+shift+o"`) into a display badge (`"Ctrl+Shift+O"`).
pub fn format_shortcut(spec: &str) -> String {
    spec.split('+')
        .map(|part| match part.trim().to_ascii_lowercase().as_str() {
            "pageup" => "PgUp".to_owned(),
            "pagedown" => "PgDn".to_owned(),
            p => {
                let mut chars = p.chars();
                match chars.next() {
                    None => String::new(),
                    Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                }
            }
        })
        .collect::<Vec<_>>()
        .join("+")
}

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

#[cfg(test)]
mod tests {
    use gpui::{point, px};

    use super::{format_shortcut, scroll_delta_steps};

    #[test]
    fn formats_shortcuts_consistently() {
        assert_eq!(format_shortcut("ctrl+shift+o"), "Ctrl+Shift+O");
        assert_eq!(format_shortcut("ctrl+shift+space"), "Ctrl+Shift+Space");
        assert_eq!(format_shortcut("ctrl+shift+pageup"), "Ctrl+Shift+PgUp");
        assert_eq!(format_shortcut("ctrl+pagedown"), "Ctrl+PgDn");
        assert_eq!(format_shortcut("ctrl+shift+,"), "Ctrl+Shift+,");
    }

    #[test]
    fn scroll_delta_steps_handles_lines_and_small_pixel_deltas() {
        assert_eq!(scroll_delta_steps(gpui::ScrollDelta::Lines(point(0.0, 0.0))), 0);
        assert_eq!(scroll_delta_steps(gpui::ScrollDelta::Lines(point(0.0, -1.0))), 1);
        assert_eq!(scroll_delta_steps(gpui::ScrollDelta::Lines(point(0.0, 0.3))), -1);
        assert_eq!(
            scroll_delta_steps(gpui::ScrollDelta::Pixels(point(px(0.0), px(-8.0)))),
            1
        );
        assert_eq!(
            scroll_delta_steps(gpui::ScrollDelta::Pixels(point(px(0.0), px(2.0)))),
            0
        );
    }
}
