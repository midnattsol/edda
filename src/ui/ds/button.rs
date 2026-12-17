//! Reusable button and pill primitives for Edda's Design System.

use gpui::{
    ElementId, FontWeight, Hsla, InteractiveElement, ParentElement, SharedString, Stateful, Styled,
    div, px,
};

use crate::theme::Theme;

use super::tokens::{radius, space, text};

/// Visual tone for an action button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonTone {
    Neutral,
    Accent,
    Success,
    Warning,
    Danger,
    DangerSolid,
}

/// Compact action button with consistent padding, radius, hover state, and typography.
pub fn action_button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    tone: ButtonTone,
    t: Theme,
) -> Stateful<gpui::Div> {
    let (bg, border, fg, hover_bg, weight): (Hsla, Hsla, Hsla, Hsla, FontWeight) = match tone {
        ButtonTone::Neutral => (
            t.border_hsla(),
            t.border_hsla(),
            t.fg_hsla(),
            t.tab_hover_hsla(),
            FontWeight::MEDIUM,
        ),
        ButtonTone::Accent => (
            t.accent_hsla().opacity(0.22),
            t.accent_hsla().opacity(0.60),
            t.fg_hsla(),
            t.accent_hsla().opacity(0.32),
            FontWeight::MEDIUM,
        ),
        ButtonTone::Success => {
            let green = t.success_hsla();
            (
                green.opacity(0.22),
                green.opacity(0.75),
                green,
                green.opacity(0.32),
                FontWeight::BOLD,
            )
        }
        ButtonTone::Warning => {
            let amber = t.warning_hsla();
            (
                amber.opacity(0.14),
                amber.opacity(0.38),
                amber,
                amber.opacity(0.24),
                FontWeight::MEDIUM,
            )
        }
        ButtonTone::Danger => {
            let red = t.error_hsla();
            (
                red.opacity(0.14),
                red.opacity(0.45),
                red,
                red.opacity(0.24),
                FontWeight::NORMAL,
            )
        }
        ButtonTone::DangerSolid => (
            t.danger_hsla(),
            t.danger_hsla(),
            t.on_danger_hsla(),
            t.danger_hsla(),
            FontWeight::SEMIBOLD,
        ),
    };

    div()
        .id(id)
        .px(space::lg())
        .py(space::sm())
        .rounded(radius::md())
        .bg(bg)
        .border_1()
        .border_color(border)
        .flex()
        .items_center()
        .cursor_pointer()
        .text_size(text::base())
        .font_weight(weight)
        .text_color(fg)
        .hover(move |s| {
            let hovered = s.bg(hover_bg);
            if tone == ButtonTone::DangerSolid {
                hovered.border_color(fg)
            } else {
                hovered
            }
        })
        .child(label.into())
}

/// Compact header/toolbar button (smaller vertical padding than `action_button`).
pub fn compact_button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    tone: ButtonTone,
    t: Theme,
) -> Stateful<gpui::Div> {
    action_button(id, label, tone, t)
        .px(space::md())
        .py(px(3.0))
        .rounded(radius::md())
        .text_size(text::sm())
}

/// Clickable status indicator for persistent modes and active alerts.
pub fn status_pill(id: impl Into<ElementId>, color: Hsla) -> Stateful<gpui::Div> {
    div()
        .id(id)
        .h(px(24.))
        .px(space::md())
        .rounded(radius::pill())
        .bg(color.opacity(0.18))
        .border_1()
        .border_color(color.opacity(0.55))
        .hover(move |st| st.bg(color.opacity(0.26)))
        .flex()
        .items_center()
        .cursor_pointer()
        .text_size(text::xs())
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(color)
}

pub fn sidebar_action(id: &'static str, t: Theme) -> Stateful<gpui::Div> {
    quiet_action(id, t).w_full().h(px(32.))
}

/// Secondary actions on settings pages and toolbars.
pub fn quiet_action(id: impl Into<ElementId>, t: Theme) -> Stateful<gpui::Div> {
    div()
        .id(id)
        .h(px(30.))
        .text_size(text::base())
        .px(space::md())
        .rounded(radius::md())
        .border_1()
        .border_color(super::backdrop::transparent())
        .hover(move |s| s.bg(t.row_hover_hsla()).text_color(t.fg_hsla()))
        .cursor_pointer()
        .flex()
        .items_center()
        .font_weight(FontWeight::MEDIUM)
        .text_color(t.fg_hsla().opacity(0.9))
}

/// Secondary action button that preserves an explicit resting and hover hue (e.g. accent or danger).
pub fn quiet_action_tone(id: impl Into<ElementId>, tone: Hsla) -> Stateful<gpui::Div> {
    div()
        .id(id)
        .h(px(30.))
        .text_size(text::base())
        .px(space::md())
        .rounded(radius::md())
        .border_1()
        .border_color(super::backdrop::transparent())
        .hover(move |s| s.bg(tone.opacity(0.10)).text_color(tone))
        .cursor_pointer()
        .flex()
        .items_center()
        .font_weight(FontWeight::MEDIUM)
        .text_color(tone)
}

/// Keyboard focus stays visible even while the dialog is waiting to accept input.
pub(crate) fn confirmation_button(
    id: &'static str,
    label: impl Into<SharedString>,
    tone: ButtonTone,
    focused: bool,
    t: Theme,
) -> Stateful<gpui::Div> {
    let button = action_button(id, label, tone, t)
        .h(px(32.))
        .text_size(text::xl());
    if focused {
        button
            .border_2()
            .border_color(t.accent_hsla())
            .shadow(super::shadow::focus(t.accent_hsla()))
    } else {
        button
    }
}

pub(crate) fn dismiss_button(
    id: &'static str,
    label: &'static str,
    focused: bool,
    t: Theme,
) -> Stateful<gpui::Div> {
    let tone = if focused {
        ButtonTone::Accent
    } else {
        ButtonTone::Neutral
    };
    confirmation_button(id, label, tone, focused, t)
}
