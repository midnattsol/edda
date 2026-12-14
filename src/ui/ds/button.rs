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

pub fn icon_btn(
    id: &'static str,
    label: String,
    icon: gpui::AnyElement,
    t: Theme,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl gpui::IntoElement {
    use gpui::StatefulInteractiveElement;
    div()
        .id(id)
        .tooltip(super::tooltip(label, t))
        .w(px(28.0))
        .h(px(26.0))
        .rounded(radius::md())
        .flex()
        .items_center()
        .justify_center()
        .cursor_pointer()
        .hover(move |s| s.bg(t.tab_hover_hsla()))
        .on_click(on_click)
        .child(icon)
}
