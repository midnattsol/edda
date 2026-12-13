//! Shared modal, popover, and surface container primitives for Edda's Design System.

use gpui::{Div, ElementId, InteractiveElement, MouseButton, Pixels, Stateful, Styled, div, px};

use crate::theme::Theme;

use super::tokens::{backdrop, radius, shadow, space};

/// Full-window modal backdrop scrim that blocks scroll propagation.
pub fn modal_backdrop(id: impl Into<ElementId>, heavy: bool) -> Stateful<Div> {
    div()
        .id(id)
        .absolute()
        .inset_0()
        .bg(if heavy {
            backdrop::modal()
        } else {
            backdrop::light()
        })
        .flex()
        .on_scroll(|_, _, cx| cx.stop_propagation())
}

/// Elevated dialog card shell with consistent background, border, radius, and shadow.
pub fn modal_shell(id: impl Into<ElementId>, width: Pixels, t: Theme) -> Stateful<Div> {
    div()
        .id(id)
        .w(width)
        .rounded(radius::xl())
        .bg(t.tab_active_hsla())
        .border_1()
        .border_color(t.border_hsla())
        .shadow(shadow::modal())
        .flex()
        .flex_col()
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
}

/// Floating popover / context menu container shell.
pub fn popover_shell(id: impl Into<ElementId>, t: Theme) -> Stateful<Div> {
    div()
        .id(id)
        .occlude()
        .rounded(radius::lg())
        .bg(t.tab_active_hsla())
        .border_1()
        .border_color(t.border_hsla())
        .shadow(shadow::popover())
        .py(space::xs())
        .flex()
        .flex_col()
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
}

/// Horizontal 1px divider line for menus and modals.
pub fn divider(t: Theme) -> Div {
    div()
        .h(px(1.0))
        .w_full()
        .my(space::xs())
        .bg(t.border_hsla().opacity(0.75))
}
