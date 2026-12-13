//! Shared modal, popover, tooltip, and surface container primitives for Edda's Design System.

use gpui::{
    AnyView, App, AppContext, Context, Div, ElementId, FontWeight, InteractiveElement, IntoElement,
    MouseButton, ParentElement, Pixels, Render, SharedString, Stateful, Styled, Window, div, px,
};

use crate::theme::Theme;

use super::tokens::{backdrop, radius, shadow, space, text};

struct DsTooltip {
    text: SharedString,
    t: Theme,
}

impl Render for DsTooltip {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .px(space::md())
            .py(space::xs())
            .rounded(radius::md())
            .bg(self.t.bar_hsla())
            .border_1()
            .border_color(self.t.border_hsla())
            .shadow(shadow::popover())
            .text_size(text::xs())
            .font_weight(FontWeight::MEDIUM)
            .text_color(self.t.fg_hsla())
            .whitespace_nowrap()
            .child(self.text.clone())
    }
}

/// Builds a GPUI `.tooltip(...)` callback displaying a crisp themed floating label.
pub fn tooltip(
    label: impl Into<SharedString>,
    t: Theme,
) -> impl Fn(&mut Window, &mut App) -> AnyView + 'static {
    let text: SharedString = label.into();
    move |_window: &mut Window, cx: &mut App| {
        let text = text.clone();
        cx.new(move |_| DsTooltip { text, t }).into()
    }
}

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
