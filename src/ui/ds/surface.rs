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
        .px(space::md())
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
        .max_w_full()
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

/// Assign the same tab index to all controls on a row. Include separators in
/// the count so the focused index also addresses the scroll container's child.
#[derive(Default)]
pub struct MenuRows(std::cell::Cell<isize>);
impl MenuRows {
    pub fn next(&self) -> isize {
        let row = self.0.get();
        self.0.set(row + 1);
        row
    }
    pub fn separator(&self, theme: Theme) -> Div {
        self.next();
        divider(theme)
    }
}

pub fn follow_focus(scroll: &gpui::ScrollHandle, window: &Window, cx: &App) {
    if let Some(focus) = window.focused(cx)
        && let Ok(row) = usize::try_from(focus.tab_index)
        && row < scroll.children_count()
    {
        scroll.scroll_to_item(row);
    }
}

/// Menu rows share keyboard activation, disabled state and destructive styling.
pub fn menu_row(
    index: isize,
    id: impl Into<ElementId>,
    enabled: bool,
    danger: bool,
    t: Theme,
) -> Stateful<Div> {
    let row = div()
        .id(id)
        .h(px(28.))
        .flex_shrink_0()
        .px(space::md())
        .rounded(radius::md())
        .flex()
        .items_center()
        .justify_between()
        .gap(space::md())
        .text_size(text::md())
        .font_weight(FontWeight::MEDIUM);
    if !enabled {
        return row.text_color(t.fg_hsla().opacity(0.35));
    }
    let bg = if danger {
        t.danger_hsla()
    } else {
        t.border_hsla()
    };
    let fg = if danger {
        t.on_danger_hsla()
    } else {
        t.fg_hsla()
    };
    row.tab_index(index)
        .cursor_pointer()
        .text_color(if danger { t.danger_hsla() } else { t.fg_hsla() })
        .hover(move |s| s.bg(bg).text_color(fg))
        .focus(move |s| s.bg(t.accent_hsla()).text_color(t.bar_hsla()))
}

/// Horizontal 1px divider line for menus and modals.
pub fn divider(t: Theme) -> Div {
    div()
        .flex_shrink_0()
        .h(px(1.0))
        .w_full()
        .my(space::xs())
        .bg(t.border_hsla().opacity(0.75))
}

/// Number of complete rows that fit below the header and above the footer.
pub fn visible_rows(height: f32, chrome: f32, stride: f32, limit: usize) -> usize {
    (((height - chrome) / stride) as usize).clamp(1, limit)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn short_lists_fit_the_viewport_and_never_lose_the_selection() {
        for h in [320., 420., 520., 760.] {
            let count = visible_rows(h, 192., 36., 9);
            assert!((1..=9).contains(&count));
            assert!(192. + count as f32 * 36. <= h);
        }
        assert_eq!(visible_rows(100., 192., 36., 9), 1);
    }
}
