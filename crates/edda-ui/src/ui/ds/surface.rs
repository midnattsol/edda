//! Shared modal, popover, tooltip, and surface container primitives for Edda's Design System.

use gpui::{
    Animation, AnimationExt, AnyView, App, AppContext, Context, Div, ElementId, FontWeight,
    InteractiveElement, IntoElement, MouseButton, ParentElement, Pixels, Render, SharedString,
    Stateful, StatefulInteractiveElement, Styled, Window, div, px,
};

use crate::theme::Theme;

use super::tokens::{TITLEBAR_HEIGHT, backdrop, radius, shadow, space, text};

pub fn fade_in(id: &'static str, panel: Stateful<Div>) -> impl IntoElement {
    panel.with_animation(
        id,
        Animation::new(std::time::Duration::from_millis(140)),
        |panel, progress| panel.opacity(1. - (1. - progress).powi(3)),
    )
}

struct DsTooltip {
    text: SharedString,
    t: Theme,
}

impl Render for DsTooltip {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let box_el = div()
            .px(space::md())
            .py(space::xs())
            .rounded(radius::md())
            .bg(self.t.bar_hsla())
            .border_1()
            .border_color(self.t.border_hsla())
            .shadow(shadow::popover())
            .text_size(text::xs())
            .font_weight(FontWeight::MEDIUM)
            .text_color(self.t.fg_hsla());

        if self.text.contains('\n') {
            let mut col = box_el
                .w(px(296.0))
                .px(space::lg())
                .text_size(text::lg())
                .py(space::sm())
                .flex()
                .flex_col()
                .gap(space::xs());
            for (idx, line) in self.text.split('\n').enumerate() {
                col = col.child(
                    div()
                        .flex_shrink_0()
                        .line_height(px(18.0))
                        .text_color(if idx == 0 {
                            self.t.fg_hsla()
                        } else {
                            self.t.muted_hsla()
                        })
                        .font_weight(if idx == 0 {
                            FontWeight::SEMIBOLD
                        } else {
                            FontWeight::NORMAL
                        })
                        .child(SharedString::from(line.to_owned())),
                );
            }
            col
        } else {
            box_el
                .line_height(px(16.0))
                .whitespace_nowrap()
                .child(self.text.clone())
        }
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

/// Display cached text immediately while a background lookup refreshes it.
pub(in crate::ui) fn updating_tooltip(
    text: SharedString,
    t: Theme,
    refresh: impl Future<Output = SharedString> + 'static,
    cx: &mut App,
) -> AnyView {
    cx.new(move |cx: &mut Context<DsTooltip>| {
        cx.spawn(async move |tip, cx| {
            let next = refresh.await;
            let _ = tip.update(cx, |tip, cx| {
                if tip.text != next {
                    tip.text = next;
                    cx.notify();
                }
            });
        })
        .detach();
        DsTooltip { text, t }
    })
    .into()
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
        .bg(t.panel_hsla())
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
        .bg(t.panel_hsla())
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
        .focus(move |s| s.bg(t.border_hsla()))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MenuTrigger {
    Enter,
    Leave,
    Activate,
}

pub(crate) struct SubmenuLabel {
    pub(crate) id: &'static str,
    pub(crate) label: &'static str,
    pub(crate) value: String,
    pub(crate) open: bool,
}

/// A cascading menu trigger. Pointer entry and keyboard/click activation
/// open the same submenu. Only its child rows perform actions.
pub fn submenu_row<V: 'static>(
    index: isize,
    SubmenuLabel {
        id,
        label,
        value,
        open,
    }: SubmenuLabel,
    t: Theme,
    cx: &mut Context<V>,
    trigger: impl Fn(&mut V, MenuTrigger, &mut Context<V>) + Copy + 'static,
) -> Stateful<Div> {
    let mut row = menu_row(index, id, true, false, t);
    if open {
        row = row.bg(t.border_hsla());
    }
    row.child(div().min_w_0().truncate().child(label))
        .child(
            div()
                .flex()
                .items_center()
                .gap(space::md())
                .flex_shrink_0()
                .child(
                    div()
                        .text_size(text::base())
                        .opacity(0.75)
                        .max_w(px(112.))
                        .truncate()
                        .child(value),
                )
                .child(div().text_size(text::lg()).opacity(0.8).child("›")),
        )
        .on_hover(cx.listener(move |view, &inside, _, cx| {
            trigger(
                view,
                if inside {
                    MenuTrigger::Enter
                } else {
                    MenuTrigger::Leave
                },
                cx,
            );
        }))
        .on_click(cx.listener(move |view, _, _, cx| {
            cx.stop_propagation();
            trigger(view, MenuTrigger::Activate, cx);
        }))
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

pub fn floating_bar(id: &'static str, width: f32, has_error: bool, t: Theme) -> Stateful<Div> {
    let border_color = if has_error {
        t.danger_hsla()
    } else {
        t.accent_hsla()
    };
    div()
        .id(id)
        .absolute()
        .top(px(TITLEBAR_HEIGHT + 10.0))
        .right(px(14.0))
        .w(px(width))
        .h(px(38.0))
        .px(space::md())
        .rounded(radius::lg())
        .bg(t.panel_hsla())
        .border_1()
        .border_color(border_color.opacity(0.35))
        .shadow(shadow::popover())
        .flex()
        .items_center()
        .gap(space::md())
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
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
