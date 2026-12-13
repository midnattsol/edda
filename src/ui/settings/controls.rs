//! Shared row, segmented control, and switch primitives for the Settings screen.

use gpui::{
    AnyElement, Context, Div, FontWeight, InteractiveElement, IntoElement, MouseButton,
    ParentElement, SharedString, StatefulInteractiveElement, Styled, deferred, div, px,
};

use crate::app::EddaApp;
use crate::i18n::Language;
use crate::theme::Theme;
use crate::ui::ds::{backdrop, radius, shadow, space, text};

use super::SettingsDropdown;

pub(super) fn row_shell(
    label: &'static str,
    hint: Option<&'static str>,
    control: AnyElement,
    is_last: bool,
    t: Theme,
) -> Div {
    let mut left = div().flex().flex_col().gap(px(2.0)).child(
        div()
            .text_size(text::lg())
            .font_weight(FontWeight::MEDIUM)
            .text_color(t.fg_hsla())
            .child(label),
    );
    if let Some(sub) = hint {
        left = left.child(
            div()
                .text_size(text::xs())
                .text_color(t.fg_hsla().opacity(0.65))
                .child(sub),
        );
    }
    let mut row = div()
        .min_h(px(52.0))
        .py(px(10.0))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(20.0))
        .child(left)
        .child(control);
    if !is_last {
        row = row
            .border_b_1()
            .border_color(t.border_hsla().opacity(0.45));
    }
    row
}

pub(super) fn seg_group(t: Theme) -> Div {
    div()
        .p(px(2.0))
        .rounded(radius::md())
        .bg(t.bar_hsla())
        .border_1()
        .border_color(t.border_hsla().opacity(0.75))
        .flex()
        .items_center()
        .gap(px(2.0))
}

pub(super) fn seg_btn(
    id: impl Into<gpui::ElementId>,
    label: impl Into<SharedString>,
    active: bool,
    t: Theme,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .h(px(24.0))
        .px(px(10.0))
        .rounded(radius::sm())
        .bg(if active {
            t.tab_active_hsla()
        } else {
            backdrop::transparent()
        })
        .border_1()
        .border_color(if active {
            t.border_hsla().opacity(0.9)
        } else {
            backdrop::transparent()
        })
        .cursor_pointer()
        .flex()
        .items_center()
        .text_size(text::xs())
        .font_weight(if active {
            FontWeight::SEMIBOLD
        } else {
            FontWeight::MEDIUM
        })
        .text_color(if active {
            t.fg_hsla()
        } else {
            t.fg_hsla().opacity(0.70)
        })
        .hover(move |s| {
            if active {
                s
            } else {
                s.text_color(t.fg_hsla())
            }
        })
        .on_mouse_down(MouseButton::Left, on_click)
        .child(label.into())
}

pub(super) fn toggle_btn(
    id: &'static str,
    enabled: bool,
    _lang: Language,
    t: Theme,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> AnyElement {
    let accent = t.accent_hsla();
    div()
        .id(id)
        .w(px(40.0))
        .h(px(22.0))
        .px(px(3.0))
        .rounded(radius::pill())
        .bg(if enabled {
            accent.opacity(0.85)
        } else {
            t.bar_hsla()
        })
        .border_1()
        .border_color(if enabled {
            accent
        } else {
            t.border_hsla()
        })
        .cursor_pointer()
        .flex()
        .items_center()
        .justify_end()
        .when(!enabled, |d| d.justify_start())
        .on_mouse_down(MouseButton::Left, on_click)
        .child(
            div()
                .w(px(14.0))
                .h(px(14.0))
                .rounded(radius::pill())
                .bg(if enabled { t.bar_hsla() } else { t.muted_hsla() }),
        )
        .into_any_element()
}

pub(super) const DROPDOWN_WIDTH: f32 = 200.0;

pub(super) fn plain_label(
    label: impl Into<SharedString>,
    weight: FontWeight,
    fg: gpui::Hsla,
) -> AnyElement {
    div()
        .text_size(text::base())
        .font_weight(weight)
        .text_color(fg)
        .child(label.into())
        .into_any_element()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn dropdown_control(
    trigger_id: &'static str,
    menu_id: &'static str,
    is_open: bool,
    kind: SettingsDropdown,
    trigger_content: AnyElement,
    menu_items: Vec<AnyElement>,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> AnyElement {
    let mut root = div().relative().child(
        div()
            .id(trigger_id)
            .w(px(DROPDOWN_WIDTH))
            .h(px(30.0))
            .px(px(10.0))
            .rounded(radius::md())
            .bg(t.bar_hsla())
            .border_1()
            .border_color(if is_open {
                t.accent_hsla().opacity(0.8)
            } else {
                t.border_hsla().opacity(0.85)
            })
            .hover(move |s| s.border_color(t.accent_hsla().opacity(0.6)))
            .cursor_pointer()
            .flex()
            .items_center()
            .justify_between()
            .gap(space::sm())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    if let Some(st) = this.settings_overlay.as_mut() {
                        st.open_dropdown = if st.open_dropdown == Some(kind) {
                            None
                        } else {
                            Some(kind)
                        };
                        cx.notify();
                    }
                }),
            )
            .child(div().w(px(14.0)).flex_shrink_0())
            .child(
                div()
                    .flex_1()
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(trigger_content),
            )
            .child(
                div()
                    .w(px(14.0))
                    .flex_shrink_0()
                    .flex()
                    .justify_end()
                    .text_size(text::xs())
                    .text_color(t.muted_hsla())
                    .child(if is_open { "▴" } else { "▾" }),
            ),
    );

    if is_open {
        let mut menu = div()
            .id(menu_id)
            .occlude()
            .absolute()
            .top(px(34.0))
            .right_0()
            .w(px(DROPDOWN_WIDTH))
            .max_h(px(260.0))
            .overflow_y_scroll()
            .p(px(4.0))
            .rounded(radius::md())
            .bg(t.tab_active_hsla())
            .border_1()
            .border_color(t.border_hsla())
            .shadow(shadow::popover())
            .flex()
            .flex_col()
            .gap(px(2.0))
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation());
        for item in menu_items {
            menu = menu.child(item);
        }
        root = root.child(deferred(menu).with_priority(1));
    }

    root.into_any_element()
}

pub(super) fn dropdown_option(
    id: (&'static str, usize),
    active: bool,
    content: AnyElement,
    t: Theme,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> AnyElement {
    div()
        .id(id)
        .h(px(28.0))
        .px(px(12.0))
        .rounded(radius::sm())
        .bg(if active {
            t.accent_hsla().opacity(0.18)
        } else {
            backdrop::transparent()
        })
        .hover(move |s| s.bg(t.tab_hover_hsla()))
        .cursor_pointer()
        .flex()
        .items_center()
        .justify_between()
        .on_mouse_down(MouseButton::Left, on_click)
        .child(content)
        .child(
            div()
                .w(px(14.0))
                .flex_shrink_0()
                .flex()
                .justify_end()
                .text_size(text::xs())
                .text_color(t.accent_hsla())
                .child(if active { "✓" } else { "" }),
        )
        .into_any_element()
}

trait WhenExt: Sized {
    fn when(self, cond: bool, f: impl FnOnce(Self) -> Self) -> Self {
        if cond { f(self) } else { self }
    }
}
impl<T> WhenExt for T {}

