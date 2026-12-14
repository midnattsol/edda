//! Shared row, segmented control, and switch primitives for the Settings screen.

use gpui::{
    AnyElement, Context, Div, FontWeight, InteractiveElement, IntoElement, MouseButton,
    ParentElement, SharedString, StatefulInteractiveElement, Styled, deferred, div, px,
};

use crate::app::EddaApp;

use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::{backdrop, radius, space, text};

use super::SettingsDropdown;

pub(super) fn row_shell(
    label: &'static str,
    hint: Option<&'static str>,
    control: AnyElement,
    is_last: bool,
    t: Theme,
) -> Div {
    let mut left = div().min_w_0().flex().flex_col().gap(space::xxs()).child(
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
        .flex_shrink_0()
        .min_h(px(52.0))
        .py(space::md())
        .flex()
        .items_center()
        .justify_between()
        .flex_wrap()
        .gap_x(space::md())
        .gap_y(space::xs())
        .child(left)
        .child(control);
    if !is_last {
        row = row.border_b_1().border_color(t.border_hsla().opacity(0.45));
    }
    row
}

pub(super) use crate::ui::ds::controls::{seg_btn, seg_group, toggle_btn};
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
    row: isize,
    trigger_id: &'static str,
    menu_id: &'static str,
    state: &super::SettingsOverlayState,
    kind: SettingsDropdown,
    trigger_content: AnyElement,
    menu_items: Vec<AnyElement>,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> AnyElement {
    let open = state.open_dropdown == Some(kind);
    let mut root = div()
        .relative()
        .flex_shrink_0()
        .child(ds::controls::dropdown(
            row,
            trigger_id,
            trigger_content,
            open,
            t,
            cx.listener(move |this, _, _, cx| {
                cx.stop_propagation();
                this.open_settings_dropdown(kind, cx);
            }),
        ));
    if open {
        let mut menu = ds::popover_shell(menu_id, t)
            .w(px(224.))
            .max_h(px(240.))
            .overflow_y_scroll()
            .track_scroll(&state.option_scroll)
            .p(space::xs())
            .gap(space::xxs());
        for (idx, content) in menu_items.into_iter().enumerate() {
            let highlighted = idx == state.highlighted;
            menu = menu.child(
                div()
                    .id((menu_id, idx))
                    .flex_shrink_0()
                    .h(px(28.))
                    .flex()
                    .items_center()
                    .px(space::md())
                    .rounded(radius::sm())
                    .cursor_pointer()
                    .bg(if highlighted {
                        t.accent_hsla().opacity(0.2)
                    } else {
                        backdrop::transparent()
                    })
                    .hover(move |s| s.bg(t.tab_hover_hsla()))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.choose_settings_option(kind, idx, window, cx);
                        }),
                    )
                    .child(content),
            );
        }
        root = root.child(
            deferred(
                gpui::anchored()
                    .offset(gpui::point(px(0.), px(34.)))
                    .snap_to_window_with_margin(space::md())
                    .child(menu),
            )
            .with_priority(1),
        );
    }
    root.into_any_element()
}

pub(super) fn dropdown_option(active: bool, content: AnyElement, t: Theme) -> AnyElement {
    div()
        .flex()
        .w_full()
        .items_center()
        .justify_between()
        .child(div().min_w_0().overflow_hidden().child(content))
        .child(
            div()
                .text_size(text::xs())
                .text_color(t.accent_hsla())
                .child(if active { "✓" } else { "" }),
        )
        .into_any_element()
}
