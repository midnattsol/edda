//! Integrated Wayland CSD titlebar with full-height connected tabs, split triggers, and window controls.

use gpui::{
    Context, Div, FontWeight, InteractiveElement, IntoElement, MouseButton, MouseDownEvent,
    ParentElement, SharedString, StatefulInteractiveElement, Styled, Window, WindowControlArea,
    div, px,
};

use crate::app::{EddaApp, TITLEBAR_HEIGHT};
use crate::pane::SplitAxis;
use crate::theme::Theme;

pub fn render(app: &EddaApp, t: Theme, cx: &mut Context<EddaApp>) -> Div {
    let mut tab_strip = div()
        .id("edda-tab-strip")
        .min_w_0()
        .h_full()
        .flex()
        .items_end()
        .overflow_x_scroll();

    for (idx, tab) in app.tabs.iter().enumerate() {
        let active = idx == app.active_tab;
        let next_is_active = idx + 1 == app.active_tab;
        let pane_count = tab.root.leaves().len();
        let base_title = app
            .snapshots
            .get(&tab.focused_pane)
            .map(|s| s.title.as_str())
            .unwrap_or("shell");
        let label = if pane_count > 1 {
            format!("{base_title} · {pane_count}")
        } else {
            base_title.to_owned()
        };

        let mut tab_el = div()
            .id(("edda-tab", tab.id))
            .h_full()
            .min_w(px(120.0))
            .max_w(px(220.0))
            .px(px(12.0))
            .flex()
            .items_center()
            .justify_between()
            .gap(px(10.0))
            .cursor_pointer()
            .text_size(px(12.0))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    this.select_tab(idx, window, cx);
                }),
            )
            .on_mouse_down(
                MouseButton::Middle,
                cx.listener(move |this, _, window, cx| {
                    cx.stop_propagation();
                    this.close_tab(idx, window);
                    cx.notify();
                }),
            );

        if active {
            tab_el = tab_el
                .bg(t.bg_hsla())
                .text_color(t.fg_hsla())
                .font_weight(FontWeight::MEDIUM)
                .border_r_1()
                .border_color(t.border_hsla())
                .child(
                    div()
                        .absolute()
                        .top_0()
                        .left_0()
                        .right_0()
                        .h(px(2.0))
                        .bg(t.accent_hsla()),
                );
            if idx > 0 {
                tab_el = tab_el.border_l_1();
            }
        } else {
            tab_el = tab_el
                .bg(t.bar_hsla())
                .text_color(t.muted_hsla())
                .border_b_1()
                .border_color(t.border_hsla())
                .hover(move |s| s.bg(t.tab_hover_hsla()).text_color(t.fg_hsla()));
            if !next_is_active {
                tab_el = tab_el.border_r_1();
            }
        }

        let tab_el = tab_el
            .relative()
            .child(div().w(px(18.0)).flex_shrink_0())
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .text_center()
                    .child(SharedString::from(label)),
            )
            .child(
                div()
                    .id(("edda-tab-close", tab.id))
                    .w(px(18.0))
                    .h(px(18.0))
                    .rounded(px(4.0))
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(px(12.0))
                    .text_color(t.muted_hsla())
                    .hover(move |s| s.bg(t.tab_hover_hsla()).text_color(t.danger_hsla()))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.close_tab(idx, window);
                            cx.notify();
                        }),
                    )
                    .child("×"),
            );
        tab_strip = tab_strip.child(tab_el);
    }

    let new_tab_btn = div()
        .h_full()
        .px(px(6.0))
        .border_b_1()
        .border_color(t.border_hsla())
        .flex()
        .items_center()
        .child(
            div()
                .id("edda-new-tab")
                .w(px(26.0))
                .h(px(26.0))
                .rounded(px(5.0))
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .text_size(px(15.0))
                .text_color(t.muted_hsla())
                .hover(move |s| s.bg(t.tab_hover_hsla()).text_color(t.fg_hsla()))
                .on_click(cx.listener(|this, _, window, cx| {
                    this.new_tab();
                    window.focus(&this.focus, cx);
                    cx.notify();
                }))
                .child("+"),
        );

    let drag_space = div()
        .flex_1()
        .min_w(px(32.0))
        .h_full()
        .border_b_1()
        .border_color(t.border_hsla())
        .window_control_area(WindowControlArea::Drag)
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, event: &MouseDownEvent, window, _| {
                if event.click_count == 2 {
                    this.titlebar_drag_origin = None;
                    window.zoom_window();
                } else {
                    this.titlebar_drag_origin = Some(event.position);
                }
            }),
        );

    let actions = div()
        .flex_shrink_0()
        .h_full()
        .border_b_1()
        .border_color(t.border_hsla())
        .flex()
        .items_center()
        .gap(px(4.0))
        .child(toolbar_pill(
            "edda-split-h",
            "◫",
            t,
            cx.listener(|this, _, window, cx| {
                this.split_active(SplitAxis::Horizontal);
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        ))
        .child(toolbar_pill(
            "edda-split-v",
            "⬓",
            t,
            cx.listener(|this, _, window, cx| {
                this.split_active(SplitAxis::Vertical);
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        ));

    let win_controls = div()
        .flex_shrink_0()
        .h_full()
        .pr(px(8.0))
        .pl(px(6.0))
        .border_b_1()
        .border_color(t.border_hsla())
        .flex()
        .items_center()
        .gap(px(2.0))
        .child(win_btn(
            "edda-win-min",
            "─",
            12.0,
            WindowControlArea::Min,
            false,
            t,
            cx.listener(|_, _, window, _| window.minimize_window()),
        ))
        .child(win_btn(
            "edda-win-max",
            "□",
            11.0,
            WindowControlArea::Max,
            false,
            t,
            cx.listener(|_, _, window, _| window.zoom_window()),
        ))
        .child(win_btn(
            "edda-win-close",
            "×",
            14.0,
            WindowControlArea::Close,
            true,
            t,
            cx.listener(|_, _, window, _| window.remove_window()),
        ));

    div()
        .h(px(TITLEBAR_HEIGHT))
        .w_full()
        .bg(t.bar_hsla())
        .flex()
        .items_center()
        .child(tab_strip)
        .child(new_tab_btn)
        .child(drag_space)
        .child(actions)
        .child(win_controls)
}

fn toolbar_pill(
    id: &'static str,
    label: &'static str,
    t: Theme,
    on_click: impl Fn(&gpui::ClickEvent, &mut Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .h(px(24.0))
        .px(px(8.0))
        .rounded(px(6.0))
        .flex()
        .items_center()
        .justify_center()
        .cursor_pointer()
        .text_size(px(11.0))
        .text_color(t.muted_hsla())
        .hover(move |s| s.bg(t.tab_hover_hsla()).text_color(t.fg_hsla()))
        .on_click(on_click)
        .child(label)
}

fn win_btn(
    id: &'static str,
    glyph: &'static str,
    text_px: f32,
    area: WindowControlArea,
    danger: bool,
    t: Theme,
    on_click: impl Fn(&gpui::ClickEvent, &mut Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .w(px(28.0))
        .h(px(26.0))
        .rounded(px(6.0))
        .flex()
        .items_center()
        .justify_center()
        .cursor_pointer()
        .text_size(px(text_px))
        .text_color(t.muted_hsla())
        .hover(move |s| {
            if danger {
                s.bg(t.danger_hsla()).text_color(t.bar_hsla())
            } else {
                s.bg(t.tab_hover_hsla()).text_color(t.fg_hsla())
            }
        })
        .window_control_area(area)
        .on_click(on_click)
        .child(glyph)
}
