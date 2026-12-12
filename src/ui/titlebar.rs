//! Integrated Wayland CSD titlebar with full-height connected tabs, inline tab rename,
//! broadcast/zoom indicators, geometric split icons, and GNOME-style circular window controls.

use gpui::{
    AnyElement, AppContext, Context, Div, FontWeight, InteractiveElement, IntoElement, MouseButton,
    MouseDownEvent, ParentElement, Render, SharedString, StatefulInteractiveElement, Styled,
    Window, WindowControlArea, div, px, relative,
};

use crate::app::{
    BroadcastMode, EddaApp, RenameTarget, TITLEBAR_HEIGHT, TabGroupId, group_color,
    tab_group_color,
};
use crate::pane::SplitAxis;
use crate::theme::Theme;
use crate::ui::context_menu::ContextMenuTarget;

#[derive(Clone, Copy)]
struct TabDrag(usize);

struct TabDragPreview {
    label: SharedString,
    theme: Theme,
}

impl Render for TabDragPreview {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .px(px(12.0))
            .py(px(5.0))
            .rounded(px(6.0))
            .bg(self.theme.tab_active_hsla())
            .border_1()
            .border_color(self.theme.accent_hsla())
            .text_size(px(12.0))
            .font_weight(FontWeight::MEDIUM)
            .text_color(self.theme.fg_hsla())
            .child(self.label.clone())
    }
}

pub fn render(app: &EddaApp, t: Theme, cx: &mut Context<EddaApp>) -> Div {
    let mut tab_strip = div()
        .id("edda-tab-strip")
        .min_w_0()
        .h_full()
        .flex()
        .items_end()
        .overflow_x_scroll();

    let mut prev_group: Option<TabGroupId> = None;
    let mut waiting_count = 0usize;

    for (idx, tab) in app.tabs.iter().enumerate() {
        if idx != app.active_tab && tab.needs_attention {
            waiting_count += 1;
        }
        let group_info = tab.group_id.and_then(|gid| app.tab_group(gid));

        // Emit Chrome-style group header pill once at the start of each contiguous group.
        if let Some(group) = group_info
            && prev_group != Some(group.id)
        {
            let gid = group.id;
            let g_color = tab_group_color(group.color_idx, t);
            let renaming_group_input = app
                .renaming
                .as_ref()
                .filter(|(target, _)| *target == RenameTarget::Group(gid))
                .map(|(_, input)| input);
            let is_renaming_group = renaming_group_input.is_some();
            let mut count = 0usize;
            let mut any_attention = false;
            let mut any_working = false;
            for tb in app.tabs[idx..]
                .iter()
                .take_while(|tb| tb.group_id == Some(gid))
            {
                count += 1;
                if tb.needs_attention {
                    any_attention = true;
                }
                if tb.is_working {
                    any_working = true;
                }
            }
            let pill_label = &group.name;

            let pill_bg = if is_renaming_group {
                t.bg_hsla()
            } else {
                g_color
            };
            let pill_fg = if is_renaming_group {
                t.fg_hsla()
            } else {
                t.bar_hsla()
            };
            let is_compact_swatch = !is_renaming_group && pill_label.is_empty() && !group.collapsed;

            let mut pill = div()
                .id(("edda-tab-group-pill", gid))
                .flex()
                .items_center()
                .justify_center()
                .gap(px(5.0))
                .cursor_pointer()
                .bg(pill_bg)
                .hover(move |s| {
                    if is_renaming_group {
                        s
                    } else {
                        s.bg(g_color.opacity(0.88))
                    }
                })
                .text_size(px(11.5))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(pill_fg)
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, event: &MouseDownEvent, window, cx| {
                        cx.stop_propagation();
                        if is_renaming_group {
                            return;
                        }
                        this.commit_rename(cx);
                        if event.click_count == 2 {
                            this.start_group_rename(gid, cx);
                        } else {
                            this.toggle_tab_group_collapsed(gid, window, cx);
                        }
                    }),
                )
                .on_mouse_down(
                    MouseButton::Right,
                    cx.listener(move |this, event: &MouseDownEvent, _, cx| {
                        cx.stop_propagation();
                        this.open_context_menu(
                            ContextMenuTarget::TabGroup(gid),
                            event.position,
                            cx,
                        );
                    }),
                );

            if is_compact_swatch {
                pill = pill.w(px(14.0)).h(px(14.0)).rounded(px(4.0));
            } else {
                pill = pill.h(px(20.0)).px(px(8.0)).rounded(px(5.0));
            }

            if is_renaming_group {
                pill = pill.min_w(px(48.0)).border_1().border_color(g_color);
            }
            if group.collapsed && (any_attention || any_working) {
                let alert_color: gpui::Hsla = if any_attention {
                    gpui::rgb(t.ansi[3]).into()
                } else {
                    gpui::rgb(t.ansi[2]).into()
                };
                pill = pill.child(
                    div()
                        .w(px(6.0))
                        .h(px(6.0))
                        .rounded_full()
                        .bg(alert_color)
                        .border_1()
                        .border_color(t.bar_hsla()),
                );
            }
            if let Some(input) = renaming_group_input {
                pill = pill.child(input.render(t));
            } else if !pill_label.is_empty() {
                pill = pill.child(SharedString::from(pill_label.clone()));
            }
            if group.collapsed && !is_renaming_group {
                if group.name.is_empty() {
                    pill = pill.child(SharedString::from(count.to_string()));
                } else {
                    pill = pill.child(
                        div()
                            .px(px(4.5))
                            .h(px(14.0))
                            .rounded(px(4.0))
                            .bg(t.bar_hsla().opacity(0.22))
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(10.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(t.bar_hsla())
                            .child(SharedString::from(count.to_string())),
                    );
                }
            }

            let mut pill_slot = div()
                .id(("edda-tab-group", gid))
                .relative()
                .h_full()
                .pl(px(8.0))
                .pr(px(6.0))
                .flex()
                .items_center()
                .bg(t.bar_hsla())
                .drag_over::<TabDrag>(move |style, _, _, _| {
                    style.bg(g_color.opacity(0.18))
                })
                .on_drop(cx.listener(move |this, drag: &TabDrag, _, cx| {
                    this.assign_tab_to_group(drag.0, Some(gid), cx);
                }))
                .child(pill);

            if group.collapsed {
                pill_slot = pill_slot.border_b_1().border_color(t.border_hsla());
            } else {
                pill_slot = pill_slot.child(
                    div()
                        .absolute()
                        .bottom_0()
                        .left(px(8.0))
                        .right_0()
                        .h(px(2.0))
                        .bg(g_color),
                );
            }

            tab_strip = tab_strip.child(pill_slot);
        }
        prev_group = tab.group_id;

        if group_info.is_some_and(|g| g.collapsed) {
            continue;
        }

        let active = idx == app.active_tab;
        let next_is_active = idx + 1 == app.active_tab
            && app.tabs.get(idx + 1).is_some_and(|next| {
                next.group_id == tab.group_id && !app.is_tab_collapsed(idx + 1)
            });
        let pane_count = tab.root.leaf_count();
        let renaming_tab_input = app
            .renaming
            .as_ref()
            .filter(|(target, _)| *target == RenameTarget::Tab(idx))
            .map(|(_, input)| input);
        let is_renaming = renaming_tab_input.is_some();

        let base_title = tab
            .custom_title
            .as_deref()
            .or_else(|| app.snapshots.get(&tab.focused_pane).map(|s| s.title.as_str()))
            .unwrap_or("shell");
        let label: SharedString = if pane_count > 1 {
            SharedString::from(format!("{base_title} · {pane_count}"))
        } else {
            SharedString::from(base_title.to_owned())
        };

        let drag_label = label.clone();
        let mut tab_el = div()
            .id(("edda-tab", tab.id))
            .h_full()
            .min_w(px(124.0))
            .max_w(px(220.0))
            .px(px(12.0))
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.0))
            .cursor_pointer()
            .text_size(px(12.5))
            .on_drag(TabDrag(idx), move |_, _, _, cx| {
                let lbl = drag_label.clone();
                cx.new(move |_| TabDragPreview {
                    label: lbl,
                    theme: t,
                })
            })
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, event: &MouseDownEvent, window, cx| {
                    if is_renaming {
                        cx.stop_propagation();
                        return;
                    }
                    if event.click_count == 2 {
                        this.start_tab_rename(idx, cx);
                    } else {
                        this.select_tab(idx, window, cx);
                    }
                }),
            )
            .on_mouse_down(
                MouseButton::Middle,
                cx.listener(move |this, _, window, cx| {
                    cx.stop_propagation();
                    this.close_tab(idx, window, cx);
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |this, event: &MouseDownEvent, _, cx| {
                    cx.stop_propagation();
                    this.open_context_menu(ContextMenuTarget::Tab(idx), event.position, cx);
                }),
            );

        let group_bar_color = group_info.map(|g| tab_group_color(g.color_idx, t));
        let next_in_same_group = tab.group_id.is_some()
            && app
                .tabs
                .get(idx + 1)
                .is_some_and(|next| next.group_id == tab.group_id && !app.is_tab_collapsed(idx + 1));

        let mut has_left_border = false;
        let mut has_right_border = false;
        if active {
            tab_el = tab_el
                .bg(t.bg_hsla())
                .text_color(t.fg_hsla())
                .font_weight(FontWeight::MEDIUM)
                .border_r_1()
                .border_color(t.border_hsla());
            has_right_border = true;
            if idx > 0 {
                tab_el = tab_el.border_l_1();
                has_left_border = true;
            }
        } else {
            tab_el = tab_el
                .bg(t.bar_hsla())
                .text_color(t.muted_hsla())
                .border_color(t.border_hsla())
                .hover(move |s| s.bg(t.tab_hover_hsla()).text_color(t.fg_hsla()));
            if group_bar_color.is_none() {
                tab_el = tab_el.border_b_1();
            }
            if !next_is_active {
                tab_el = tab_el.border_r_1();
                has_right_border = true;
            }
        }

        if let Some(g_color) = group_bar_color {
            let left_px = if has_left_border { -1.0 } else { 0.0 };
            let right_px = if has_right_border && next_in_same_group {
                -1.0
            } else {
                0.0
            };
            tab_el = tab_el.child(
                div()
                    .absolute()
                    .bottom_0()
                    .left(px(left_px))
                    .right(px(right_px))
                    .h(px(2.0))
                    .bg(g_color),
            );
        }

        let label_el = {
            let el = div()
                .flex_1()
                .min_w_0()
                .overflow_hidden()
                .whitespace_nowrap()
                .text_ellipsis()
                .text_center()
                .px(px(if is_renaming { 4.0 } else { 0.0 }))
                .rounded(px(4.0))
                .bg(if is_renaming {
                    t.tab_active_hsla()
                } else {
                    gpui::hsla(0.0, 0.0, 0.0, 0.0)
                });
            if let Some(input) = renaming_tab_input {
                el.child(input.render(t))
            } else {
                el.child(label)
            }
        };

        let leading_indicator = if tab.needs_attention && !active {
            // Amber dot: background agent finished / waiting for confirmation
            div()
                .w(px(18.0))
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_center()
                .child(
                    div()
                        .w(px(7.5))
                        .h(px(7.5))
                        .rounded_full()
                        .bg(gpui::rgb(t.ansi[3])),
                )
        } else if tab.is_working && !active {
            // Green/cyan dot: background tab actively streaming / working
            div()
                .w(px(18.0))
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_center()
                .child(
                    div()
                        .w(px(6.5))
                        .h(px(6.5))
                        .rounded_full()
                        .bg(gpui::rgb(t.ansi[2])),
                )
        } else {
            div().w(px(18.0)).flex_shrink_0()
        };

        // Left & right half drop zones show a crisp Zed/VS Code insertion bar between tabs.
        let left_drop = div()
            .id(("edda-tab-drop-l", tab.id))
            .absolute()
            .top_0()
            .bottom_0()
            .left_0()
            .w(relative(0.5))
            .drag_over::<TabDrag>(move |style, _, _, _| {
                style.border_l_2().border_color(t.accent_hsla())
            })
            .on_drop(cx.listener(move |this, drag: &TabDrag, _, cx| {
                this.insert_tab_at(drag.0, idx, cx);
            }));

        let right_drop = div()
            .id(("edda-tab-drop-r", tab.id))
            .absolute()
            .top_0()
            .bottom_0()
            .right_0()
            .w(relative(0.5))
            .drag_over::<TabDrag>(move |style, _, _, _| {
                style.border_r_2().border_color(t.accent_hsla())
            })
            .on_drop(cx.listener(move |this, drag: &TabDrag, _, cx| {
                this.insert_tab_at(drag.0, idx + 1, cx);
            }));

        let tab_el = tab_el
            .relative()
            .child(left_drop)
            .child(right_drop)
            .child(leading_indicator)
            .child(label_el)
            .child(
                div()
                    .id(("edda-tab-close", tab.id))
                    .w(px(18.0))
                    .h(px(18.0))
                    .rounded(px(4.0))
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(px(13.0))
                    .text_color(if active {
                        t.muted_hsla()
                    } else {
                        t.muted_hsla().opacity(0.4)
                    })
                    .hover(move |s| s.bg(t.tab_hover_hsla()).text_color(t.danger_hsla()))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.close_tab(idx, window, cx);
                        }),
                    )
                    .child("×"),
            );
        tab_strip = tab_strip.child(tab_el);
    }

    let tab_count = app.tabs.len();
    let new_tab_btn = div()
        .id("edda-new-tab-drop")
        .h_full()
        .px(px(6.0))
        .border_b_1()
        .border_color(t.border_hsla())
        .flex()
        .items_center()
        .drag_over::<TabDrag>(move |style, _, _, _| {
            style.border_l_2().border_color(t.accent_hsla())
        })
        .on_drop(cx.listener(move |this, drag: &TabDrag, _, cx| {
            this.insert_tab_at(drag.0, tab_count, cx);
        }))
        .child(
            div()
                .id("edda-new-tab")
                .w(px(26.0))
                .h(px(26.0))
                .rounded(px(6.0))
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .text_size(px(16.0))
                .text_color(t.fg_hsla().opacity(0.75))
                .hover(move |s| s.bg(t.tab_hover_hsla()).text_color(t.fg_hsla()))
                .on_click(cx.listener(|this, _, window, cx| {
                    this.new_tab(window, cx);
                    window.focus(&this.focus, cx);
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

    // Status pills (Agent Radar / Broadcast / Zoom) shown only when active
    let is_broadcast = app.broadcast != BroadcastMode::Off;
    let is_zoomed = app.tabs.get(app.active_tab).is_some_and(|tb| tb.zoomed);

    let mut status_pills = div()
        .flex_shrink_0()
        .h_full()
        .border_b_1()
        .border_color(t.border_hsla())
        .flex()
        .items_center()
        .gap(px(6.0))
        .pr(px(if waiting_count > 0 || is_broadcast || is_zoomed {
            8.0
        } else {
            0.0
        }));

    if waiting_count > 0 {
        let amber: gpui::Hsla = gpui::rgb(t.ansi[3]).into();
        let label = if waiting_count == 1 {
            "⚡ 1 esperando".to_owned()
        } else {
            format!("⚡ {waiting_count} esperando")
        };
        status_pills = status_pills.child(
            div()
                .id("edda-radar-pill")
                .h(px(22.0))
                .px(px(8.0))
                .rounded(px(999.0))
                .bg(amber.opacity(0.18))
                .border_1()
                .border_color(amber)
                .flex()
                .items_center()
                .cursor_pointer()
                .text_size(px(10.5))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(amber)
                .on_click(cx.listener(|this, _, window, cx| {
                    this.jump_to_next_attention(window, cx);
                }))
                .child(SharedString::from(label)),
        );
    }

    if is_broadcast {
        let (label, color) = match app.broadcast {
            BroadcastMode::Tab => ("BROADCAST · TAB".to_owned(), t.danger_hsla()),
            BroadcastMode::Group(g) => (format!("BROADCAST · G{g}"), group_color(g, t)),
            BroadcastMode::All => ("BROADCAST · ALL".to_owned(), t.danger_hsla()),
            BroadcastMode::Off => unreachable!(),
        };
        status_pills = status_pills.child(
            div()
                .id("edda-broadcast-pill")
                .h(px(22.0))
                .px(px(8.0))
                .rounded(px(999.0))
                .bg(color.opacity(0.2))
                .border_1()
                .border_color(color)
                .flex()
                .items_center()
                .cursor_pointer()
                .text_size(px(10.5))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(color)
                .on_click(cx.listener(|this, _, window, cx| {
                    this.disable_broadcast(cx);
                    window.focus(&this.focus, cx);
                }))
                .child(SharedString::from(label)),
        );
    }

    if is_zoomed {
        status_pills = status_pills.child(
            div()
                .id("edda-zoom-pill")
                .h(px(22.0))
                .px(px(8.0))
                .rounded(px(999.0))
                .bg(t.accent_hsla().opacity(0.18))
                .border_1()
                .border_color(t.accent_hsla())
                .flex()
                .items_center()
                .cursor_pointer()
                .text_size(px(10.5))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.accent_hsla())
                .on_click(cx.listener(|this, _, window, cx| {
                    this.toggle_zoom(window, cx);
                    window.focus(&this.focus, cx);
                }))
                .child("ZOOM"),
        );
    }

    let icon_stroke = t.fg_hsla().opacity(0.78);

    let split_h_icon = div()
        .w(px(14.0))
        .h(px(11.0))
        .rounded(px(2.0))
        .border_1()
        .border_color(icon_stroke)
        .flex()
        .items_center()
        .justify_center()
        .child(div().w(px(1.0)).h_full().bg(icon_stroke))
        .into_any_element();

    let split_v_icon = div()
        .w(px(14.0))
        .h(px(11.0))
        .rounded(px(2.0))
        .border_1()
        .border_color(icon_stroke)
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .child(div().h(px(1.0)).w_full().bg(icon_stroke))
        .into_any_element();

    let mc_cell = || {
        div()
            .w(px(4.0))
            .h(px(4.0))
            .rounded(px(1.0))
            .border_1()
            .border_color(icon_stroke)
    };
    let mission_control_icon = div()
        .w(px(10.0))
        .h(px(10.0))
        .flex()
        .flex_col()
        .justify_between()
        .child(div().flex().justify_between().child(mc_cell()).child(mc_cell()))
        .child(div().flex().justify_between().child(mc_cell()).child(mc_cell()))
        .into_any_element();

    let actions = div()
        .flex_shrink_0()
        .h_full()
        .border_b_1()
        .border_color(t.border_hsla())
        .flex()
        .items_center()
        .gap(px(4.0))
        .pr(px(8.0))
        .child(icon_btn(
            "edda-mission-control-btn",
            mission_control_icon,
            t,
            cx.listener(|this, _, _, cx| {
                this.toggle_mission_control(cx);
            }),
        ))
        .child(icon_btn(
            "edda-split-h",
            split_h_icon,
            t,
            cx.listener(|this, _, window, cx| {
                this.split_active(SplitAxis::Horizontal, window, cx);
                window.focus(&this.focus, cx);
            }),
        ))
        .child(icon_btn(
            "edda-split-v",
            split_v_icon,
            t,
            cx.listener(|this, _, window, cx| {
                this.split_active(SplitAxis::Vertical, window, cx);
                window.focus(&this.focus, cx);
            }),
        ));

    let sep = div()
        .h_full()
        .border_b_1()
        .border_color(t.border_hsla())
        .flex()
        .items_center()
        .child(div().w(px(1.0)).h(px(16.0)).bg(t.border_hsla()));

    let min_icon = div()
        .w(px(10.0))
        .h(px(1.5))
        .rounded(px(1.0))
        .bg(icon_stroke)
        .into_any_element();

    let max_icon = div()
        .w(px(9.0))
        .h(px(9.0))
        .rounded(px(1.5))
        .border_1()
        .border_color(icon_stroke)
        .into_any_element();

    let close_icon = div()
        .text_size(px(15.0))
        .line_height(px(15.0))
        .font_weight(FontWeight::MEDIUM)
        .child("×")
        .into_any_element();

    let win_controls = div()
        .flex_shrink_0()
        .h_full()
        .pl(px(8.0))
        .pr(px(10.0))
        .border_b_1()
        .border_color(t.border_hsla())
        .flex()
        .items_center()
        .gap(px(6.0))
        .child(win_btn(
            "edda-win-min",
            min_icon,
            WindowControlArea::Min,
            false,
            t,
            cx.listener(|_, _, window, _| window.minimize_window()),
        ))
        .child(win_btn(
            "edda-win-max",
            max_icon,
            WindowControlArea::Max,
            false,
            t,
            cx.listener(|_, _, window, _| window.zoom_window()),
        ))
        .child(win_btn(
            "edda-win-close",
            close_icon,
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
        .child(status_pills)
        .child(actions)
        .child(sep)
        .child(win_controls)
}

fn icon_btn(
    id: &'static str,
    icon: AnyElement,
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
        .hover(move |s| s.bg(t.tab_hover_hsla()))
        .on_click(on_click)
        .child(icon)
}

fn win_btn(
    id: &'static str,
    icon: AnyElement,
    area: WindowControlArea,
    danger: bool,
    t: Theme,
    on_click: impl Fn(&gpui::ClickEvent, &mut Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .w(px(24.0))
        .h(px(24.0))
        .rounded_full()
        .bg(t.tab_active_hsla().opacity(0.65))
        .flex()
        .items_center()
        .justify_center()
        .cursor_pointer()
        .text_color(t.fg_hsla().opacity(0.85))
        .hover(move |s| {
            if danger {
                s.bg(t.danger_hsla()).text_color(t.bar_hsla())
            } else {
                s.bg(t.border_hsla()).text_color(t.fg_hsla())
            }
        })
        .window_control_area(area)
        .on_click(on_click)
        .child(icon)
}
