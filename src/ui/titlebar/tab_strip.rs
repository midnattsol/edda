//! Custom titlebar tab strip, Chrome-style tab groups, drag-and-drop, and inline rename.

use gpui::{
    AppContext, Context, Div, FontWeight, InteractiveElement, IntoElement, MouseButton,
    MouseDownEvent, ParentElement, Render, SharedString, Stateful, StatefulInteractiveElement,
    Styled, Window, WindowControlArea, div, px, relative,
};

use crate::app::{EddaApp, RenameTarget, TabGroupId, tab_group_color};
use crate::theme::Theme;
use crate::ui::context_menu::ContextMenuTarget;
use crate::ui::ds;

struct TabDrag(usize);

struct TabDragPreview {
    label: SharedString,
    theme: Theme,
}

impl Render for TabDragPreview {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .px(ds::space::lg())
            .py(ds::space::xs())
            .rounded(ds::radius::md())
            .bg(self.theme.tab_active_hsla())
            .border_1()
            .border_color(self.theme.accent_hsla())
            .text_size(ds::text::base())
            .font_weight(FontWeight::MEDIUM)
            .text_color(self.theme.fg_hsla())
            .child(self.label.clone())
    }
}

pub(super) fn render_tab_strip_and_spacer(
    app: &EddaApp,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> (Stateful<Div>, Stateful<Div>, Div) {
    let op = app.window_opacity();
    let mut tab_strip = div()
        .id("edda-tab-strip")
        .min_w_0()
        .h_full()
        .flex()
        .items_end()
        .overflow_x_scroll();

    let mut prev_group: Option<TabGroupId> = None;

    for (idx, tab) in app.tabs.iter().enumerate() {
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
                t.bg_hsla().opacity(op)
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
                .gap(ds::space::xs())
                .cursor_pointer()
                .bg(pill_bg)
                .hover(move |s| {
                    if is_renaming_group {
                        s
                    } else {
                        s.bg(g_color.opacity(0.88))
                    }
                })
                .text_size(ds::text::sm())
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
                pill = pill.w(px(14.0)).h(px(14.0)).rounded(ds::radius::sm());
            } else {
                pill = pill
                    .h(px(20.0))
                    .px(ds::space::md())
                    .rounded(ds::radius::md());
            }

            if is_renaming_group {
                pill = pill.min_w(px(48.0)).border_1().border_color(g_color);
            }
            if group.collapsed && (any_attention || any_working) {
                let alert_color: gpui::Hsla = if any_attention {
                    t.warning_hsla()
                } else {
                    t.success_hsla()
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
                            .px(ds::space::xs())
                            .h(px(14.0))
                            .rounded(ds::radius::sm())
                            .bg(t.bar_hsla().opacity(0.22))
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(ds::text::xxs())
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
                .pl(ds::space::md())
                .pr(ds::space::sm())
                .flex()
                .items_center()
                .bg(t.bar_hsla().opacity(op))
                .drag_over::<TabDrag>(move |style, _, _, _| style.bg(g_color.opacity(0.18)))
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
            .or(tab.active_process.as_deref())
            .or_else(|| {
                app.snapshots
                    .get(&tab.focused_pane)
                    .map(|s| s.title.as_str())
            })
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
            .px(ds::space::lg())
            .flex()
            .items_center()
            .justify_between()
            .gap(ds::space::md())
            .cursor_pointer()
            .text_size(ds::text::md())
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
                    // The root commits edits on mouse down, including a newly opened one.
                    cx.stop_propagation();
                    if is_renaming {
                        return;
                    }
                    if event.click_count == 2 {
                        this.start_tab_rename(idx, cx);
                    } else {
                        this.select_tab(idx, window, cx);
                        this.clicked_tab_id = this.tabs.get(idx).map(|tab| tab.id);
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
            && app.tabs.get(idx + 1).is_some_and(|next| {
                next.group_id == tab.group_id && !app.is_tab_collapsed(idx + 1)
            });

        let mut has_left_border = false;
        let mut has_right_border = false;
        if active {
            tab_el = tab_el
                .bg(t.bg_hsla().opacity(op))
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
                .bg(t.bar_hsla().opacity(op))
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
                .px(if is_renaming { ds::space::xs() } else { px(0.) })
                .rounded(ds::radius::sm())
                .bg(if is_renaming {
                    t.tab_active_hsla()
                } else {
                    ds::backdrop::transparent()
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
                        .bg(t.warning_hsla()),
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
                        .bg(t.success_hsla()),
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

        let mut tab_el = tab_el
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
                    .rounded(ds::radius::sm())
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(ds::text::lg())
                    .text_color(t.muted_hsla())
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
        if let Some(progress) = tab.progress {
            tab_el = tab_el.child(super::progress::render_tab_progress_bar(progress, t));
        }
        tab_strip = tab_strip.child(tab_el);
    }

    let tab_count = app.tabs.len();
    let mut new_tab_btn = div()
        .id("edda-new-tab-drop")
        .h_full()
        .px(ds::space::sm())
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
                .tooltip(ds::tooltip(
                    format!(
                        "{} · {}",
                        crate::i18n::strings(app.language()).ctx_new_tab,
                        crate::ui::format_shortcut(&app.config.keybindings.new_tab)
                    ),
                    t,
                ))
                .w(px(26.0))
                .h(px(26.0))
                .rounded(ds::radius::md())
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .text_size(ds::text::heading())
                .text_color(t.fg_hsla().opacity(0.75))
                .hover(move |s| s.bg(t.tab_hover_hsla()).text_color(t.fg_hsla()))
                .on_click(cx.listener(|this, _, window, cx| {
                    this.new_tab(window, cx);
                    window.focus(&this.focus, cx);
                }))
                .child("+"),
        );
    if op < 1.0 {
        new_tab_btn = new_tab_btn.bg(t.bar_hsla().opacity(op));
    }

    let mut drag_space = div()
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
    if op < 1.0 {
        drag_space = drag_space.bg(t.bar_hsla().opacity(op));
    }

    (tab_strip, new_tab_btn, drag_space)
}
