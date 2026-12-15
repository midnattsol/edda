//! Custom titlebar tab strip, Chrome-style tab groups, drag-and-drop, and inline rename.

use gpui::{
    AnimationExt, AppContext, BoxShadow, Context, Div, FontWeight, InteractiveElement, IntoElement,
    MouseButton, MouseDownEvent, ParentElement, Render, SharedString, SpringAnimation,
    SpringConfig, Stateful, StatefulInteractiveElement, Styled, Window, WindowControlArea, div,
    hsla, point, px, relative,
};

use super::icons::{self, icon};
use crate::app::{EddaApp, RenameTarget, TabGroupId, tab_group_color};
use crate::theme::Theme;
use crate::ui::context_menu::ContextMenuTarget;
use crate::ui::ds;

struct TabDrag {
    owner: gpui::EntityId,
    id: u64,
}

impl TabDrag {
    fn index(&self, app: &EddaApp, cx: &Context<EddaApp>) -> Option<usize> {
        // Tab IDs are allocated independently by each window.
        if self.owner != cx.entity_id() {
            return None;
        }
        crate::app::Tab::index_by_id(&app.tabs, self.id)
    }
}

// Keep each lower corner inside the gap so the next tab cannot paint over it.
const TAB_GAP: f32 = 4.;
const TAB_TOP: f32 = 7.;
const TAB_RADIUS: f32 = 10.;
const TAB_TEXT: f32 = 14.;

// Critically damped, reaching 99.5% in about 140 ms, even on a 120 Hz screen.
const TAB_SPRING: SpringConfig = SpringConfig::new(2809., 106., 1.);
const TAB_EPSILON: f32 = 0.005;

fn tab_surface(tab: Stateful<Div>, t: Theme, intensity: f32) -> Stateful<Div> {
    let level = intensity.clamp(0., 1.);
    // Keep hover on the title. Only selection lifts the surface.
    let lift = ((level - 0.36) / 0.64).clamp(0., 1.);
    let mut tab = tab;
    if lift > 0. {
        let color = t.bg_hsla().opacity(lift);
        let shadow = BoxShadow {
            color: hsla(0., 0., 0., 0.36 * lift),
            offset: point(px(0.), px(1.)),
            blur_radius: px(8.),
            spread_radius: px(0.),
            inset: false,
        };
        tab = tab
            .shadow(vec![shadow])
            .child(
                icon(icons::TAB_LEFT, TAB_GAP, color)
                    .absolute()
                    .bottom_0()
                    .left(px(-TAB_GAP)),
            )
            .child(
                icon(icons::TAB_RIGHT, TAB_GAP, color)
                    .absolute()
                    .bottom_0()
                    .right(px(-TAB_GAP)),
            );
    }
    let shade = hsla(0., 0., 0., 0.34 * (1. - lift));
    let muted = t.muted_hsla().blend(t.bg_hsla().opacity(0.20));
    tab.text_color(muted.blend(t.fg_hsla().opacity(level)))
        .rounded_t(px(TAB_RADIUS))
        .bg(t.bg_hsla().blend(shade))
}

struct TabDragPreview {
    label: SharedString,
    theme: Theme,
}

impl Render for TabDragPreview {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .px(ds::space::lg())
            .py(ds::space::xs())
            .bg(self.theme.bg_hsla())
            .rounded_t(px(TAB_RADIUS))
            .shadow(ds::shadow::popover())
            .text_size(px(TAB_TEXT))
            .font_weight(FontWeight::MEDIUM)
            .text_color(self.theme.fg_hsla())
            .child(self.label.clone())
    }
}

pub(super) fn render_tab_strip_and_spacer(
    app: &mut EddaApp,
    width: f32,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> (Stateful<Div>, Stateful<Div>, Div) {
    let mut tab_strip = div()
        .id("edda-tab-strip")
        .min_w_0()
        .h_full()
        .flex()
        .items_center()
        .px(px(8.))
        .gap(px(TAB_GAP))
        .overflow_x_scroll()
        .track_scroll(&app.tab_scroll);
    let mut child_index = 0;
    let mut active_item = None;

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
                t.bg_hsla().opacity(app.window_opacity())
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
                .drag_over::<TabDrag>(move |style, _, _, _| style.bg(g_color.opacity(0.18)))
                .on_drop(cx.listener(move |this, drag: &TabDrag, _, cx| {
                    if let Some(source) = drag.index(this, cx) {
                        this.assign_tab_to_group(source, Some(gid), cx);
                    }
                }))
                .child(pill);

            if !group.collapsed {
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
            child_index += 1;
        }
        prev_group = tab.group_id;

        if group_info.is_some_and(|g| g.collapsed) {
            continue;
        }

        let id = tab.id;
        let active = idx == app.active_tab;
        if active {
            active_item = Some((tab.id, child_index, width.to_bits()));
        }
        child_index += 1;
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
        let title = SharedString::from(base_title.to_owned());
        let drag_title = title.clone();
        let drag = TabDrag {
            owner: cx.entity_id(),
            id,
        };

        let mut tab_el = div()
            .id(("edda-tab", tab.id))
            .group("titlebar-tab")
            .on_hover(cx.listener(move |app, &inside, _, cx| {
                if inside {
                    app.hovered_tab = Some(id);
                } else if app.hovered_tab == Some(id) {
                    app.hovered_tab = None;
                } else {
                    return;
                }
                cx.notify();
            }))
            .mt(px(TAB_TOP))
            .h(px(ds::TITLEBAR_HEIGHT - TAB_TOP))
            .pb(px(2.))
            .relative()
            .w(px((width * 0.16).clamp(124., 164.)))
            .flex_shrink_0()
            .px(px(4.0))
            .flex()
            .items_center()
            .justify_between()
            .gap(px(2.))
            .cursor_pointer()
            .text_size(px(TAB_TEXT))
            .line_height(px(20.0))
            .on_drag(drag, move |_, _, _, cx| {
                let lbl = if pane_count > 1 {
                    SharedString::from(format!("{drag_title} · {pane_count}"))
                } else {
                    drag_title.clone()
                };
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
        let intensity = if active {
            1.0_f32
        } else if app.hovered_tab == Some(id) {
            0.36
        } else {
            0.
        };
        tab_el = tab_el.font_weight(FontWeight::MEDIUM);

        if let Some(g_color) = group_bar_color {
            tab_el = tab_el.child(
                div()
                    .absolute()
                    .left(px(5.))
                    .top(px(13.))
                    .bottom(px(13.))
                    .w(px(2.))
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
                let mut title = el
                    .flex()
                    .items_center()
                    .justify_center()
                    .gap(px(5.))
                    .child(div().min_w_0().truncate().child(title));
                if pane_count > 1 {
                    title = title.child(
                        div()
                            .flex_shrink_0()
                            .text_size(px(12.))
                            .text_color(t.muted_hsla())
                            .child(format!("· {pane_count}")),
                    );
                }
                title
            }
        };

        let mut leading_indicator = div()
            .size(px(20.))
            .flex_shrink_0()
            .flex()
            .items_center()
            .justify_center();
        let marked = tab.keep_alive
            && app.config.window.persist_sessions == crate::config::SessionPersistence::Selected;
        if marked {
            leading_indicator =
                leading_indicator.child(icon(icons::KEEP_ALIVE, 15., t.accent_hsla()));
        }
        if !active && (tab.needs_attention || tab.is_working) {
            let color = if tab.needs_attention {
                t.warning_hsla()
            } else {
                t.success_hsla()
            };
            let mut dot = div().size(px(7.)).rounded_full().bg(color);
            if marked {
                dot = dot.absolute().top(px(-1.)).right(px(-1.)).size(px(5.));
            }
            leading_indicator = leading_indicator.relative().child(dot);
        }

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
                if let Some(source) = drag.index(this, cx) {
                    this.insert_tab_at(source, idx, cx);
                }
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
                if let Some(source) = drag.index(this, cx) {
                    this.insert_tab_at(source, idx + 1, cx);
                }
            }));

        let mut tab_el = tab_el
            .child(left_drop)
            .child(right_drop)
            .child(leading_indicator)
            .child(label_el)
            .child(
                div()
                    .id(("edda-tab-close", tab.id))
                    .w(px(20.0))
                    .h(px(20.0))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .opacity(0.)
                    .group_hover("titlebar-tab", |s| s.opacity(0.58))
                    .hover(|s| s.opacity(1.))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.close_tab(idx, window, cx);
                        }),
                    )
                    .child(icon(icons::CLOSE, 12., t.fg_hsla())),
            );
        if let Some(progress) = tab.progress {
            tab_el = tab_el.child(super::progress::render_tab_progress_bar(progress, t));
        }
        tab_strip = tab_strip.child(
            tab_el.with_spring(
                ("tab-surface", id),
                SpringAnimation::new(TAB_SPRING)
                    .to(intensity)
                    .with_epsilon(TAB_EPSILON),
                move |tab, level| tab_surface(tab, t, level),
            ),
        );
    }

    let tab_count = app.tabs.len();
    // Only follow a change of focus or geometry. Manual horizontal scrolling
    // must survive terminal output, hover changes and cursor blink frames.
    if active_item != app.last_visible_tab {
        if let Some((_, index, _)) = active_item {
            app.tab_scroll.scroll_to_item(index);
        }
        app.last_visible_tab = active_item;
    }
    let new_tab_btn = div()
        .id("edda-new-tab-drop")
        .h_full()
        .px(ds::space::sm())
        .flex()
        .items_center()
        .drag_over::<TabDrag>(move |style, _, _, _| {
            style.border_l_2().border_color(t.accent_hsla())
        })
        .on_drop(cx.listener(move |this, drag: &TabDrag, _, cx| {
            if let Some(source) = drag.index(this, cx) {
                this.insert_tab_at(source, tab_count, cx);
            }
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
                .w(px(30.0))
                .h(px(30.0))
                .rounded(ds::radius::md())
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .hover(move |s| s.bg(t.tab_hover_hsla()).text_color(t.fg_hsla()))
                .on_click(cx.listener(|this, _, window, cx| {
                    this.new_tab(window, cx);
                    window.focus(&this.focus, cx);
                }))
                .child(icon(icons::ADD, 17., t.fg_hsla().opacity(0.86))),
        );

    let drag_space = div()
        .flex_1()
        .min_w(px(16.0))
        .h_full()
        .window_control_area(WindowControlArea::Drag)
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, event: &MouseDownEvent, window, _| {
                // Windows handles HTCAPTION clicks and double clicks in DefWindowProc.
                if cfg!(windows) {
                    return;
                }
                if event.click_count == 2 {
                    this.titlebar_drag_origin = None;
                    window.zoom_window();
                } else if cfg!(target_os = "macos") {
                    // AppKit expects the original mouse-down event, before mouseMoved.
                    window.start_window_move();
                } else {
                    this.titlebar_drag_origin = Some(event.position);
                }
            }),
        );

    (tab_strip, new_tab_btn, drag_space)
}

#[cfg(test)]
mod tests {
    use super::{TAB_EPSILON, TAB_SPRING};
    use gpui::SpringState;

    #[test]
    fn tab_transition_settles_without_overshoot() {
        for fps in [60, 120, 144] {
            let mut state = SpringState::default();
            for target in [1., 0.36, 0.] {
                for _ in 0..(fps * 160 / 1000) {
                    let before = state.position;
                    state = TAB_SPRING.step(state, target, 1. / fps as f32);
                    assert!((before.min(target)..=before.max(target)).contains(&state.position));
                }
                assert!(TAB_SPRING.is_settled(state, target, TAB_EPSILON));
            }
        }
    }
}
