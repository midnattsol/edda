//! Custom titlebar tab strip, Chrome-style tab groups, drag-and-drop, and inline rename.

use gpui::{
    AnimationExt, AppContext, Context, Div, FontWeight, InteractiveElement, IntoElement,
    MouseButton, MouseDownEvent, ParentElement, Render, SharedString, SpringAnimation,
    SpringConfig, Stateful, StatefulInteractiveElement, Styled, Window, WindowControlArea, div, px,
    relative,
};

use super::activity;
use super::icons::{self, icon};
use crate::app::{EddaApp, RenameTarget, TabDrop, TabGroupId, tab_group_color};
use crate::pty::TitleActivity;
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
        tab = tab
            .shadow(ds::shadow::tab(lift))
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
    let shade = ds::shadow::scrim(0.34 * (1. - lift));
    let muted = t.muted_hsla().blend(t.bg_hsla().opacity(0.20));
    tab.text_color(muted.blend(t.fg_hsla().opacity(level)))
        .rounded_t(px(TAB_RADIUS))
        .bg(t.bg_hsla().blend(shade))
}

struct TabDragPreview {
    label: SharedString,
    theme: Theme,
    grab: gpui::Point<gpui::Pixels>,
}

impl Render for TabDragPreview {
    fn render(&mut self, window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        // Keep the drop target visible even when the tab was grabbed by its far edge.
        let width = px(164.);
        let offset =
            if window.mouse_position().x + width + ds::space::lg() > window.viewport_size().width {
                -width - ds::space::lg()
            } else {
                ds::space::lg()
            };
        div().child(
            div()
                .absolute()
                .left(self.grab.x + offset)
                .top(self.grab.y + ds::space::lg())
                .w(width)
                .text_center()
                .px(ds::space::lg())
                .py(ds::space::sm())
                .bg(self.theme.panel_hsla())
                .rounded(ds::radius::lg())
                .shadow(ds::shadow::popover())
                .text_size(ds::text::lg())
                .font_weight(FontWeight::MEDIUM)
                .text_color(self.theme.fg_hsla())
                .child(div().truncate().child(self.label.clone())),
        )
    }
}

pub(super) fn render_tab_strip_and_spacer(
    app: &mut EddaApp,
    width: f32,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> (Stateful<Div>, Stateful<Div>, Div) {
    let tab_width = (width * 0.16).clamp(124., 164.);
    if !cx.has_active_drag() {
        app.tab_drop_group = None;
    }
    let drop_group = app.tab_drop_group;
    let mut tab_strip = div()
        .id("edda-tab-strip")
        .min_w_0()
        .h_full()
        .flex()
        .items_center()
        .px(px(8.))
        .gap(px(TAB_GAP))
        .overflow_x_scroll()
        .track_scroll(&app.tab_scroll)
        .on_drop(cx.listener(drop_in_gap));
    let (phase, delay) = activity::sweep(app.sweep_start.elapsed());
    let mut animate = false;
    let mut child_index = 0;
    let mut active_item = None;

    let mut prev_group: Option<TabGroupId> = None;

    for (idx, tab) in app.tabs.iter().enumerate() {
        let group_info = tab.group_id.and_then(|gid| app.tab_group(gid));

        // A single disclosure control precedes each contiguous group.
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
            let mut group_status = TitleActivity::Idle;
            for tb in app.tabs[idx..]
                .iter()
                .take_while(|tb| tb.group_id == Some(gid))
            {
                count += 1;
                group_status = group_status.max(activity::status(tb));
            }
            let mut control = div()
                .id(("edda-tab-group-control", gid))
                .h(px(26.))
                .min_w(px(26.))
                .px(ds::space::xs())
                .rounded(ds::radius::md())
                .flex()
                .items_center()
                .justify_center()
                .gap(ds::space::xs())
                .cursor_pointer()
                .hover(move |s| s.bg(g_color.opacity(0.07)))
                .text_size(ds::text::sm())
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.fg_hsla())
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

            if let Some(input) = renaming_group_input {
                control = control
                    .min_w(px(64.))
                    .bg(t.bg_hsla())
                    .border_1()
                    .border_color(g_color)
                    .child(input.render(t));
            } else {
                let arrow = if group.collapsed {
                    icons::GROUP_CLOSED
                } else {
                    icons::GROUP_OPEN
                };
                control = control.child(icon(arrow, 17., g_color));
                if !group.name.is_empty() {
                    control = control.child(
                        div()
                            .max_w(px(156.))
                            .truncate()
                            .child(SharedString::from(group.name.clone())),
                    );
                }
                if group.collapsed {
                    let color = activity::color(group_status, t).unwrap_or(t.muted_hsla());
                    control = control.child(div().text_color(color).child(count.to_string()));
                }
            }

            // A group includes its disclosure and all visible tabs. The slot's actual
            // bounds account for horizontal scrolling and variable group names.
            let members_width = if group.collapsed {
                0.
            } else {
                count as f32 * (tab_width + TAB_GAP)
            };
            let slot = div()
                .id(("edda-tab-group", gid))
                .h_full()
                .pt(px(TAB_TOP - 2.))
                .flex_shrink_0()
                .flex()
                .items_center()
                .on_drag_move(cx.listener(
                    move |this, event: &gpui::DragMoveEvent<TabDrag>, _, cx| {
                        let mut region = event.bounds;
                        region.size.width += px(members_width);
                        let pos = &event.event.position;
                        let inside = event.drag(cx).owner == cx.entity_id()
                            && this.tab_scroll.bounds().contains(pos)
                            && region.contains(pos);
                        if inside != (this.tab_drop_group == Some(gid)) {
                            this.tab_drop_group = inside.then_some(gid);
                            cx.notify();
                        }
                    },
                ))
                .on_drop(cx.listener(move |this, drag: &TabDrag, _, cx| {
                    if let Some(source) = drag.index(this, cx) {
                        this.assign_tab_to_group(source, Some(gid), cx);
                    }
                }))
                .child(control.with_spring(
                    ("group-drop", gid),
                    ds::controls::transition(drop_group == Some(gid)),
                    move |control, level| control.bg(g_color.opacity(0.18 * level.clamp(0., 1.))),
                ));

            tab_strip = tab_strip.child(slot);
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
            .filter(|(target, _)| *target == RenameTarget::Tab(tab.id))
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
            .w(px(tab_width))
            .flex_shrink_0()
            .px(px(4.0))
            .flex()
            .items_center()
            .justify_between()
            .gap(px(2.))
            .cursor_pointer()
            .text_size(ds::text::xl())
            .line_height(px(20.0))
            .on_drag(drag, move |_, grab, _, cx| {
                let lbl = if pane_count > 1 {
                    SharedString::from(format!("{drag_title} · {pane_count}"))
                } else {
                    drag_title.clone()
                };
                cx.new(move |_| TabDragPreview {
                    label: lbl,
                    grab,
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

        let intensity = if active {
            1.0_f32
        } else if app.hovered_tab == Some(id) {
            0.36
        } else {
            0.
        };
        tab_el = tab_el.font_weight(FontWeight::MEDIUM);

        let group_color = group_info.map(|g| tab_group_color(g.color_idx, t));
        if let (Some(group), Some(color)) = (group_info, group_color) {
            let targeted = drop_group == Some(group.id);
            tab_el = tab_el.child(
                div()
                    .absolute()
                    .inset_0()
                    .rounded_t(px(TAB_RADIUS))
                    .with_spring(
                        ("tab-group-drop", id),
                        ds::controls::transition(targeted),
                        move |surface, level| surface.bg(color.opacity(0.18 * level.clamp(0., 1.))),
                    ),
            );
        }

        let label_el =
            {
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
                    let status = if active {
                        TitleActivity::Idle
                    } else {
                        activity::status(tab)
                    };
                    let visible_work = status == TitleActivity::Working
                        && app
                            .tab_scroll
                            .bounds_for_item(child_index - 1)
                            .is_none_or(|bounds| {
                                let viewport = app.tab_scroll.bounds();
                                let offset = app.tab_scroll.offset().x;
                                bounds.right() + offset > viewport.left()
                                    && bounds.left() + offset < viewport.right()
                            });
                    animate |= visible_work;
                    let mut title = el.flex().items_center().justify_center().gap(px(5.)).child(
                        activity::label(title, status, if visible_work { phase } else { None }, t),
                    );
                    if pane_count > 1 {
                        title = title.child(
                            div()
                                .flex_shrink_0()
                                .text_size(ds::text::base())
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
            leading_indicator = leading_indicator.child(icon(
                icons::KEEP_ALIVE,
                15.,
                group_color.unwrap_or_else(|| t.accent_hsla()),
            ));
        } else if let Some(color) = group_color {
            leading_indicator = leading_indicator.child(ds::status_dot(color.opacity(0.82), 5.));
        }

        let drop_color = group_color.unwrap_or_else(|| t.accent_hsla());
        let left_drop = div()
            .id(("edda-tab-drop-l", tab.id))
            .absolute()
            .top(px(-TAB_TOP))
            .bottom_0()
            .left_0()
            .w(relative(0.5))
            .drag_over::<TabDrag>(move |style, _, _, _| {
                style.border_l_2().border_color(drop_color.opacity(0.65))
            })
            .on_drop(cx.listener(move |this, drag: &TabDrag, _, cx| {
                if let Some(source) = drag.index(this, cx) {
                    this.drop_tab(source, TabDrop::Before(idx), cx);
                }
            }));

        let right_drop = div()
            .id(("edda-tab-drop-r", tab.id))
            .absolute()
            .top(px(-TAB_TOP))
            .bottom_0()
            .right_0()
            .w(relative(0.5))
            .drag_over::<TabDrag>(move |style, _, _, _| {
                style.border_r_2().border_color(drop_color.opacity(0.65))
            })
            .on_drop(cx.listener(move |this, drag: &TabDrag, _, cx| {
                if let Some(source) = drag.index(this, cx) {
                    this.drop_tab(source, TabDrop::After(idx), cx);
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

    if animate {
        app.schedule_tab_sweep(delay, cx);
    }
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
        .on_drop(cx.listener(drop_at_end))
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

    let spacer = drag_space(cx)
        .drag_over::<TabDrag>(move |style, _, _, _| style.bg(t.accent_hsla().opacity(0.12)))
        .on_drop(cx.listener(drop_at_end));
    (tab_strip, new_tab_btn, spacer)
}

// Child handlers consume drops on tabs and disclosures. Resolve the remaining
// gutters against the actual scrolled layout, including collapsed groups.
fn drop_in_gap(app: &mut EddaApp, drag: &TabDrag, window: &mut Window, cx: &mut Context<EddaApp>) {
    let Some(source) = drag.index(app, cx) else { return };
    let x = window.mouse_position().x - app.tab_scroll.offset().x;
    let mut child = 0;
    let mut previous = None;
    for (index, tab) in app.tabs.iter().enumerate() {
        let group = tab.group_id.and_then(|id| app.tab_group(id));
        if group.is_some() && tab.group_id != previous {
            let Some(slot) = app.tab_scroll.bounds_for_item(child) else { return };
            if x < slot.left() {
                return app.drop_tab(source, TabDrop::Gap(index), cx);
            }
            child += 1;
        }
        previous = tab.group_id;
        if group.is_some_and(|g| g.collapsed) {
            continue;
        }
        let Some(bounds) = app.tab_scroll.bounds_for_item(child) else { return };
        if x < bounds.left() {
            // The first gutter after a disclosure is inside its group.
            let target = if group.is_some() { TabDrop::Before(index) } else { TabDrop::Gap(index) };
            return app.drop_tab(source, target, cx);
        }
        child += 1;
    }
    app.drop_tab(source, TabDrop::End, cx);
}

fn drop_at_end(app: &mut EddaApp, drag: &TabDrag, _: &mut Window, cx: &mut Context<EddaApp>) {
    if let Some(source) = drag.index(app, cx) {
        app.drop_tab(source, TabDrop::End, cx);
    }
}

pub(crate) fn drag_space(cx: &mut Context<EddaApp>) -> Div {
    div()
        .flex_1()
        .min_w(px(16.0))
        .h_full()
        .window_control_area(WindowControlArea::Drag)
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, event: &MouseDownEvent, window, cx| {
                cx.stop_propagation();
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
        )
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
