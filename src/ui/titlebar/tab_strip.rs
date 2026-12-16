//! Custom titlebar tab strip, Chrome-style tab groups, drag-and-drop, and inline rename.

use gpui::{
    AnimationExt, AppContext, Bounds, Context, Div, FontWeight, InteractiveElement, IntoElement,
    MouseButton, MouseDownEvent, ParentElement, Render, SharedString, SpringAnimation,
    SpringConfig, Stateful, StatefulInteractiveElement, Styled, TransformationMatrix, Window,
    WindowControlArea, canvas, div, fill, point, px, size,
};

use super::activity;
use super::icons::{self, icon};
use crate::app::{EddaApp, RenameTarget, Tab, TabDrop, TabGroupId};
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

// Project a move onto the existing slots. Never move a disclosure under
// the pointer or shift hidden members of a collapsed group during a drag.
#[derive(Clone, Copy)]
struct DropPreview {
    from: usize,
    to: usize,
    group: Option<TabGroupId>,
}

impl DropPreview {
    fn new(app: &EddaApp) -> Option<Self> {
        let (id, target) = app.tab_drop_hint?;
        let from = Tab::index_by_id(&app.tabs, id)?;
        let (to, group) = target.destination(&app.tabs, from)?;
        let preview = Self { from, to, group };
        let start = from.min(to);
        let end = from.max(to);
        // Crossing a disclosure would change the hit areas. In that case
        // keep the group highlight and wait for release to move the tabs.
        for i in start..=end {
            if app.is_tab_collapsed(i)
                || (i > start
                    && app.tabs[i].group_id.is_some()
                    && app.tabs[i].group_id != app.tabs[i - 1].group_id)
            {
                return None;
            }
        }
        Some(preview)
    }

    fn source(self, slot: usize) -> usize {
        if slot == self.to {
            self.from
        } else if (self.from..self.to).contains(&slot) {
            slot + 1
        } else if self.to < slot && slot <= self.from {
            slot - 1
        } else {
            slot
        }
    }
}

// Paint once per group, above all tab surfaces but inside the strip's scroll mask.
// Animate in tab units so resizing the window never stretches the corner artwork.
const GROUP_SPRING: SpringConfig = SpringConfig::new(900., 60., 1.);

fn group_outline(
    gid: TabGroupId,
    first: usize,
    members: usize,
    color: gpui::Hsla,
    scroll: gpui::ScrollHandle,
) -> impl IntoElement {
    div().absolute().inset_0().with_spring(
        ("group-outline", gid),
        SpringAnimation::new(GROUP_SPRING)
            .to(members as f32)
            .with_epsilon(0.001),
        move |layer, count| {
            layer.child(
                canvas(
                    |_, _, _| (),
                    move |_, _, window, cx| {
                        let Some(tab) = scroll.bounds_for_item(first) else {
                            return;
                        };
                        let edge = px(ds::TITLEBAR_HEIGHT - TAB_TOP + 1.);
                        let start = tab.left() + scroll.offset().x - px(TAB_GAP);
                        let top = tab.top() - px(1.);
                        let width = (tab.size.width + px(TAB_GAP)) * count.max(1.) + px(TAB_GAP);
                        let accent = color.opacity(0.75 * count.clamp(0., 1.));
                        window.paint_quad(fill(
                            Bounds::new(point(start + edge, top), size(width - edge * 2., px(2.))),
                            accent,
                        ));
                        for (left, data, name) in [
                            (start, icons::GROUP_LEFT, "group-left"),
                            (start + width - edge, icons::GROUP_RIGHT, "group-right"),
                        ] {
                            let _ = window.paint_svg(
                                Bounds::new(point(left, top), size(edge, edge)),
                                name.into(),
                                Some(data),
                                TransformationMatrix::unit(),
                                accent,
                                cx,
                            );
                        }
                    },
                )
                .size_full(),
            )
        },
    )
}

pub(super) fn render_tab_strip_and_spacer(
    app: &mut EddaApp,
    width: f32,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> (Stateful<Div>, Stateful<Div>) {
    let tab_width = (width * 0.16).clamp(124., 164.);
    if !cx.has_active_drag() {
        app.tab_drop_hint = None;
    }
    let drop_group = app.tab_drop_hint.and_then(|(id, target)| {
        let from = Tab::index_by_id(&app.tabs, id)?;
        target.destination(&app.tabs, from)?.1
    });
    let preview = DropPreview::new(app);
    let source = |slot| preview.map_or(slot, |p| p.source(slot));
    let mut outlines = Vec::new();
    let mut tab_strip = div()
        .id("edda-tab-strip")
        .text_size(ds::text::xl())
        .line_height(px(20.))
        .min_w_0()
        .h_full()
        .flex()
        .items_center()
        .px(px(8.))
        .gap(px(TAB_GAP))
        .overflow_x_scroll()
        .track_scroll(&app.tab_scroll)
        .on_drop(cx.listener(|app, drag: &TabDrag, window, cx| {
            if let Some(from) = drag.index(app, cx)
                && let Some(target) = strip_target(app, window.mouse_position().x)
            {
                app.drop_tab(from, target, cx);
            }
        }));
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
            let g_color = app.group_color(group, t);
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
                            .max_w(px(tab_width))
                            .truncate()
                            .child(SharedString::from(group.name.clone())),
                    );
                }
                if group.collapsed {
                    let color = activity::color(group_status, t).unwrap_or(t.muted_hsla());
                    control = control.child(
                        div().text_size(ds::text::base()).text_color(color).child(count.to_string()),
                    );
                }
            }

            if !group.collapsed {
                let mut members = count;
                if let Some(p) = preview {
                    members -= usize::from(app.tabs[p.from].group_id == Some(gid));
                    members += usize::from(p.group == Some(gid));
                }
                outlines.push(group_outline(
                    gid,
                    child_index + 1,
                    members,
                    g_color,
                    app.tab_scroll.clone(),
                ));
            }
            let slot = div()
                .id(("edda-tab-group", gid))
                .h_full()
                .pt(px(TAB_TOP - 2.))
                .flex_shrink_0()
                .flex()
                .items_center()
                .on_drop(cx.listener(move |this, drag: &TabDrag, _, cx| {
                    if let Some(source) = drag.index(this, cx) {
                        this.assign_tab_to_group(source, Some(gid), cx);
                    }
                }))
                .child(control.with_spring(
                    ("group-drop", gid),
                    ds::controls::transition(
                        drop_group == Some(gid) && (group.collapsed || preview.is_none()),
                    ),
                    move |control, level| control.bg(g_color.opacity(0.10 * level.clamp(0., 1.))),
                ));

            tab_strip = tab_strip.child(slot);
            child_index += 1;
        }
        prev_group = tab.group_id;

        if group_info.is_some_and(|g| g.collapsed) {
            continue;
        }

        let original_id = tab.id;
        if idx == app.active_tab {
            active_item = Some((tab.id, child_index, width.to_bits()));
        }
        child_index += 1;
        let tab = &app.tabs[source(idx)];
        let id = tab.id;
        let active = source(idx) == app.active_tab;
        let ghost = app.tab_drop_hint.is_some_and(|(dragged, _)| dragged == id);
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
        let title = match app.profile_of(tab.focused_pane) {
            Some(id)
                if group_info.and_then(|g| g.profile.as_deref()) == Some(id)
                    && app.config.profiles.get(id).is_some_and(|p| p.production) =>
            {
                SharedString::from(format!("PROD · {base_title}"))
            }
            Some(id) if group_info.and_then(|g| g.profile.as_deref()) != Some(id) => {
                SharedString::from(format!("{} · {base_title}", app.profile_label(id)))
            }
            None if group_info.is_some_and(|g| g.profile.is_some()) => {
                SharedString::from(format!("{} · {base_title}", crate::i18n::strings(app.language()).ctx_no_profile))
            }
            _ => SharedString::from(base_title.to_owned()),
        };
        let drag_title = title.clone();
        let drag = TabDrag {
            owner: cx.entity_id(),
            id: original_id,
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

        // A collapsed group has no visible members to expand into.
        if preview.is_none()
            && let Some(group) = group_info
        {
            let color = app.group_color(group, t);
            let targeted = drop_group == Some(group.id);
            tab_el = tab_el.child(
                div()
                    .absolute()
                    .inset_0()
                    .rounded(px(TAB_RADIUS))
                    .with_spring(
                        ("tab-group-drop", id),
                        ds::controls::transition(targeted),
                        move |surface, level| surface.bg(color.opacity(0.10 * level.clamp(0., 1.))),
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
            leading_indicator =
                leading_indicator.child(icon(icons::KEEP_ALIVE, 15., t.accent_hsla()));
        }

        let mut tab_el = tab_el
            .child(leading_indicator)
            .child(label_el.with_spring(
                ("tab-preview", id),
                ds::controls::transition(ghost),
                |label, level| label.opacity(1. - 0.62 * level.clamp(0., 1.)),
            ))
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

    tab_strip = tab_strip.children(outlines);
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
        .flex_shrink_0()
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
                .on_mouse_down(
                    MouseButton::Right,
                    cx.listener(|app, _, _, cx| {
                        cx.stop_propagation();
                        app.open_profile_picker(cx);
                    }),
                )
                .child(icon(icons::ADD, 17., t.fg_hsla().opacity(0.86))),
        );

    // The plus and empty titlebar share one destination, just after the last tab.
    let end = div()
        .id("edda-tab-end")
        .relative()
        .flex()
        .flex_1()
        .min_w(px(30.) + ds::space::sm() * 2. + px(16.))
        .h_full()
        .child(new_tab_btn)
        .child(drag_space(cx))
        // GPUI delivers drag moves during capture, including over sibling tabs.
        // Resolve both zones here so there is only one preview update per move.
        .on_drag_move(
            cx.listener(|app, event: &gpui::DragMoveEvent<TabDrag>, _, cx| {
                let pos = event.event.position;
                let drag = event.drag(cx);
                let target = if drag.owner != cx.entity_id() {
                    None
                } else if event.bounds.contains(&pos) {
                    Some(TabDrop::End)
                } else if app.tab_scroll.bounds().contains(&pos) {
                    strip_target(app, pos.x)
                } else {
                    None
                };
                let hint = target.map(|target| (drag.id, target));
                if hint != app.tab_drop_hint {
                    app.tab_drop_hint = hint;
                    cx.notify();
                }
            }),
        )
        .on_drop(cx.listener(|app, drag: &TabDrag, _, cx| {
            if let Some(source) = drag.index(app, cx) {
                app.drop_tab(source, TabDrop::End, cx);
            }
        }));
    (tab_strip, end)
}

// Preview and release use the same fixed hit areas, even while labels move.
fn strip_target(app: &EddaApp, x: gpui::Pixels) -> Option<TabDrop> {
    let x = x - app.tab_scroll.offset().x;
    let mut child = 0;
    let mut previous = None;
    for (index, tab) in app.tabs.iter().enumerate() {
        let group = tab.group_id.and_then(|id| app.tab_group(id));
        if group.is_some() && tab.group_id != previous {
            let slot = app.tab_scroll.bounds_for_item(child)?;
            if x < slot.left() {
                return Some(TabDrop::Gap(index));
            }
            if x < slot.right() {
                let count = app.tabs[index..]
                    .iter()
                    .take_while(|t| t.group_id == tab.group_id)
                    .count();
                return Some(TabDrop::After(index + count - 1));
            }
            child += 1;
        }
        previous = tab.group_id;
        if group.is_some_and(|g| g.collapsed) {
            continue;
        }
        let bounds = app.tab_scroll.bounds_for_item(child)?;
        if x < bounds.left() && group.is_none() {
            return Some(TabDrop::Gap(index));
        }
        if x < bounds.center().x {
            return Some(TabDrop::Before(index));
        }
        if x < bounds.right() {
            return Some(TabDrop::After(index));
        }
        child += 1;
    }
    Some(TabDrop::Gap(app.tabs.len()))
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
    fn preview_slots_match_the_order_after_release() {
        for from in 0..5 {
            for to in 0..5 {
                let preview = super::DropPreview {
                    from,
                    to,
                    group: None,
                };
                let mut expected = vec![0, 1, 2, 3, 4];
                let moved = expected.remove(from);
                expected.insert(to, moved);
                assert_eq!(
                    (0..5).map(|i| preview.source(i)).collect::<Vec<_>>(),
                    expected
                );
            }
        }
    }

    #[test]
    fn outline_reverses_mid_drag_without_overshooting() {
        for fps in [60, 120, 144] {
            let mut state = SpringState {
                position: 1.,
                velocity: 0.,
            };
            for (target, ms) in [(2., 80), (1., 350)] {
                for _ in 0..(fps * ms / 1000) {
                    state = super::GROUP_SPRING.step(state, target, 1. / fps as f32);
                    assert!((1.0..=2.0).contains(&state.position));
                }
                assert!(state.position > 1. && state.position < 2.);
            }
            assert!(state.position - 1. < 0.001);
        }
    }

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
