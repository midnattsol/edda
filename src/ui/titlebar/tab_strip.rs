//! Custom titlebar tab strip, Chrome-style tab groups, drag-and-drop, and inline rename.

use gpui::{
    AnimationExt, AnyElement, AppContext, Bounds, Context, Div, EntityId, FontWeight,
    InteractiveElement, IntoElement, MouseButton, MouseDownEvent, ParentElement, Render,
    SharedString, SpringAnimation, SpringConfig, Stateful, StatefulInteractiveElement, Styled,
    TransformationMatrix, Window, WindowControlArea, canvas, div, fill, point, px, size,
};

use super::activity;
use super::icons::{self, icon};
use super::{TitlebarGroupSnapshot, TitlebarTabSnapshot, TitlebarView};
use crate::app::{EddaApp, RenameTarget, Tab, TabDrop, TabGroupId};
use crate::pty::TitleActivity;
use crate::theme::Theme;
use crate::ui::context_menu::ContextMenuTarget;
use crate::ui::ds;

struct TabDrag {
    owner: EntityId,
    id: u64,
}

// Keep each lower corner inside the gap so the next tab cannot paint over it.
const TAB_GAP: f32 = ds::space::XS;
const TAB_TOP: f32 = 7.;
const TAB_RADIUS: f32 = 10.;
const GROUP_CONTROL_MIN_W: f32 = 26.;

// Critically damped, reaching 99.5% in about 140 ms, even on a 120 Hz screen.
const TAB_SPRING: SpringConfig = SpringConfig::new(2809., 106., 1.);
const TAB_EPSILON: f32 = 0.005;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct GroupWidthKey {
    name: String,
    collapsed: bool,
    count_if_collapsed: usize,
    protection_summary: edda::protection::GroupProtectionSummary,
    group_coverage: edda::execution::ExecutionCoverage,
    renaming: bool,
}

#[derive(Clone)]
pub(super) enum RenderedStripSlot {
    GroupControl {
        child_idx: usize,
        gid: TabGroupId,
        first_tab_idx: usize,
        width_key: GroupWidthKey,
    },
    Tab {
        child_idx: usize,
        tab_idx: usize,
        in_group: bool,
    },
}

enum StripItem {
    GroupControl {
        gid: TabGroupId,
        first_tab_idx: usize,
        count: usize,
        group_status: TitleActivity,
        width_key: GroupWidthKey,
        width: f32,
        width_known: bool,
        is_renaming: bool,
    },
    Tab {
        tab_idx: usize,
        in_group: bool,
        width: f32,
        is_renaming: bool,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct StripItemLayout {
    pub(super) x: f32,
    pub(super) width: f32,
    pub(super) must_render: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct CulledStripRange {
    pub(super) first_vis: usize,
    pub(super) end_vis: usize,
    pub(super) leading_spacer_w: f32,
    pub(super) trailing_spacer_w: f32,
    pub(super) total_content_w: f32,
}

pub(super) fn compute_culled_strip_range(
    items: &[StripItemLayout],
    scroll_left: f32,
    viewport_w: f32,
    overscan: f32,
) -> CulledStripRange {
    let pad = ds::space::MD;
    if items.is_empty() {
        return CulledStripRange {
            first_vis: 0,
            end_vis: 0,
            leading_spacer_w: 0.0,
            trailing_spacer_w: 0.0,
            total_content_w: pad * 2.0,
        };
    }
    let last_end = items.last().map_or(pad, |it| it.x + it.width);
    let total_content_w = last_end + pad;
    let min_x = (scroll_left - overscan).max(0.0);
    let max_x = scroll_left + viewport_w.max(0.0) + overscan;

    let mut first_vis = items.len();
    let mut end_vis = 0usize;
    for (i, item) in items.iter().enumerate() {
        let visible = item.must_render || (item.x + item.width >= min_x && item.x <= max_x);
        if visible {
            first_vis = first_vis.min(i);
            end_vis = end_vis.max(i + 1);
        }
    }
    if first_vis >= end_vis {
        first_vis = items.len().saturating_sub(1);
        end_vis = items.len();
    }

    let leading_spacer_w = if first_vis > 0 {
        (items[first_vis].x - pad - TAB_GAP).max(0.0)
    } else {
        0.0
    };
    let trailing_spacer_w = if end_vis < items.len() {
        (last_end - items[end_vis].x).max(0.0)
    } else {
        0.0
    };

    CulledStripRange {
        first_vis,
        end_vis,
        leading_spacer_w,
        trailing_spacer_w,
        total_content_w,
    }
}

pub(crate) fn group_header_drop_target(
    tabs: &[Tab],
    source: usize,
    gid: TabGroupId,
) -> Option<TabDrop> {
    if tabs.get(source).is_some_and(|t| t.group_id == Some(gid)) {
        let last = tabs.iter().rposition(|t| t.group_id == Some(gid))?;
        Some(TabDrop::After(last))
    } else {
        None
    }
}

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
    fn new(
        tabs: &[TitlebarTabSnapshot],
        groups: &[TitlebarGroupSnapshot],
        hint: Option<(u64, TabDrop)>,
    ) -> Option<Self> {
        let (id, target) = hint?;
        let from = tabs.iter().position(|t| t.id == id)?;
        let (to, group) = target.destination(tabs, from)?;
        let preview = Self { from, to, group };
        let start = from.min(to);
        let end = from.max(to);
        let is_collapsed = |idx: usize| -> bool {
            tabs.get(idx)
                .and_then(|t| t.group_id)
                .and_then(|gid| groups.iter().find(|g| g.id == gid))
                .is_some_and(|g| g.collapsed)
        };
        // Crossing a disclosure would change the hit areas. In that case
        // keep the group highlight and wait for release to move the tabs.
        for i in start..=end {
            if is_collapsed(i)
                || (i > start
                    && tabs[i].group_id.is_some()
                    && tabs[i].group_id != tabs[i - 1].group_id)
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
    first_rendered_child: usize,
    skipped_before: usize,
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
                        let Some(tab) = scroll.bounds_for_item(first_rendered_child) else {
                            return;
                        };
                        let edge = px(ds::TITLEBAR_HEIGHT - TAB_TOP + 1.);
                        let step = tab.size.width + px(TAB_GAP);
                        let start = tab.left() + scroll.offset().x
                            - px(TAB_GAP)
                            - step * (skipped_before as f32);
                        let top = tab.top() - px(1.);
                        let width = step * count.max(1.) + px(TAB_GAP);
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
    view: &mut TitlebarView,
    width: f32,
    cx: &mut Context<TitlebarView>,
) -> (Stateful<Div>, Stateful<Div>) {
    let t = view.snapshot.theme;
    let tab_width = (width * 0.16).clamp(124., 164.);
    let has_active_drag = cx.has_active_drag();
    if !has_active_drag {
        view.tab_drop_hint = None;
    }

    // Harvest measured group header widths from the previous frame before culling.
    for slot in &view.rendered_slots {
        if let RenderedStripSlot::GroupControl {
            child_idx,
            gid,
            width_key,
            ..
        } = slot
            && let Some(bounds) = view.tab_scroll.bounds_for_item(*child_idx)
        {
            let w = f32::from(bounds.size.width);
            if w > 0.0 {
                view.group_slot_widths.insert(*gid, (width_key.clone(), w));
            }
        }
    }
    view.group_slot_widths
        .retain(|gid, _| view.snapshot.groups.iter().any(|g| g.id == *gid));

    let owner = cx.entity_id();
    let app_weak = view.app.clone();
    let drop_group = view.tab_drop_hint.and_then(|(id, target)| {
        let from = view.snapshot.tabs.iter().position(|tb| tb.id == id)?;
        target.destination(&view.snapshot.tabs, from)?.1
    });
    let preview = DropPreview::new(
        &view.snapshot.tabs,
        &view.snapshot.groups,
        view.tab_drop_hint,
    );
    let source = |slot| preview.map_or(slot, |p| p.source(slot));

    let mut strip_items = Vec::new();
    let mut prev_group: Option<TabGroupId> = None;
    for (idx, tab) in view.snapshot.tabs.iter().enumerate() {
        let group_info = tab.group_id.and_then(|gid| view.tab_group(gid));
        if let Some(group) = group_info
            && prev_group != Some(group.id)
        {
            let gid = group.id;
            let is_renaming = view
                .snapshot
                .renaming
                .as_ref()
                .is_some_and(|(target, _)| *target == RenameTarget::Group(gid));
            let mut count = 0usize;
            let mut group_status = TitleActivity::Idle;
            for tb in view.snapshot.tabs[idx..]
                .iter()
                .take_while(|tb| tb.group_id == Some(gid))
            {
                count += 1;
                group_status = group_status.max(tb.activity);
            }
            let width_key = GroupWidthKey {
                name: group.name.clone(),
                collapsed: group.collapsed,
                count_if_collapsed: if group.collapsed { count } else { 0 },
                protection_summary: if group.collapsed {
                    group.protection_summary
                } else {
                    edda::protection::GroupProtectionSummary::None
                },
                group_coverage: if group.collapsed {
                    group.group_coverage
                } else {
                    edda::execution::ExecutionCoverage::Unknown
                },
                renaming: is_renaming,
            };
            let (slot_w, width_known) = if let Some((cached_key, cached_w)) =
                view.group_slot_widths.get(&gid)
                && *cached_key == width_key
            {
                (*cached_w, true)
            } else if group.name.is_empty() && !group.collapsed && !is_renaming {
                (GROUP_CONTROL_MIN_W, true)
            } else {
                (GROUP_CONTROL_MIN_W, false)
            };
            strip_items.push(StripItem::GroupControl {
                gid,
                first_tab_idx: idx,
                count,
                group_status,
                width_key,
                width: slot_w,
                width_known,
                is_renaming,
            });
        }
        prev_group = tab.group_id;
        if group_info.is_some_and(|g| g.collapsed) {
            continue;
        }
        let displayed_tab = &view.snapshot.tabs[source(idx)];
        let is_renaming = view
            .snapshot
            .renaming
            .as_ref()
            .is_some_and(|(target, _)| *target == RenameTarget::Tab(displayed_tab.id));
        strip_items.push(StripItem::Tab {
            tab_idx: idx,
            in_group: group_info.is_some(),
            width: tab_width,
            is_renaming,
        });
    }

    let mut layouts = Vec::with_capacity(strip_items.len());
    let mut cursor_x = ds::space::MD;
    let mut active_item = None;
    let mut active_item_bounds: Option<(f32, f32)> = None;
    for (item_idx, item) in strip_items.iter().enumerate() {
        let (w, must_render) = match item {
            StripItem::GroupControl {
                width,
                width_known,
                is_renaming,
                ..
            } => (*width, !*width_known || *is_renaming),
            StripItem::Tab {
                tab_idx,
                width,
                is_renaming,
                ..
            } => {
                if *tab_idx == view.snapshot.active_tab {
                    let tab_id = view.snapshot.tabs[*tab_idx].id;
                    active_item = Some((tab_id, item_idx, width.to_bits()));
                    active_item_bounds = Some((cursor_x, cursor_x + *width));
                }
                (*width, *is_renaming)
            }
        };
        layouts.push(StripItemLayout {
            x: cursor_x,
            width: w,
            must_render,
        });
        cursor_x += w + TAB_GAP;
    }

    let raw_vp_w = f32::from(view.tab_scroll.bounds().size.width);
    let vp_w = if raw_vp_w > 1.0 {
        raw_vp_w
    } else {
        (width - 80.0).max(200.0)
    };
    let mut scroll_left = (-f32::from(view.tab_scroll.offset().x)).max(0.0);

    // Only follow a change of focus or geometry. Manual horizontal scrolling
    // must survive terminal output, hover changes and cursor blink frames.
    if active_item != view.last_visible_tab {
        if let Some((active_left, active_right)) = active_item_bounds {
            let pad = ds::space::MD;
            if active_left - pad < scroll_left {
                scroll_left = (active_left - pad).max(0.0);
                view.tab_scroll.set_offset(point(px(-scroll_left), px(0.0)));
            } else if active_right + pad > scroll_left + vp_w {
                scroll_left = (active_right + pad - vp_w).max(0.0);
                view.tab_scroll.set_offset(point(px(-scroll_left), px(0.0)));
            }
        }
        view.last_visible_tab = active_item;
    }

    let overscan = tab_width * 2.0;
    let culled = compute_culled_strip_range(&layouts, scroll_left, vp_w, overscan);

    let mut outlines = Vec::new();
    let app_drop = app_weak.clone();
    let mut tab_strip = div()
        .id("edda-tab-strip")
        .text_size(ds::text::xl())
        .line_height(px(20.))
        .min_w_0()
        .h_full()
        .flex()
        .items_center()
        .px(ds::space::md())
        .gap(px(TAB_GAP))
        .overflow_x_scroll()
        .track_scroll(&view.tab_scroll)
        .on_drop(cx.listener(move |view, drag: &TabDrag, window, cx| {
            if drag.owner != owner {
                return;
            }
            let Some(target) = strip_target(view, window.mouse_position().x) else {
                return;
            };
            let drag_id = drag.id;
            let _ = app_drop.update(cx, |app, cx| {
                if let Some(from) = Tab::index_by_id(&app.tabs, drag_id) {
                    app.drop_tab(from, target, cx);
                }
            });
        }));

    let (phase, delay) = activity::sweep(view.sweep_start.elapsed());
    let mut animate = false;
    view.rendered_slots.clear();
    let mut actual_child_idx = 0usize;

    if culled.first_vis > 0 && culled.leading_spacer_w > 0.0 {
        tab_strip = tab_strip.child(
            div()
                .w(px(culled.leading_spacer_w))
                .h_full()
                .flex_shrink_0(),
        );
        actual_child_idx += 1;
    }

    // Track which uncollapsed groups have visible tabs in `culled` so we emit outlines accurately.
    struct VisibleGroupOutline {
        gid: TabGroupId,
        first_rendered_child: usize,
        skipped_before: usize,
        members: usize,
        color: gpui::Hsla,
    }
    let mut visible_outlines: Vec<VisibleGroupOutline> = Vec::new();
    let mut skipped_tabs_per_group: std::collections::HashMap<TabGroupId, usize> =
        std::collections::HashMap::new();
    for item in strip_items.iter().take(culled.first_vis) {
        if let StripItem::Tab { tab_idx, .. } = item
            && let Some(gid) = view.snapshot.tabs[*tab_idx].group_id
        {
            *skipped_tabs_per_group.entry(gid).or_insert(0) += 1;
        }
    }

    for (item_idx, item) in strip_items
        .iter()
        .enumerate()
        .take(culled.end_vis)
        .skip(culled.first_vis)
    {
        match item {
            StripItem::GroupControl {
                gid,
                first_tab_idx,
                count,
                group_status,
                width_key,
                ..
            } => {
                let gid = *gid;
                let first_tab_idx = *first_tab_idx;
                let count = *count;
                let group_status = *group_status;
                let Some(group) = view.tab_group(gid).cloned() else {
                    continue;
                };
                let g_color = group.color;
                let renaming_group_input = view
                    .snapshot
                    .renaming
                    .as_ref()
                    .filter(|(target, _)| *target == RenameTarget::Group(gid))
                    .map(|(_, input)| input);
                let is_renaming_group = renaming_group_input.is_some();

                let app_left = app_weak.clone();
                let app_right = app_weak.clone();
                let mut control = div()
                    .id(("edda-tab-group-control", gid))
                    .h(px(26.))
                    .min_w(px(GROUP_CONTROL_MIN_W))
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
                        cx.listener(move |_, event: &MouseDownEvent, window, cx| {
                            cx.stop_propagation();
                            if is_renaming_group {
                                return;
                            }
                            let click_count = event.click_count;
                            let _ = app_left.update(cx, |this, cx| {
                                this.commit_rename(cx);
                                if click_count == 2 {
                                    this.start_group_rename(gid, cx);
                                } else {
                                    this.toggle_tab_group_collapsed(gid, window, cx);
                                }
                            });
                        }),
                    )
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(move |_, event: &MouseDownEvent, _, cx| {
                            cx.stop_propagation();
                            let pos = event.position;
                            let _ = app_right.update(cx, |this, cx| {
                                this.open_context_menu(ContextMenuTarget::TabGroup(gid), pos, cx);
                            });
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
                        match group.protection_summary {
                            edda::protection::GroupProtectionSummary::Full { .. } => {
                                let variant =
                                    ds::ShieldVariant::from_posture(true, group.group_coverage);
                                control = control
                                    .child(ds::shield_indicator(
                                        ("edda-grp-shield", gid),
                                        variant,
                                        14.,
                                        false,
                                        view.snapshot.language,
                                        t,
                                    ))
                                    .child(
                                        div()
                                            .text_size(ds::text::base())
                                            .text_color(
                                                activity::color(group_status, t)
                                                    .unwrap_or(t.muted_hsla()),
                                            )
                                            .child(count.to_string()),
                                    );
                            }
                            edda::protection::GroupProtectionSummary::Partial {
                                protected_tabs,
                                total_tabs,
                            } => {
                                let warn = t.warning_hsla();
                                let variant = if matches!(
                                    group.group_coverage,
                                    edda::execution::ExecutionCoverage::Unavailable
                                        | edda::execution::ExecutionCoverage::Unsupported
                                ) {
                                    ds::ShieldVariant::from_posture(true, group.group_coverage)
                                } else {
                                    ds::ShieldVariant::Degraded
                                };
                                control = control
                                    .child(ds::shield_indicator(
                                        ("edda-grp-shield-partial", gid),
                                        variant,
                                        14.,
                                        false,
                                        view.snapshot.language,
                                        t,
                                    ))
                                    .child(
                                        div()
                                            .px(ds::space::xs())
                                            .rounded(ds::radius::sm())
                                            .bg(warn.opacity(0.18))
                                            .text_size(ds::text::xs())
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(warn)
                                            .child(format!("{protected_tabs}/{total_tabs}")),
                                    );
                            }
                            edda::protection::GroupProtectionSummary::None => {
                                let color =
                                    activity::color(group_status, t).unwrap_or(t.muted_hsla());
                                control = control.child(
                                    div()
                                        .text_size(ds::text::base())
                                        .text_color(color)
                                        .child(count.to_string()),
                                );
                            }
                        }
                        if let Some(tip) = &group.protection_tooltip {
                            control = control.tooltip(ds::tooltip(tip.clone(), t));
                        }
                    }
                }

                let app_group_drop = app_weak.clone();
                let targeted = drop_group == Some(gid) && (group.collapsed || preview.is_none());
                let control_child: AnyElement = if has_active_drag || targeted {
                    control
                        .with_spring(
                            ("group-drop", gid),
                            ds::controls::transition(targeted),
                            move |control, level| {
                                control.bg(g_color.opacity(0.10 * level.clamp(0., 1.)))
                            },
                        )
                        .into_any_element()
                } else {
                    control.into_any_element()
                };

                let slot = div()
                    .id(("edda-tab-group", gid))
                    .h_full()
                    .pt(px(TAB_TOP - 2.))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .on_drop(cx.listener(move |_, drag: &TabDrag, _, cx| {
                        if drag.owner != owner {
                            return;
                        }
                        let drag_id = drag.id;
                        let _ = app_group_drop.update(cx, |this, cx| {
                            let Some(source) = Tab::index_by_id(&this.tabs, drag_id) else {
                                return;
                            };
                            if let Some(target) = group_header_drop_target(&this.tabs, source, gid)
                            {
                                this.drop_tab(source, target, cx);
                            } else {
                                this.assign_tab_to_group(source, Some(gid), cx);
                            }
                        });
                    }))
                    .child(control_child);

                view.rendered_slots.push(RenderedStripSlot::GroupControl {
                    child_idx: actual_child_idx,
                    gid,
                    first_tab_idx,
                    width_key: width_key.clone(),
                });
                tab_strip = tab_strip.child(slot);
                actual_child_idx += 1;
            }
            StripItem::Tab {
                tab_idx, in_group, ..
            } => {
                let idx = *tab_idx;
                let in_group = *in_group;
                let original_id = view.snapshot.tabs[idx].id;
                let orig_group_id = view.snapshot.tabs[idx].group_id;
                if let Some(gid) = orig_group_id
                    && !visible_outlines.iter().any(|o| o.gid == gid)
                    && let Some(group) = view.tab_group(gid)
                    && !group.collapsed
                {
                    let count = view
                        .snapshot
                        .tabs
                        .iter()
                        .filter(|tb| tb.group_id == Some(gid))
                        .count();
                    let mut members = count;
                    if let Some(p) = preview {
                        members -= usize::from(view.snapshot.tabs[p.from].group_id == Some(gid));
                        members += usize::from(p.group == Some(gid));
                    }
                    let skipped = skipped_tabs_per_group.get(&gid).copied().unwrap_or(0);
                    visible_outlines.push(VisibleGroupOutline {
                        gid,
                        first_rendered_child: actual_child_idx,
                        skipped_before: skipped,
                        members,
                        color: group.color,
                    });
                }

                let src_idx = source(idx);
                let tab = &view.snapshot.tabs[src_idx];
                let id = tab.id;
                let active = src_idx == view.snapshot.active_tab;
                let ghost = view.tab_drop_hint.is_some_and(|(dragged, _)| dragged == id);
                let pane_count = tab.pane_count;
                let renaming_tab_input = view
                    .snapshot
                    .renaming
                    .as_ref()
                    .filter(|(target, _)| *target == RenameTarget::Tab(tab.id))
                    .map(|(_, input)| input);
                let is_renaming = renaming_tab_input.is_some();
                let group_info = tab.group_id.and_then(|gid| view.tab_group(gid));
                let title = tab.title.clone();
                let drag_title = title.clone();
                let drag = TabDrag {
                    owner,
                    id: original_id,
                };

                let app_left = app_weak.clone();
                let app_middle = app_weak.clone();
                let app_right = app_weak.clone();
                let app_close = app_weak.clone();

                let mut tab_el = div()
                    .id(("edda-tab", tab.id))
                    .group("titlebar-tab")
                    .on_hover(cx.listener(move |view, &inside, _, cx| {
                        if inside {
                            view.hovered_tab = Some(id);
                        } else if view.hovered_tab == Some(id) {
                            view.hovered_tab = None;
                        } else {
                            return;
                        }
                        cx.notify();
                    }))
                    .mt(px(TAB_TOP))
                    .h(px(ds::TITLEBAR_HEIGHT - TAB_TOP))
                    .pb(ds::space::xxs())
                    .relative()
                    .w(px(tab_width))
                    .flex_shrink_0()
                    .px(ds::space::xs())
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(ds::space::xxs())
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
                        cx.listener(move |_, event: &MouseDownEvent, window, cx| {
                            // The root commits edits on mouse down, including a newly opened one.
                            cx.stop_propagation();
                            if is_renaming {
                                return;
                            }
                            let click_count = event.click_count;
                            let _ = app_left.update(cx, |this, cx| {
                                let Some(cur_idx) = Tab::index_by_id(&this.tabs, id) else {
                                    return;
                                };
                                if click_count == 2 {
                                    this.start_tab_rename(cur_idx, cx);
                                } else {
                                    this.select_tab(cur_idx, window, cx);
                                    this.clicked_tab_id = Some(id);
                                }
                            });
                        }),
                    )
                    .on_mouse_down(
                        MouseButton::Middle,
                        cx.listener(move |_, _, window, cx| {
                            cx.stop_propagation();
                            let _ = app_middle.update(cx, |this, cx| {
                                if let Some(cur_idx) = Tab::index_by_id(&this.tabs, id) {
                                    this.close_tab(cur_idx, window, cx);
                                }
                            });
                        }),
                    )
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(move |_, event: &MouseDownEvent, _, cx| {
                            cx.stop_propagation();
                            let pos = event.position;
                            let _ = app_right.update(cx, |this, cx| {
                                this.open_context_menu(ContextMenuTarget::Tab(id), pos, cx);
                            });
                        }),
                    );

                let intensity = if active {
                    1.0_f32
                } else if view.hovered_tab == Some(id) {
                    0.36
                } else {
                    0.
                };
                tab_el = tab_el.font_weight(FontWeight::MEDIUM);

                // A collapsed group has no visible members to expand into.
                if preview.is_none()
                    && let Some(group) = group_info
                {
                    let targeted = drop_group == Some(group.id);
                    if has_active_drag || targeted {
                        let color = group.color;
                        tab_el = tab_el.child(
                            div()
                                .absolute()
                                .inset_0()
                                .rounded(px(TAB_RADIUS))
                                .with_spring(
                                    ("tab-group-drop", id),
                                    ds::controls::transition(targeted),
                                    move |surface, level| {
                                        surface.bg(color.opacity(0.10 * level.clamp(0., 1.)))
                                    },
                                ),
                        );
                    }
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
                        let status = if active {
                            TitleActivity::Idle
                        } else {
                            tab.activity
                        };
                        let item_layout = &layouts[item_idx];
                        let in_viewport = item_layout.x + item_layout.width > scroll_left
                            && item_layout.x < scroll_left + vp_w;
                        let visible_work = status == TitleActivity::Working && in_viewport;
                        animate |= visible_work;
                        let mut title = el
                            .flex()
                            .items_center()
                            .justify_center()
                            .gap(ds::space::xs())
                            .child(activity::label(
                                title,
                                status,
                                if visible_work { phase } else { None },
                                t,
                            ));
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

                let marked = tab.keep_alive
                    && view.snapshot.persist_sessions
                        == crate::config::SessionPersistence::Selected;
                let protected = tab.protection.protected;
                let mut leading_indicator = div()
                    .min_w(px(20.))
                    .h(px(20.))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .gap(ds::space::xxs());
                if marked {
                    leading_indicator =
                        leading_indicator.child(icon(icons::KEEP_ALIVE, 15., t.accent_hsla()));
                }
                if protected {
                    let variant = ds::ShieldVariant::from_posture(true, tab.coverage);
                    let mut shield = ds::shield_indicator(
                        ("edda-tab-shield", id),
                        variant,
                        14.,
                        false,
                        view.snapshot.language,
                        t,
                    );
                    if let Some(tip) = &tab.protection_tooltip {
                        shield = shield.tooltip(ds::tooltip(tip.clone(), t));
                    }
                    if view.snapshot.reduced_motion {
                        leading_indicator = leading_indicator.child(shield);
                    } else {
                        leading_indicator = leading_indicator.child(shield.with_animation(
                            ("tab-shield-in", id),
                            gpui::Animation::new(std::time::Duration::from_millis(180)),
                            |el, progress| el.opacity(0.2 + 0.8 * progress),
                        ));
                    }
                }

                let label_child: AnyElement = if has_active_drag || ghost {
                    label_el
                        .with_spring(
                            ("tab-preview", id),
                            ds::controls::transition(ghost),
                            |label, level| label.opacity(1. - 0.62 * level.clamp(0., 1.)),
                        )
                        .into_any_element()
                } else {
                    label_el.into_any_element()
                };

                let mut tab_el = tab_el.child(leading_indicator).child(label_child).child(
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
                            cx.listener(move |_, _, window, cx| {
                                cx.stop_propagation();
                                let _ = app_close.update(cx, |this, cx| {
                                    if let Some(cur_idx) = Tab::index_by_id(&this.tabs, id) {
                                        this.close_tab(cur_idx, window, cx);
                                    }
                                });
                            }),
                        )
                        .child(icon(icons::CLOSE, 12., t.fg_hsla())),
                );
                if let Some(progress) = tab.progress {
                    tab_el = tab_el.child(super::progress::render_tab_progress_bar(progress, t));
                }

                view.rendered_slots.push(RenderedStripSlot::Tab {
                    child_idx: actual_child_idx,
                    tab_idx: idx,
                    in_group,
                });
                tab_strip = tab_strip.child(
                    tab_el.with_spring(
                        ("tab-surface", id),
                        SpringAnimation::new(TAB_SPRING)
                            .to(intensity)
                            .with_epsilon(TAB_EPSILON),
                        move |tab, level| tab_surface(tab, t, level),
                    ),
                );
                actual_child_idx += 1;
            }
        }
    }

    if culled.end_vis < strip_items.len() && culled.trailing_spacer_w > 0.0 {
        tab_strip = tab_strip.child(
            div()
                .w(px(culled.trailing_spacer_w))
                .h_full()
                .flex_shrink_0(),
        );
    }

    for outline in visible_outlines {
        outlines.push(group_outline(
            outline.gid,
            outline.first_rendered_child,
            outline.skipped_before,
            outline.members,
            outline.color,
            view.tab_scroll.clone(),
        ));
    }
    tab_strip = tab_strip.children(outlines);
    if animate {
        view.schedule_tab_sweep(delay, cx);
    }

    let app_new_tab = app_weak.clone();
    let app_picker = app_weak.clone();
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
                        crate::i18n::strings(view.snapshot.language).ctx_new_tab,
                        view.snapshot.new_tab_shortcut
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
                .on_click(cx.listener(move |_, _, window, cx| {
                    let _ = app_new_tab.update(cx, |this, cx| {
                        this.new_tab(window, cx);
                        window.focus(&this.focus, cx);
                    });
                }))
                .on_mouse_down(
                    MouseButton::Right,
                    cx.listener(move |_, _, _, cx| {
                        cx.stop_propagation();
                        let _ = app_picker.update(cx, |app, cx| {
                            app.open_profile_picker(cx);
                        });
                    }),
                )
                .child(icon(icons::ADD, 17., t.fg_hsla().opacity(0.86))),
        );

    let app_end_drop = app_weak.clone();
    // The plus and empty titlebar share one destination, just after the last tab.
    let end = div()
        .id("edda-tab-end")
        .relative()
        .flex()
        .flex_1()
        .min_w(px(30.) + ds::space::sm() * 2. + ds::space::xl())
        .h_full()
        .child(new_tab_btn)
        .child(drag_space_for_titlebar(app_weak, cx))
        // GPUI delivers drag moves during capture, including over sibling tabs.
        // Resolve both zones here so there is only one preview update per move.
        .on_drag_move(
            cx.listener(move |view, event: &gpui::DragMoveEvent<TabDrag>, _, cx| {
                let pos = event.event.position;
                let drag = event.drag(cx);
                let target = if drag.owner != owner {
                    None
                } else if event.bounds.contains(&pos) {
                    Some(TabDrop::End)
                } else if view.tab_scroll.bounds().contains(&pos) {
                    strip_target(view, pos.x)
                } else {
                    None
                };
                let hint = target.map(|target| (drag.id, target));
                if hint != view.tab_drop_hint {
                    view.tab_drop_hint = hint;
                    cx.notify();
                }
            }),
        )
        .on_drop(cx.listener(move |_, drag: &TabDrag, _, cx| {
            if drag.owner != owner {
                return;
            }
            let drag_id = drag.id;
            let _ = app_end_drop.update(cx, |app, cx| {
                if let Some(source) = Tab::index_by_id(&app.tabs, drag_id) {
                    app.drop_tab(source, TabDrop::End, cx);
                }
            });
        }));
    (tab_strip, end)
}

// Preview and release use the same fixed hit areas, even while labels move.
fn strip_target(view: &TitlebarView, x: gpui::Pixels) -> Option<TabDrop> {
    let x = x - view.tab_scroll.offset().x;
    let tabs = &view.snapshot.tabs;
    for slot in &view.rendered_slots {
        match *slot {
            RenderedStripSlot::GroupControl {
                child_idx,
                gid,
                first_tab_idx,
                ..
            } => {
                let bounds = view.tab_scroll.bounds_for_item(child_idx)?;
                if x < bounds.left() {
                    return Some(TabDrop::Gap(first_tab_idx));
                }
                if x < bounds.right() {
                    let count = tabs[first_tab_idx..]
                        .iter()
                        .take_while(|t| t.group_id == Some(gid))
                        .count();
                    return Some(TabDrop::After(first_tab_idx + count.saturating_sub(1)));
                }
            }
            RenderedStripSlot::Tab {
                child_idx,
                tab_idx,
                in_group,
            } => {
                let bounds = view.tab_scroll.bounds_for_item(child_idx)?;
                if x < bounds.left() && !in_group {
                    return Some(TabDrop::Gap(tab_idx));
                }
                if x < bounds.center().x {
                    return Some(TabDrop::Before(tab_idx));
                }
                if x < bounds.right() {
                    return Some(TabDrop::After(tab_idx));
                }
            }
        }
    }
    if let Some(first_slot) = view.rendered_slots.first() {
        let first_idx = match *first_slot {
            RenderedStripSlot::GroupControl { first_tab_idx, .. }
            | RenderedStripSlot::Tab {
                tab_idx: first_tab_idx,
                ..
            } => first_tab_idx,
        };
        if let Some(bounds) = view.tab_scroll.bounds_for_item(match *first_slot {
            RenderedStripSlot::GroupControl { child_idx, .. }
            | RenderedStripSlot::Tab { child_idx, .. } => child_idx,
        }) && x < bounds.left()
        {
            return Some(TabDrop::Gap(first_idx));
        }
    }
    Some(TabDrop::Gap(tabs.len()))
}

pub(super) fn drag_space_for_titlebar(
    app: gpui::WeakEntity<EddaApp>,
    cx: &mut Context<TitlebarView>,
) -> Div {
    div()
        .flex_1()
        .min_w(ds::space::xl())
        .h_full()
        .window_control_area(WindowControlArea::Drag)
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |_, event: &MouseDownEvent, window, cx| {
                cx.stop_propagation();
                // Windows handles HTCAPTION clicks and double clicks in DefWindowProc.
                if cfg!(windows) {
                    return;
                }
                let click_count = event.click_count;
                let pos = event.position;
                let _ = app.update(cx, |this, _| {
                    if click_count == 2 {
                        this.titlebar_drag_origin = None;
                        window.zoom_window();
                    } else if cfg!(target_os = "macos") {
                        // AppKit expects the original mouse-down event, before mouseMoved.
                        window.start_window_move();
                    } else {
                        this.titlebar_drag_origin = Some(pos);
                    }
                });
            }),
        )
}

pub(crate) fn drag_space(cx: &mut Context<EddaApp>) -> Div {
    div()
        .flex_1()
        .min_w(ds::space::xl())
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

    #[test]
    fn viewport_culling_skips_offscreen_tabs_and_preserves_total_width() {
        use super::{StripItemLayout, TAB_GAP, compute_culled_strip_range};

        let tab_w = 140.0;
        let pad = crate::ui::ds::space::MD;
        let mut items = Vec::with_capacity(120);
        let mut x = pad;
        for _ in 0..120 {
            items.push(StripItemLayout {
                x,
                width: tab_w,
                must_render: false,
            });
            x += tab_w + TAB_GAP;
        }
        let expected_total = x - TAB_GAP + pad;

        // Scrolled into the middle of 120 tabs with 800px viewport and 280px overscan.
        let range = compute_culled_strip_range(&items, 5000.0, 800.0, 280.0);
        assert!(range.first_vis > 20);
        assert!(range.end_vis < 50);
        let rendered_count = range.end_vis - range.first_vis;
        assert!(
            rendered_count < 15,
            "expected culled visible slice, got {rendered_count}"
        );
        assert!((range.total_content_w - expected_total).abs() < 0.01);

        // Verify spacer + visible items + trailing spacer equals exact total scrollable width.
        let vis_start = items[range.first_vis].x;
        let vis_end = items[range.end_vis - 1].x + items[range.end_vis - 1].width;
        let reconstructed_total = pad
            + range.leading_spacer_w
            + TAB_GAP
            + (vis_end - vis_start)
            + TAB_GAP
            + range.trailing_spacer_w
            + pad;
        assert!(
            (reconstructed_total - expected_total).abs() < 0.01,
            "reconstructed {reconstructed_total} != expected {expected_total}"
        );

        // At scroll=0, leading spacer is 0 and trailing spacer covers the culled tail.
        let at_start = compute_culled_strip_range(&items, 0.0, 800.0, 280.0);
        assert_eq!(at_start.first_vis, 0);
        assert_eq!(at_start.leading_spacer_w, 0.0);
        assert!(at_start.trailing_spacer_w > 0.0);
        assert!(at_start.end_vis < 15);
    }

    #[test]
    fn dropping_tab_on_own_group_header_moves_it_to_group_end_matching_preview() {
        use super::group_header_drop_target;
        use crate::app::{Tab, TabDrop};
        use crate::pane::{PaneId, PaneNode};

        let mk_tab = |id: u64, group_id: Option<u64>| Tab {
            keep_alive: false,
            id,
            root: PaneNode::Leaf(PaneId(id)),
            focused_pane: PaneId(id),
            zoomed: false,
            is_working: false,
            title_activity: Default::default(),
            needs_attention: false,
            progress: None,
            custom_title: None,
            active_process: None,
            group_id,
            protection_override: Default::default(),
            protection_origin_hint: Default::default(),
        };

        let tabs = vec![mk_tab(1, Some(10)), mk_tab(2, Some(10)), mk_tab(3, None)];
        // Dragging T0 onto its own group header (10) targets TabDrop::After(1) (end of group).
        assert_eq!(
            group_header_drop_target(&tabs, 0, 10),
            Some(TabDrop::After(1))
        );
        // Dragging T2 (ungrouped) onto group 10 returns None -> delegates to assign_tab_to_group.
        assert_eq!(group_header_drop_target(&tabs, 2, 10), None);
    }
}
