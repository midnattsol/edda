//! Custom titlebar tab strip, Chrome-style tab groups, drag-and-drop, and inline rename.

mod drag;
mod group;
mod tab;
pub(crate) use drag::drag_space;
pub(super) use drag::drag_space_for_titlebar;
use drag::strip_target;
#[cfg(test)]
mod tests;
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

mod layout;
use layout::StripLayout;
#[cfg(test)]
use layout::{StripItemLayout, compute_culled_strip_range};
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

struct StripFrame {
    owner: EntityId,
    has_active_drag: bool,
    preview: Option<DropPreview>,
    drop_group: Option<TabGroupId>,
    tab_width: f32,
    phase: Option<f32>,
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
    let StripLayout {
        strip_items,
        layouts,
        culled,
        scroll_left,
        vp_w,
    } = layout::measure(view, width, tab_width, preview);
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
    let frame = StripFrame {
        owner,
        has_active_drag,
        preview,
        drop_group,
        tab_width,
        phase,
    };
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
                let slot = group::render_group(view, &frame, group, count, group_status, cx);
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

                let layout = &layouts[item_idx];
                let in_viewport =
                    layout.x + layout.width > scroll_left && layout.x < scroll_left + vp_w;
                let tab = tab::render_tab(view, &frame, idx, in_viewport, &mut animate, cx);
                view.rendered_slots.push(RenderedStripSlot::Tab {
                    child_idx: actual_child_idx,
                    tab_idx: idx,
                    in_group,
                });
                tab_strip = tab_strip.child(tab);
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
