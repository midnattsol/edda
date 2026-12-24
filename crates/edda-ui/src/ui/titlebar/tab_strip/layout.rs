use super::*;
#[derive(Debug, Clone, PartialEq)]
pub(in crate::ui::titlebar) struct StripItemLayout {
    pub(in crate::ui::titlebar) x: f32,
    pub(in crate::ui::titlebar) width: f32,
    pub(in crate::ui::titlebar) must_render: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub(in crate::ui::titlebar) struct CulledStripRange {
    pub(in crate::ui::titlebar) first_vis: usize,
    pub(in crate::ui::titlebar) end_vis: usize,
    pub(in crate::ui::titlebar) leading_spacer_w: f32,
    pub(in crate::ui::titlebar) trailing_spacer_w: f32,
    pub(in crate::ui::titlebar) total_content_w: f32,
}

pub(in crate::ui::titlebar) fn compute_culled_strip_range(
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

pub(super) struct StripLayout {
    pub strip_items: Vec<StripItem>,
    pub layouts: Vec<StripItemLayout>,
    pub culled: CulledStripRange,
    pub scroll_left: f32,
    pub vp_w: f32,
}
pub(super) fn measure(
    view: &mut TitlebarView,
    width: f32,
    tab_width: f32,
    preview: Option<DropPreview>,
) -> StripLayout {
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

    StripLayout {
        strip_items,
        layouts,
        culled,
        scroll_left,
        vp_w,
    }
}
