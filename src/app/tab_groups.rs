//! Tab group CRUD, ordering, contiguity normalization, and inline rename actions.

use std::collections::HashMap;

use gpui::{Context, Window};

use crate::pane::{PaneId, PaneNode};
use crate::theme::TAB_GROUP_COLOR_COUNT;
use crate::ui::text_input::TextInput;

use super::{
    EddaApp, PendingClose, RenameTarget, Tab, TabGroup, TabGroupId, TmuxGatewayState,
    TmuxPendingCmd,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TabDrop {
    Before(usize),
    After(usize),
    Gap(usize),
    End,
}

impl EddaApp {
    pub fn move_active_tab(&mut self, delta: isize, cx: &mut Context<Self>) {
        if move_tab_with_groups(&mut self.tabs, &mut self.active_tab, delta) {
            self.renaming = None;
            self.sync_titlebar(cx);
            cx.notify();
        }
    }

    pub fn drop_tab(&mut self, from: usize, target: TabDrop, cx: &mut Context<Self>) {
        if reposition_tab(&mut self.tabs, &mut self.active_tab, from, target) {
            self.renaming = None;
            self.prune_empty_tab_groups();
            self.sync_titlebar(cx);
            cx.notify();
        }
    }

    pub fn tab_group(&self, id: TabGroupId) -> Option<&TabGroup> {
        self.tab_groups.iter().find(|g| g.id == id)
    }

    pub fn is_tab_collapsed(&self, idx: usize) -> bool {
        self.tabs
            .get(idx)
            .and_then(|tab| tab.group_id)
            .and_then(|gid| self.tab_group(gid))
            .is_some_and(|g| g.collapsed)
    }

    pub fn create_tab_group_for_tab(
        &mut self,
        tab_idx: usize,
        start_rename: bool,
        cx: &mut Context<Self>,
    ) {
        if tab_idx >= self.tabs.len() {
            return;
        }
        let id = self.alloc_id();
        let color_idx = (self.tab_groups.len() as u8) % TAB_GROUP_COLOR_COUNT;
        self.tab_groups.push(TabGroup {
            profile: None,
            id,
            name: String::new(),
            color_idx,
            collapsed: false,
        });
        self.assign_tab_to_group(tab_idx, Some(id), cx);
        if start_rename {
            self.renaming = Some((RenameTarget::Group(id), TextInput::new("", false)));
            self.sync_titlebar(cx);
            cx.notify();
        }
    }

    pub fn assign_tab_to_group(
        &mut self,
        tab_idx: usize,
        group_id: Option<TabGroupId>,
        cx: &mut Context<Self>,
    ) {
        if tab_idx >= self.tabs.len() {
            return;
        }
        let active_id = self.tabs.get(self.active_tab).map(|t| t.id);
        let old_group = self.tabs[tab_idx].group_id;
        if old_group == group_id {
            return;
        }
        self.tabs[tab_idx].group_id = group_id;

        if let Some(gid) = group_id {
            if let Some(g) = self.tab_groups.iter_mut().find(|g| g.id == gid) {
                g.collapsed = false;
            }
            // Move tab next to the last existing member of `gid` (if any other exists).
            let tab = self.tabs.remove(tab_idx);
            let insert_at = self
                .tabs
                .iter()
                .rposition(|t| t.group_id == Some(gid))
                .map_or(tab_idx.min(self.tabs.len()), |last| last + 1);
            self.tabs.insert(insert_at, tab);
        } else if let Some(prev_gid) = old_group {
            // Move ungrouped tab right after its former group so the group stays contiguous.
            let tab = self.tabs.remove(tab_idx);
            let insert_at = self
                .tabs
                .iter()
                .rposition(|t| t.group_id == Some(prev_gid))
                .map_or(tab_idx.min(self.tabs.len()), |last| last + 1);
            self.tabs.insert(insert_at, tab);
        }

        if let Some(aid) = active_id
            && let Some(pos) = self.tabs.iter().position(|t| t.id == aid)
        {
            self.active_tab = pos;
        }
        self.renaming = None;
        self.prune_empty_tab_groups();
        self.sync_titlebar(cx);
        cx.notify();
    }

    /// Cycles a tab through existing tab groups (`None` -> group 1 -> ... -> `None`).
    pub fn cycle_tab_group(&mut self, tab_idx: usize, cx: &mut Context<Self>) {
        if tab_idx >= self.tabs.len() || self.tab_groups.is_empty() {
            return;
        }
        let current = self.tabs[tab_idx].group_id;
        let next = match current {
            None => self.tab_groups.first().map(|g| g.id),
            Some(gid) => {
                let pos = self.tab_groups.iter().position(|g| g.id == gid);
                pos.and_then(|i| self.tab_groups.get(i + 1).map(|g| g.id))
            }
        };
        self.assign_tab_to_group(tab_idx, next, cx);
    }

    pub fn toggle_tab_group_collapsed(
        &mut self,
        group_id: TabGroupId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(group) = self.tab_groups.iter_mut().find(|g| g.id == group_id) else {
            return;
        };
        group.collapsed = !group.collapsed;
        let now_collapsed = group.collapsed;

        // If we just collapsed the group containing the active tab, switch to a visible tab if one exists.
        if now_collapsed
            && self
                .tabs
                .get(self.active_tab)
                .is_some_and(|t| t.group_id == Some(group_id))
            && let Some(visible_idx) = (0..self.tabs.len()).find(|&i| !self.is_tab_collapsed(i))
        {
            self.select_tab(visible_idx, window, cx);
            return;
        }
        self.sync_titlebar(cx);
        cx.notify();
    }

    pub fn set_tab_group_color(
        &mut self,
        group_id: TabGroupId,
        color_idx: u8,
        cx: &mut Context<Self>,
    ) {
        if let Some(g) = self.tab_groups.iter_mut().find(|g| g.id == group_id) {
            g.color_idx = color_idx % TAB_GROUP_COLOR_COUNT;
            self.sync_titlebar(cx);
            cx.notify();
        }
    }

    pub fn start_group_rename(&mut self, group_id: TabGroupId, cx: &mut Context<Self>) {
        if let Some(g) = self.tab_group(group_id) {
            self.renaming = Some((
                RenameTarget::Group(group_id),
                TextInput::new(g.name.clone(), true),
            ));
            self.sync_titlebar(cx);
            cx.notify();
        }
    }

    pub fn new_tab_in_group(
        &mut self,
        group_id: TabGroupId,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        let cwd = self.active_cwd();
        if let Some(id) = self.tab_group(group_id).and_then(|g| g.profile.clone()) {
            if self.config.profiles.contains_key(&id) {
                self.prepare_profiles(
                    Some(id.clone()),
                    window,
                    cx,
                    move |app, window, cx, prepared| {
                        if app.tab_group(group_id).and_then(|g| g.profile.as_ref()) == Some(&id)
                            && app.spawn_profile_tab(prepared, &id, &cwd, Some(group_id), cx)
                        {
                            app.commit_layout_change(window, cx);
                        }
                    },
                );
                return;
            }
            if let Some(g) = self.tab_groups.iter_mut().find(|g| g.id == group_id) {
                if g.color_idx == super::profiles::CUSTOM_PROFILE_COLOR_IDX {
                    g.color_idx = 0;
                }
                g.profile = None;
            }
        }
        let Some(pane_id) = self.spawn_pane(&cwd, None) else {
            return;
        };
        if let Some(g) = self.tab_groups.iter_mut().find(|g| g.id == group_id) {
            g.collapsed = false;
        }
        let tab_id = self.alloc_id();
        let insert_at = self
            .tabs
            .iter()
            .rposition(|t| t.group_id == Some(group_id))
            .map_or(self.tabs.len(), |last| last + 1);
        self.tabs.insert(
            insert_at,
            Tab {
                keep_alive: false,
                id: tab_id,
                root: PaneNode::Leaf(pane_id),
                focused_pane: pane_id,
                zoomed: false,
                is_working: false,
                title_activity: Default::default(),
                needs_attention: false,
                progress: None,
                custom_title: None,
                active_process: None,
                group_id: Some(group_id),
            },
        );
        self.active_tab = insert_at;
        self.commit_layout_change(window, cx);
    }

    pub fn ungroup_tab_group(&mut self, group_id: TabGroupId, cx: &mut Context<Self>) {
        for tab in &mut self.tabs {
            if tab.group_id == Some(group_id) {
                tab.group_id = None;
            }
        }
        self.tab_groups.retain(|g| g.id != group_id);
        if matches!(self.renaming, Some((RenameTarget::Group(id), _)) if id == group_id) {
            self.renaming = None;
        }
        self.sync_titlebar(cx);
        cx.notify();
    }

    pub fn close_tab_group(
        &mut self,
        group_id: TabGroupId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.config.window.confirm_close_running {
            let mut check = crate::platform::close_child_check();
            let mut has_active = false;
            for tab in self.tabs.iter().filter(|t| t.group_id == Some(group_id)) {
                tab.root.for_each_leaf(&mut |id| {
                    if !has_active
                        && self
                            .panes
                            .get(&id)
                            .is_some_and(|s| s.has_running_job_with(&mut check))
                    {
                        has_active = true;
                    }
                });
            }
            if has_active {
                self.set_pending_close(PendingClose::Group(group_id), cx);
                cx.notify();
                return;
            }
        }
        self.force_close_tab_group(group_id, window, cx);
    }

    pub(super) fn force_close_tab_group(
        &mut self,
        group_id: TabGroupId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let gw_ids = collect_group_gateway_ids(group_id, &self.tabs, &self.tmux_gateways);
        for gw_id in gw_ids {
            if self.panes.get(&gw_id).is_some_and(|s| !s.is_exited()) {
                self.send_tmux_cmd(gw_id, "detach-client\n", TmuxPendingCmd::Ignore);
            }
        }
        let (removed_active, panes_to_clean) = close_tab_group_state(
            group_id,
            &mut self.tabs,
            &mut self.tab_groups,
            &mut self.active_tab,
            &mut self.tmux_gateways,
            &mut self.tmux_pane_map,
        );
        for pid in panes_to_clean {
            self.cleanup_pane(pid);
        }
        self.finalize_after_tab_removal(removed_active, window, cx);
    }

    pub(super) fn prune_empty_tab_groups(&mut self) {
        let tabs = &self.tabs;
        self.tab_groups
            .retain(|g| tabs.iter().any(|t| t.group_id == Some(g.id)));
        if let Some(mc) = self.mission_control.as_mut()
            && let Some(gid) = mc.group_filter
            && !self.tab_groups.iter().any(|g| g.id == gid)
        {
            mc.group_filter = None;
        }
        if let Some((RenameTarget::Tab(id), _)) = &self.renaming
            && Tab::index_by_id(&self.tabs, *id).is_none()
        {
            self.renaming = None;
        }
        if let Some((RenameTarget::Group(gid), _)) = &self.renaming
            && !self.tab_groups.iter().any(|g| g.id == *gid)
        {
            self.renaming = None;
        }
        self.prune_stale_context_menu();
    }

    pub fn start_tab_rename(&mut self, idx: usize, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get(idx) else {
            return;
        };
        let tab_id = tab.id;
        let current = tab
            .custom_title
            .clone()
            .or_else(|| {
                self.snapshots
                    .get(&tab.focused_pane)
                    .map(|s| s.title.clone())
            })
            .unwrap_or_default();
        self.close_overlays(cx);
        self.renaming = Some((RenameTarget::Tab(tab_id), TextInput::new(current, true)));
        self.sync_titlebar(cx);
        cx.notify();
    }

    pub fn commit_rename(&mut self, cx: &mut Context<Self>) {
        let Some((target, input)) = self.renaming.take() else {
            return;
        };
        let trimmed = input.text.trim().to_owned();
        match target {
            RenameTarget::Tab(id) => {
                if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == id) {
                    tab.custom_title = (!trimmed.is_empty()).then_some(trimmed);
                }
            }
            RenameTarget::Group(gid) => {
                if let Some(g) = self.tab_groups.iter_mut().find(|g| g.id == gid) {
                    g.name = trimmed;
                }
            }
        }
        self.sync_titlebar(cx);
        cx.notify();
    }
}

pub(crate) trait TabSlot {
    fn group_id(&self) -> Option<TabGroupId>;
}

impl TabSlot for Tab {
    fn group_id(&self) -> Option<TabGroupId> {
        self.group_id
    }
}

impl TabDrop {
    /// Resolve both the preview and the final move against the original tab order.
    pub(crate) fn destination<T: TabSlot>(
        self,
        tabs: &[T],
        from: usize,
    ) -> Option<(usize, Option<TabGroupId>)> {
        tabs.get(from)?;
        let (gap, group) = match self {
            TabDrop::Before(index) | TabDrop::After(index) => {
                let tab = tabs.get(index)?;
                (
                    index + usize::from(matches!(self, TabDrop::After(_))),
                    tab.group_id(),
                )
            }
            // The space between two members is part of their group. At a
            // boundary the same gesture moves the tab outside both groups.
            TabDrop::Gap(index) if index <= tabs.len() => {
                let left = index.checked_sub(1).and_then(|i| tabs[i].group_id());
                let right = tabs.get(index).and_then(|tab| tab.group_id());
                (index, left.filter(|_| left == right))
            }
            TabDrop::Gap(_) => return None,
            TabDrop::End => (tabs.len(), None),
        };
        let to = gap - usize::from(from < gap);
        Some((to, group))
    }
}

/// A tab owns both halves of its drop area, even at a group boundary.
/// Dropping in the trailing space places the tab outside all groups.
pub(super) fn reposition_tab(
    tabs: &mut [Tab],
    active: &mut usize,
    from: usize,
    target: TabDrop,
) -> bool {
    if from >= tabs.len() || *active >= tabs.len() {
        return false;
    }
    let Some((to, group)) = target.destination(tabs, from) else {
        return false;
    };
    if from == to && tabs[from].group_id == group {
        return false;
    }
    let active_id = tabs[*active].id;
    tabs[from].group_id = group;
    if from < to {
        tabs[from..=to].rotate_left(1);
    } else {
        tabs[to..=from].rotate_right(1);
    }
    *active = Tab::index_by_id(tabs, active_id).unwrap();
    true
}

pub(super) fn move_tab_with_groups(
    tabs: &mut Vec<Tab>,
    active_tab: &mut usize,
    delta: isize,
) -> bool {
    let len = tabs.len();
    if len < 2 || delta == 0 || *active_tab >= len {
        return false;
    }
    let cur = *active_tab;
    let step = delta.signum();
    if (step < 0 && cur == 0) || (step > 0 && cur + 1 >= len) {
        return false;
    }

    let neighbor_idx = (cur as isize + step) as usize;
    let cur_gid = tabs[cur].group_id;
    let neighbor_gid = tabs[neighbor_idx].group_id;

    if cur_gid == neighbor_gid {
        tabs.swap(cur, neighbor_idx);
        *active_tab = neighbor_idx;
        return true;
    }

    match (cur_gid, neighbor_gid) {
        (None, Some(ngid)) => {
            if step < 0 {
                let first = tabs
                    .iter()
                    .position(|t| t.group_id == Some(ngid))
                    .unwrap_or(neighbor_idx);
                let tab = tabs.remove(cur);
                tabs.insert(first, tab);
                *active_tab = first;
            } else {
                let last = tabs
                    .iter()
                    .rposition(|t| t.group_id == Some(ngid))
                    .unwrap_or(neighbor_idx);
                let tab = tabs.remove(cur);
                tabs.insert(last, tab);
                *active_tab = last;
            }
            true
        }
        (Some(cgid), _) => {
            let g_start = tabs
                .iter()
                .position(|t| t.group_id == Some(cgid))
                .unwrap_or(cur);
            let g_end = tabs
                .iter()
                .rposition(|t| t.group_id == Some(cgid))
                .unwrap_or(cur);
            if step < 0 {
                if g_start == 0 {
                    return false;
                }
                let dest = match tabs[g_start - 1].group_id {
                    Some(other) => tabs
                        .iter()
                        .position(|t| t.group_id == Some(other))
                        .unwrap_or(g_start - 1),
                    None => g_start - 1,
                };
                let shift = g_start - dest;
                tabs[dest..=g_end].rotate_left(shift);
                *active_tab = cur - shift;
            } else {
                if g_end + 1 >= len {
                    return false;
                }
                let dest_end = match tabs[g_end + 1].group_id {
                    Some(other) => tabs
                        .iter()
                        .rposition(|t| t.group_id == Some(other))
                        .unwrap_or(g_end + 1),
                    None => g_end + 1,
                };
                let shift = dest_end - g_end;
                tabs[g_start..=dest_end].rotate_right(shift);
                *active_tab = cur + shift;
            }
            true
        }
        (None, None) => unreachable!(),
    }
}

/// Computes the next tab index for `Ctrl+Tab` / `Ctrl+PageUp` / `Ctrl+PageDown`, skipping
/// collapsed tab groups when any visible tab exists.
pub(super) fn next_tab_index(
    tabs: &[Tab],
    tab_groups: &[TabGroup],
    active_tab: usize,
    delta: isize,
) -> Option<usize> {
    let len = tabs.len();
    if len < 2 || delta == 0 || active_tab >= len {
        return None;
    }
    let is_collapsed = |idx: usize| -> bool {
        tabs[idx]
            .group_id
            .and_then(|gid| tab_groups.iter().find(|g| g.id == gid))
            .is_some_and(|g| g.collapsed)
    };
    let step = delta.signum();
    for k in 1..len {
        let candidate = (active_tab as isize + step * k as isize).rem_euclid(len as isize) as usize;
        if !is_collapsed(candidate) {
            return Some(candidate);
        }
    }
    // Fallback if every tab belongs to a collapsed group.
    Some((active_tab as isize + delta).rem_euclid(len as isize) as usize)
}

pub(super) fn collect_group_gateway_ids(
    group_id: TabGroupId,
    tabs: &[Tab],
    tmux_gateways: &HashMap<PaneId, TmuxGatewayState>,
) -> Vec<PaneId> {
    let mut gw_ids: Vec<PaneId> = tmux_gateways
        .iter()
        .filter_map(|(&gw_id, gw)| (gw.group_id == group_id).then_some(gw_id))
        .collect();
    for tab in tabs.iter().filter(|t| t.group_id == Some(group_id)) {
        tab.root.for_each_leaf(&mut |id| {
            if tmux_gateways.contains_key(&id) && !gw_ids.contains(&id) {
                gw_ids.push(id);
            }
        });
    }
    gw_ids
}

pub(super) fn close_tab_group_state(
    group_id: TabGroupId,
    tabs: &mut Vec<Tab>,
    tab_groups: &mut Vec<TabGroup>,
    active_tab: &mut usize,
    tmux_gateways: &mut HashMap<PaneId, TmuxGatewayState>,
    tmux_pane_map: &mut HashMap<PaneId, (PaneId, u64)>,
) -> (bool, Vec<PaneId>) {
    let active_id = tabs.get(*active_tab).map(|t| t.id);
    let gw_ids = collect_group_gateway_ids(group_id, tabs, tmux_gateways);
    let mut panes_to_clean = Vec::new();
    for gw_id in gw_ids {
        if let Some((_, gw_panes)) = super::tmux_gateway::teardown_tmux_gateway_state(
            gw_id,
            tabs,
            tab_groups,
            active_tab,
            tmux_gateways,
            tmux_pane_map,
        ) {
            panes_to_clean.extend(gw_panes);
        }
    }
    let mut idx = tabs.len();
    while idx > 0 {
        idx = idx.min(tabs.len());
        if idx == 0 {
            break;
        }
        idx -= 1;
        if tabs[idx].group_id == Some(group_id) {
            let removed = tabs.remove(idx);
            if idx < *active_tab {
                *active_tab -= 1;
            } else if *active_tab >= tabs.len() {
                *active_tab = tabs.len().saturating_sub(1);
            }
            removed.root.for_each_leaf(&mut |pid| {
                panes_to_clean.push(pid);
            });
        }
    }
    tab_groups.retain(|g| tabs.iter().any(|t| t.group_id == Some(g.id)));
    let removed_active = active_id.is_some_and(|aid| Tab::index_by_id(tabs, aid).is_none());
    if !removed_active
        && let Some(aid) = active_id
        && let Some(pos) = Tab::index_by_id(tabs, aid)
    {
        *active_tab = pos;
    } else if *active_tab >= tabs.len() {
        *active_tab = tabs.len().saturating_sub(1);
    }
    (removed_active, panes_to_clean)
}
