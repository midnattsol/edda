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

mod membership;
mod protection;

impl EddaApp {
    pub fn ungroup_tab_group(&mut self, group_id: TabGroupId, cx: &mut Context<Self>) {
        let group_default = self
            .tab_group(group_id)
            .is_some_and(|g| g.default_protected);
        let mut ungrouped_indices = Vec::new();
        for (idx, tab) in self.tabs.iter_mut().enumerate() {
            if tab.group_id == Some(group_id) {
                let (ov, hint) = edda::protection::materialize_protection_before_group_leave(
                    tab.protection_override,
                    tab.protection_origin_hint,
                    group_default,
                );
                tab.protection_override = ov;
                tab.protection_origin_hint = hint;
                tab.group_id = None;
                ungrouped_indices.push(idx);
            }
        }
        self.tab_groups.retain(|g| g.id != group_id);
        for idx in ungrouped_indices {
            self.sync_tab_panes_daemon_protection(idx);
        }
        if matches!(self.renaming, Some((RenameTarget::Group(id), _)) if id == group_id) {
            self.renaming = None;
        }
        self.bump_protection_epoch();
        self.sync_titlebar(cx);
        cx.notify();
    }

    pub fn close_tab_group(
        &mut self,
        group_id: TabGroupId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut check = crate::platform::close_child_check();
        let mut has_any_running = false;
        let mut has_protected_running = false;
        for (idx, tab) in self
            .tabs
            .iter()
            .enumerate()
            .filter(|(_, t)| t.group_id == Some(group_id))
        {
            let tab_prot = self.tab_protection(idx).protected;
            tab.root.for_each_leaf(&mut |id| {
                if self
                    .panes
                    .get(&id)
                    .is_some_and(|s| s.has_running_job_with(&mut check))
                {
                    has_any_running = true;
                    if tab_prot {
                        has_protected_running = true;
                    }
                }
            });
        }
        let host_confirm = (self.config.window.confirm_close_running && has_any_running)
            || (self.config.security.confirm_close_protected_running && has_protected_running);
        if self.has_consented_policy_plugin(edda::policy::PolicyHookKind::BeforeClose)
            || self
                .execution_coordinator
                .is_hook_interested(edda::execution::ExecutionHookKind::BeforeClose)
            || !self
                .collect_scoped_policy_rules(
                    edda::execution::ExecutionHookKind::BeforeClose,
                    &self.group_pane_ids(group_id),
                )
                .is_empty()
        {
            let panes = self.group_pane_ids(group_id);
            self.gate_close_with_policy(
                PendingClose::Group(group_id),
                panes,
                has_any_running,
                host_confirm,
                window,
                cx,
            );
            return;
        }
        if host_confirm {
            self.set_pending_close(PendingClose::Group(group_id), cx);
            cx.notify();
            return;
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
                    self.sync_bridge_snapshot();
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
#[cfg(test)]
pub(super) fn reposition_tab(
    tabs: &mut [Tab],
    active: &mut usize,
    from: usize,
    target: TabDrop,
) -> bool {
    reposition_tab_with_groups(tabs, &[], active, from, target)
}

pub(super) fn reposition_tab_with_groups(
    tabs: &mut [Tab],
    tab_groups: &[TabGroup],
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
    let old_group = tabs[from].group_id;
    if old_group != group {
        let old_default = old_group
            .and_then(|gid| tab_groups.iter().find(|g| g.id == gid))
            .is_some_and(|g| g.default_protected);
        let new_default = group
            .and_then(|gid| tab_groups.iter().find(|g| g.id == gid))
            .is_some_and(|g| g.default_protected);
        let (mat_ov, mat_hint) = edda::protection::materialize_protection_before_group_leave(
            tabs[from].protection_override,
            tabs[from].protection_origin_hint,
            old_default,
        );
        let (final_ov, final_hint) = if group.is_some() {
            edda::protection::normalize_protection_on_group_enter(mat_ov, mat_hint, new_default)
        } else {
            (mat_ov, mat_hint)
        };
        tabs[from].protection_override = final_ov;
        tabs[from].protection_origin_hint = final_hint;
    }
    let active_id = tabs[*active].id;
    tabs[from].group_id = group;
    if from < to {
        tabs[from..=to].rotate_left(1);
    } else {
        tabs[to..=from].rotate_right(1);
    }
    if let Some(pos) = Tab::index_by_id(tabs, active_id) {
        *active = pos;
    }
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
