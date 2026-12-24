use super::*;

impl EddaApp {
    pub fn set_group_default_protected(
        &mut self,
        group_id: TabGroupId,
        enabled: bool,
        cx: &mut Context<Self>,
    ) {
        let Some(g_idx) = self.tab_groups.iter().position(|g| g.id == group_id) else {
            return;
        };
        let was_enabled = self.tab_groups[g_idx].default_protected;
        if was_enabled == enabled {
            return;
        }
        if !enabled {
            let panes = self.group_pane_ids(group_id);
            let change = crate::app::ProtectionChangeAction::SetGroupDefault {
                group_id,
                enabled: false,
            };
            self.gate_protection_downgrade(panes, true, false, change, cx);
            return;
        }
        self.apply_set_group_default_protected(group_id, true, cx);
    }

    pub(crate) fn apply_set_group_default_protected(
        &mut self,
        group_id: TabGroupId,
        enabled: bool,
        cx: &mut Context<Self>,
    ) {
        let Some(g_idx) = self.tab_groups.iter().position(|g| g.id == group_id) else {
            return;
        };
        let was_enabled = self.tab_groups[g_idx].default_protected;
        if was_enabled == enabled {
            return;
        }
        if !enabled {
            for tab in &mut self.tabs {
                if tab.group_id == Some(group_id) {
                    let (ov, hint) = edda::protection::materialize_protection_on_group_disable(
                        tab.protection_override,
                        tab.protection_origin_hint,
                        was_enabled,
                    );
                    tab.protection_override = ov;
                    tab.protection_origin_hint = hint;
                }
            }
        }
        self.tab_groups[g_idx].default_protected = enabled;
        for idx in 0..self.tabs.len() {
            if self.tabs[idx].group_id == Some(group_id) {
                self.sync_tab_panes_daemon_protection(idx);
            }
        }
        self.emit_group_protection_changed(group_id);
        self.on_protection_topology_changed(cx);
    }

    pub fn protect_all_tabs_in_group(&mut self, group_id: TabGroupId, cx: &mut Context<Self>) {
        let Some(g_idx) = self.tab_groups.iter().position(|g| g.id == group_id) else {
            return;
        };
        self.tab_groups[g_idx].default_protected = true;
        let mut changed_tabs = Vec::new();
        for idx in 0..self.tabs.len() {
            if self.tabs[idx].group_id == Some(group_id) {
                let prev = self.tab_protection(idx);
                if self.tabs[idx].protection_override
                    == edda::protection::ProtectionOverride::Unprotected
                {
                    self.tabs[idx].protection_override =
                        edda::protection::ProtectionOverride::Inherit;
                    self.tabs[idx].protection_origin_hint =
                        edda::protection::ProtectionOrigin::None;
                }
                let next = self.tab_protection(idx);
                if next != prev {
                    changed_tabs.push((idx, prev, next));
                }
                self.sync_tab_panes_daemon_protection(idx);
            }
        }
        for (idx, prev, eff) in changed_tabs {
            self.emit_tab_protection_changed(idx, prev, eff);
        }
        self.emit_group_protection_changed(group_id);
        self.on_protection_topology_changed(cx);
    }

    pub fn unprotect_group_and_inherited_tabs(
        &mut self,
        group_id: TabGroupId,
        cx: &mut Context<Self>,
    ) {
        let Some(group) = self.tab_group(group_id) else {
            return;
        };
        let any_protected =
            group.default_protected
                || self.tabs.iter().enumerate().any(|(idx, t)| {
                    t.group_id == Some(group_id) && self.tab_protection(idx).protected
                });
        let panes = self.group_pane_ids(group_id);
        let change = crate::app::ProtectionChangeAction::UnprotectGroupAndInherited { group_id };
        self.gate_protection_downgrade(panes, any_protected, false, change, cx);
    }

    pub(crate) fn apply_unprotect_group_and_inherited_tabs(
        &mut self,
        group_id: TabGroupId,
        cx: &mut Context<Self>,
    ) {
        let Some(g_idx) = self.tab_groups.iter().position(|g| g.id == group_id) else {
            return;
        };
        self.tab_groups[g_idx].default_protected = false;
        let mut changed_tabs = Vec::new();
        for idx in 0..self.tabs.len() {
            if self.tabs[idx].group_id == Some(group_id) {
                let prev = self.tab_protection(idx);
                let should_reset = self.tabs[idx].protection_override
                    == edda::protection::ProtectionOverride::Inherit
                    || self.tabs[idx].protection_override
                        == edda::protection::ProtectionOverride::Unprotected
                    || (self.tabs[idx].protection_override
                        == edda::protection::ProtectionOverride::Protected
                        && self.tabs[idx].protection_origin_hint
                            == edda::protection::ProtectionOrigin::GroupDefault);
                if should_reset {
                    self.tabs[idx].protection_override =
                        edda::protection::ProtectionOverride::Inherit;
                    self.tabs[idx].protection_origin_hint =
                        edda::protection::ProtectionOrigin::None;
                }
                let next = self.tab_protection(idx);
                if next != prev {
                    changed_tabs.push((idx, prev, next));
                }
                self.sync_tab_panes_daemon_protection(idx);
            }
        }
        for (idx, prev, eff) in changed_tabs {
            self.emit_tab_protection_changed(idx, prev, eff);
        }
        self.emit_group_protection_changed(group_id);
        self.on_protection_topology_changed(cx);
    }

    pub(super) fn group_pane_ids(&self, group_id: TabGroupId) -> Vec<PaneId> {
        let mut out = Vec::new();
        for tab in self.tabs.iter().filter(|t| t.group_id == Some(group_id)) {
            tab.root.for_each_leaf(&mut |pid| out.push(pid));
        }
        out
    }
}
