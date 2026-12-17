use super::*;

impl EddaApp {
    pub fn tab_protection(&self, tab_idx: usize) -> edda::protection::EffectiveProtection {
        self.tabs.get(tab_idx).map_or(
            edda::protection::EffectiveProtection {
                protected: false,
                origin: edda::protection::ProtectionOrigin::None,
                override_mode: edda::protection::ProtectionOverride::Inherit,
            },
            |tab| self.tab_protection_for(tab),
        )
    }

    pub fn tab_protection_for(&self, tab: &Tab) -> edda::protection::EffectiveProtection {
        let group_default = tab
            .group_id
            .and_then(|gid| self.tab_group(gid))
            .is_some_and(|g| g.default_protected);
        edda::protection::resolve_protection(
            tab.protection_override,
            tab.protection_origin_hint,
            group_default,
        )
    }

    pub fn pane_protection(&self, pane_id: PaneId) -> edda::protection::EffectiveProtection {
        self.tabs.iter().find(|t| t.root.contains(pane_id)).map_or(
            edda::protection::EffectiveProtection {
                protected: false,
                origin: edda::protection::ProtectionOrigin::None,
                override_mode: edda::protection::ProtectionOverride::Inherit,
            },
            |tab| self.tab_protection_for(tab),
        )
    }

    pub fn group_protection_summary(
        &self,
        group_id: TabGroupId,
    ) -> edda::protection::GroupProtectionSummary {
        edda::protection::summarize_group_protection(
            self.tabs
                .iter()
                .filter(|t| t.group_id == Some(group_id))
                .map(|t| self.tab_protection_for(t)),
        )
    }

    pub fn any_tab_protected(&self) -> bool {
        self.tabs
            .iter()
            .any(|t| self.tab_protection_for(t).protected)
    }

    #[cfg(unix)]
    pub fn detached_session_protection(
        &self,
        daemon_pane_id: u64,
    ) -> (
        edda::protection::ProtectionOverride,
        edda::protection::ProtectionOrigin,
        bool,
    ) {
        self.detached_protection
            .get(&daemon_pane_id)
            .copied()
            .or_else(|| {
                self.daemon_protection_fallback
                    .get(&daemon_pane_id)
                    .copied()
            })
            .unwrap_or((
                edda::protection::ProtectionOverride::Inherit,
                edda::protection::ProtectionOrigin::None,
                false,
            ))
    }

    pub fn pending_close_protection_info(&self) -> Option<&PendingCloseProtectionInfo> {
        self.pending_close_protection.as_ref()
    }

    pub fn drain_plugin_notifications(&mut self) -> Vec<edda::plugin_host::PluginNotification> {
        self.plugin_notifications.drain(..).collect()
    }

    pub fn shell_capability_for_pane(
        &self,
        pane_id: PaneId,
    ) -> Option<crate::pty::ShellCapabilityMatrix> {
        self.panes
            .get(&pane_id)
            .map(PtySession::shell_capability_matrix)
    }

    pub(crate) fn policy_host_settings(&self) -> edda::policy::PolicyHostSettings {
        let s = &self.config.security;
        edda::policy::PolicyHostSettings {
            confirm_protected_multiline_paste: s.confirm_protected_multiline_paste,
            confirm_all_multiline_paste: s.confirm_all_multiline_paste,
            confirm_close_protected_running: s.confirm_close_protected_running,
            exclude_protected_from_broadcast: s.exclude_protected_from_broadcast,
            require_broadcast_reconfirm: s.require_broadcast_reconfirm,
            external_write_policy: s.external_write_policy,
            gate_spawn_cmd_on_protected: s.gate_spawn_cmd_on_protected,
        }
    }

    pub(crate) fn build_protection_targets(
        &self,
        pane_ids: &[PaneId],
    ) -> Vec<edda::protection::ProtectionTarget> {
        pane_ids
            .iter()
            .map(|&pid| {
                let tab_id = self
                    .tabs
                    .iter()
                    .find(|t| t.root.contains(pid))
                    .map_or(0, |t| t.id);
                edda::protection::ProtectionTarget {
                    window_id: self.window_id,
                    tab_id,
                    pane_id: pid.0,
                    protection: self.pane_protection(pid),
                }
            })
            .collect()
    }

    pub fn current_target_digest(
        &self,
        pane_ids: &[PaneId],
    ) -> edda::protection::ProtectionTargetDigest {
        edda::protection::ProtectionTargetDigest::compute(
            self.protection_epoch,
            &self.build_protection_targets(pane_ids),
        )
    }

    pub(crate) fn has_consented_policy_plugin(&self, hook: edda::policy::PolicyHookKind) -> bool {
        edda::plugin_host::global_plugin_host().has_policy(hook)
    }

    pub(crate) fn is_mc_broadcast_pane_eligible(
        &self,
        pane_id: PaneId,
        all_panes: &[PaneId],
    ) -> bool {
        if !self.config.security.exclude_protected_from_broadcast
            || !self.pane_protection(pane_id).protected
        {
            return true;
        }
        let mut current_prot: Vec<PaneId> = all_panes
            .iter()
            .copied()
            .filter(|&id| self.pane_protection(id).protected)
            .collect();
        current_prot.sort_by_key(|p| p.0);
        self.mc_broadcast_protected_opt_in
            .as_ref()
            .is_some_and(|(opt_panes, saved)| {
                *opt_panes == current_prot && *saved == self.current_target_digest(opt_panes)
            })
    }

    pub(crate) fn bump_protection_epoch(&mut self) {
        self.protection_epoch = self.protection_epoch.wrapping_add(1).max(1);
        if let Some(saved) = &self.broadcast_protected_opt_in {
            let current = self.current_broadcast_protected_digest(self.broadcast);
            if *saved != current {
                self.broadcast_protected_opt_in = None;
            }
        }
        if let Some((opt_panes, saved)) = &self.mc_broadcast_protected_opt_in
            && self.current_target_digest(opt_panes) != *saved
        {
            self.mc_broadcast_protected_opt_in = None;
        }
        self.sync_bridge_snapshot();
    }

    pub(crate) fn on_tab_protection_mutated(&mut self, tab_idx: usize, cx: &mut Context<Self>) {
        if tab_idx < self.tabs.len() {
            self.sync_tab_panes_daemon_protection(tab_idx);
        }
        self.on_protection_topology_changed(cx);
    }

    pub(crate) fn on_protection_topology_changed(&mut self, cx: &mut Context<Self>) {
        self.bump_protection_epoch();
        self.invalidate_stale_pending_operations(cx);
        if self.any_tab_protected() {
            self.trigger_protected_mode_plugin_activation();
        }
        self.sync_titlebar(cx);
        cx.notify();
    }

    pub fn toggle_tab_protection(&mut self, tab_idx: usize, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get(tab_idx) else {
            return;
        };
        let tab_id = tab.id;
        let group_default = tab
            .group_id
            .and_then(|gid| self.tab_group(gid))
            .is_some_and(|g| g.default_protected);
        let old_eff = self.tab_protection(tab_idx);
        let (next_ov, next_hint) = if old_eff.protected {
            edda::protection::toggle_tab_protection_off(group_default)
        } else {
            edda::protection::toggle_tab_protection_on(group_default, tab.protection_origin_hint)
        };
        let new_eff = edda::protection::resolve_protection(next_ov, next_hint, group_default);
        let panes = self.tab_pane_ids(tab_idx);
        self.gate_protection_downgrade(
            panes,
            old_eff.protected,
            new_eff.protected,
            ProtectionChangeAction::SetTabOverride {
                tab_id,
                override_mode: next_ov,
                origin_hint: next_hint,
            },
            cx,
        );
    }

    pub fn set_tab_protection_override(
        &mut self,
        tab_idx: usize,
        override_mode: edda::protection::ProtectionOverride,
        origin_hint: edda::protection::ProtectionOrigin,
        cx: &mut Context<Self>,
    ) {
        let Some(tab) = self.tabs.get(tab_idx) else {
            return;
        };
        let tab_id = tab.id;
        let group_default = tab
            .group_id
            .and_then(|gid| self.tab_group(gid))
            .is_some_and(|g| g.default_protected);
        let old_eff = self.tab_protection(tab_idx);
        let new_eff =
            edda::protection::resolve_protection(override_mode, origin_hint, group_default);
        let panes = self.tab_pane_ids(tab_idx);
        self.gate_protection_downgrade(
            panes,
            old_eff.protected,
            new_eff.protected,
            ProtectionChangeAction::SetTabOverride {
                tab_id,
                override_mode,
                origin_hint,
            },
            cx,
        );
    }

    pub(super) fn tab_pane_ids(&self, tab_idx: usize) -> Vec<PaneId> {
        let mut out = Vec::new();
        if let Some(tab) = self.tabs.get(tab_idx) {
            tab.root.for_each_leaf(&mut |pid| out.push(pid));
        }
        out
    }

    pub(crate) fn sync_tab_panes_daemon_protection(&mut self, tab_idx: usize) {
        let Some(tab) = self.tabs.get(tab_idx) else {
            return;
        };
        let eff = self.tab_protection_for(tab);
        let ov = tab.protection_override;
        let orig = tab.protection_origin_hint;
        let mut ids = Vec::new();
        tab.root.for_each_leaf(&mut |pid| ids.push(pid));
        for pid in ids {
            self.sync_daemon_pane_protection_with_fields(pid, ov, orig, eff.protected);
        }
    }

    pub(crate) fn sync_daemon_pane_protection(
        &mut self,
        pane_id: PaneId,
        eff: edda::protection::EffectiveProtection,
    ) {
        let (ov, orig) = self
            .tabs
            .iter()
            .find(|t| t.root.contains(pane_id))
            .map_or((eff.override_mode, eff.origin), |t| {
                (t.protection_override, t.protection_origin_hint)
            });
        self.sync_daemon_pane_protection_with_fields(pane_id, ov, orig, eff.protected);
    }

    pub(super) fn sync_daemon_pane_protection_with_fields(
        &mut self,
        pane_id: PaneId,
        ov: edda::protection::ProtectionOverride,
        orig: edda::protection::ProtectionOrigin,
        effective_protected: bool,
    ) {
        #[cfg(unix)]
        if let Some(daemon_id) = self
            .panes
            .get(&pane_id)
            .and_then(PtySession::daemon_pane_id)
        {
            self.daemon_protection_fallback
                .insert(daemon_id, (ov, orig, effective_protected));
            let _ = std::thread::Builder::new()
                .name("edda-daemon-prot".to_owned())
                .spawn(move || {
                    let _ = crate::daemon::client::set_pane_protection_sync(
                        daemon_id,
                        ov,
                        orig,
                        effective_protected,
                    );
                });
        }
        #[cfg(not(unix))]
        let _ = (pane_id, ov, orig, effective_protected);
    }
}
