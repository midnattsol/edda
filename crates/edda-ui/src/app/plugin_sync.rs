use super::*;

impl EddaApp {
    pub(crate) fn emit_plugin_event_if_subscribed(
        &self,
        kind: edda::plugin_host::PluginEventKind,
        build: impl FnOnce() -> edda::plugin_host::PluginEventPayload,
    ) {
        let host = edda::plugin_host::global_plugin_host();
        if host.needs_event_dispatch(kind) {
            host.emit_event_or_activate(build());
        }
    }

    pub(crate) fn emit_tab_protection_changed(
        &self,
        tab_idx: usize,
        old_eff: edda::protection::EffectiveProtection,
        new_eff: edda::protection::EffectiveProtection,
    ) {
        let Some(tab) = self.tabs.get(tab_idx) else {
            return;
        };
        let tab_id = tab.id;
        let window_id = self.window_id;
        self.emit_plugin_event_if_subscribed(
            edda::plugin_host::PluginEventKind::TabProtectionChanged,
            || edda::plugin_host::PluginEventPayload::TabProtectionChanged {
                schema_version: 1,
                window_id: edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::window(window_id),
                ),
                tab_id: edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::tab(window_id, tab_id),
                ),
                old: old_eff,
                new: new_eff,
                origin: new_eff.origin,
            },
        );
    }

    pub(crate) fn emit_group_protection_changed(&self, group_id: TabGroupId) {
        let default_protected = self
            .tab_group(group_id)
            .is_some_and(|g| g.default_protected);
        let summary = self.group_protection_summary(group_id);
        let window_id = self.window_id;
        self.emit_plugin_event_if_subscribed(
            edda::plugin_host::PluginEventKind::GroupProtectionChanged,
            || edda::plugin_host::PluginEventPayload::GroupProtectionChanged {
                schema_version: 1,
                window_id: edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::window(window_id),
                ),
                group_id: edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::group(window_id, group_id),
                ),
                default_protected,
                summary,
            },
        );
    }

    pub(crate) fn notify_tab_focused_plugin_event(&self) {
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        let window_id = self.window_id;
        let tab_id = tab.id;
        let group_id = tab.group_id;
        let effective_protection = self.tab_protection_for(tab);
        self.emit_plugin_event_if_subscribed(
            edda::plugin_host::PluginEventKind::TabFocused,
            || edda::plugin_host::PluginEventPayload::TabFocused {
                schema_version: 1,
                window_id: edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::window(window_id),
                ),
                tab_id: edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::tab(window_id, tab_id),
                ),
                group_id: group_id.map(|gid| {
                    edda::protection::format_external_id(edda::protection::ExternalEntityId::group(
                        window_id, gid,
                    ))
                }),
                effective_protection,
            },
        );
        self.sync_bridge_snapshot();
    }

    pub(crate) fn emit_window_closed_plugin_event(&self) {
        let window_id = self.window_id;
        self.emit_plugin_event_if_subscribed(
            edda::plugin_host::PluginEventKind::WindowClosed,
            || edda::plugin_host::PluginEventPayload::WindowClosed {
                schema_version: 1,
                window_id: edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::window(window_id),
                ),
            },
        );
    }

    pub(crate) fn trigger_workspace_plugin_activation(&self, workspace_name: &str) {
        let ws = workspace_name.to_owned();
        let id = self.window_id;
        let _ = std::thread::Builder::new()
            .name("edda-plugin-ws".to_owned())
            .spawn(move || {
                let host = edda::plugin_host::global_plugin_host();
                host.trigger_workspace(&ws);
                host.emit_event_or_activate(
                    edda::plugin_host::PluginEventPayload::WorkspaceOpened {
                        schema_version: 1,
                        window_id: plugin_events::window_id(id),
                        workspace: ws,
                    },
                );
            });
    }

    pub(crate) fn trigger_protected_mode_plugin_activation(&self) {
        let _ = std::thread::Builder::new()
            .name("edda-plugin-prot".to_owned())
            .spawn(move || {
                edda::plugin_host::global_plugin_host().trigger_protected_mode(true);
            });
    }

    /// Only release a child's first RPC after placement has finished. Profile
    /// launches can publish intermediate snapshots before assigning a group or
    /// migrating protection. Planned splits may still be waiting on other leaves.
    pub(super) fn activate_placed_adapters(&mut self) {
        if self.pending_adapters.is_empty() {
            return;
        }
        self.sync_bridge_snapshot();
        let Ok(window) = self.bridge_window.read() else {
            self.pending_adapters.clear();
            return;
        };
        for (_, pending) in self
            .pending_adapters
            .extract_if(|id, _| window.panes.contains_key(&id.0))
        {
            pending.activate();
        }
    }

    pub(crate) fn sync_bridge_snapshot(&self) {
        let window_ext_id = edda::protection::format_external_id(
            edda::protection::ExternalEntityId::window(self.window_id),
        );
        let active_tab_id = self.tabs.get(self.active_tab).map(|t| {
            edda::protection::format_external_id(edda::protection::ExternalEntityId::tab(
                self.window_id,
                t.id,
            ))
        });
        let mut pane_entries = HashMap::new();
        let mut tabs_snap = Vec::with_capacity(self.tabs.len());
        for (tab_idx, tab) in self.tabs.iter().enumerate() {
            let tab_prot = self.tab_protection_for(tab);
            let mut tab_panes = Vec::new();
            let mut pids = Vec::new();
            tab.root.for_each_leaf(&mut |pid| pids.push(pid));
            for pid in pids {
                let pane_ext_id = edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::pane(self.window_id, pid.0),
                );
                let session = self.panes.get(&pid);
                let title = self
                    .snapshots
                    .get(&pid)
                    .map(|s| s.title.clone())
                    .or_else(|| tab.custom_title.clone())
                    .unwrap_or_else(|| format!("pane {}", pid.0));
                let cwd = session
                    .and_then(PtySession::current_cwd)
                    .map(|p| p.display().to_string());
                let is_remote = session
                    .and_then(PtySession::osc7_location)
                    .is_some_and(|loc| loc.is_remote)
                    || self.pane_ssh.contains_key(&pid);
                let shell_capability = session
                    .map(|s| s.shell_capability_matrix().capability)
                    .unwrap_or(edda::plugin_host::ShellTelemetryCapability::None);
                let has_running_process = tab.active_process.is_some();
                tab_panes.push(edda::plugin_host::ContextPaneSnapshotV1 {
                    external_id: pane_ext_id.clone(),
                    window_id: self.window_id,
                    tab_id: tab.id,
                    pane_id: pid.0,
                    title,
                    cwd,
                    is_active: tab_idx == self.active_tab && pid == tab.focused_pane,
                    is_remote,
                    shell_capability,
                    has_running_process,
                    protection: tab_prot,
                });
                if let Some(s) = session {
                    pane_entries.insert(
                        pid.0,
                        BridgePaneEntry {
                            scope: PanePolicyScope {
                                profile: s.profile.clone(),
                                group: tab
                                    .group_id
                                    .and_then(|id| self.tab_groups.iter().find(|g| g.id == id))
                                    .map(|g| g.name.clone()),
                            },
                            pane_id: pid,
                            tab_id: tab.id,
                            protection: tab_prot,
                            protected_grant: self.protected_write_grants.get(&pid).cloned(),
                            io: s.io_handle(),
                        },
                    );
                }
            }
            let tab_title = tab
                .custom_title
                .clone()
                .or_else(|| {
                    self.snapshots
                        .get(&tab.focused_pane)
                        .map(|s| s.title.clone())
                })
                .unwrap_or_else(|| format!("Tab {}", tab_idx + 1));
            tabs_snap.push(edda::plugin_host::ContextTabSnapshotV1 {
                external_id: edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::tab(self.window_id, tab.id),
                ),
                window_id: self.window_id,
                tab_id: tab.id,
                group_id: tab.group_id.map(|gid| {
                    edda::protection::format_external_id(edda::protection::ExternalEntityId::group(
                        self.window_id,
                        gid,
                    ))
                }),
                title: tab_title,
                is_active: tab_idx == self.active_tab,
                protection: tab_prot,
                active_pane_id: Some(edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::pane(self.window_id, tab.focused_pane.0),
                )),
                panes: tab_panes,
            });
        }
        let groups_snap = self
            .tab_groups
            .iter()
            .map(|g| edda::plugin_host::ContextGroupSnapshotV1 {
                profile_id: g.profile.clone(),
                external_id: edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::group(self.window_id, g.id),
                ),
                window_id: self.window_id,
                group_id: g.id,
                name: g.name.clone(),
                default_protected: g.default_protected,
                protection_summary: self.group_protection_summary(g.id),
            })
            .collect();
        let active_pane_id = self.active_pane_id().map(|pid| {
            edda::protection::format_external_id(edda::protection::ExternalEntityId::pane(
                self.window_id,
                pid.0,
            ))
        });
        let win_snap = edda::plugin_host::ContextWindowSnapshotV1 {
            external_id: window_ext_id,
            window_id: self.window_id,
            is_focused: self.window_active,
            active_tab_id,
            tabs: tabs_snap,
            groups: groups_snap,
        };
        if let Ok(mut guard) = self.bridge_window.write() {
            guard.protection_epoch = self.protection_epoch;
            guard.active_pane_id = active_pane_id;
            let host = edda::plugin_host::global_plugin_host();
            let events = plugin_events::changes(&guard.snapshot, &win_snap, |kind| {
                host.needs_event_dispatch(kind)
            });
            guard.snapshot = win_snap;
            guard.panes = pane_entries;
            guard.host_settings = self.policy_host_settings();
            drop(guard);
            for event in events {
                host.emit_event_or_activate(event);
            }
        }
    }

    pub(crate) fn pump_plugin_telemetry_and_bridge(&mut self, cx: &mut Context<Self>) {
        let bus = edda::plugin_host::global_plugin_host().event_bus();
        let want_telem = bus
            .has_subscribers(edda::plugin_host::PluginEventKind::TerminalCommandLifecycle)
            || bus.has_subscribers(edda::plugin_host::PluginEventKind::TerminalCwdChanged);
        if want_telem {
            let pane_ids: Vec<PaneId> = self.panes.keys().copied().collect();
            for pid in pane_ids {
                let Some(session) = self.panes.get(&pid) else {
                    continue;
                };
                let events = session.drain_telemetry_events();
                if events.is_empty() {
                    continue;
                }
                let ext_pane = edda::protection::format_external_id(
                    edda::protection::ExternalEntityId::pane(self.window_id, pid.0),
                );
                let shell_kind = Some(
                    session
                        .shell_capability_matrix()
                        .transport
                        .as_str()
                        .to_owned(),
                );
                for ev in events {
                    match ev {
                        crate::pty::PtyTelemetryEvent::CommandLifecycle {
                            phase,
                            exit_code,
                            duration_ms,
                        } => {
                            if bus.has_subscribers(
                                edda::plugin_host::PluginEventKind::TerminalCommandLifecycle,
                            ) {
                                bus.publish(
                                    edda::plugin_host::PluginEventPayload::TerminalCommandLifecycle {
                                        schema_version: 1,
                                        pane_id: ext_pane.clone(),
                                        phase,
                                        shell_kind: shell_kind.clone(),
                                        command_preview: None,
                                        exit_code,
                                        duration_ms,
                                    },
                                );
                            }
                        }
                        crate::pty::PtyTelemetryEvent::CwdChanged(loc) => {
                            if bus.has_subscribers(
                                edda::plugin_host::PluginEventKind::TerminalCwdChanged,
                            ) {
                                bus.publish(
                                    edda::plugin_host::PluginEventPayload::TerminalCwdChanged {
                                        schema_version: 1,
                                        pane_id: ext_pane.clone(),
                                        cwd: loc.path,
                                        hostname: loc.host,
                                        is_remote: loc.is_remote,
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }
        let host_notifs = edda::plugin_host::global_plugin_host().drain_notifications();
        for n in host_notifs {
            if self.plugin_notifications.len() >= 32 {
                self.plugin_notifications.pop_front();
            }
            self.plugin_notifications.push_back(n);
        }
        if self.plugin_notifications.len() > 16 {
            let drained = self.drain_plugin_notifications();
            if let Some(last) = drained.last() {
                self.show_toast(format!("{}: {}", last.title, last.body), cx);
            }
        }
        let (win_notifs, proposals) = if let Ok(mut guard) = self.bridge_window.write() {
            (
                std::mem::take(&mut guard.pending_notifications),
                std::mem::take(&mut guard.pending_proposals),
            )
        } else {
            (Vec::new(), Vec::new())
        };
        for n in win_notifs {
            let msg = format!("{}: {}", n.title, n.body);
            if self.plugin_notifications.len() >= 32 {
                self.plugin_notifications.pop_front();
            }
            self.plugin_notifications.push_back(n);
            self.show_toast(msg, cx);
        }
        for QueuedPluginProposal {
            pane_id,
            text,
            plugin_id,
            digest,
            policy_epoch,
        } in proposals
        {
            if digest != self.current_target_digest(&[pane_id])
                || policy_epoch != edda::plugin_host::global_plugin_host().policy_epoch()
            {
                continue;
            }
            if self.panes.contains_key(&pane_id) {
                let prot = self.pane_protection(pane_id);
                let target_digest = self.current_target_digest(&[pane_id]);
                let payload_hash = grants::proposal_payload_hash(&text);
                self.pending_proposals.insert(
                    pane_id,
                    PaneProposal {
                        text,
                        reason: Some("Plugin proposal".to_owned()),
                        agent_name: Some(plugin_id),
                        is_protected: prot.protected,
                        protection_origin: prot.origin,
                        target_digest,
                        payload_hash,
                    },
                );
                cx.notify();
            }
        }
    }
}
