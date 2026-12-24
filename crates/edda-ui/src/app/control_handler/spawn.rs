use super::*;

impl EddaApp {
    pub(super) fn finish_control_spawn_tab(
        &mut self,
        plan: ControlSpawnPlan,
        cx: &mut Context<Self>,
    ) -> ControlResponse {
        let ControlSpawnPlan {
            dir,
            command,
            group_name,
            color,
            share,
            peer_pid,
            identity,
            origin,
            meta,
        } = plan;
        let cmd_ref = command
            .as_ref()
            .map(|(prog, args)| (prog.as_str(), args.as_slice()));
        let pane_id = match self.spawn_control_pty_target(
            &dir,
            cmd_ref,
            group_name.as_deref(),
            &identity,
            origin,
            &meta,
        ) {
            Ok(id) => id,
            Err(resp) => return resp,
        };
        if share {
            let mut grant = tieline::Grant::permanent(tieline::CapabilityScope::ReadWrite);
            if let Some(pid) = peer_pid {
                grant = grant.with_pid(pid);
                let name =
                    crate::control::resolve_peer_name(pid).unwrap_or_else(|| format!("pid:{pid}"));
                self.pane_owners.insert(pane_id, (pid, name));
            }
            self.pane_grants.set(pane_id.0.to_string(), grant);
            self.sync_event_access(Some(pane_id));
            self.has_pane_grants = true;
        }
        let group_id = group_name.map(|name| {
            if let Some(existing) = self.tab_groups.iter().find(|g| g.name == name) {
                existing.id
            } else {
                let gid = self.alloc_id();
                let color_idx = color
                    .unwrap_or((self.tab_groups.len() as u8) % TAB_GROUP_COLOR_COUNT)
                    % TAB_GROUP_COLOR_COUNT;
                let default_protected = self
                    .config
                    .groups
                    .get(&name)
                    .and_then(|g| g.default_protected)
                    .unwrap_or(false);
                self.tab_groups.push(TabGroup {
                    profile: None,
                    id: gid,
                    name,
                    color_idx,
                    collapsed: false,
                    default_protected,
                });
                gid
            }
        });
        if let Some(gid) = group_id
            && let Some(g) = self.tab_groups.iter_mut().find(|g| g.id == gid)
        {
            g.collapsed = false;
        }
        let tab_id = self.alloc_id();
        let insert_at = group_id
            .and_then(|gid| self.tabs.iter().rposition(|t| t.group_id == Some(gid)))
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
                group_id,
                protection_override: edda::protection::ProtectionOverride::Inherit,
                protection_origin_hint: edda::protection::ProtectionOrigin::None,
            },
        );
        self.sync_tab_panes_daemon_protection(insert_at);
        self.bump_protection_epoch();
        // An agent opening a terminal must not redirect the user's typing.
        if self.tabs.len() > 1 && insert_at <= self.active_tab {
            self.active_tab += 1;
        }
        self.record_agent_audit(
            peer_pid,
            "spawn_tab",
            format!("pane #{} (tab {})", pane_id.0, insert_at + 1),
        );
        self.bump_layout_version();
        self.activate_placed_adapters();
        self.sync_titlebar(cx);
        cx.notify();
        ControlResponse::ok(json!({
            "pane_id": pane_id.0,
            "tab_index": insert_at,
            "shared": share,
        }))
    }

    pub(super) fn finish_control_spawn_split(
        &mut self,
        args: ControlSpawnSplitArgs,
        cx: &mut Context<Self>,
    ) -> ControlResponse {
        let ControlSpawnSplitArgs {
            axis,
            pane_id,
            cwd,
            cmd,
            share,
            peer_pid,
            identity,
            origin,
            meta,
        } = args;
        let split_axis = match axis.as_str() {
            "down" | "vertical" => SplitAxis::Vertical,
            _ => SplitAxis::Horizontal,
        };
        let Some(target) = pane_id.map(PaneId).or_else(|| self.active_pane_id()) else {
            return ControlResponse::err("no active pane to split");
        };
        let Some(tab_idx) = self.tabs.iter().position(|t| t.root.contains(target)) else {
            return ControlResponse::err(format!("pane {} not found", target.0));
        };
        let target_eff = self.tab_protection(tab_idx);
        let group_name = self.tabs[tab_idx]
            .group_id
            .and_then(|gid| self.tab_groups.iter().find(|g| g.id == gid))
            .map(|g| g.name.clone());
        let dir = cwd
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .or_else(|| self.panes.get(&target).and_then(PtySession::current_cwd))
            .unwrap_or_else(|| self.active_cwd());
        let command = self.resolve_control_command(cmd.as_deref());
        let cmd_ref = command
            .as_ref()
            .map(|(prog, argv)| (prog.as_str(), argv.as_slice()));
        let split_id = SplitId(self.alloc_id());
        let new_pane = match self.spawn_control_pty_target(
            &dir,
            cmd_ref,
            group_name.as_deref(),
            &identity,
            origin,
            &meta,
        ) {
            Ok(id) => id,
            Err(resp) => return resp,
        };
        if share {
            let mut grant = tieline::Grant::permanent(tieline::CapabilityScope::ReadWrite);
            if let Some(pid) = peer_pid {
                grant = grant.with_pid(pid);
                let name =
                    crate::control::resolve_peer_name(pid).unwrap_or_else(|| format!("pid:{pid}"));
                self.pane_owners.insert(new_pane, (pid, name));
            }
            self.pane_grants.set(new_pane.0.to_string(), grant);
            self.sync_event_access(Some(new_pane));
            self.has_pane_grants = true;
        }
        let split_ok = self.tabs.get_mut(tab_idx).is_some_and(|tab| {
            if tab.root.split(target, split_axis, split_id, new_pane) {
                tab.zoomed = false;
                true
            } else {
                false
            }
        });
        if !split_ok {
            self.cleanup_pane(new_pane);
            return ControlResponse::err(format!("failed to split pane {}", target.0));
        }
        self.sync_daemon_pane_protection(new_pane, target_eff);
        self.bump_protection_epoch();
        self.record_agent_audit(
            peer_pid,
            "spawn_split",
            format!("pane #{} ← #{}", new_pane.0, target.0),
        );
        self.bump_layout_version();
        self.activate_placed_adapters();
        self.sync_titlebar(cx);
        cx.notify();
        ControlResponse::ok(json!({
            "pane_id": new_pane.0,
            "tab_index": tab_idx,
            "shared": share,
        }))
    }
}
