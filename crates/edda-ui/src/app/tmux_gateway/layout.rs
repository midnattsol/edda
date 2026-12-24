use super::*;

impl EddaApp {
    pub(in crate::app) fn apply_tmux_window_layout(
        &mut self,
        gateway_id: PaneId,
        window_id: u64,
        title: Option<String>,
        layout: &str,
        select_if_new: bool,
        cx: &mut Context<Self>,
    ) {
        let Some(tree) = parse_tmux_layout(layout) else {
            return;
        };
        let Some(gw_sink) = self
            .panes
            .get(&gateway_id)
            .map(PtySession::tmux_gateway_sink)
        else {
            return;
        };

        let mut leaves = Vec::new();
        tree.collect_leaves(&mut leaves);
        if leaves.is_empty() {
            return;
        }

        let mut newly_created_tmux_panes: Vec<(u64, PaneId)> = Vec::new();
        let scrollback = self.config.terminal.effective_scrollback_lines();
        let cell_w = self.cell_width_px().round() as u16;
        let cell_h = self.line_height_px().round() as u16;

        for (tmux_pid, w, h) in &leaves {
            let exists = self
                .tmux_gateways
                .get(&gateway_id)
                .is_some_and(|gw| gw.tmux_pane_to_edda.contains_key(tmux_pid));
            if !exists {
                let edda_pid = PaneId(self.alloc_id());
                let writer = Box::new(TmuxPaneWriter::new(
                    *tmux_pid,
                    std::sync::Arc::clone(&gw_sink),
                ));
                let session = match PtySession::spawn_virtual(
                    title.clone().unwrap_or_else(|| format!("tmux %{tmux_pid}")),
                    crate::pty::TerminalSize {
                        cols: *w,
                        rows: *h,
                        cell_w,
                        cell_h,
                    },
                    scrollback,
                    writer,
                    self.wake_tx.clone(),
                ) {
                    Ok(session) => session,
                    Err(error) => {
                        for (_, partial_edda_pid) in newly_created_tmux_panes {
                            self.cleanup_pane(partial_edda_pid);
                        }
                        self.show_toast(error, cx);
                        return;
                    }
                };
                let session_id = self.pane_execution_session_id(Some(edda_pid));
                let registry = self.execution_coordinator.shared_coverage_registry();
                session
                    .attach_coverage_registry(std::sync::Arc::clone(&registry), session_id.clone());
                let cov_snap = session.execution_coverage_snapshot();
                registry.set_session_snapshot(session_id, cov_snap);
                let snap = session.snapshot();
                self.panes.insert(edda_pid, session);
                self.snapshots.insert(edda_pid, std::sync::Arc::new(snap));
                self.tmux_pane_map.insert(edda_pid, (gateway_id, *tmux_pid));
                if let Some(gw) = self.tmux_gateways.get_mut(&gateway_id) {
                    gw.tmux_pane_to_edda.insert(*tmux_pid, edda_pid);
                }
                newly_created_tmux_panes.push((*tmux_pid, edda_pid));
            }
        }

        let pane_map: HashMap<u64, PaneId> = self
            .tmux_gateways
            .get(&gateway_id)
            .map(|gw| gw.tmux_pane_to_edda.clone())
            .unwrap_or_default();
        let new_root = self.tmux_layout_to_pane_node(&tree, &pane_map);

        let existing_tab_id = self
            .tmux_gateways
            .get(&gateway_id)
            .and_then(|gw| gw.window_to_tab_id.get(&window_id).copied());

        if let Some(tab_id) = existing_tab_id
            && let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id)
        {
            let mut old_leaves = Vec::new();
            tab.root.for_each_leaf(&mut |id| old_leaves.push(id));
            tab.root = new_root;
            if !tab.root.contains(tab.focused_pane) {
                tab.focused_pane = tab.root.first_leaf();
            }
            if let Some(t) = title {
                tab.custom_title = Some(t);
            }
            let stale_leaves: Vec<PaneId> = old_leaves
                .into_iter()
                .filter(|id| !tab.root.contains(*id))
                .collect();
            for old_leaf in stale_leaves {
                self.cleanup_pane(old_leaf);
                if let Some((_, tmux_pid)) = self.tmux_pane_map.remove(&old_leaf)
                    && let Some(gw) = self.tmux_gateways.get_mut(&gateway_id)
                {
                    gw.tmux_pane_to_edda.remove(&tmux_pid);
                }
            }
        } else if let Some(group_id) = self.tmux_gateways.get(&gateway_id).map(|g| g.group_id) {
            let tab_id = self.alloc_id();
            let first_leaf = new_root.first_leaf();
            let insert_at = self
                .tabs
                .iter()
                .rposition(|t| t.group_id == Some(group_id))
                .map_or(self.tabs.len(), |i| i + 1);
            let in_gateway = self.active_pane_id().is_some_and(|id| {
                id == gateway_id
                    || self
                        .tmux_pane_map
                        .get(&id)
                        .is_some_and(|(gw, _)| *gw == gateway_id)
            });
            let gw_eff = self.pane_protection(gateway_id);
            let (protection_override, protection_origin_hint) = if gw_eff.protected {
                (
                    edda::protection::ProtectionOverride::Protected,
                    gw_eff.origin,
                )
            } else {
                (
                    edda::protection::ProtectionOverride::Inherit,
                    edda::protection::ProtectionOrigin::None,
                )
            };
            self.tabs.insert(
                insert_at,
                Tab {
                    keep_alive: false,
                    id: tab_id,
                    root: new_root,
                    focused_pane: first_leaf,
                    zoomed: false,
                    is_working: false,
                    title_activity: Default::default(),
                    needs_attention: false,
                    progress: None,
                    custom_title: Some(title.unwrap_or_else(|| format!("tmux @{window_id}"))),
                    active_process: None,
                    group_id: Some(group_id),
                    protection_override,
                    protection_origin_hint,
                },
            );
            self.bump_protection_epoch();
            if let Some(gw) = self.tmux_gateways.get_mut(&gateway_id) {
                gw.window_to_tab_id.insert(window_id, tab_id);
            }
            if select_if_new && in_gateway && !self.has_active_overlay() {
                self.active_tab = insert_at;
            } else if insert_at <= self.active_tab {
                self.active_tab += 1;
            }
        }

        for (tmux_pid, _) in newly_created_tmux_panes {
            self.send_tmux_cmd(
                gateway_id,
                &format!("capture-pane -p -e -t %{tmux_pid}\n"),
                TmuxPendingCmd::CapturePane(tmux_pid),
            );
        }
        self.bump_layout_version();
    }

    pub(in crate::app) fn tmux_layout_to_pane_node(
        &mut self,
        node: &TmuxLayoutNode,
        pane_map: &HashMap<u64, PaneId>,
    ) -> PaneNode {
        match node {
            TmuxLayoutNode::Leaf { tmux_pane_id, .. } => {
                PaneNode::Leaf(pane_map.get(tmux_pane_id).copied().unwrap_or(PaneId(0)))
            }
            TmuxLayoutNode::Horizontal { children, .. } => {
                self.tmux_children_to_split(SplitAxis::Horizontal, children, pane_map)
            }
            TmuxLayoutNode::Vertical { children, .. } => {
                self.tmux_children_to_split(SplitAxis::Vertical, children, pane_map)
            }
        }
    }

    pub(in crate::app) fn tmux_children_to_split(
        &mut self,
        axis: SplitAxis,
        children: &[TmuxLayoutNode],
        pane_map: &HashMap<u64, PaneId>,
    ) -> PaneNode {
        if children.len() == 1 {
            return self.tmux_layout_to_pane_node(&children[0], pane_map);
        }
        // Halve the sibling list so a wide layout also yields a shallow split tree.
        let (left, right) = children.split_at(children.len().div_ceil(2));
        let extent = |nodes: &[TmuxLayoutNode]| {
            nodes
                .iter()
                .map(|node| match axis {
                    SplitAxis::Horizontal => node.width() as f32,
                    SplitAxis::Vertical => node.height() as f32,
                })
                .sum::<f32>()
        };
        let left_dim = extent(left);
        let ratio = (left_dim / (left_dim + extent(right)).max(1.0)).clamp(0.15, 0.85);
        let first = self.tmux_children_to_split(axis, left, pane_map);
        let second = self.tmux_children_to_split(axis, right, pane_map);
        PaneNode::Split {
            id: SplitId(self.alloc_id()),
            axis,
            ratio,
            first: Box::new(first),
            second: Box::new(second),
        }
    }
}
