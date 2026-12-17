//! Native `tmux -CC` control-mode gateway integration.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;

use gpui::Context;

use crate::pane::{PaneId, PaneNode, SplitAxis, SplitId};
use crate::pty::PtySession;
use crate::tmux::{
    TmuxCmdQueue, TmuxCmdSource, TmuxEvent, TmuxGatewaySink, TmuxLayoutNode, TmuxPaneWriter,
    parse_tmux_layout,
};

use super::{EddaApp, Tab, TabGroup, TabGroupId, TmuxGatewayState, TmuxPendingCmd};

impl EddaApp {
    pub fn detach_active_tmux(&mut self, cx: &mut Context<Self>) {
        let gw_id = self
            .active_pane_id()
            .and_then(|id| {
                self.tmux_pane_map
                    .get(&id)
                    .map(|&(gw, _)| gw)
                    .or_else(|| self.tmux_gateways.contains_key(&id).then_some(id))
            })
            .or_else(|| self.tmux_gateways.keys().next().copied());
        let Some(gw_id) = gw_id else {
            self.show_toast(
                crate::i18n::strings(self.language())
                    .tmux_no_active
                    .to_owned(),
                cx,
            );
            return;
        };
        self.send_tmux_cmd(gw_id, "detach-client\n", TmuxPendingCmd::Ignore);
    }

    pub(super) fn send_tmux_cmd(&mut self, gateway_id: PaneId, cmd: &str, pending: TmuxPendingCmd) {
        let Some(session) = self.panes.get(&gateway_id) else {
            return;
        };
        let sink = session.tmux_gateway_sink();
        send_tmux_cmd_on_sink(self.tmux_gateways.get_mut(&gateway_id), &sink, cmd, pending);
    }

    pub(super) fn process_tmux_events(&mut self, cx: &mut Context<Self>) -> bool {
        if !self.panes.values().any(PtySession::has_pending_tmux_events) {
            return false;
        }
        let pane_ids: Vec<PaneId> = self.panes.keys().copied().collect();
        let mut any_changed = false;

        for gw_id in pane_ids {
            let events = self
                .panes
                .get(&gw_id)
                .map(PtySession::drain_tmux_events)
                .unwrap_or_default();
            if events.is_empty() {
                continue;
            }
            any_changed = true;
            for ev in events {
                match ev {
                    TmuxEvent::Entered => {
                        if self.tmux_gateways.contains_key(&gw_id) {
                            self.teardown_tmux_gateway_silent(gw_id);
                        }
                        if let Some(session) = self.panes.get(&gw_id) {
                            session.tmux_cmd_queue().clear();
                            session.set_shell_capability_matrix(
                                crate::pty::resolve_shell_capability_matrix(
                                    crate::pty::ShellTransport::Tmux,
                                    self.config.terminal.shell_integration,
                                    None,
                                ),
                            );
                        }
                        let gw_protected = self.pane_protection(gw_id).protected;
                        let group_id = self.alloc_id();
                        self.tab_groups.push(TabGroup {
                            profile: None,
                            id: group_id,
                            name: "tmux".to_owned(),
                            color_idx: 2, // green
                            collapsed: false,
                            default_protected: gw_protected,
                        });
                        self.tmux_gateways.insert(
                            gw_id,
                            TmuxGatewayState {
                                group_id,
                                window_to_tab_id: HashMap::new(),
                                tmux_pane_to_edda: HashMap::new(),
                                pending_cmds: VecDeque::new(),
                                saw_initial_guard: false,
                            },
                        );
                        let (cols, rows) = self.last_tmux_client_size;
                        let (c, r) = if cols > 10 && rows > 4 {
                            (cols, rows)
                        } else {
                            (120, 36)
                        };
                        self.send_tmux_cmd(
                            gw_id,
                            &format!("refresh-client -C {c}x{r}\n"),
                            TmuxPendingCmd::Ignore,
                        );
                        self.send_tmux_cmd(
                            gw_id,
                            "list-windows -F \"#{window_id}\t#{window_name}\t#{window_layout}\t#{window_active}\"\n",
                            TmuxPendingCmd::ListWindows,
                        );
                        self.show_toast(
                            crate::i18n::strings(self.language())
                                .tmux_connected
                                .to_owned(),
                            cx,
                        );
                    }
                    TmuxEvent::Output { tmux_pane_id, data } => {
                        let edda_id = self
                            .tmux_gateways
                            .get(&gw_id)
                            .and_then(|gw| gw.tmux_pane_to_edda.get(&tmux_pane_id).copied());
                        if let Some(pane_id) = edda_id
                            && let Some(session) = self.panes.get(&pane_id)
                        {
                            session.feed_output(&data);
                        }
                    }
                    TmuxEvent::WindowAdd { window_id: _ } => {
                        self.send_tmux_cmd(
                            gw_id,
                            "list-windows -F \"#{window_id}\t#{window_name}\t#{window_layout}\t#{window_active}\"\n",
                            TmuxPendingCmd::ListWindows,
                        );
                    }
                    TmuxEvent::WindowClose { window_id } => {
                        let tab_id = self
                            .tmux_gateways
                            .get_mut(&gw_id)
                            .and_then(|gw| gw.window_to_tab_id.remove(&window_id));
                        if let Some(tab_id) = tab_id
                            && let Some(pos) = self.tabs.iter().position(|t| t.id == tab_id)
                        {
                            let removed = self.tabs.remove(pos);
                            let mut leaves = Vec::new();
                            removed.root.for_each_leaf(&mut |id| leaves.push(id));
                            for leaf in leaves {
                                self.cleanup_pane(leaf);
                            }
                            if pos < self.active_tab {
                                self.active_tab -= 1;
                            } else if self.active_tab >= self.tabs.len() {
                                self.active_tab = self.tabs.len().saturating_sub(1);
                            }
                            self.prune_empty_tab_groups();
                            self.bump_layout_version();
                        }
                    }
                    TmuxEvent::WindowRenamed { window_id, name } => {
                        let tab_id = self
                            .tmux_gateways
                            .get(&gw_id)
                            .and_then(|gw| gw.window_to_tab_id.get(&window_id).copied());
                        if let Some(tab_id) = tab_id
                            && let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id)
                        {
                            tab.custom_title = Some(name);
                        }
                    }
                    TmuxEvent::LayoutChange { window_id, layout } => {
                        self.apply_tmux_window_layout(gw_id, window_id, None, &layout, false, cx);
                    }
                    TmuxEvent::Response { ok, lines, .. } => {
                        let cmd_queue = self.panes.get(&gw_id).map(PtySession::tmux_cmd_queue);
                        let cmd = if let Some(gw) = self.tmux_gateways.get_mut(&gw_id) {
                            resolve_tmux_response_cmd(gw, cmd_queue.as_ref(), &lines)
                        } else {
                            None
                        };
                        if ok && let Some(cmd) = cmd {
                            match cmd {
                                TmuxPendingCmd::Ignore => {}
                                TmuxPendingCmd::ListWindows => {
                                    for line in lines {
                                        let mut parts = line.split('\t');
                                        let Some(win_str) = parts.next() else {
                                            continue;
                                        };
                                        let Some(win_id) = win_str
                                            .strip_prefix('@')
                                            .and_then(|s| s.parse::<u64>().ok())
                                        else {
                                            continue;
                                        };
                                        let name = parts.next().unwrap_or("tmux").to_owned();
                                        let layout = parts.next().unwrap_or("").to_owned();
                                        let is_active = parts.next() == Some("1");
                                        if !layout.is_empty() {
                                            self.apply_tmux_window_layout(
                                                gw_id,
                                                win_id,
                                                Some(name),
                                                &layout,
                                                is_active,
                                                cx,
                                            );
                                        }
                                    }
                                }
                                TmuxPendingCmd::CapturePane(tmux_pane_id) => {
                                    let edda_id = self.tmux_gateways.get(&gw_id).and_then(|gw| {
                                        gw.tmux_pane_to_edda.get(&tmux_pane_id).copied()
                                    });
                                    if let Some(pane_id) = edda_id
                                        && let Some(session) = self.panes.get(&pane_id)
                                        && !lines.is_empty()
                                    {
                                        let mut buf = Vec::new();
                                        let last_non_empty = lines
                                            .iter()
                                            .rposition(|l| !l.trim().is_empty())
                                            .map_or(0, |i| i + 1);
                                        for (i, line) in lines[..last_non_empty].iter().enumerate()
                                        {
                                            if i > 0 {
                                                buf.extend_from_slice(b"\r\n");
                                            }
                                            buf.extend_from_slice(line.as_bytes());
                                        }
                                        if !buf.is_empty() {
                                            session.feed_output(&buf);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    TmuxEvent::Exit { reason } => {
                        self.teardown_tmux_gateway(gw_id, reason, cx);
                    }
                }
            }
        }
        any_changed
    }

    pub(super) fn apply_tmux_window_layout(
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

    pub(super) fn tmux_layout_to_pane_node(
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

    pub(super) fn tmux_children_to_split(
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

    pub(super) fn teardown_tmux_gateway_silent(
        &mut self,
        gateway_id: PaneId,
    ) -> Option<TabGroupId> {
        let (group_id, panes_to_clean) = teardown_tmux_gateway_state(
            gateway_id,
            &mut self.tabs,
            &mut self.tab_groups,
            &mut self.active_tab,
            &mut self.tmux_gateways,
            &mut self.tmux_pane_map,
        )?;
        for edda_pid in panes_to_clean {
            self.cleanup_pane(edda_pid);
        }
        if let Some(session) = self.panes.get(&gateway_id) {
            session.tmux_cmd_queue().clear();
        }
        self.prune_empty_tab_groups();
        self.bump_layout_version();
        Some(group_id)
    }

    pub(super) fn teardown_tmux_gateway(
        &mut self,
        gateway_id: PaneId,
        reason: Option<String>,
        cx: &mut Context<Self>,
    ) {
        if self.teardown_tmux_gateway_silent(gateway_id).is_none() {
            return;
        }
        let base = crate::i18n::strings(self.language()).tmux_disconnected;
        let msg = match reason {
            Some(r) => format!("{base} ({r})"),
            None => base.to_owned(),
        };
        self.show_toast(msg, cx);
    }
}

pub(super) fn teardown_tmux_gateway_state(
    gateway_id: PaneId,
    tabs: &mut Vec<Tab>,
    tab_groups: &mut Vec<TabGroup>,
    active_tab: &mut usize,
    tmux_gateways: &mut HashMap<PaneId, TmuxGatewayState>,
    tmux_pane_map: &mut HashMap<PaneId, (PaneId, u64)>,
) -> Option<(TabGroupId, Vec<PaneId>)> {
    let gw = tmux_gateways.remove(&gateway_id)?;
    let tab_ids: HashSet<u64> = gw.window_to_tab_id.values().copied().collect();
    let active_id = tabs.get(*active_tab).map(|tab| tab.id);
    tabs.retain(|t| !tab_ids.contains(&t.id));

    let mut panes_to_clean: HashSet<PaneId> = gw.tmux_pane_to_edda.values().copied().collect();
    tmux_pane_map.retain(|&edda_pid, &mut (g, _)| {
        if g == gateway_id {
            panes_to_clean.insert(edda_pid);
            false
        } else {
            true
        }
    });

    if !tabs.iter().any(|t| t.group_id == Some(gw.group_id)) {
        tab_groups.retain(|g| g.id != gw.group_id);
    }
    if let Some(idx) = active_id.and_then(|id| Tab::index_by_id(tabs, id)) {
        *active_tab = idx;
    } else if let Some(gw_tab_idx) = tabs.iter().position(|t| t.root.contains(gateway_id)) {
        *active_tab = gw_tab_idx;
    } else if *active_tab >= tabs.len() {
        *active_tab = tabs.len().saturating_sub(1);
    }
    Some((gw.group_id, panes_to_clean.into_iter().collect()))
}

fn send_tmux_cmd_on_sink(
    gw: Option<&mut TmuxGatewayState>,
    sink: &Mutex<TmuxGatewaySink>,
    cmd: &str,
    pending: TmuxPendingCmd,
) {
    let sent = {
        let mut guard = sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.send_gateway_cmd(cmd.as_bytes()).is_ok()
    };
    if sent && let Some(gw) = gw {
        gw.pending_cmds.push_back(pending);
    }
}

fn resolve_tmux_response_cmd(
    gw: &mut TmuxGatewayState,
    cmd_queue: Option<&TmuxCmdQueue>,
    lines: &[String],
) -> Option<TmuxPendingCmd> {
    if !gw.saw_initial_guard && lines.is_empty() {
        gw.saw_initial_guard = true;
        return None;
    }
    gw.saw_initial_guard = true;
    match cmd_queue.and_then(TmuxCmdQueue::pop_front) {
        Some(TmuxCmdSource::PaneWrite) => None,
        Some(TmuxCmdSource::Gateway) | None => gw.pending_cmds.pop_front(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Write};
    use std::sync::Arc;

    struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedBuffer {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn tmux_pane_writer_interleaves_with_list_windows_without_desyncing_pending_cmds() {
        let wire = Arc::new(Mutex::new(Vec::new()));
        let queue = TmuxCmdQueue::new();
        let sink = Arc::new(Mutex::new(TmuxGatewaySink::new(
            Box::new(SharedBuffer(Arc::clone(&wire))),
            queue.clone(),
        )));

        let mut gw = TmuxGatewayState {
            group_id: 1,
            window_to_tab_id: HashMap::new(),
            tmux_pane_to_edda: HashMap::new(),
            pending_cmds: VecDeque::new(),
            saw_initial_guard: false,
        };

        // 1. Initial empty guard response block after `%begin` must not pop queue or pending_cmds.
        send_tmux_cmd_on_sink(
            Some(&mut gw),
            &sink,
            "refresh-client -C 80x24\n",
            TmuxPendingCmd::Ignore,
        );
        assert!(resolve_tmux_response_cmd(&mut gw, Some(&queue), &[]).is_none());
        assert!(gw.saw_initial_guard);

        // 2. Interleave a multi-chunk TmuxPaneWriter::write (>96 bytes => 2 send-keys lines),
        // a gateway ListWindows command, and another TmuxPaneWriter::write.
        let mut pane_writer = TmuxPaneWriter::new(7, Arc::clone(&sink));
        pane_writer.write_all(&[b'a'; 100]).unwrap();
        send_tmux_cmd_on_sink(
            Some(&mut gw),
            &sink,
            "list-windows -F \"...\"\n",
            TmuxPendingCmd::ListWindows,
        );
        pane_writer.write_all(b"b").unwrap();

        let sent_text = String::from_utf8(wire.lock().unwrap().clone()).unwrap();
        let sent_lines: Vec<&str> = sent_text.lines().collect();
        assert_eq!(sent_lines.len(), 5);
        assert!(sent_lines[0].starts_with("refresh-client"));
        assert!(sent_lines[1].starts_with("send-keys -H -t %7"));
        assert!(sent_lines[2].starts_with("send-keys -H -t %7"));
        assert!(sent_lines[3].starts_with("list-windows"));
        assert!(sent_lines[4].starts_with("send-keys -H -t %7"));

        // 3. Responses arrive in exact wire order:
        //    refresh-client -> Ignore
        //    send-keys (x2) -> discarded (None) without popping ListWindows
        //    list-windows   -> ListWindows!
        //    send-keys (x1) -> discarded (None)
        assert!(matches!(
            resolve_tmux_response_cmd(&mut gw, Some(&queue), &[]),
            Some(TmuxPendingCmd::Ignore)
        ));
        assert!(resolve_tmux_response_cmd(&mut gw, Some(&queue), &[]).is_none());
        assert!(resolve_tmux_response_cmd(&mut gw, Some(&queue), &[]).is_none());
        assert!(matches!(
            resolve_tmux_response_cmd(
                &mut gw,
                Some(&queue),
                &["@0\ttmux\t1234,80x24,0,0,7\t1".to_owned()]
            ),
            Some(TmuxPendingCmd::ListWindows)
        ));
        assert!(resolve_tmux_response_cmd(&mut gw, Some(&queue), &[]).is_none());
        assert!(gw.pending_cmds.is_empty());
        assert!(queue.pop_front().is_none());
    }
}
