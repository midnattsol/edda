use super::*;

impl edda::plugin_host::PluginHostContextProvider for GlobalPluginBridge {
    fn snapshot(&self) -> edda::plugin_host::ContextSnapshotV1 {
        let Ok(wins) = self.windows.read() else {
            return edda::plugin_host::ContextSnapshotV1::default();
        };
        let mut windows = Vec::with_capacity(wins.len());
        let mut max_epoch = 0u64;
        let mut active_window_id = None;
        let mut active_tab_id = None;
        let mut active_pane_id = None;
        let mut entries: Vec<_> = wins.values().cloned().collect();
        drop(wins);
        for w in entries.drain(..) {
            if let Ok(guard) = w.read() {
                max_epoch = max_epoch.max(guard.protection_epoch);
                if guard.snapshot.is_focused || active_window_id.is_none() {
                    active_window_id = Some(guard.snapshot.external_id.clone());
                    active_tab_id = guard.snapshot.active_tab_id.clone();
                    active_pane_id = guard.active_pane_id.clone();
                }
                windows.push(guard.snapshot.clone());
            }
        }
        windows.sort_by_key(|w| w.window_id);
        edda::plugin_host::ContextSnapshotV1 {
            schema_version: 1,
            protection_epoch: max_epoch,
            active_window_id,
            active_tab_id,
            active_pane_id,
            windows,
        }
    }

    fn read_terminal_buffer(
        &self,
        pane_external_id: &str,
        max_lines: usize,
    ) -> Result<String, edda::plugin_host::HostActionError> {
        let parsed = edda::protection::parse_external_id(pane_external_id).ok_or_else(|| {
            edda::plugin_host::HostActionError::InvalidTarget(pane_external_id.to_owned())
        })?;
        if parsed.kind != edda::protection::ExternalEntityKind::Pane {
            return Err(edda::plugin_host::HostActionError::InvalidTarget(
                pane_external_id.to_owned(),
            ));
        }
        let win_arc = {
            let wins = self.windows.read().map_err(|_| {
                edda::plugin_host::HostActionError::Internal("bridge lock poisoned".to_owned())
            })?;
            wins.get(&parsed.window_id).cloned().ok_or_else(|| {
                edda::plugin_host::HostActionError::NotFound(pane_external_id.to_owned())
            })?
        };
        let io = {
            let win = win_arc.read().map_err(|_| {
                edda::plugin_host::HostActionError::Internal("window bridge poisoned".to_owned())
            })?;
            win.panes
                .get(&parsed.local_id)
                .map(|p| p.io.clone())
                .ok_or_else(|| {
                    edda::plugin_host::HostActionError::NotFound(pane_external_id.to_owned())
                })?
        };
        let raw = io.recent_plain_text(max_lines.clamp(1, 2_000));
        Ok(raw)
    }

    fn send_terminal_input(
        &self,
        plugin_id: &str,
        pane_external_id: &str,
        text: &str,
        propose_only: bool,
    ) -> Result<edda::plugin_host::TerminalWriteOutcome, edda::plugin_host::HostActionError> {
        let parsed = edda::protection::parse_external_id(pane_external_id).ok_or_else(|| {
            edda::plugin_host::HostActionError::InvalidTarget(pane_external_id.to_owned())
        })?;
        if parsed.kind != edda::protection::ExternalEntityKind::Pane {
            return Err(edda::plugin_host::HostActionError::InvalidTarget(
                pane_external_id.to_owned(),
            ));
        }
        let win_arc = {
            let wins = self.windows.read().map_err(|_| {
                edda::plugin_host::HostActionError::Internal("bridge lock poisoned".to_owned())
            })?;
            wins.get(&parsed.window_id).cloned().ok_or_else(|| {
                edda::plugin_host::HostActionError::NotFound(pane_external_id.to_owned())
            })?
        };
        let host = edda::plugin_host::global_plugin_host();
        let stamp = {
            let win = win_arc.read().map_err(|_| {
                edda::plugin_host::HostActionError::Internal("window bridge poisoned".to_owned())
            })?;
            let entry = win.panes.get(&parsed.local_id).ok_or_else(|| {
                edda::plugin_host::HostActionError::NotFound(pane_external_id.to_owned())
            })?;
            win.write_stamp(entry, host.policy_epoch())
        };
        let target = stamp.target;
        let digest = edda::protection::ProtectionTargetDigest::compute(stamp.epoch, &[target]);
        let req = edda::policy::PolicyEvaluationRequest {
            hook: if propose_only {
                edda::policy::PolicyHookKind::BeforeAgentWrite
            } else {
                edda::policy::PolicyHookKind::BeforeExternalWrite
            },
            source: if propose_only {
                edda::policy::WriteSource::AgentProposal
            } else {
                edda::policy::WriteSource::Plugin
            },
            target_digest: digest,
            targets: vec![target],
            payload_hash: edda::policy::PolicyEvaluationRequest::hash_payload(text.as_bytes()),
            payload_bytes: text.len(),
            paste_scan: Some(edda::policy::scan_and_format_paste_preview(text)),
            has_running_process: false,
            explicit_broadcast_opt_in: false,
            has_protected_grant: stamp.grant,
            protection_change: None,
            command_preview: None,
            shell_capable_preexec: false,
            plugin_id_actor: Some(plugin_id.to_owned()),
        };
        let verdict = edda::policy::PolicyEngine::evaluate_with_plugins(
            &req,
            &stamp.settings,
            Some(edda::plugin_host::global_plugin_host()),
        );
        if verdict.decision == edda::policy::PolicyDecisionKind::Deny {
            let reason = verdict
                .reasons
                .first()
                .map(|r| r.reason.clone())
                .unwrap_or_else(|| "blocked by policy".to_owned());
            return Err(edda::plugin_host::HostActionError::ProtectedDenied(reason));
        }
        // No locks are held during plugin IPC. Reacquire in registry -> window
        // order and keep the destination pinned through the nonblocking enqueue.
        let windows = self.windows.read().map_err(|_| {
            edda::plugin_host::HostActionError::Internal("bridge lock poisoned".into())
        })?;
        if !windows
            .get(&parsed.window_id)
            .is_some_and(|w| Arc::ptr_eq(w, &win_arc))
        {
            return Err(edda::plugin_host::HostActionError::NotFound(
                pane_external_id.to_owned(),
            ));
        }
        let mut win = win_arc.write().map_err(|_| {
            edda::plugin_host::HostActionError::Internal("window bridge poisoned".into())
        })?;
        let entry = win.panes.get(&parsed.local_id).ok_or_else(|| {
            edda::plugin_host::HostActionError::NotFound(pane_external_id.to_owned())
        })?;
        if win.write_stamp(entry, host.policy_epoch()) != stamp {
            return Err(edda::plugin_host::HostActionError::ProtectedDenied(
                "Target or policy changed during evaluation".into(),
            ));
        }
        if propose_only {
            win.pending_proposals.push(QueuedPluginProposal {
                pane_id: PaneId(target.pane_id),
                text: text.to_owned(),
                plugin_id: plugin_id.to_owned(),
                digest: req.target_digest,
                policy_epoch: stamp.policy_epoch,
            });
            let _ = win.wake_tx.try_send(());
            return Ok(edda::plugin_host::TerminalWriteOutcome::ProposalQueued);
        }
        if verdict.decision != edda::policy::PolicyDecisionKind::Allow {
            let reason = verdict
                .reasons
                .first()
                .map(|r| r.reason.clone())
                .unwrap_or_else(|| "confirmation required for protected terminal".to_owned());
            return Err(edda::plugin_host::HostActionError::RequiresConfirmation(
                reason,
            ));
        }
        entry
            .io
            .try_write_paste(text)
            .map_err(|e| edda::plugin_host::HostActionError::Internal(e.to_string()))?;
        Ok(edda::plugin_host::TerminalWriteOutcome::Sent)
    }

    fn notify_ui(&self, notification: edda::plugin_host::PluginNotification) {
        if let Ok(wins) = self.windows.read()
            && let Some(first) = wins.values().next()
            && let Ok(mut guard) = first.write()
        {
            let wake_tx = guard.wake_tx.clone();
            guard.pending_notifications.push(notification);
            let _ = wake_tx.try_send(());
        }
    }
}
