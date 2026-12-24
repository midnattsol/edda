use super::*;

impl EddaApp {
    pub(super) fn restore_pane_node(
        &mut self,
        saved: &SavedPaneNode,
        fallback: &Path,
        focused_out: &mut Option<PaneId>,
        pane_px: (f32, f32),
        prepared: &crate::app::profiles::Prepared,
        batch: (Option<u64>, &mut Vec<crate::app::panes::PlannedLaunch>),
    ) -> Option<PaneNode> {
        match saved {
            SavedPaneNode::Leaf {
                profile,
                cwd,
                focused,
                daemon_pane_id,
                ssh_target,
            } => {
                let dir = if cwd.is_dir() {
                    cwd.as_path()
                } else {
                    fallback
                };
                let (effective_profile, missing) =
                    resolve_existing_profile(profile.as_deref(), &self.config.profiles);
                if let Some(pid) = missing {
                    eprintln!(
                        "edda: profile '{pid}' no longer exists; restoring pane with default profile"
                    );
                }
                let effective_profile_owned = effective_profile.map(str::to_owned);
                let (cols, rows) = estimate_cols_rows(
                    pane_px.0,
                    pane_px.1,
                    self.config.window.padding_x,
                    self.config.window.padding_y,
                    self.cell_width_px(),
                    self.line_height_px(),
                );
                let attach_outcome = if let Some(id) =
                    daemon_pane_id.filter(|_| self.config.window.persist_sessions.uses_daemon())
                {
                    self.attach_daemon_pane(id, cols, rows)
                } else {
                    DaemonAttachOutcome::Unavailable
                };
                let (pane_id, was_attached) = match attach_outcome {
                    #[cfg(unix)]
                    DaemonAttachOutcome::Attached(id) => {
                        if let Some(pane) = self.panes.get_mut(&id) {
                            // Live shells retain their original environment even after config deletion.
                            if pane.profile.is_none() {
                                pane.profile = profile.clone();
                            }
                        }
                        if let Some(daemon_id) = daemon_pane_id {
                            self.emit_session_event(*daemon_id, true);
                        }
                        (id, true)
                    }
                    #[cfg(unix)]
                    DaemonAttachOutcome::AlreadyAttached => {
                        // Do not spawn a duplicate shell when another live window owns this daemon pane.
                        return None;
                    }
                    DaemonAttachOutcome::Unavailable => {
                        let req = self
                            .build_configured_launch_request(
                                dir,
                                None,
                                None,
                                effective_profile_owned.as_deref().map(|id| (id, prepared)),
                                false,
                            )
                            .map_err(|e| eprintln!("edda: restore failed: {}", e.into_message()))
                            .ok()?;
                        let spawn = edda::security_runtime::PendingSpawnRequest {
                            cwd: dir.to_owned(),
                            wsl_cwd: None,
                            command: None,
                            profile: effective_profile_owned,
                            group_id: batch.0,
                            use_profile_dir: false,
                            target: req.target.clone(),
                            title: None,
                        };
                        let id = self.plan_launch(batch.1, req, spawn);
                        (id, false)
                    }
                };
                if was_attached && let Some((target, auto_tmux)) = ssh_target {
                    self.pane_ssh.insert(
                        pane_id,
                        crate::ssh_transfer::SshPaneInfo {
                            target: target.clone(),
                            auto_tmux: *auto_tmux,
                        },
                    );
                }
                if *focused {
                    *focused_out = Some(pane_id);
                }
                Some(PaneNode::Leaf(pane_id))
            }
            SavedPaneNode::Split {
                axis,
                ratio,
                first,
                second,
            } => {
                let r = (*ratio).clamp(0.15, 0.85);
                let (first_px, second_px) = match axis {
                    SavedSplitAxis::Horizontal => {
                        let usable = (pane_px.0 - 5.0).max(160.0);
                        let w1 = usable * r;
                        ((w1, pane_px.1), (usable - w1, pane_px.1))
                    }
                    SavedSplitAxis::Vertical => {
                        let usable = (pane_px.1 - 5.0).max(120.0);
                        let h1 = usable * r;
                        ((pane_px.0, h1), (pane_px.0, usable - h1))
                    }
                };
                let first_node = self.restore_pane_node(
                    first,
                    fallback,
                    focused_out,
                    first_px,
                    prepared,
                    (batch.0, batch.1),
                );
                let second_node = self.restore_pane_node(
                    second,
                    fallback,
                    focused_out,
                    second_px,
                    prepared,
                    batch,
                );
                match (first_node, second_node) {
                    (Some(a), Some(b)) => Some(PaneNode::Split {
                        id: SplitId(self.alloc_id()),
                        axis: (*axis).into(),
                        ratio: ratio.clamp(0.1, 0.9),
                        first: Box::new(a),
                        second: Box::new(b),
                    }),
                    (Some(only), None) | (None, Some(only)) => Some(only),
                    (None, None) => None,
                }
            }
        }
    }

    #[cfg(unix)]
    pub(super) fn register_attached_daemon_pane_security(
        &self,
        pane_id: PaneId,
        session: &PtySession,
    ) {
        let session_id = self.pane_execution_session_id(Some(pane_id));
        let registry = self.execution_coordinator.shared_coverage_registry();
        session.attach_coverage_registry(Arc::clone(&registry), session_id.clone());
        let unified_sid = session.execution_session_id().unwrap_or(session_id);
        let mut sandbox_enforced = session
            .sandbox_applied_report()
            .as_ref()
            .is_some_and(|r| r.is_os_enforced());
        if let Some(report) = session.sandbox_applied_report() {
            self.execution_sandbox.record_applied_report(&report);
        } else {
            let cov_snap = session.execution_coverage_snapshot();
            registry.set_session_snapshot(unified_sid.clone(), cov_snap);
        }
        if let Some(sup) = &self.process_supervisor {
            if let Some(reg) = session.daemon_process_registration() {
                sandbox_enforced |= reg.coverage.is_os_enforced();
                if let Err(err) = sup.attach_existing(
                    unified_sid.clone(),
                    reg.fingerprint,
                    &reg.program,
                    reg.transport,
                    sandbox_enforced,
                ) {
                    registry.update_domain(
                        &unified_sid,
                        edda::execution::CoverageDomain::ProcessTree,
                        edda::execution::ExecutionCoverage::Degraded,
                        format!("daemon pane supervision attach failed: {err}"),
                    );
                    self.record_audit_event(
                        edda::audit::AuditEventKind::SupervisionLost,
                        (None, None, None),
                        Some(pane_id),
                        Some(edda::execution::ExecutionCoverage::Degraded),
                        Some(reg.program),
                        Some(err.to_string()),
                    );
                }
            } else if let Some(pid) = session.shell_pid()
                && let Err(err) = sup.register_process(
                    unified_sid.clone(),
                    pid,
                    "daemon-pty",
                    edda::process_supervision::ProcessTransport::DaemonPty,
                    sandbox_enforced,
                )
            {
                registry.update_domain(
                    &unified_sid,
                    edda::execution::CoverageDomain::ProcessTree,
                    edda::execution::ExecutionCoverage::Degraded,
                    format!("daemon pane process registration failed: {err}"),
                );
                self.record_audit_event(
                    edda::audit::AuditEventKind::SupervisionLost,
                    (None, None, None),
                    Some(pane_id),
                    Some(edda::execution::ExecutionCoverage::Degraded),
                    Some("daemon-pty".to_owned()),
                    Some(err.to_string()),
                );
            }
        }
    }

    fn attach_daemon_pane(&mut self, daemon_id: u64, cols: u16, rows: u16) -> DaemonAttachOutcome {
        #[cfg(unix)]
        {
            // Older daemons allocated IDs starting at one. Never attach a
            // fallback shell created earlier in this same restore.
            if self
                .panes
                .values()
                .any(|pane| pane.daemon_pane_id() == Some(daemon_id))
            {
                return DaemonAttachOutcome::AlreadyAttached;
            }
            let cell_w = self.cell_width_px().round() as u16;
            let cell_h = self.line_height_px().round() as u16;
            match PtySession::attach_daemon(
                daemon_id,
                crate::pty::TerminalSize {
                    cols,
                    rows,
                    cell_w,
                    cell_h,
                },
                self.config.terminal.effective_scrollback_lines(),
                self.wake_tx.clone(),
            ) {
                Ok(session) => {
                    let pane_id = PaneId(self.alloc_id());
                    self.register_attached_daemon_pane_security(pane_id, &session);
                    let snap = session.snapshot();
                    self.panes.insert(pane_id, session);
                    self.snapshots.insert(pane_id, std::sync::Arc::new(snap));
                    DaemonAttachOutcome::Attached(pane_id)
                }
                Err(err) if attach_error_is_already_attached(&err) => {
                    DaemonAttachOutcome::AlreadyAttached
                }
                Err(_) => DaemonAttachOutcome::Unavailable,
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (daemon_id, cols, rows);
            DaemonAttachOutcome::Unavailable
        }
    }
}
