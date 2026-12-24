use super::*;

impl EddaApp {
    pub(in crate::app) fn active_cwd(&self) -> PathBuf {
        self.active_pane_id()
            .and_then(|id| self.panes.get(&id))
            .and_then(PtySession::current_cwd)
            .filter(|p| p.is_dir())
            .or_else(crate::platform::home_dir)
            .unwrap_or_else(|| PathBuf::from("/"))
    }

    pub(in crate::app) fn active_wsl_cwd(&self) -> Option<String> {
        self.active_pane_id()
            .and_then(|id| self.panes.get(&id))
            .and_then(PtySession::wsl_linux_cwd)
    }

    pub(crate) fn resolve_launch_target_for(
        &self,
        _profile: Option<&str>,
        command: Option<&str>,
    ) -> edda::sandbox::LaunchTarget {
        let Some(raw_cmd) = command.map(str::trim).filter(|s| !s.is_empty()) else {
            // `cmd: None` shell launches are always UserShell; never infer adapters from profile IDs.
            return edda::sandbox::LaunchTarget::UserShell;
        };
        let exe = std::path::Path::new(raw_cmd)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(raw_cmd)
            .trim();
        let base = exe
            .strip_suffix(".exe")
            .or_else(|| exe.strip_suffix(".EXE"))
            .or_else(|| exe.strip_suffix(".cmd"))
            .or_else(|| exe.strip_suffix(".CMD"))
            .or_else(|| exe.strip_suffix(".bat"))
            .or_else(|| exe.strip_suffix(".BAT"))
            .unwrap_or(exe);
        let canonical = crate::plugins::canonical_adapter_id(base);
        if canonical.starts_with("com.edda.adapter.")
            && crate::plugins::is_adapter_consented(&self.config, canonical)
        {
            return edda::sandbox::LaunchTarget::AgentAdapter {
                adapter_id: canonical.to_owned(),
            };
        }
        edda::sandbox::LaunchTarget::UserShell
    }

    pub(crate) fn build_sandbox_policy_for(
        &self,
        cwd: &Path,
        profile: Option<&str>,
        group_name: Option<&str>,
        target_is_wsl_guest: bool,
    ) -> edda::sandbox::SandboxPolicy {
        let eff_sb = self
            .config
            .effective_sandbox(None, profile, group_name, None);
        let level = match eff_sb.mode {
            crate::config::SandboxModeConfig::Off => edda::sandbox::SandboxLevel::Off,
            crate::config::SandboxModeConfig::Observe => edda::sandbox::SandboxLevel::Observe,
            crate::config::SandboxModeConfig::Restricted => edda::sandbox::SandboxLevel::Restricted,
            crate::config::SandboxModeConfig::Strict => edda::sandbox::SandboxLevel::Strict,
        };
        let network_mode = match eff_sb.network {
            crate::config::SandboxNetworkMode::Disabled => {
                edda::sandbox::net::NetworkMode::Disabled
            }
            crate::config::SandboxNetworkMode::LoopbackOnly => {
                edda::sandbox::net::NetworkMode::LoopbackOnly
            }
            crate::config::SandboxNetworkMode::BrokeredEndpoints => {
                edda::sandbox::net::NetworkMode::BrokeredEndpoints {
                    allow_loopback: true,
                    allowed_endpoints: eff_sb
                        .allowed_hosts
                        .into_iter()
                        .map(|h| edda::sandbox::net::AllowedEndpoint::new(h, None, None::<String>))
                        .collect(),
                }
            }
        };
        let mut sb_policy =
            edda::sandbox::SandboxPolicy::for_workspace(cwd.to_path_buf(), level, network_mode);
        if !eff_sb.allow_workspace_writes {
            sb_policy.writable_paths.clear();
        }
        sb_policy.max_memory_bytes = eff_sb.max_memory_bytes;
        sb_policy.max_open_files = eff_sb.max_open_files;
        sb_policy.max_processes = eff_sb.max_processes;
        sb_policy.target_is_wsl_guest = target_is_wsl_guest;
        sb_policy
    }

    pub(crate) fn launch_supervised_pty(
        &mut self,
        req: LaunchPtyRequest,
    ) -> Result<PaneId, LaunchPtyError> {
        self.launch_checked_pty(req, false)
    }

    pub(super) fn launch_checked_pty(
        &mut self,
        mut req: LaunchPtyRequest,
        adapter_approved: bool,
    ) -> Result<PaneId, LaunchPtyError> {
        let pane_id = req.pane_id.unwrap_or_else(|| PaneId(self.alloc_id()));
        let session_id = self.pane_execution_session_id(Some(pane_id));
        let (spawn_program, spawn_preview) = match &req.command {
            Some((prog, args)) if !args.is_empty() => {
                (prog.clone(), format!("{prog} {}", args.join(" ")))
            }
            Some((prog, _)) => (prog.clone(), prog.clone()),
            None => {
                let prog = req
                    .shell_override
                    .clone()
                    .unwrap_or_else(|| "shell".to_owned());
                (prog.clone(), prog)
            }
        };

        if !req.skip_process_spawn_hook {
            let (exec_req, policies, rules) =
                self.launch_evaluation(&req, pane_id, &spawn_preview, None);
            let verdict = self
                .execution_coordinator
                .evaluate(&exec_req, &policies, &rules, None);
            match verdict.decision {
                edda::execution::ExecutionDecision::Allow => {}
                edda::execution::ExecutionDecision::Confirm => {
                    self.record_audit_event(
                        edda::audit::AuditEventKind::ExecutionEvaluated,
                        (
                            Some(edda::execution::ExecutionHookKind::BeforeProcessSpawn),
                            Some(edda::execution::ExecutionAction::ProcessSpawn),
                            Some(edda::execution::ExecutionDecision::Confirm),
                        ),
                        Some(pane_id),
                        Some(verdict.coverage_at_eval),
                        Some(spawn_preview),
                        verdict.reasons.first().map(|r| r.reason.clone()),
                    );
                    return Err(LaunchPtyError::NeedsConfirmation {
                        request: Box::new(exec_req),
                        verdict: Box::new(verdict),
                        program: spawn_program,
                    });
                }
                edda::execution::ExecutionDecision::Deny => {
                    let reason = verdict
                        .reasons
                        .first()
                        .map(|r| r.reason.clone())
                        .unwrap_or_else(|| {
                            format!("Process spawn '{spawn_program}' blocked by policy")
                        });
                    self.record_audit_event(
                        edda::audit::AuditEventKind::ExecutionEvaluated,
                        (
                            Some(edda::execution::ExecutionHookKind::BeforeProcessSpawn),
                            Some(edda::execution::ExecutionAction::ProcessSpawn),
                            Some(edda::execution::ExecutionDecision::Deny),
                        ),
                        Some(pane_id),
                        Some(verdict.coverage_at_eval),
                        Some(spawn_preview),
                        Some(reason.clone()),
                    );
                    return Err(LaunchPtyError::Failed(reason));
                }
            }
        }

        let target_is_wsl_guest =
            req.command
                .as_ref()
                .is_some_and(|(p, _)| crate::wsl::is_wsl_executable(p))
                || req.shell_override.as_deref().is_some_and(|s| {
                    crate::wsl::is_wsl_executable(&crate::wsl::parse_shell_spec(s).0)
                });
        let sb_policy = self.build_sandbox_policy_for(
            &req.cwd,
            req.profile.as_deref(),
            req.group_name.as_deref(),
            target_is_wsl_guest,
        );
        let mut launch_plan = self
            .execution_sandbox
            .prepare_launch_plan(session_id.clone(), req.target.clone(), sb_policy)
            .map_err(|err| {
                LaunchPtyError::Failed(format!(
                    "Sandbox refused launch for '{spawn_program}': {err}"
                ))
            })?;

        let mut pending_adapter = None;
        let mut env_pairs = std::mem::take(&mut req.extra_env);
        if let Some(server) = &self.control_server {
            if !env_pairs.iter().any(|(k, _)| k == "EDDA_SOCKET") {
                env_pairs.push((
                    "EDDA_SOCKET".into(),
                    server.socket_path().to_string_lossy().into_owned(),
                ));
            }
            if !env_pairs.iter().any(|(k, _)| k == "EDDA_PANE_ID") {
                env_pairs.push(("EDDA_PANE_ID".into(), pane_id.0.to_string()));
            }
        }
        if let edda::sandbox::LaunchTarget::AgentAdapter { ref adapter_id } = req.target {
            let canonical_adapter = crate::plugins::canonical_adapter_id(adapter_id);
            if !adapter_approved {
                let (adapter_req, policies, rules) = self.launch_evaluation(
                    &req,
                    pane_id,
                    canonical_adapter,
                    Some(canonical_adapter),
                );
                let adapter_verdict =
                    self.execution_coordinator
                        .evaluate(&adapter_req, &policies, &rules, None);
                match adapter_verdict.decision {
                    edda::execution::ExecutionDecision::Allow => {}
                    edda::execution::ExecutionDecision::Confirm => {
                        self.record_audit_event(
                            edda::audit::AuditEventKind::ExecutionEvaluated,
                            (
                                Some(edda::execution::ExecutionHookKind::BeforeAdapterActivation),
                                Some(edda::execution::ExecutionAction::AdapterActivation),
                                Some(edda::execution::ExecutionDecision::Confirm),
                            ),
                            Some(pane_id),
                            Some(adapter_verdict.coverage_at_eval),
                            Some(canonical_adapter.to_owned()),
                            adapter_verdict.reasons.first().map(|r| r.reason.clone()),
                        );
                        return Err(LaunchPtyError::NeedsConfirmation {
                            request: Box::new(adapter_req),
                            verdict: Box::new(adapter_verdict),
                            program: format!("adapter:{canonical_adapter}"),
                        });
                    }
                    edda::execution::ExecutionDecision::Deny => {
                        let reason = adapter_verdict
                            .reasons
                            .first()
                            .map(|r| r.reason.clone())
                            .unwrap_or_else(|| {
                                format!(
                                    "Adapter '{canonical_adapter}' activation blocked by policy"
                                )
                            });
                        self.record_audit_event(
                            edda::audit::AuditEventKind::ExecutionEvaluated,
                            (
                                Some(edda::execution::ExecutionHookKind::BeforeAdapterActivation),
                                Some(edda::execution::ExecutionAction::AdapterActivation),
                                Some(edda::execution::ExecutionDecision::Deny),
                            ),
                            Some(pane_id),
                            Some(adapter_verdict.coverage_at_eval),
                            Some(canonical_adapter.to_owned()),
                            Some(reason.clone()),
                        );
                        return Err(LaunchPtyError::Failed(reason));
                    }
                }
            }
            if let Some(adapter) = crate::adapter_config::Adapter::required_guard(canonical_adapter)
                && !adapter.config_path().is_some_and(|path| {
                    adapter.guard_status(&path) == crate::adapter_config::HookStatus::Configured
                })
            {
                return Err(LaunchPtyError::Failed(format!(
                    "Install the {} adapter and repair its hook in Settings → Plugins.",
                    adapter.label
                )));
            }
            let rt = self
                .security_runtime
                .as_ref()
                .ok_or_else(|| LaunchPtyError::Failed("Adapter runtime unavailable".into()))?;
            let wake = self.wake_tx.clone();
            let monitor = std::sync::Arc::new(edda::plugin_host::adapter_bridge::TurnMonitor::new(
                move || {
                    let _ = wake.try_send(());
                },
            ));
            let prepared = crate::plugins::prepare_adapter_env_for_config(
                rt,
                &self.config,
                canonical_adapter,
                &session_id,
                &req.target,
                &monitor,
            )
            .map_err(LaunchPtyError::Failed)?
            .ok_or_else(|| LaunchPtyError::Failed("Adapter access has not been granted".into()))?;
            pending_adapter = Some((monitor, prepared.activation));
            env_pairs.extend(prepared.variables);
        }
        for (k, v) in env_pairs {
            launch_plan = launch_plan.with_extra_env(k, v);
        }

        // If replacing an existing pane in-place (e.g. SSH reconnect), retire its prior
        // process-tree entry before spawning/registering so `register_process` never sees DuplicateSession.
        if req.pane_id.is_some()
            && let Some(sup) = &self.process_supervisor
        {
            let _ = sup.terminate_tree(&session_id, std::time::Duration::from_millis(150));
            let _ = sup.unregister_session(&session_id);
        }

        let cmd_ref = req
            .command
            .as_ref()
            .map(|(prog, args)| (prog.as_str(), args.as_slice()));
        let mut merged_env_map = BTreeMap::new();
        for (k, v) in &launch_plan.extra_env {
            merged_env_map.insert(k.clone(), v.clone());
        }
        let extra_env_refs: Vec<(&str, &str)> = merged_env_map
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        #[cfg(unix)]
        let use_daemon = req.allow_daemon && self.config.window.persist_sessions.uses_daemon();
        #[cfg(not(unix))]
        let use_daemon = false;

        let shell_opts = crate::pty::ShellOptions {
            shell_override: req.shell_override.as_deref(),
            command: cmd_ref,
            extra_env: &extra_env_refs,
            shell_integration: req.shell_integration,
            wsl_cwd: req.wsl_cwd.as_deref(),
        };
        let session_res = if use_daemon {
            #[cfg(unix)]
            {
                PtySession::spawn_persistent_with_sandbox(
                    &req.cwd,
                    req.size,
                    self.config.terminal.effective_scrollback_lines(),
                    shell_opts,
                    &launch_plan,
                    self.wake_tx.clone(),
                    self.config.window.daemon_detached_ttl_days,
                )
            }
            #[cfg(not(unix))]
            {
                unreachable!()
            }
        } else {
            PtySession::spawn_with_sandbox(
                &req.cwd,
                req.size,
                self.config.terminal.effective_scrollback_lines(),
                shell_opts,
                &launch_plan,
                self.wake_tx.clone(),
            )
        };
        let mut session = session_res.map_err(LaunchPtyError::Failed)?;
        session.profile = req.profile;
        if let Some((monitor, activation)) = pending_adapter {
            session.turn_monitor = Some(monitor);
            // The caller still has to place the pane into a tab or split.
            self.pending_adapters.insert(pane_id, activation);
        }

        let resolved_sid = session.execution_session_id().unwrap_or(session_id);
        let resolved_sid_for_cov = resolved_sid.clone();
        let registry = self.execution_coordinator.shared_coverage_registry();
        session.attach_coverage_registry(Arc::clone(&registry), resolved_sid.clone());
        let mut sandbox_enforced = false;
        if let Some(report) = session.sandbox_applied_report() {
            sandbox_enforced = report.is_os_enforced();
            self.execution_sandbox.record_applied_report(&report);
        } else {
            let cov_snap = session.execution_coverage_snapshot();
            registry.set_session_snapshot(resolved_sid.clone(), cov_snap);
        }
        if matches!(req.target, edda::sandbox::LaunchTarget::SshSession { .. }) {
            // Local sandbox only supervises the local `ssh` binary/env; remote host commands run outside it.
            registry.update_domain(
                &resolved_sid_for_cov,
                edda::execution::CoverageDomain::CommandExec,
                edda::execution::ExecutionCoverage::Observed,
                "local ssh client supervised; remote host executes outside local sandbox",
            );
        }

        if let Some(pid) = session.shell_pid()
            && let Some(sup) = &self.process_supervisor
        {
            let transport = if session.wsl_distro().is_some() {
                edda::process_supervision::ProcessTransport::WslGuest
            } else if session.daemon_pane_id().is_some() {
                edda::process_supervision::ProcessTransport::DaemonPty
            } else {
                edda::process_supervision::ProcessTransport::LocalPty
            };
            if let Err(err) = sup.register_process(
                resolved_sid,
                pid,
                &spawn_program,
                transport,
                sandbox_enforced,
            ) {
                registry.update_domain(
                    &resolved_sid_for_cov,
                    edda::execution::CoverageDomain::ProcessTree,
                    edda::execution::ExecutionCoverage::Degraded,
                    format!("process supervision registration failed: {err}"),
                );
                self.record_audit_event(
                    edda::audit::AuditEventKind::SupervisionLost,
                    (
                        None,
                        Some(edda::execution::ExecutionAction::ProcessSpawn),
                        None,
                    ),
                    Some(pane_id),
                    Some(edda::execution::ExecutionCoverage::Degraded),
                    Some(spawn_program.clone()),
                    Some(err.to_string()),
                );
            }
        }
        self.emit_after_action(
            edda::execution::ExecutionAction::ProcessSpawn,
            Some(pane_id),
            &spawn_program,
        );
        let snap = session.snapshot();
        if let Some(old) = self.panes.insert(pane_id, session) {
            self.pending_dropped_images.extend(old.drain_all_textures());
        }
        self.snapshots.insert(pane_id, std::sync::Arc::new(snap));
        if let edda::sandbox::LaunchTarget::AgentAdapter { ref adapter_id } = req.target
            && !edda_agents::catalog::turns_only(adapter_id)
        {
            self.record_adapter_activation_coverage(adapter_id, pane_id, &resolved_sid_for_cov);
        }
        Ok(pane_id)
    }
}
