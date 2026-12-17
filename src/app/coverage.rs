use super::*;

impl EddaApp {
    pub(crate) fn build_audit_config(
        audit: &crate::config::AuditRetentionConfig,
        host_cfg: &edda::plugin_host::HostAppConfig,
    ) -> edda::audit::AuditConfig {
        let mut cfg = edda::audit::AuditConfig::new(
            host_cfg.audit_dir(),
            edda::execution::HostApplicationId::new("edda"),
        );
        cfg.enabled = audit.enabled;
        cfg.max_file_bytes = u64::from(audit.max_file_mb.max(1)) * 1024 * 1024;
        cfg.max_rotated_files = audit.max_rotated_files.max(1);
        cfg.max_age_secs = u64::from(audit.retention_days.max(1)) * 86_400;
        cfg.redact_on_ingest = audit.redact_on_ingest;
        cfg
    }

    pub(crate) fn audit_log_from_config(
        audit: &crate::config::AuditRetentionConfig,
        host_cfg: &edda::plugin_host::HostAppConfig,
    ) -> Option<Arc<edda::audit::AuditLog>> {
        if !audit.enabled {
            return None;
        }
        let cfg = Self::build_audit_config(audit, host_cfg);
        edda::audit::AuditLog::open(cfg).ok().map(Arc::new)
    }

    pub(crate) fn effective_minimum_coverage_policies(
        &self,
        pane_id: Option<PaneId>,
        profile_override: Option<&str>,
    ) -> Vec<edda::execution::ExecutionPolicy> {
        let scope = pane_id
            .map(|pid| self.pane_policy_scope(pid))
            .unwrap_or_default();
        Self::coverage_for_scope(
            &self.config,
            profile_override.or(scope.profile.as_deref()),
            scope.group.as_deref(),
        )
    }

    pub(super) fn coverage_for_scope(
        config: &EddaConfig,
        profile_id: Option<&str>,
        group_name: Option<&str>,
    ) -> Vec<edda::execution::ExecutionPolicy> {
        let mut min_cov = config.security.policy.minimum_coverage;
        let merge_cov = |dst: &mut Option<edda::execution::ExecutionCoverage>,
                         src: Option<edda::execution::ExecutionCoverage>| {
            if let Some(c) = src {
                *dst = Some(match *dst {
                    Some(prev) if prev.strength_rank() >= c.strength_rank() => prev,
                    _ => c,
                });
            }
        };
        if let Some(pid) = profile_id
            && let Some(prof) = config.profiles.get(pid)
            && let Some(pol) = &prof.policy
        {
            merge_cov(&mut min_cov, pol.minimum_coverage);
        }
        if let Some(gname) = group_name
            && let Some(grp) = config.groups.get(gname)
            && let Some(pol) = &grp.policy
        {
            merge_cov(&mut min_cov, pol.minimum_coverage);
        }
        let eff_sb = config.effective_sandbox(None, profile_id, group_name, None);
        merge_cov(&mut min_cov, eff_sb.minimum_coverage);

        let enforcement = match config.security.policy.enforcement {
            Some(edda::policy::PolicyEnforcement::Advisory) => {
                edda::execution::EnforcementLevel::Advisory
            }
            _ => edda::execution::EnforcementLevel::Mandatory,
        };
        match min_cov {
            Some(cov) => vec![edda::execution::ExecutionPolicy::new(
                "edda:configured-min-coverage",
                edda::execution::ExecutionScope::Global,
                enforcement,
                Some(cov),
            )],
            None => Vec::new(),
        }
    }

    pub(crate) fn build_fs_mediator(
        config: &EddaConfig,
        host_cfg: &edda::plugin_host::HostAppConfig,
        _audit_log: Option<Arc<edda::audit::AuditLog>>,
    ) -> edda::fs_mediation::FsMediator {
        let mut allowed_roots = Vec::new();
        for ws in config.workspaces.values() {
            if let Some(root) = ws.root.as_deref().filter(|s| !s.trim().is_empty()) {
                allowed_roots.push(PathBuf::from(root));
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            allowed_roots.push(cwd);
        }
        edda::fs_mediation::FsMediator::from_host_dirs(
            host_cfg.config_dir.clone(),
            host_cfg.data_root.clone(),
            host_cfg.runtime_dir.clone(),
            allowed_roots,
        )
    }

    pub(crate) fn pane_execution_session_id(
        &self,
        pane_id: Option<PaneId>,
    ) -> edda::execution::ExecutionSessionId {
        match pane_id {
            Some(pid) => edda::execution::ExecutionSessionId::new(format!(
                "edda:win:{}:pane:{}",
                self.window_id, pid.0
            )),
            None => {
                edda::execution::ExecutionSessionId::new(format!("edda:win:{}", self.window_id))
            }
        }
    }

    pub(crate) fn session_coverage_snapshot(
        &self,
        pane_id: Option<PaneId>,
    ) -> edda::execution::SessionCoverageSnapshot {
        let target_pane = pane_id.or_else(|| self.active_pane_id());
        if let Some(pid) = target_pane {
            let sid = self.pane_execution_session_id(Some(pid));
            let reg_snap = self
                .execution_coordinator
                .coverage_registry()
                .snapshot(&sid);
            if !reg_snap.domains.is_empty() {
                return reg_snap;
            }
            if let Some(session) = self.panes.get(&pid) {
                return session.execution_coverage_snapshot();
            }
        }
        edda::execution::SessionCoverageSnapshot::default()
    }

    pub(crate) fn pane_execution_coverage(
        &self,
        pane_id: Option<PaneId>,
        domain: edda::execution::CoverageDomain,
    ) -> edda::execution::ExecutionCoverage {
        let Some(pid) = pane_id else {
            if let Some(active) = self.active_pane_id() {
                let snap = self.session_coverage_snapshot(Some(active));
                let dom_cov = snap.get(domain);
                if dom_cov != edda::execution::ExecutionCoverage::Unknown {
                    return dom_cov;
                }
                if !snap.domains.is_empty() {
                    return snap.aggregate_coverage_headline().headline;
                }
            }
            return edda::execution::ExecutionCoverage::Observed;
        };
        let sid = self.pane_execution_session_id(Some(pid));
        let reg_snap = self
            .execution_coordinator
            .coverage_registry()
            .snapshot(&sid);
        if !reg_snap.domains.is_empty() {
            return reg_snap.get(domain);
        }
        if let Some(session) = self.panes.get(&pid) {
            return session.execution_coverage_snapshot().get(domain);
        }
        edda::execution::ExecutionCoverage::Unknown
    }

    pub(crate) fn resolved_config_policy_hash(&self) -> String {
        let rev = self.execution_coordinator.policy_revision();
        edda::policy::PolicyEvaluationRequest::hash_payload(
            format!("rev:{rev}:epoch:{}", self.protection_epoch).as_bytes(),
        )
    }

    pub(super) fn pane_policy_scope(&self, pid: PaneId) -> PanePolicyScope {
        let group = self
            .tabs
            .iter()
            .find(|t| t.root.contains(pid))
            .and_then(|t| t.group_id)
            .and_then(|gid| self.tab_groups.iter().find(|g| g.id == gid));
        PanePolicyScope {
            group: group.map(|g| g.name.clone()),
            profile: self.panes.get(&pid).and_then(|s| s.profile.clone()),
        }
    }

    pub(super) fn coverage_for_panes(
        &self,
        panes: &[PaneId],
    ) -> Vec<edda::execution::ExecutionPolicy> {
        if panes.is_empty() {
            return self.effective_minimum_coverage_policies(None, None);
        }
        panes
            .iter()
            .flat_map(|&pid| self.effective_minimum_coverage_policies(Some(pid), None))
            .collect()
    }
}
