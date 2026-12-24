use super::*;

/// Host-agnostic execution sandbox orchestrating capability probing, fail-closed `Strict`
/// verification, relaunch-consent enforcement, and OS-confined child launching.
#[derive(Clone)]
pub struct ExecutionSandbox {
    host_app_id: HostApplicationId,
    audit_log: Option<Arc<AuditLog>>,
    coverage_registry: Option<Arc<CoverageRegistry>>,
}

impl fmt::Debug for ExecutionSandbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecutionSandbox")
            .field("host_app_id", &self.host_app_id)
            .finish()
    }
}

impl ExecutionSandbox {
    pub fn new(host_app_id: impl Into<HostApplicationId>) -> Self {
        Self {
            host_app_id: host_app_id.into(),
            audit_log: None,
            coverage_registry: None,
        }
    }

    pub fn with_audit_log(mut self, audit_log: Arc<AuditLog>) -> Self {
        self.audit_log = Some(audit_log);
        self
    }

    pub fn with_coverage_registry(mut self, coverage_registry: Arc<CoverageRegistry>) -> Self {
        self.coverage_registry = Some(coverage_registry);
        self
    }

    pub fn attach_coverage_registry(&mut self, coverage_registry: Arc<CoverageRegistry>) {
        self.coverage_registry = Some(coverage_registry);
    }

    pub fn coverage_registry(&self) -> Option<&Arc<CoverageRegistry>> {
        self.coverage_registry.as_ref()
    }

    pub fn audit_log(&self) -> Option<&Arc<AuditLog>> {
        self.audit_log.as_ref()
    }

    /// Always returns `false`: OS kernel sandboxes apply strictly at child process launch and
    /// can never be applied retroactively to an already-running process.
    pub const fn retroactive_isolation_possible() -> bool {
        false
    }

    /// Convenience helper probing unprivileged runtime sandbox capabilities on the host.
    pub fn probe_host_capabilities() -> SandboxCapabilities {
        backend::probe_capabilities()
    }

    /// Probes unprivileged runtime sandbox capabilities on the current OS without mutating
    /// global host state.
    pub fn probe_capabilities(&self) -> SandboxCapabilities {
        backend::probe_capabilities()
    }

    /// Evaluates `policy` against probed runtime capabilities, projecting honest
    /// [`SessionCoverageSnapshot`] and identifying any missing `Strict` prerequisites.
    pub fn evaluate_policy(&self, policy: &SandboxPolicy) -> SandboxPlan {
        let caps = self.probe_capabilities();
        backend::evaluate_policy(policy, &caps)
    }

    /// Builds a [`SandboxLaunchPlan`] for `target`, failing closed before spawn when
    /// `policy.level == SandboxLevel::Strict` and mandatory OS primitives are missing.
    pub fn prepare_launch_plan(
        &self,
        session_id: ExecutionSessionId,
        target: LaunchTarget,
        policy: SandboxPolicy,
    ) -> Result<SandboxLaunchPlan, SandboxError> {
        let plan = self.evaluate_policy(&policy);
        if policy.level == SandboxLevel::Strict && !plan.can_launch {
            self.record_refusal(Some(&session_id), &plan.missing_requirements);
            if let Some(reg) = &self.coverage_registry {
                reg.set_session_snapshot(session_id, plan.projected_coverage.clone());
            }
            return Err(SandboxError::StrictRequirementsUnavailable {
                missing: plan.missing_requirements,
                capabilities: Box::new(plan.capabilities),
            });
        }
        Ok(SandboxLaunchPlan::new(target, session_id, policy, plan))
    }

    /// Records a [`SandboxAppliedReport`] into the attached [`CoverageRegistry`] and [`AuditLog`].
    pub fn record_applied_report(&self, report: &SandboxAppliedReport) {
        if let Some(reg) = &self.coverage_registry {
            reg.set_session_snapshot(report.session_id.clone(), report.coverage.clone());
        }
        if let Some(log) = &self.audit_log {
            let mut rec =
                AuditRecord::new(self.host_app_id.clone(), AuditEventKind::SandboxApplied);
            rec.session_id = Some(report.session_id.clone());
            rec.coverage = Some(report.coverage.aggregate_coverage_headline().headline);
            rec.outcome_code = Some("sandbox_applied".to_owned());
            rec.metadata.insert(
                "sandbox_level".to_owned(),
                report.applied_level.as_str().to_owned(),
            );
            rec.metadata
                .insert("primitives".to_owned(), report.applied_primitives.join(","));
            if !report.degraded_reasons.is_empty() {
                rec.reason = Some(report.degraded_reasons.join("; "));
            }
            let _ = log.record(rec);
        }
    }

    /// Records an explicit pre-spawn sandbox refusal into the attached [`AuditLog`].
    pub fn record_launch_refusal(
        &self,
        session_id: Option<&ExecutionSessionId>,
        missing: &[String],
    ) {
        self.record_refusal(session_id, missing);
    }

    /// Refuses retroactive isolation upgrades on an already-running session, emitting
    /// `CoverageDegraded` and returning [`SandboxError::RetroactiveIsolationUnsupported`]
    /// with a [`RelaunchConsentRequired`] descriptor so the host can prompt for relaunch.
    pub fn request_upgrade_on_running_session(
        &self,
        session_id: Option<ExecutionSessionId>,
        current_level: SandboxLevel,
        requested_level: SandboxLevel,
        current_coverage: SessionCoverageSnapshot,
        requested_policy: &SandboxPolicy,
    ) -> Result<(), SandboxError> {
        if requested_level <= current_level {
            return Ok(());
        }
        let plan = self.evaluate_policy(requested_policy);
        let reason = format!(
            "OS sandbox primitives cannot isolate an already-running process retroactively; \
             consented relaunch is required to apply '{requested_level}'"
        );
        if let (Some(reg), Some(sid)) = (&self.coverage_registry, &session_id) {
            let _ = reg.update_domain(
                sid,
                CoverageDomain::ProcessTree,
                ExecutionCoverage::Degraded,
                &reason,
            );
        }
        if let Some(log) = &self.audit_log {
            let mut rec =
                AuditRecord::new(self.host_app_id.clone(), AuditEventKind::CoverageDegraded);
            rec.session_id = session_id.clone();
            rec.coverage = Some(ExecutionCoverage::Degraded);
            rec.reason = Some(reason.clone());
            rec.outcome_code = Some("relaunch_consent_required".to_owned());
            let _ = log.record(rec);
        }

        Err(SandboxError::RetroactiveIsolationUnsupported(Box::new(
            RelaunchConsentRequired {
                session_id,
                current_level,
                requested_level,
                retroactive_isolation_possible: false,
                reason,
                current_coverage,
                projected_coverage: plan.projected_coverage,
            },
        )))
    }

    /// Spawns a disposable or supervised child process applying OS sandbox restrictions
    /// according to `policy`.
    ///
    /// In [`SandboxLevel::Strict`], refuses launch before spawning if any mandatory OS
    /// primitive required by `policy` is unavailable on the current host.
    pub fn spawn_command(
        &self,
        session_id: Option<&ExecutionSessionId>,
        policy: &SandboxPolicy,
        command: &SandboxCommand<'_>,
    ) -> Result<SandboxedSpawn, SandboxError> {
        let plan = self.evaluate_policy(policy);
        if policy.level == SandboxLevel::Strict && !plan.can_launch {
            self.record_refusal(session_id, &plan.missing_requirements);
            return Err(SandboxError::StrictRequirementsUnavailable {
                missing: plan.missing_requirements,
                capabilities: Box::new(plan.capabilities),
            });
        }

        let spawned = backend::spawn_command(policy, &plan, command)?;

        if let (Some(reg), Some(sid)) = (&self.coverage_registry, session_id) {
            reg.set_session_snapshot(sid.clone(), spawned.coverage.clone());
        }
        self.record_applied(session_id, &spawned);
        Ok(spawned)
    }

    fn record_refusal(&self, session_id: Option<&ExecutionSessionId>, missing: &[String]) {
        if let Some(log) = &self.audit_log {
            let mut rec =
                AuditRecord::new(self.host_app_id.clone(), AuditEventKind::SandboxRefused);
            rec.session_id = session_id.cloned();
            rec.coverage = Some(ExecutionCoverage::Unavailable);
            rec.reason = Some(format!(
                "Strict sandbox launch refused: {}",
                missing.join(", ")
            ));
            rec.outcome_code = Some("sandbox_strict_refused".to_owned());
            let _ = log.record(rec);
        }
    }

    fn record_applied(&self, session_id: Option<&ExecutionSessionId>, spawned: &SandboxedSpawn) {
        if let Some(log) = &self.audit_log {
            let mut rec =
                AuditRecord::new(self.host_app_id.clone(), AuditEventKind::SandboxApplied);
            rec.session_id = session_id.cloned();
            rec.coverage = Some(spawned.coverage.minimum_coverage());
            rec.outcome_code = Some("sandbox_applied".to_owned());
            rec.metadata.insert(
                "sandbox_level".to_owned(),
                spawned.applied_level.as_str().to_owned(),
            );
            rec.metadata.insert(
                "primitives".to_owned(),
                spawned.applied_primitives.join(","),
            );
            if !spawned.degraded_reasons.is_empty() {
                rec.reason = Some(spawned.degraded_reasons.join("; "));
            }
            let _ = log.record(rec);
        }
    }
}
