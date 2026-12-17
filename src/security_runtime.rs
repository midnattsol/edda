//! Process-wide shared security runtime for the Edda GUI process.
//!
//! Coordinates a single [`ExecutionCoordinator`], primary [`AuditLog`],
//! [`ExecutionSandbox`], [`ProcessSupervisor`], [`FsMediator`], [`CredentialBroker`],
//! and lazy [`AdapterBridge`] slot across all windows, preserving `active_leases` and
//! `CoverageRegistry` across configuration hot-reloads.

use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use edda_security_core::execution::{
    ConfirmationDisplayMetadata, ConfirmationRevalidationSnapshot, CoveragePostureBreakdown,
    ExecutionCoordinator, ExecutionEvaluationVerdict, ExecutionRequest, ExecutionSessionId,
    HumanAuthorizationToken, PolicyEpoch,
};
use edda_security_core::protection::ScopeTargetDigest;
use serde::{Deserialize, Serialize};

use crate::audit::{AuditConfig, AuditEventKind, AuditLog, AuditRecord};
use crate::credential_broker::{CredentialBroker, SecretStoreBackend};
use crate::fs_mediation::{FsMediator, FsPolicyConfig};
use crate::plugin_host::{AdapterBridge, BridgeEndpoint, HostAppConfig, global_plugin_host};
use crate::process_supervision::ProcessSupervisor;
use crate::sandbox::{ExecutionSandbox, LaunchTarget};

/// Unique identifier for a non-blocking pending confirmation operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PendingOperationId(pub u64);

impl PendingOperationId {
    pub fn next() -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        Self(NEXT_ID.fetch_add(1, Ordering::Relaxed))
    }
}

impl fmt::Display for PendingOperationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "pending:{}", self.0)
    }
}

/// Resolution outcome delivered to deferred callers (`ControlRequest`, `AdapterBridge`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ConfirmOutcome {
    Approved,
    Cancelled,
    Denied { reason: String },
    Expired,
    Invalidated { reason: String },
}

impl ConfirmOutcome {
    pub const fn is_approved(&self) -> bool {
        matches!(self, Self::Approved)
    }
}

/// Deferred or confirm-gated PTY / process spawn request captured before launch so
/// continuation executes through the full supervised sandbox pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSpawnRequest {
    pub cwd: PathBuf,
    pub wsl_cwd: Option<String>,
    pub command: Option<(String, Vec<String>)>,
    pub profile: Option<String>,
    pub group_id: Option<u64>,
    pub use_profile_dir: bool,
    pub target: LaunchTarget,
    pub title: Option<String>,
}

/// Deferred or confirm-gated profile secret lease request captured before accessing
/// `CredentialBroker::request_secret_lease` off the UI thread.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSecretLaunchRequest {
    pub profile_ids: Vec<String>,
    pub base_cwd: PathBuf,
    pub group_id: Option<u64>,
    pub target_pane_id: Option<u64>,
    pub session_id: ExecutionSessionId,
}

/// Generic host-controlled pending confirmation operation carrying immutable TOCTOU
/// revalidation state and R6 display metadata.
#[derive(Debug)]
pub struct PendingOperation<K> {
    pub id: PendingOperationId,
    pub request: ExecutionRequest,
    pub verdict: ExecutionEvaluationVerdict,
    pub policy_epoch_at_eval: PolicyEpoch,
    pub target_digest: ScopeTargetDigest,
    pub revalidation: ConfirmationRevalidationSnapshot,
    pub display: ConfirmationDisplayMetadata,
    pub kind: K,
    pub expires_at: Instant,
}

/// Current host state checked against [`PendingOperation::revalidation`] immediately
/// before issuing a [`HumanAuthorizationToken`].
#[derive(Debug, Clone, Copy)]
pub struct RevalidationContext<'a> {
    pub current_epoch: PolicyEpoch,
    pub current_target_digest: &'a ScopeTargetDigest,
    pub current_payload_hash: &'a str,
    pub current_policy_hash: &'a str,
    pub current_protected: bool,
    pub token_ttl: Duration,
    pub now: Instant,
}

impl<K> PendingOperation<K> {
    pub fn new(
        request: ExecutionRequest,
        verdict: ExecutionEvaluationVerdict,
        kind: K,
        expires_at: Instant,
        coverage_breakdown: Option<CoveragePostureBreakdown>,
    ) -> Self {
        let policy_epoch_at_eval = PolicyEpoch::new(request.context.policy_epoch);
        let target_digest = request.context.scope_target_digest.clone();
        let revalidation = ConfirmationRevalidationSnapshot::from_request(&request, expires_at);
        let display = ConfirmationDisplayMetadata::from_request_and_verdict(
            &request,
            &verdict,
            coverage_breakdown,
        );
        Self {
            id: PendingOperationId::next(),
            request,
            verdict,
            policy_epoch_at_eval,
            target_digest,
            revalidation,
            display,
            kind,
            expires_at,
        }
    }

    /// Revalidates that epoch, target digest, payload hash, policy hash, protection state,
    /// and TTL have not drifted before issuing a single-use [`HumanAuthorizationToken`].
    pub fn revalidate_and_issue_token_at(
        &self,
        coordinator: &ExecutionCoordinator,
        ctx: &RevalidationContext<'_>,
    ) -> Result<HumanAuthorizationToken, String> {
        self.revalidation
            .validate_at(
                ctx.current_epoch,
                ctx.current_target_digest,
                ctx.current_payload_hash,
                ctx.current_policy_hash,
                ctx.current_protected,
                ctx.now,
            )
            .map_err(|e| e.to_string())?;
        coordinator
            .issue_authorization_token(&self.request, &self.verdict, ctx.token_ttl)
            .map_err(|e| e.to_string())
    }
}

/// Active local `AdapterBridge` instance held by [`ProductionSecurityRuntime`].
pub struct LiveBridgeState {
    pub bridge: AdapterBridge,
    pub endpoint: BridgeEndpoint,
    pub started_at: Instant,
}

impl fmt::Debug for LiveBridgeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveBridgeState")
            .field("endpoint", &self.endpoint)
            .field("started_at", &self.started_at)
            .finish()
    }
}

/// Process-wide shared security runtime for Edda's GUI process.
///
/// Separate from `edda daemon`'s isolated runtime so GUI and daemon never contend on
/// the same NDJSON audit stream.
pub struct ProductionSecurityRuntime {
    pub host_config: HostAppConfig,
    pub coordinator: Arc<ExecutionCoordinator>,
    pub audit_log: Arc<AuditLog>,
    pub sandbox: Arc<ExecutionSandbox>,
    pub process_supervisor: Arc<ProcessSupervisor>,
    pub fs_mediator: Arc<FsMediator>,
    pub credential_broker: Arc<RwLock<CredentialBroker>>,
    pub adapter_bridge: Mutex<Option<Arc<LiveBridgeState>>>,
    fs_mediator_override: RwLock<Option<Arc<FsMediator>>>,
    policy_epoch: AtomicU64,
}

impl ProductionSecurityRuntime {
    /// Constructs an isolated [`ProductionSecurityRuntime`] using caller-supplied
    /// directories, coordinator, and secret store (never touching global state or `~/.config/edda`).
    pub fn new_isolated(
        coordinator: Arc<ExecutionCoordinator>,
        host_config: HostAppConfig,
        audit_config: AuditConfig,
        fs_policy: FsPolicyConfig,
        secret_store: Arc<dyn SecretStoreBackend>,
    ) -> Result<Self, String> {
        let audit_log =
            Arc::new(AuditLog::open(audit_config).map_err(|e| format!("open audit log: {e}"))?);
        let shared_coverage = coordinator.shared_coverage_registry();
        let sandbox = Arc::new(
            ExecutionSandbox::new(host_config.app_id.clone())
                .with_audit_log(Arc::clone(&audit_log))
                .with_coverage_registry(Arc::clone(&shared_coverage)),
        );
        let process_supervisor = ProcessSupervisor::new(host_config.app_id.clone())
            .map_err(|e| format!("init process supervisor: {e}"))?;
        process_supervisor.attach_audit_log(Arc::clone(&audit_log));
        process_supervisor.attach_coverage_registry(shared_coverage);
        let process_supervisor = Arc::new(process_supervisor);

        let fs_mediator = Arc::new(FsMediator::new(fs_policy));
        let credential_broker = CredentialBroker::new(
            host_config.app_id.clone(),
            secret_store,
            Arc::clone(&coordinator),
        )
        .with_audit_log(Arc::clone(&audit_log));

        Ok(Self {
            host_config,
            coordinator,
            audit_log,
            sandbox,
            process_supervisor,
            fs_mediator,
            credential_broker: Arc::new(RwLock::new(credential_broker)),
            adapter_bridge: Mutex::new(None),
            fs_mediator_override: RwLock::new(None),
            policy_epoch: AtomicU64::new(1),
        })
    }

    pub fn policy_epoch(&self) -> PolicyEpoch {
        PolicyEpoch::new(self.policy_epoch.load(Ordering::Acquire))
    }

    pub fn bump_policy_epoch(&self) -> PolicyEpoch {
        PolicyEpoch::new(self.policy_epoch.fetch_add(1, Ordering::AcqRel) + 1)
    }

    /// Returns the latest active [`FsMediator`] (reflecting hot-reloaded workspace roots).
    pub fn active_fs_mediator(&self) -> Arc<FsMediator> {
        let guard = self
            .fs_mediator_override
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .as_ref()
            .map_or_else(|| Arc::clone(&self.fs_mediator), Arc::clone)
    }

    /// Reloads policy epoch and optional filesystem policy **in place**, preserving
    /// `CredentialBroker::active_leases`, `CoverageRegistry`, and `ProcessSupervisor`.
    pub fn reload_policies_in_place(&self, new_fs_policy: Option<FsPolicyConfig>) -> PolicyEpoch {
        if let Some(policy) = new_fs_policy {
            let next = Arc::new(FsMediator::new(policy));
            let mut guard = self
                .fs_mediator_override
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Some(next);
        }
        let _rev = self.coordinator.bump_policy_revision();
        let epoch = self.bump_policy_epoch();

        let mut rec = AuditRecord::new(
            self.host_config.app_id.clone(),
            AuditEventKind::ConfigReloaded,
        );
        rec.outcome_code = Some("runtime_policy_reloaded".to_owned());
        rec.metadata
            .insert("policy_epoch".to_owned(), epoch.as_u64().to_string());
        let _ = self.audit_log.record(rec);
        epoch
    }

    pub fn set_adapter_bridge(&self, bridge: AdapterBridge) -> Arc<LiveBridgeState> {
        let endpoint = bridge.endpoint().clone();
        let state = Arc::new(LiveBridgeState {
            bridge,
            endpoint,
            started_at: Instant::now(),
        });
        let mut guard = self
            .adapter_bridge
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(Arc::clone(&state));
        state
    }

    pub fn adapter_bridge_state(&self) -> Option<Arc<LiveBridgeState>> {
        self.adapter_bridge
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn stop_adapter_bridge(&self) {
        let prev = self
            .adapter_bridge
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(state) = prev {
            state.bridge.shutdown();
        }
    }

    /// Cleanly stops any active `AdapterBridge` and flushes the primary `AuditLog`.
    pub fn shutdown(&self) {
        self.stop_adapter_bridge();
        let _ = self.audit_log.flush();
    }
}

static GLOBAL_SECURITY_RUNTIME: OnceLock<Arc<ProductionSecurityRuntime>> = OnceLock::new();
static GLOBAL_RUNTIME_INIT_LOCK: Mutex<()> = Mutex::new(());

/// Returns the global GUI-process [`ProductionSecurityRuntime`] if already initialized.
pub fn global_security_runtime() -> Option<Arc<ProductionSecurityRuntime>> {
    GLOBAL_SECURITY_RUNTIME.get().cloned()
}

/// Initializes or returns the process-wide [`ProductionSecurityRuntime`].
pub fn init_or_get_security_runtime(
    host_config: HostAppConfig,
    audit_config: AuditConfig,
    fs_policy: FsPolicyConfig,
    secret_store: Arc<dyn SecretStoreBackend>,
) -> Result<Arc<ProductionSecurityRuntime>, String> {
    if let Some(existing) = GLOBAL_SECURITY_RUNTIME.get() {
        return Ok(Arc::clone(existing));
    }
    let _init_guard = GLOBAL_RUNTIME_INIT_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(existing) = GLOBAL_SECURITY_RUNTIME.get() {
        return Ok(Arc::clone(existing));
    }
    let coordinator = global_plugin_host().execution_coordinator();
    let runtime = Arc::new(ProductionSecurityRuntime::new_isolated(
        coordinator,
        host_config,
        audit_config,
        fs_policy,
        secret_store,
    )?);
    let _ = GLOBAL_SECURITY_RUNTIME.set(Arc::clone(&runtime));
    Ok(runtime)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential_broker::{
        InMemorySecretStore, SecretLeaseRequest, SecretRefId, SecretValue,
    };
    use crate::execution::{
        CoverageDomain, ExecutionAction, ExecutionContext, ExecutionCoverage, ExecutionDecision,
        ExecutionHookKind, ExecutionRequestId, ResourceKind, SensitivityTier,
    };
    use crate::identity::{ExecutionActor, ExecutionActorKind, ExecutionIdentity};
    use crate::policy::{
        PolicyDecisionKind, PolicyEnforcement, PolicyScopeLevel, ScopedPolicyRule,
    };
    use crate::protection::sha256_hex;
    use edda_security_core::scopes::{HostApplicationId, ScopeRef};
    use std::path::PathBuf;

    fn temp_runtime_root(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "edda-sec-runtime-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn runtime_shares_single_coverage_registry_and_preserves_leases_across_reload() {
        let root = temp_runtime_root("reload");
        let host_cfg = HostAppConfig::isolated_in(
            &root,
            HostApplicationId::new("edda-test"),
            "Edda Test",
            vec!["terminal".to_owned()],
        );
        let audit_cfg = AuditConfig::new(host_cfg.audit_dir(), host_cfg.app_id.clone());
        let store = Arc::new(InMemorySecretStore::new());
        let ref_id = SecretRefId::for_profile("prod", "API_KEY").unwrap();
        store
            .store_secret(
                &ref_id,
                SecretValue::new("super-secret-value-12345").unwrap(),
            )
            .unwrap();

        let coord = Arc::new(ExecutionCoordinator::new());
        let rt = ProductionSecurityRuntime::new_isolated(
            Arc::clone(&coord),
            host_cfg,
            audit_cfg,
            FsPolicyConfig {
                allowed_roots: vec![root.clone()],
                ..FsPolicyConfig::default()
            },
            store,
        )
        .expect("runtime init");

        let sid = ExecutionSessionId::new("ses-rt-1");
        let _ = rt.coordinator.coverage_registry().update_domain(
            &sid,
            CoverageDomain::CommandExec,
            ExecutionCoverage::Enforced,
            "initial sandbox",
        );
        assert_eq!(
            rt.sandbox
                .coverage_registry()
                .expect("sandbox shares coverage registry")
                .snapshot(&sid)
                .get(CoverageDomain::CommandExec),
            ExecutionCoverage::Enforced
        );

        let ws = ScopeRef::workspace("prod");
        let digest = ScopeTargetDigest::compute(1, &[]);
        let lease_req = SecretLeaseRequest {
            ref_id: ref_id.clone(),
            session_id: sid.clone(),
            actor: ExecutionActor::new("human:local", ExecutionActorKind::HumanUser),
            identity: ExecutionIdentity::human_user(),
            context: ExecutionContext {
                host_app_id: rt.host_config.app_id.clone(),
                host_capabilities: vec![],
                origin: crate::execution::ExecutionOrigin::InteractiveUi,
                scopes: vec![ws.clone()],
                active_scope: Some(ws.clone()),
                scope_target_digest: digest,
                policy_epoch: 1,
                snapshot: None,
            },
            scope: ws,
            sensitivity: SensitivityTier::Restricted,
            observed_coverage: ExecutionCoverage::Enforced,
            policy_hash: sha256_hex(b"p1"),
            any_protected: false,
            ttl: Duration::from_secs(60),
            single_use: true,
        };
        let allow_rule = ScopedPolicyRule {
            rule_id: "allow-prod-secret".to_owned(),
            scope_level: PolicyScopeLevel::Workspace,
            scope_id: Some("prod".to_owned()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: "Allowed".to_owned(),
            reason_es: None,
            code: None,
        };
        let lease = {
            let broker = rt.credential_broker.read().unwrap();
            broker
                .request_secret_lease(&lease_req, &[], &[allow_rule], None, None)
                .expect("lease issued")
        };

        let next_epoch = rt.reload_policies_in_place(Some(FsPolicyConfig {
            allowed_roots: vec![root.join("next")],
            ..FsPolicyConfig::default()
        }));
        assert_eq!(next_epoch, PolicyEpoch::new(2));
        assert_eq!(
            rt.active_fs_mediator().config().allowed_roots,
            vec![root.join("next")]
        );
        // Coverage registry and active lease are preserved in-place across reload!
        assert_eq!(
            rt.coordinator
                .coverage_registry()
                .snapshot(&sid)
                .get(CoverageDomain::CommandExec),
            ExecutionCoverage::Enforced
        );
        assert!(!lease.is_revoked());
        let val = lease.take_secret().expect("lease still valid after reload");
        assert_eq!(
            val.expose_for_injection().unwrap(),
            "super-secret-value-12345"
        );

        rt.shutdown();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn pending_operation_revalidation_detects_drift_and_issues_token_when_unchanged() {
        let coord = ExecutionCoordinator::new();
        let digest = ScopeTargetDigest::compute(1, &[]);
        let payload_hash = ExecutionRequest::hash_payload(b"ls -la");
        let policy_hash = sha256_hex(b"pol");
        let req = ExecutionRequest {
            request_id: ExecutionRequestId::next(),
            hook: ExecutionHookKind::BeforeProcessSpawn,
            action: ExecutionAction::ProcessSpawn,
            session_id: ExecutionSessionId::new("ses-pending"),
            actor: ExecutionActor::new("human:local", ExecutionActorKind::HumanUser),
            identity: ExecutionIdentity::human_user(),
            context: ExecutionContext {
                host_app_id: HostApplicationId::new("edda"),
                host_capabilities: vec![],
                origin: crate::execution::ExecutionOrigin::InteractiveUi,
                scopes: vec![],
                active_scope: None,
                scope_target_digest: digest.clone(),
                policy_epoch: 1,
                snapshot: None,
            },
            targets: vec![],
            resources: vec![crate::execution::ExecutionResource::sanitized(
                ResourceKind::Process,
                "ls",
                ScopeRef::application("edda"),
                SensitivityTier::Internal,
            )],
            required_capability: None,
            payload_hash: payload_hash.clone(),
            payload_bytes: 6,
            preview: Some("ls -la".to_owned()),
            coverage_domain: CoverageDomain::ProcessTree,
            observed_coverage: ExecutionCoverage::Observed,
            policy_hash: policy_hash.clone(),
            any_protected: false,
            shell_capable_preexec: true,
            is_protection_downgrade: false,
            legacy_policy_request: None,
        };
        let rule = ScopedPolicyRule {
            rule_id: "confirm-spawn".to_owned(),
            scope_level: PolicyScopeLevel::Global,
            scope_id: None,
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Confirm,
            reason: "Confirm spawn".to_owned(),
            reason_es: None,
            code: None,
        };
        let verdict = coord.evaluate(&req, &[], &[rule], None);
        assert_eq!(verdict.decision, ExecutionDecision::Confirm);

        let now = Instant::now();
        let op = PendingOperation::new(
            req,
            verdict,
            "spawn_op",
            now + Duration::from_secs(30),
            None,
        );
        assert!(op.display.can_authorize);

        // Epoch drift fails closed.
        assert!(
            op.revalidate_and_issue_token_at(
                &coord,
                &RevalidationContext {
                    current_epoch: PolicyEpoch::new(2),
                    current_target_digest: &digest,
                    current_payload_hash: &payload_hash,
                    current_policy_hash: &policy_hash,
                    current_protected: false,
                    token_ttl: Duration::from_secs(30),
                    now,
                },
            )
            .is_err()
        );

        // Unchanged invariants issue valid token.
        let tok = op
            .revalidate_and_issue_token_at(
                &coord,
                &RevalidationContext {
                    current_epoch: PolicyEpoch::new(1),
                    current_target_digest: &digest,
                    current_payload_hash: &payload_hash,
                    current_policy_hash: &policy_hash,
                    current_protected: false,
                    token_ttl: Duration::from_secs(30),
                    now,
                },
            )
            .expect("valid token");
        assert!(!tok.is_consumed());
        assert!(ConfirmOutcome::Approved.is_approved());
        assert!(!ConfirmOutcome::Cancelled.is_approved());

        let spawn_req = PendingSpawnRequest {
            cwd: PathBuf::from("/tmp"),
            wsl_cwd: None,
            command: Some(("echo".to_owned(), vec!["hi".to_owned()])),
            profile: Some("prod".to_owned()),
            group_id: Some(7),
            use_profile_dir: true,
            target: LaunchTarget::UserShell,
            title: Some("Prod".to_owned()),
        };
        let secret_req = PendingSecretLaunchRequest {
            profile_ids: vec!["prod".to_owned()],
            base_cwd: PathBuf::from("/tmp"),
            group_id: Some(7),
            target_pane_id: Some(1),
            session_id: ExecutionSessionId::new("ses-pending"),
        };
        assert_eq!(spawn_req.profile.as_deref(), Some("prod"));
        assert_eq!(secret_req.profile_ids, vec!["prod".to_owned()]);
        let _ = global_security_runtime();
    }
}
