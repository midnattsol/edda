#[path = "support/temp.rs"]
mod temp;
use temp::temp_dir;

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use edda::audit::{AuditConfig, AuditEventKind, AuditFilter, AuditLog, AuditRecord};
use edda::execution::{
    AuthorizationBinding, AuthorizationError, CoverageDomain, EnforcementLevel, ExecutionAction,
    ExecutionCapability, ExecutionContext, ExecutionCoordinator, ExecutionCoverage,
    ExecutionDecision, ExecutionHookKind, ExecutionOrigin, ExecutionPluginEvaluator,
    ExecutionPolicy, ExecutionRequest, ExecutionRequestId, ExecutionResource, ExecutionScope,
    ExecutionSessionId, FastPathOutcome, HostApplicationId, ResourceKind, ScopeRef,
    SensitivityTier, SessionCoverageSnapshot,
};
use edda::identity::{ActorId, ExecutionActor, ExecutionActorKind, ExecutionIdentity};
use edda::plugin_host::{
    HostAppConfig, PluginEventKind, PluginEventPayload, PluginHost, PluginHostConfig,
    PluginPolicyOverride,
};
use edda::policy::{
    PolicyDecisionKind, PolicyEnforcement, PolicyPluginVerdict, PolicyPrecedenceResolver,
    PolicyScopeLevel, ScopedPolicyRule,
};
use edda::protection::{
    ProtectionOrigin, ProtectionOverride, ScopeTargetDigest, resolve_protection, sha256_hex,
};

struct IsolatedEddaEnv {
    root: tempfile::TempDir,
    home: PathBuf,
    config_home: PathBuf,
    data_home: PathBuf,
    cache_home: PathBuf,
    runtime_dir: PathBuf,
}

impl IsolatedEddaEnv {
    fn new(label: &str) -> Self {
        let root = temp_dir(label);
        let home = root.path().join("home");
        let config_home = root.path().join("config");
        let data_home = root.path().join("data");
        let cache_home = root.path().join("cache");
        let runtime_dir = root.path().join("runtime");
        for dir in [&home, &config_home, &data_home, &cache_home, &runtime_dir] {
            std::fs::create_dir_all(dir).expect("create isolated XDG dir");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&runtime_dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod runtime dir 0700");
        }
        Self {
            root,
            home,
            config_home,
            data_home,
            cache_home,
            runtime_dir,
        }
    }

    fn cmd(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_edda"));
        cmd.env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.config_home)
            .env("XDG_DATA_HOME", &self.data_home)
            .env("XDG_CACHE_HOME", &self.cache_home)
            .env("XDG_RUNTIME_DIR", &self.runtime_dir)
            .env("APPDATA", &self.config_home)
            .env("LOCALAPPDATA", &self.data_home)
            .env("EDDA_NO_UPDATE_CHECK", "1")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("WAYLAND_SOCKET")
            .env_remove("DISPLAY")
            .env_remove("ZED_HEADLESS")
            .env_remove("EDDA_SOCKET")
            .env_remove("EDDA_PANE_ID")
            .env_remove("DBUS_SESSION_BUS_ADDRESS");
        cmd
    }
}

struct ChildProcessGuard(Option<Child>);

impl ChildProcessGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn as_mut(&mut self) -> Option<&mut Child> {
        self.0.as_mut()
    }
}

impl Drop for ChildProcessGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn make_exec_request(
    hook: ExecutionHookKind,
    action: ExecutionAction,
    coverage: ExecutionCoverage,
    protected: bool,
    payload: &[u8],
) -> ExecutionRequest {
    let prot = if protected {
        resolve_protection(
            ProtectionOverride::Protected,
            ProtectionOrigin::WorkspaceRule,
            false,
        )
    } else {
        resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, false)
    };
    let ws = ScopeRef::workspace("ws-prod");
    let digest = ScopeTargetDigest::compute(1, &[(ws.clone(), prot)]);
    ExecutionRequest {
        request_id: ExecutionRequestId::next(),
        hook,
        action,
        session_id: ExecutionSessionId::new("ses-e2e-1"),
        actor: ExecutionActor::new("agent:codex", ExecutionActorKind::AgentAdapter),
        identity: ExecutionIdentity::declared("agent:codex", ExecutionActorKind::AgentAdapter),
        context: ExecutionContext {
            host_app_id: HostApplicationId::new("edda"),
            host_capabilities: vec![
                "workspace".to_owned(),
                "agent".to_owned(),
                "terminal".to_owned(),
                "tab".to_owned(),
                "group".to_owned(),
            ],
            origin: ExecutionOrigin::InteractiveUi,
            scopes: vec![ws.clone()],
            active_scope: Some(ws),
            scope_target_digest: digest,
            policy_epoch: 1,
            snapshot: None,
        },
        targets: Vec::new(),
        resources: vec![ExecutionResource::sanitized(
            ResourceKind::Tool,
            "tool://bash",
            ScopeRef::agent("codex"),
            SensitivityTier::Protected,
        )],
        required_capability: Some(ExecutionCapability::InvokeTool),
        payload_hash: ExecutionRequest::hash_payload(payload),
        payload_bytes: payload.len(),
        preview: Some(String::from_utf8_lossy(payload).into_owned()),
        coverage_domain: CoverageDomain::ToolCall,
        observed_coverage: coverage,
        policy_hash: sha256_hex(b"exec-policy-v1"),
        any_protected: protected,
        shell_capable_preexec: true,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    }
}

fn scoped_rule(
    id: &str,
    scope_level: PolicyScopeLevel,
    enforcement: PolicyEnforcement,
    decision: PolicyDecisionKind,
) -> ScopedPolicyRule {
    ScopedPolicyRule {
        rule_id: id.to_owned(),
        scope_level,
        scope_id: Some(format!("{scope_level:?}")),
        enforcement,
        decision,
        reason: format!("{id}:{decision:?}"),
        reason_es: None,
        code: Some(format!("code_{id}")),
    }
}

struct StubExecutionEvaluator {
    verdicts: Vec<PolicyPluginVerdict>,
}

impl ExecutionPluginEvaluator for StubExecutionEvaluator {
    fn evaluate_execution_hook(&self, _req: &ExecutionRequest) -> Vec<PolicyPluginVerdict> {
        self.verdicts.clone()
    }
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(15));
    }
    pred()
}

#[path = "execution_security_e2e/audit.rs"]
mod audit;
#[path = "execution_security_e2e/authorization.rs"]
mod authorization;
#[path = "execution_security_e2e/coverage.rs"]
mod coverage;
#[cfg(unix)]
#[path = "execution_security_e2e/daemon.rs"]
mod daemon;
#[path = "execution_security_e2e/plugins.rs"]
mod plugins;
