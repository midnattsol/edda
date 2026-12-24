use super::*;
use crate::protocol::{ExecutionActor, ExecutionActorKind, ExecutionCapability, ExecutionIdentity};

pub fn edda_host_capabilities() -> Vec<String> {
    vec![
        HostCapability::WORKSPACE.to_owned(),
        HostCapability::SESSION.to_owned(),
        HostCapability::AGENT.to_owned(),
        HostCapability::TERMINAL.to_owned(),
        HostCapability::TAB.to_owned(),
        HostCapability::GROUP.to_owned(),
        HostCapability::PROCESS.to_owned(),
        HostCapability::PTY.to_owned(),
    ]
}

pub fn headless_workspace_capabilities() -> Vec<String> {
    vec![
        HostCapability::WORKSPACE.to_owned(),
        HostCapability::SESSION.to_owned(),
        HostCapability::AGENT.to_owned(),
        HostCapability::PROCESS.to_owned(),
    ]
}

pub fn sample_host_snapshot(
    host_app_id: &str,
    host_capabilities: Vec<String>,
    protected: bool,
) -> HostContextSnapshot {
    let prot = EffectiveProtection {
        protected,
        origin: if protected {
            ProtectionOrigin::WorkspaceRule
        } else {
            ProtectionOrigin::None
        },
        override_mode: if protected {
            ProtectionOverride::Protected
        } else {
            ProtectionOverride::Inherit
        },
    };
    let ws = ScopeRef::workspace("prod-space");
    let ses = ScopeRef::session("ses-offline-1");
    let agent = ScopeRef::agent("agent-offline");

    let mut snap = HostContextSnapshot::new(host_app_id, host_capabilities, 1);
    snap.active_scope = Some(agent.clone());
    snap.scopes = vec![
        HostScopeNode {
            scope: ws.clone(),
            parent: Some(ScopeRef::application(host_app_id)),
            label: "prod-space".to_owned(),
            is_active: true,
            protection: prot,
            metadata: BTreeMap::new(),
        },
        HostScopeNode {
            scope: ses.clone(),
            parent: Some(ws),
            label: "ses-offline-1".to_owned(),
            is_active: true,
            protection: prot,
            metadata: BTreeMap::new(),
        },
        HostScopeNode {
            scope: agent,
            parent: Some(ses),
            label: "agent-offline".to_owned(),
            is_active: true,
            protection: prot,
            metadata: BTreeMap::new(),
        },
    ];
    snap
}

pub fn sample_context_snapshot_v1(protected: bool) -> ContextSnapshotV1 {
    let _ = protected;
    ContextSnapshotV1 {
        schema_version: 1,
        protection_epoch: 1,
        active_window_id: Some("win:1".to_owned()),
        active_tab_id: Some("win:1:tab:1".to_owned()),
        active_pane_id: Some("win:1:pane:1".to_owned()),
        windows: Vec::new(),
    }
}

pub fn sample_execution_request(
    hook: ExecutionHookKind,
    action: ExecutionAction,
    preview: &str,
    protected: bool,
    coverage: ExecutionCoverage,
    host_app_id: &str,
    host_capabilities: Vec<String>,
) -> ExecutionRequest {
    let prot = EffectiveProtection {
        protected,
        origin: if protected {
            ProtectionOrigin::WorkspaceRule
        } else {
            ProtectionOrigin::None
        },
        override_mode: if protected {
            ProtectionOverride::Protected
        } else {
            ProtectionOverride::Inherit
        },
    };
    let ws = ScopeRef::workspace("prod-space");
    let agent = ScopeRef::agent("agent-offline");
    let digest = ScopeTargetDigest::compute(1, &[(ws.clone(), prot), (agent.clone(), prot)]);
    let snapshot = sample_host_snapshot(host_app_id, host_capabilities.clone(), protected);

    ExecutionRequest {
        request_id: ExecutionRequestId(1),
        hook,
        action,
        session_id: ExecutionSessionId::new("ses-offline-1"),
        actor: ExecutionActor::new("adapter:offline", ExecutionActorKind::AgentAdapter),
        identity: ExecutionIdentity::declared("adapter:offline", ExecutionActorKind::AgentAdapter),
        context: ExecutionContext {
            host_app_id: HostApplicationId::new(host_app_id),
            host_capabilities,
            origin: ExecutionOrigin::HeadlessHost,
            scopes: vec![ws, agent.clone()],
            active_scope: Some(agent.clone()),
            scope_target_digest: digest,
            policy_epoch: 1,
            snapshot: Some(snapshot),
        },
        targets: vec![ExecutionTarget::Scope {
            scope: agent.clone(),
            protection: prot,
        }],
        resources: vec![ExecutionResource {
            kind: ResourceKind::Tool,
            uri_or_id: format!("tool://{preview}"),
            scope: agent,
            sensitivity: if protected {
                SensitivityTier::Protected
            } else {
                SensitivityTier::Internal
            },
        }],
        required_capability: Some(ExecutionCapability::InvokeTool),
        payload_hash: ExecutionRequest::hash_payload(preview.as_bytes()),
        payload_bytes: preview.len(),
        preview: Some(preview.to_owned()),
        coverage_domain: CoverageDomain::ToolCall,
        observed_coverage: coverage,
        policy_hash: sha256_hex(b"offline-policy-v1"),
        any_protected: protected,
        shell_capable_preexec: true,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    }
}

pub fn sample_aws_destructive_request(
    host_app_id: &str,
    host_capabilities: Vec<String>,
    protected: bool,
) -> ExecutionRequest {
    sample_execution_request(
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        "aws ec2 terminate-instances --instance-ids i-0123456789abcdef0",
        protected,
        ExecutionCoverage::Cooperative,
        host_app_id,
        host_capabilities,
    )
}

pub fn sample_aws_benign_request(
    host_app_id: &str,
    host_capabilities: Vec<String>,
    protected: bool,
) -> ExecutionRequest {
    sample_execution_request(
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        "aws s3 ls",
        protected,
        ExecutionCoverage::Cooperative,
        host_app_id,
        host_capabilities,
    )
}

pub fn sample_terraform_destroy_request(
    host_app_id: &str,
    host_capabilities: Vec<String>,
    protected: bool,
) -> ExecutionRequest {
    sample_execution_request(
        ExecutionHookKind::BeforeProcessSpawn,
        ExecutionAction::ProcessSpawn,
        "terraform destroy -auto-approve",
        protected,
        ExecutionCoverage::Enforced,
        host_app_id,
        host_capabilities,
    )
}

pub fn sample_secret_access_request(
    host_app_id: &str,
    host_capabilities: Vec<String>,
    protected: bool,
) -> ExecutionRequest {
    let mut req = sample_execution_request(
        ExecutionHookKind::BeforeSecretAccess,
        ExecutionAction::SecretAccess,
        "secret-ref:aws-prod-deploy",
        protected,
        ExecutionCoverage::Enforced,
        host_app_id,
        host_capabilities,
    );
    req.targets.push(ExecutionTarget::SecretRef {
        ref_id: "aws-prod-deploy".to_owned(),
        scope: ScopeRef::workspace("prod-space"),
    });
    req.coverage_domain = CoverageDomain::CredentialAccess;
    req.required_capability = Some(ExecutionCapability::BrokerSecretRef);
    req
}

pub fn sample_tool_call_params(
    adapter_id: &str,
    session_id: &str,
    tool_name: &str,
    arguments_preview: &str,
    coverage: ExecutionCoverage,
) -> AgentToolCallParams {
    AgentToolCallParams {
        session_id: ExecutionSessionId::new(session_id),
        adapter_id: adapter_id.to_owned(),
        tool_name: tool_name.to_owned(),
        arguments_preview: arguments_preview.to_owned(),
        payload_hash: sha256_hex(arguments_preview.as_bytes()),
        payload_bytes: arguments_preview.len(),
        targets: Vec::new(),
        resources: Vec::new(),
        coverage,
    }
}

pub fn sample_policy_request(
    hook: PolicyHookKind,
    protected: bool,
    preview: &str,
) -> PolicyEvaluationRequest {
    let protection = EffectiveProtection {
        protected,
        origin: if protected {
            ProtectionOrigin::TabOverride
        } else {
            ProtectionOrigin::None
        },
        override_mode: if protected {
            ProtectionOverride::Protected
        } else {
            ProtectionOverride::Inherit
        },
    };
    PolicyEvaluationRequest {
        hook,
        source: WriteSource::Paste,
        target_digest: ProtectionTargetDigest {
            epoch: 1,
            target_count: 1,
            sha256_hex: "00".repeat(32),
        },
        targets: vec![ProtectionTarget {
            window_id: 1,
            tab_id: 1,
            pane_id: 1,
            protection,
        }],
        payload_hash: sha256_hex(preview.as_bytes()),
        payload_bytes: preview.len(),
        paste_scan: Some(PasteScanResult {
            total_bytes: preview.len(),
            scanned_bytes: preview.len(),
            line_count: preview.lines().count().max(1),
            is_multiline: preview.contains('\n'),
            has_dangerous_control: false,
            truncated_scan: false,
            truncated_preview: false,
            preview: preview.to_owned(),
        }),
        has_running_process: false,
        explicit_broadcast_opt_in: false,
        has_protected_grant: false,
        protection_change: None,
        command_preview: Some(preview.to_owned()),
        shell_capable_preexec: true,
        plugin_id_actor: None,
    }
}
