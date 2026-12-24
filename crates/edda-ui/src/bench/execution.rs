use super::*;

/// Deterministic in-process evaluator simulating `N` registered policy plugins without network I/O.
pub(super) struct SyntheticPluginEvaluator {
    plugins: Vec<(String, String)>,
}

impl SyntheticPluginEvaluator {
    pub(super) fn new(count: usize) -> Self {
        let plugins = (0..count)
            .map(|idx| {
                (
                    format!("synthetic-policy-{idx:02}"),
                    format!("Synthetic Policy {idx:02}"),
                )
            })
            .collect();
        Self { plugins }
    }
}

impl ExecutionPluginEvaluator for SyntheticPluginEvaluator {
    fn evaluate_execution_hook(&self, req: &ExecutionRequest) -> Vec<PolicyPluginVerdict> {
        let preview = req.preview.as_deref().unwrap_or("");
        let has_rm = preview.contains("rm -rf") || req.payload_bytes > 1024;
        let mut verdicts = Vec::with_capacity(self.plugins.len());
        for (idx, (plugin_id, plugin_name)) in self.plugins.iter().enumerate() {
            let decision = if has_rm && idx == 0 {
                PolicyDecisionKind::Confirm
            } else {
                PolicyDecisionKind::Allow
            };
            verdicts.push(PolicyPluginVerdict {
                plugin_id: plugin_id.clone(),
                plugin_name: plugin_name.clone(),
                enforcement: PolicyEnforcement::Mandatory,
                decision,
                reason: (decision != PolicyDecisionKind::Allow)
                    .then(|| "synthetic destructive command check".to_owned()),
                code: None,
                timed_out: false,
                failed: false,
            });
        }
        verdicts
    }
}

pub(super) fn build_execution_fixture() -> (
    ExecutionRequest,
    Vec<ExecutionPolicy>,
    Vec<ScopedPolicyRule>,
    HostContextSnapshot,
) {
    let prot_eff = resolve_protection(
        ProtectionOverride::Protected,
        ProtectionOrigin::WorkspaceRule,
        false,
    );
    let unprot_eff = resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, false);

    let mut snapshot = HostContextSnapshot::new(
        "edda",
        vec![
            HostCapability::WORKSPACE.to_owned(),
            HostCapability::GROUP.to_owned(),
            HostCapability::TAB.to_owned(),
            HostCapability::TERMINAL.to_owned(),
            HostCapability::SESSION.to_owned(),
            HostCapability::AGENT.to_owned(),
            HostCapability::PROCESS.to_owned(),
        ],
        42,
    );

    let ws_scope = ScopeRef::workspace("prod-cluster");
    snapshot.active_scope = Some(ScopeRef::agent("agent-0"));
    snapshot.scopes.push(HostScopeNode {
        scope: ws_scope.clone(),
        parent: Some(ScopeRef::application("edda")),
        label: "prod-cluster".to_owned(),
        is_active: true,
        protection: prot_eff,
        metadata: BTreeMap::new(),
    });

    // 4 groups, 8 tabs, 8 agents, 3 processes => 24 total scope nodes
    for g in 0..4usize {
        let g_scope = ScopeRef::group(format!("group-{g}"));
        snapshot.scopes.push(HostScopeNode {
            scope: g_scope.clone(),
            parent: Some(ws_scope.clone()),
            label: format!("Group {g}"),
            is_active: g == 0,
            protection: if g % 2 == 0 { prot_eff } else { unprot_eff },
            metadata: BTreeMap::new(),
        });
        for t in 0..2usize {
            let tab_idx = g * 2 + t;
            let t_scope = ScopeRef::tab(format!("tab-{tab_idx}"));
            snapshot.scopes.push(HostScopeNode {
                scope: t_scope.clone(),
                parent: Some(g_scope.clone()),
                label: format!("Tab {tab_idx}"),
                is_active: tab_idx == 0,
                protection: if tab_idx % 2 == 0 {
                    prot_eff
                } else {
                    unprot_eff
                },
                metadata: BTreeMap::new(),
            });
            let a_scope = ScopeRef::agent(format!("agent-{tab_idx}"));
            snapshot.scopes.push(HostScopeNode {
                scope: a_scope,
                parent: Some(t_scope),
                label: format!("Agent {tab_idx}"),
                is_active: tab_idx == 0,
                protection: prot_eff,
                metadata: BTreeMap::new(),
            });
        }
    }
    for p in 0..3u32 {
        snapshot.scopes.push(HostScopeNode {
            scope: ScopeRef::process(10_000 + p),
            parent: Some(ScopeRef::agent("agent-0")),
            label: format!("worker-{p}"),
            is_active: p == 0,
            protection: unprot_eff,
            metadata: BTreeMap::new(),
        });
    }

    let digest = snapshot.scope_digest();
    let req = ExecutionRequest {
        request_id: ExecutionRequestId::next(),
        hook: ExecutionHookKind::BeforeToolCall,
        action: ExecutionAction::ToolCall,
        session_id: ExecutionSessionId::new("ses-bench-0"),
        actor: ExecutionActor::new("adapter:bench", ExecutionActorKind::AgentAdapter),
        identity: ExecutionIdentity::declared("adapter:bench", ExecutionActorKind::AgentAdapter),
        context: ExecutionContext {
            host_app_id: HostApplicationId::new("edda"),
            host_capabilities: snapshot.host_capabilities.clone(),
            origin: ExecutionOrigin::AgentHook,
            scopes: vec![
                ws_scope,
                ScopeRef::group("group-0"),
                ScopeRef::tab("tab-0"),
                ScopeRef::agent("agent-0"),
            ],
            active_scope: Some(ScopeRef::agent("agent-0")),
            scope_target_digest: digest,
            policy_epoch: 42,
            snapshot: None,
        },
        targets: Vec::new(),
        resources: vec![ExecutionResource::sanitized(
            ResourceKind::Tool,
            "shell://git status --short",
            ScopeRef::agent("agent-0"),
            SensitivityTier::Internal,
        )],
        required_capability: Some(ExecutionCapability::InvokeTool),
        payload_hash: ExecutionRequest::hash_payload(b"git status --short"),
        payload_bytes: 18,
        preview: Some("git status --short".to_owned()),
        coverage_domain: CoverageDomain::ToolCall,
        observed_coverage: ExecutionCoverage::Cooperative,
        policy_hash: sha256_hex(b"bench-policy-v1"),
        any_protected: true,
        shell_capable_preexec: true,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    };

    let policies = vec![ExecutionPolicy::new(
        "bench-cooperative",
        ExecutionScope::Workspace("prod-cluster".to_owned()),
        EnforcementLevel::Mandatory,
        Some(ExecutionCoverage::Cooperative),
    )];

    let scoped_rules = vec![
        ScopedPolicyRule {
            rule_id: "plugin-allow".to_owned(),
            scope_level: PolicyScopeLevel::Plugin,
            scope_id: Some("synthetic".to_owned()),
            enforcement: PolicyEnforcement::Advisory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
        ScopedPolicyRule {
            rule_id: "actor-allow".to_owned(),
            scope_level: PolicyScopeLevel::ActorKind,
            scope_id: Some("agent_adapter".to_owned()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
        ScopedPolicyRule {
            rule_id: "adapter-allow".to_owned(),
            scope_level: PolicyScopeLevel::Adapter,
            scope_id: Some("bench".to_owned()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
        ScopedPolicyRule {
            rule_id: "session-allow".to_owned(),
            scope_level: PolicyScopeLevel::Session,
            scope_id: Some("ses-bench-0".to_owned()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
        ScopedPolicyRule {
            rule_id: "tab-allow".to_owned(),
            scope_level: PolicyScopeLevel::Tab,
            scope_id: Some("tab-0".to_owned()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
        ScopedPolicyRule {
            rule_id: "group-allow".to_owned(),
            scope_level: PolicyScopeLevel::Group,
            scope_id: Some("group-0".to_owned()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
        ScopedPolicyRule {
            rule_id: "profile-allow".to_owned(),
            scope_level: PolicyScopeLevel::Profile,
            scope_id: Some("default".to_owned()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
        ScopedPolicyRule {
            rule_id: "workspace-allow".to_owned(),
            scope_level: PolicyScopeLevel::Workspace,
            scope_id: Some("prod-cluster".to_owned()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
        ScopedPolicyRule {
            rule_id: "global-allow".to_owned(),
            scope_level: PolicyScopeLevel::Global,
            scope_id: None,
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
        ScopedPolicyRule {
            rule_id: "app-allow".to_owned(),
            scope_level: PolicyScopeLevel::Application,
            scope_id: Some("edda".to_owned()),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
        ScopedPolicyRule {
            rule_id: "host-mandatory-allow".to_owned(),
            scope_level: PolicyScopeLevel::HostMandatory,
            scope_id: None,
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: String::new(),
            reason_es: None,
            code: None,
        },
    ];

    (req, policies, scoped_rules, snapshot)
}
