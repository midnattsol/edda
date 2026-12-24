use super::*;

pub fn build_execution_request(step: &HarnessStep, profile: &HostProfile) -> ExecutionRequest {
    let req_id = ExecutionRequestId(REQUEST_SEQ.fetch_add(1, Ordering::Relaxed));
    let scopes = profile.build_scopes();
    let active_scope = scopes.last().cloned();
    let protection = EffectiveProtection {
        protected: profile.protected_scope,
        origin: if profile.protected_scope {
            ProtectionOrigin::WorkspaceRule
        } else {
            ProtectionOrigin::None
        },
        override_mode: if profile.protected_scope {
            ProtectionOverride::Protected
        } else {
            ProtectionOverride::Inherit
        },
    };
    let digest_pairs: Vec<(ScopeRef, EffectiveProtection)> =
        scopes.iter().map(|s| (s.clone(), protection)).collect();
    let digest = ScopeTargetDigest::compute(1, &digest_pairs);

    let scope_for_res = active_scope
        .clone()
        .unwrap_or_else(|| ScopeRef::agent(ADAPTER_SHORT_ID));

    let (action, domain, required_cap, mut targets, mut resources) = match step.hook {
        ExecutionHookKind::BeforeCommand => {
            let prog = step.program.as_deref().unwrap_or(&step.tool_name);
            (
                ExecutionAction::ShellCommand,
                CoverageDomain::CommandExec,
                Some(ExecutionCapability::InvokeTool),
                Vec::new(),
                vec![ExecutionResource {
                    kind: ResourceKind::Tool,
                    uri_or_id: format!("harness://cmd/{prog}"),
                    scope: scope_for_res.clone(),
                    sensitivity: SensitivityTier::Internal,
                }],
            )
        }
        ExecutionHookKind::BeforeProcessSpawn => {
            let prog = step.program.as_deref().unwrap_or(&step.tool_name);
            let pid = step.pid.unwrap_or_else(std::process::id);
            (
                ExecutionAction::ProcessSpawn,
                CoverageDomain::ProcessTree,
                Some(ExecutionCapability::SpawnProcess),
                vec![ExecutionTarget::Process {
                    pid,
                    program: prog.to_owned(),
                }],
                vec![ExecutionResource {
                    kind: ResourceKind::Process,
                    uri_or_id: format!("proc://{prog}"),
                    scope: scope_for_res.clone(),
                    sensitivity: SensitivityTier::Confidential,
                }],
            )
        }
        ExecutionHookKind::BeforeFileRead => {
            let path = step.path.as_deref().unwrap_or("unspecified.txt");
            (
                ExecutionAction::FileRead,
                CoverageDomain::FileSystem,
                Some(ExecutionCapability::AccessFile),
                vec![ExecutionTarget::FilePath {
                    path: path.to_owned(),
                    resolved: None,
                }],
                vec![ExecutionResource {
                    kind: ResourceKind::File,
                    uri_or_id: path.to_owned(),
                    scope: scope_for_res.clone(),
                    sensitivity: SensitivityTier::Internal,
                }],
            )
        }
        ExecutionHookKind::BeforeFileWrite => {
            let path = step.path.as_deref().unwrap_or("unspecified.txt");
            (
                ExecutionAction::FileWrite,
                CoverageDomain::FileSystem,
                Some(ExecutionCapability::AccessFile),
                vec![ExecutionTarget::FilePath {
                    path: path.to_owned(),
                    resolved: None,
                }],
                vec![ExecutionResource {
                    kind: ResourceKind::File,
                    uri_or_id: path.to_owned(),
                    scope: scope_for_res.clone(),
                    sensitivity: SensitivityTier::Confidential,
                }],
            )
        }
        ExecutionHookKind::BeforeFileDelete => {
            let path = step.path.as_deref().unwrap_or("unspecified.txt");
            (
                ExecutionAction::FileDelete,
                CoverageDomain::FileSystem,
                Some(ExecutionCapability::AccessFile),
                vec![ExecutionTarget::FilePath {
                    path: path.to_owned(),
                    resolved: None,
                }],
                vec![ExecutionResource {
                    kind: ResourceKind::File,
                    uri_or_id: path.to_owned(),
                    scope: scope_for_res.clone(),
                    sensitivity: SensitivityTier::Protected,
                }],
            )
        }
        ExecutionHookKind::BeforeNetworkRequest => {
            let host = step.host.as_deref().unwrap_or("mock.local");
            let port = step.port.unwrap_or(443);
            let scheme = step.scheme.as_deref().unwrap_or("https");
            (
                ExecutionAction::NetworkRequest,
                CoverageDomain::Network,
                Some(ExecutionCapability::AccessNetwork),
                vec![ExecutionTarget::NetworkEndpoint {
                    host: host.to_owned(),
                    port,
                    scheme: scheme.to_owned(),
                }],
                vec![ExecutionResource {
                    kind: ResourceKind::NetworkEndpoint,
                    uri_or_id: format!("{scheme}://{host}:{port}"),
                    scope: scope_for_res.clone(),
                    sensitivity: SensitivityTier::Internal,
                }],
            )
        }
        ExecutionHookKind::BeforeSecretAccess => {
            let ref_id = step.secret_ref_id.as_deref().unwrap_or("secret-ref:demo");
            (
                ExecutionAction::SecretAccess,
                CoverageDomain::CredentialAccess,
                Some(ExecutionCapability::BrokerSecretRef),
                vec![ExecutionTarget::SecretRef {
                    ref_id: ref_id.to_owned(),
                    scope: scope_for_res.clone(),
                }],
                vec![ExecutionResource {
                    kind: ResourceKind::SecretRef,
                    uri_or_id: ref_id.to_owned(),
                    scope: scope_for_res.clone(),
                    sensitivity: SensitivityTier::Restricted,
                }],
            )
        }
        _ => (
            ExecutionAction::ToolCall,
            CoverageDomain::ToolCall,
            Some(ExecutionCapability::InvokeTool),
            Vec::new(),
            vec![ExecutionResource {
                kind: ResourceKind::Tool,
                uri_or_id: format!("harness://tool/{}", step.tool_name),
                scope: scope_for_res.clone(),
                sensitivity: SensitivityTier::Internal,
            }],
        ),
    };

    targets.push(ExecutionTarget::Scope {
        scope: scope_for_res,
        protection,
    });
    if resources.is_empty() {
        resources.push(ExecutionResource {
            kind: ResourceKind::Tool,
            uri_or_id: format!("harness://{}", step.tool_name),
            scope: ScopeRef::agent(ADAPTER_SHORT_ID),
            sensitivity: SensitivityTier::Internal,
        });
    }

    let mut identity = ExecutionIdentity::declared(
        format!("adapter:{ADAPTER_SHORT_ID}"),
        ExecutionActorKind::AgentAdapter,
    );
    identity.os_pid = Some(std::process::id());
    identity.adapter_id = Some(ADAPTER_ID.to_owned());
    identity.channel_id = Some("reference_harness".to_owned());

    let origin = if profile.host_app_id == "edda" {
        ExecutionOrigin::AgentHook
    } else {
        ExecutionOrigin::HeadlessHost
    };

    ExecutionRequest {
        request_id: req_id,
        hook: step.hook,
        action,
        session_id: effective_session_id(profile.session_id.as_str()),
        actor: ExecutionActor::new(
            format!("adapter:{ADAPTER_SHORT_ID}"),
            ExecutionActorKind::AgentAdapter,
        )
        .with_display_name(AGENT_NAME),
        identity,
        context: ExecutionContext {
            host_app_id: HostApplicationId::new(profile.host_app_id.as_str()),
            host_capabilities: profile.host_capabilities.clone(),
            origin,
            scopes,
            active_scope,
            scope_target_digest: digest,
            policy_epoch: 1,
            snapshot: None,
        },
        targets,
        resources,
        required_capability: required_cap,
        payload_hash: ExecutionRequest::hash_payload(step.preview.as_bytes()),
        payload_bytes: step.preview.len(),
        preview: Some(step.preview.clone()),
        coverage_domain: domain,
        observed_coverage: profile.reported_coverage(),
        policy_hash: sha256_hex(b"reference-harness-v1"),
        any_protected: profile.protected_scope,
        shell_capable_preexec: profile.sandbox_posture != SandboxPosture::Degraded,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    }
}
