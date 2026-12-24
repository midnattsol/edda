use super::*;

impl HeadlessSpaceHost {
    pub(super) fn build_space_request(
        &self,
        session_id: &ExecutionSessionId,
        spec: &HeadlessActionSpec,
        origin: ExecutionOrigin,
    ) -> Result<PreparedSpaceExecution, HeadlessHostError> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ws_id = guard
            .session_to_workspace
            .get(session_id)
            .ok_or_else(|| HeadlessHostError::NotFound(format!("session '{session_id}'")))?
            .clone();
        let entry = guard
            .workspaces
            .get(&ws_id)
            .ok_or_else(|| HeadlessHostError::NotFound(format!("workspace '{ws_id}'")))?;
        let ws = &entry.workspace;
        let ses = ws
            .sessions
            .get(session_id)
            .ok_or_else(|| HeadlessHostError::NotFound(format!("session '{session_id}'")))?;
        let agent = ws
            .agents
            .get(&ses.agent_id)
            .ok_or_else(|| HeadlessHostError::NotFound(format!("agent '{}'", ses.agent_id)))?;
        let agent_mode = agent.mode;
        let any_protected =
            ws.protection.protected || agent.protection.protected || ses.protection.protected;
        let ws_scope = ws.workspace_scope();
        let agent_scope = ScopeRef::agent(&agent.agent_id);
        let ses_scope = ScopeRef::session(ses.session_id.as_str());
        let space_scope = ScopeRef::custom("space", &guard.space_id);
        let digest = ScopeTargetDigest::compute(
            guard.policy_epoch,
            &[(space_scope.clone(), ws.protection)]
                .into_iter()
                .chain(ws.scope_pairs())
                .collect::<Vec<_>>(),
        );
        let agent_protection = agent.protection;
        let ses_agent_id = ses.agent_id.clone();
        let ses_identity = ses.identity.clone();
        let ws_policies = entry.policies.clone();
        let ws_rules = entry.scoped_rules.clone();
        let fs_target = match spec {
            HeadlessActionSpec::FileWrite { path, .. } => {
                Some(entry.fs_mediator.to_execution_target(path))
            }
            _ => None,
        };
        let policy_epoch = guard.policy_epoch;
        drop(guard);

        let snapshot = self.context_provider.host_snapshot();
        let (hook, action, domain, targets, resources, req_cap, preview) = match spec {
            HeadlessActionSpec::ToolCall {
                tool_name,
                command_preview,
                ..
            } => (
                ExecutionHookKind::BeforeToolCall,
                ExecutionAction::ToolCall,
                CoverageDomain::ToolCall,
                vec![ExecutionTarget::Scope {
                    scope: agent_scope.clone(),
                    protection: agent_protection,
                }],
                vec![ExecutionResource::sanitized(
                    ResourceKind::Tool,
                    tool_name,
                    agent_scope.clone(),
                    SensitivityTier::Protected,
                )],
                Some(ExecutionCapability::InvokeTool),
                Some(command_preview.clone()),
            ),
            HeadlessActionSpec::ProcessSpawn { program, args } => (
                ExecutionHookKind::BeforeProcessSpawn,
                ExecutionAction::ProcessSpawn,
                CoverageDomain::ProcessTree,
                vec![ExecutionTarget::Process {
                    pid: 0,
                    program: program.clone(),
                }],
                vec![ExecutionResource::sanitized(
                    ResourceKind::Process,
                    program,
                    agent_scope.clone(),
                    SensitivityTier::Protected,
                )],
                Some(ExecutionCapability::SpawnProcess),
                Some(format!("{program} {}", args.join(" ")).trim().to_owned()),
            ),
            HeadlessActionSpec::FileWrite { path, .. } => (
                ExecutionHookKind::BeforeFileWrite,
                ExecutionAction::FileWrite,
                CoverageDomain::FileSystem,
                vec![fs_target.expect("fs_target present")],
                vec![ExecutionResource::sanitized(
                    ResourceKind::File,
                    &path.display().to_string(),
                    ws_scope.clone(),
                    SensitivityTier::Protected,
                )],
                Some(ExecutionCapability::AccessFile),
                Some(format!("write {}", path.display())),
            ),
            HeadlessActionSpec::NetworkRequest { scheme, host, port } => (
                ExecutionHookKind::BeforeNetworkRequest,
                ExecutionAction::NetworkRequest,
                CoverageDomain::Network,
                vec![ExecutionTarget::NetworkEndpoint {
                    host: host.clone(),
                    port: *port,
                    scheme: scheme.clone(),
                }],
                vec![ExecutionResource::sanitized(
                    ResourceKind::NetworkEndpoint,
                    &format!("{scheme}://{host}:{port}"),
                    ws_scope.clone(),
                    SensitivityTier::Confidential,
                )],
                Some(ExecutionCapability::AccessNetwork),
                Some(format!("{scheme}://{host}:{port}")),
            ),
            HeadlessActionSpec::SecretAccess { ref_id, .. } => (
                ExecutionHookKind::BeforeSecretAccess,
                ExecutionAction::SecretAccess,
                CoverageDomain::CredentialAccess,
                vec![ExecutionTarget::SecretRef {
                    ref_id: ref_id.as_str().to_owned(),
                    scope: ws_scope.clone(),
                }],
                vec![ExecutionResource::sanitized(
                    ResourceKind::SecretRef,
                    ref_id.as_str(),
                    ws_scope.clone(),
                    SensitivityTier::Restricted,
                )],
                Some(ExecutionCapability::BrokerSecretRef),
                Some(format!("secret_ref:{}", ref_id.as_str())),
            ),
        };

        let mut policies = self
            .global_policies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        policies.extend(ws_policies);
        let mut rules = self
            .global_rules
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        rules.extend(ws_rules);

        let cov_snap = self.coordinator.coverage_registry().snapshot(session_id);
        let observed_coverage = cov_snap.get(domain);
        let (payload_hash, payload_bytes) = match spec {
            HeadlessActionSpec::SecretAccess { ref_id, .. } => {
                let raw = ref_id.as_str().as_bytes();
                (ExecutionRequest::hash_payload(raw), raw.len())
            }
            _ => {
                let payload_str = preview.as_deref().unwrap_or("");
                (
                    ExecutionRequest::hash_payload(payload_str.as_bytes()),
                    payload_str.len(),
                )
            }
        };
        let policy_bytes = serde_json::to_vec(&(
            &digest.sha256_hex,
            &policies,
            &rules,
            self.plugin_host.policy_epoch(),
        ))
        .unwrap_or_default();
        let policy_hash = edda_security_core::protection::sha256_hex(&policy_bytes);

        let req = ExecutionRequest {
            request_id: ExecutionRequestId::next(),
            hook,
            action,
            session_id: session_id.clone(),
            actor: ExecutionActor::new(
                format!("agent:{ses_agent_id}"),
                ExecutionActorKind::AgentAdapter,
            ),
            identity: ses_identity,
            context: ExecutionContext {
                host_app_id: self.app_config.app_id.clone(),
                host_capabilities: self.app_config.host_capabilities.clone(),
                origin,
                scopes: vec![space_scope, ws_scope, agent_scope.clone(), ses_scope],
                active_scope: Some(agent_scope),
                scope_target_digest: digest,
                policy_epoch,
                snapshot: Some(snapshot),
            },
            targets,
            resources,
            required_capability: req_cap,
            payload_hash,
            payload_bytes,
            preview,
            coverage_domain: domain,
            observed_coverage,
            policy_hash,
            any_protected,
            shell_capable_preexec: true,
            is_protection_downgrade: false,
            legacy_policy_request: None,
        };
        Ok(PreparedSpaceExecution {
            req,
            ws_id,
            agent_mode,
            policies,
            rules,
        })
    }
}
