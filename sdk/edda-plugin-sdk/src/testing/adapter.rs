use super::*;

/// Offline simulated external agent adapter (`claude-code`, `codex`, `gemini-cli`,
/// or `reference-harness`) for driving full adapter->host->plugin->executor flows.
#[derive(Debug, Clone)]
pub struct FakeAdapter {
    pub adapter_id: String,
    pub agent_name: String,
    pub agent_version: String,
    pub supported_hooks: Vec<ExecutionHookKind>,
    pub coverage: ExecutionCoverage,
    pub session_id: ExecutionSessionId,
    pub primary_scope: ScopeRef,
    next_req_id: u64,
}

impl FakeAdapter {
    pub fn new(
        adapter_id: impl Into<String>,
        agent_name: impl Into<String>,
        coverage: ExecutionCoverage,
        supported_hooks: Vec<ExecutionHookKind>,
    ) -> Self {
        let adapter_id = adapter_id.into();
        let primary_scope = ScopeRef::agent(adapter_id.clone());
        Self {
            session_id: ExecutionSessionId::new(format!("ses-{adapter_id}-1")),
            adapter_id,
            agent_name: agent_name.into(),
            agent_version: "1.0.0-offline".to_owned(),
            supported_hooks,
            coverage,
            primary_scope,
            next_req_id: 1,
        }
    }

    pub fn claude_code() -> Self {
        Self::new(
            "claude-code",
            "Claude Code",
            ExecutionCoverage::Cooperative,
            vec![
                ExecutionHookKind::BeforeToolCall,
                ExecutionHookKind::BeforeFileWrite,
                ExecutionHookKind::BeforeCommand,
                ExecutionHookKind::AfterAction,
            ],
        )
    }

    pub fn codex() -> Self {
        Self::new(
            "codex",
            "OpenAI Codex CLI",
            ExecutionCoverage::Cooperative,
            vec![
                ExecutionHookKind::BeforeCommand,
                ExecutionHookKind::BeforeFileWrite,
                ExecutionHookKind::BeforeToolCall,
                ExecutionHookKind::AfterAction,
            ],
        )
    }

    pub fn gemini_cli() -> Self {
        Self::new(
            "gemini-cli",
            "Gemini CLI",
            ExecutionCoverage::Cooperative,
            vec![
                ExecutionHookKind::BeforeToolCall,
                ExecutionHookKind::AfterAction,
            ],
        )
    }

    pub fn reference_harness() -> Self {
        Self::new(
            "reference-harness",
            "Edda Reference Harness",
            ExecutionCoverage::Enforced,
            vec![
                ExecutionHookKind::BeforeProcessSpawn,
                ExecutionHookKind::BeforeToolCall,
                ExecutionHookKind::BeforeFileRead,
                ExecutionHookKind::BeforeFileWrite,
                ExecutionHookKind::BeforeFileDelete,
                ExecutionHookKind::BeforeNetworkRequest,
                ExecutionHookKind::BeforeSecretAccess,
                ExecutionHookKind::AfterAction,
            ],
        )
    }

    pub fn register_params(&self) -> AgentRegisterParams {
        AgentRegisterParams {
            adapter_id: self.adapter_id.clone(),
            agent_name: self.agent_name.clone(),
            agent_version: self.agent_version.clone(),
            supported_hooks: self.supported_hooks.clone(),
            reported_coverage: self.coverage,
            capabilities: vec![
                PluginCapability::AgentRegister.as_str().to_owned(),
                PluginCapability::AgentSession.as_str().to_owned(),
                PluginCapability::AgentAuthorize.as_str().to_owned(),
                PluginCapability::AgentToolCall.as_str().to_owned(),
                PluginCapability::AgentObserve.as_str().to_owned(),
            ],
            os_pid: Some(std::process::id()),
            executable_path: Some(format!("/offline/bin/{}", self.adapter_id)),
        }
    }

    pub fn session_params(&self, action: AgentSessionAction) -> AgentSessionParams {
        let mut identity = crate::protocol::ExecutionIdentity::declared(
            format!("adapter:{}", self.adapter_id),
            crate::protocol::ExecutionActorKind::AgentAdapter,
        );
        identity.adapter_id = Some(self.adapter_id.clone());
        AgentSessionParams {
            session_id: self.session_id.clone(),
            adapter_id: self.adapter_id.clone(),
            action,
            primary_scope: self.primary_scope.clone(),
            scopes: vec![self.primary_scope.clone()],
            identity,
            coverage: SessionCoverageSnapshot::with_uniform(self.coverage),
        }
    }

    pub fn build_tool_request(
        &mut self,
        host: &FakeHost,
        action: ExecutionAction,
        hook: ExecutionHookKind,
        preview: &str,
        protected: bool,
    ) -> ExecutionRequest {
        let mut req = fixtures::sample_execution_request(
            hook,
            action,
            preview,
            protected,
            self.coverage,
            host.host_app_id.as_str(),
            host.host_capabilities.clone(),
        );
        req.request_id = ExecutionRequestId(self.next_req_id);
        self.next_req_id += 1;
        req.session_id = self.session_id.clone();
        req.identity.adapter_id = Some(self.adapter_id.clone());
        req
    }

    pub fn observe_params(
        &self,
        hook: ExecutionHookKind,
        action: ExecutionAction,
        summary: impl Into<String>,
        outcome_code: impl Into<String>,
        duration_ms: u64,
    ) -> AgentObserveParams {
        AgentObserveParams {
            session_id: self.session_id.clone(),
            adapter_id: self.adapter_id.clone(),
            hook,
            action,
            summary: summary.into(),
            outcome_code: outcome_code.into(),
            duration_ms,
            coverage: self.coverage,
        }
    }

    /// Input describing a simulated tool invocation for [`FakeAdapter::mediate_with_plugin`].
    pub fn observe_and_mediate_args<'a>(
        tool_name: &'a str,
        args: serde_json::Value,
        human_confirmed: bool,
    ) -> ToolInvocation<'a> {
        ToolInvocation {
            tool_name,
            args,
            human_confirmed,
        }
    }

    /// Runs a complete offline request -> policy plugin evaluation -> tool executor ->
    /// `agent/observe` cycle against a [`FakeHost`], [`PluginHandler`], and [`FakeToolExecutor`].
    pub fn mediate_with_plugin<H: PluginHandler>(
        &mut self,
        host: &mut FakeHost,
        plugin: &mut H,
        executor: &mut FakeToolExecutor,
        req: &ExecutionRequest,
        invocation: ToolInvocation<'_>,
    ) -> Result<(ExecutionVerdictResult, ToolExecutionOutcome), ClientError> {
        let verdict = host.evaluate_plugin_request(plugin, req)?;
        let outcome = executor.execute_with_decision(
            req,
            verdict.decision,
            invocation.human_confirmed,
            invocation.tool_name,
            invocation.args,
        );
        let outcome_code = match &outcome {
            ToolExecutionOutcome::Executed { .. } => "executed",
            ToolExecutionOutcome::Blocked { .. } => "blocked",
            ToolExecutionOutcome::AwaitingConfirmation { .. } => "awaiting_confirmation",
        };
        let obs = self.observe_params(
            ExecutionHookKind::AfterAction,
            req.action,
            format!("{}: {outcome_code}", invocation.tool_name),
            outcome_code,
            1,
        );
        let obs_val =
            serde_json::to_value(&obs).map_err(|e| ClientError::Serialize(e.to_string()))?;
        host.handle_rpc_method(METHOD_AGENT_OBSERVE, obs_val)
            .map_err(ClientError::Remote)?;
        Ok((verdict, outcome))
    }
}

/// Parameters for a simulated tool invocation mediated via [`FakeAdapter::mediate_with_plugin`].
#[derive(Debug, Clone)]
pub struct ToolInvocation<'a> {
    pub tool_name: &'a str,
    pub args: serde_json::Value,
    pub human_confirmed: bool,
}
