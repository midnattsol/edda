use super::*;

pub struct ReferenceHarnessPlugin {
    host_app_id: Option<String>,
    host_capabilities: Vec<String>,
    sandbox_posture: SandboxPosture,
    os_sandbox_enforced: bool,
}

impl Default for ReferenceHarnessPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl ReferenceHarnessPlugin {
    pub fn new() -> Self {
        Self {
            host_app_id: None,
            host_capabilities: Vec::new(),
            sandbox_posture: SandboxPosture::ObserveOrOff,
            os_sandbox_enforced: false,
        }
    }

    pub fn with_sandbox_posture(mut self, posture: SandboxPosture) -> Self {
        self.sandbox_posture = posture;
        self
    }

    pub fn with_os_sandbox_enforced(mut self, enforced: bool) -> Self {
        self.os_sandbox_enforced = enforced;
        self
    }

    pub fn current_coverage(&self) -> ExecutionCoverage {
        self.sandbox_posture
            .effective_coverage(self.os_sandbox_enforced)
    }
}

impl PluginHandler for ReferenceHarnessPlugin {
    fn on_initialize_v11(
        &mut self,
        ctx: &PluginContext,
        params: &InitializeParamsV11,
    ) -> Result<InitializeResult, RpcErrorObject> {
        self.host_app_id = params.host_app_id.clone();
        self.host_capabilities = params.host_capabilities.clone();
        if let Some(strict) = params
            .settings
            .get("sandbox_strict")
            .and_then(|v| v.as_bool())
        {
            self.sandbox_posture = if strict {
                SandboxPosture::StrictOsEnforced
            } else {
                SandboxPosture::ObserveOrOff
            };
        }
        if let Some(attested) = params
            .settings
            .get("os_sandbox_enforced")
            .and_then(|v| v.as_bool())
        {
            self.os_sandbox_enforced = attested;
        }
        ctx.log_diag(&format!(
            "[reference-harness] initialized v1.1 (host={:?}, caps={:?}, os_sandbox_enforced={}, coverage={})",
            self.host_app_id,
            self.host_capabilities,
            self.os_sandbox_enforced,
            self.current_coverage()
        ));
        Ok(InitializeResult {
            protocol_version: Some(RPC_PROTOCOL_VERSION_1_1.to_owned()),
            name: Some(AGENT_NAME.to_owned()),
            version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            capabilities: vec![
                PluginCapability::CommandsRegister.as_str().to_owned(),
                PluginCapability::AgentRegister.as_str().to_owned(),
                PluginCapability::AgentSession.as_str().to_owned(),
                PluginCapability::AgentObserve.as_str().to_owned(),
                PluginCapability::AgentAuthorize.as_str().to_owned(),
                PluginCapability::AgentToolCall.as_str().to_owned(),
                PluginCapability::ExecutionEvaluate.as_str().to_owned(),
                PluginCapability::ExecutionCoverage.as_str().to_owned(),
            ],
            policies: HARNESS_HOOKS
                .iter()
                .map(|h| h.as_str().to_owned())
                .collect(),
        })
    }

    fn on_command(
        &mut self,
        _ctx: &PluginContext,
        command_id: &str,
        _args: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        match command_id {
            "status" => Ok(serde_json::json!({
                "adapter_id": ADAPTER_ID,
                "agent_name": AGENT_NAME,
                "host_app_id": self.host_app_id,
                "host_capabilities": self.host_capabilities,
                "sandbox_posture": self.sandbox_posture,
                "os_sandbox_enforced": self.os_sandbox_enforced,
                "coverage": self.current_coverage(),
                "nominal_coverage": self.current_coverage(),
                "supported_hooks": HARNESS_HOOKS,
            })),
            "limitations" => serde_json::to_value(honest_limitations())
                .map_err(|e| RpcErrorObject::internal(e.to_string())),
            "run_sample_plan" => {
                let mut exec = FakeToolExecutor::new();
                let profile = HostProfile::headless_workspace_preset(false, self.sandbox_posture)
                    .with_os_sandbox_enforced(self.os_sandbox_enforced);
                let step = HarnessStep {
                    step_id: "sample-1".to_owned(),
                    hook: ExecutionHookKind::BeforeToolCall,
                    tool_name: "echo".to_owned(),
                    preview: "echo synthetic-check".to_owned(),
                    path: None,
                    host: None,
                    port: None,
                    scheme: None,
                    program: None,
                    pid: None,
                    secret_ref_id: None,
                    args: serde_json::json!({"msg": "ok"}),
                    human_confirmed: false,
                };
                let req = build_execution_request(&step, &profile);
                let out = exec.execute_with_decision(
                    &req,
                    ExecutionDecision::Allow,
                    false,
                    &step.tool_name,
                    step.args,
                );
                Ok(serde_json::json!({
                    "executed": out.was_executed(),
                    "coverage": self.current_coverage(),
                    "host_app_id": self.host_app_id,
                }))
            }
            _ => Err(RpcErrorObject::method_not_found(command_id)),
        }
    }

    fn on_execution_evaluate(
        &mut self,
        _ctx: &PluginContext,
        params: &ExecutionEvaluateParams,
    ) -> Result<ExecutionVerdictResult, RpcErrorObject> {
        if params.request.hook == ExecutionHookKind::AfterAction {
            return Ok(ExecutionVerdictResult::allow().with_coverage(ExecutionCoverage::Observed));
        }
        if !params.request.observed_coverage.can_block_pre_exec() {
            return Ok(ExecutionVerdictResult::confirm(
                "Harness execution coverage cannot block pre-execution",
                "harness_coverage_insufficient",
            )
            .with_coverage(params.request.observed_coverage));
        }
        Ok(ExecutionVerdictResult::allow().with_coverage(self.current_coverage()))
    }

    fn on_execution_coverage(
        &mut self,
        _ctx: &PluginContext,
        params: &ExecutionCoverageParams,
    ) -> Result<ExecutionCoverageResult, RpcErrorObject> {
        let cov = self.current_coverage();
        let mut domains = BTreeMap::new();
        for domain in CoverageDomain::ALL {
            domains.insert(domain, cov);
        }
        let snapshot = SessionCoverageSnapshot { domains };
        let aggregate_coverage = snapshot.minimum_coverage();
        Ok(ExecutionCoverageResult {
            session_id: params.session_id.clone(),
            snapshot: Some(snapshot),
            aggregate_coverage,
        })
    }
}
