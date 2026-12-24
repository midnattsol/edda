use super::*;

/// Trait implemented by Rust Edda plugins (`"1.0"` & `"1.1"`).
///
/// Existing `"1.0"` plugins implement `on_initialize` / `on_policy_evaluate` unchanged;
/// `"1.1"` plugins can inspect `ctx.host_app_id()` / `ctx.host_capabilities()` and
/// override `on_execution_evaluate` (or implement [`ExecutionPluginHandler`]).
pub trait PluginHandler {
    fn on_initialize(
        &mut self,
        _ctx: &PluginContext,
        params: &InitializeParams,
    ) -> Result<InitializeResult, RpcErrorObject> {
        Ok(InitializeResult {
            protocol_version: Some(RPC_PROTOCOL_VERSION.to_owned()),
            name: None,
            version: None,
            capabilities: params.granted_capabilities.clone(),
            policies: Vec::new(),
        })
    }

    /// Extended `"1.1"` initialization callback receiving [`InitializeParamsV11`].
    ///
    /// By default, delegates to [`PluginHandler::on_initialize`] with the `"1.0"` view.
    fn on_initialize_v11(
        &mut self,
        ctx: &PluginContext,
        params: &InitializeParamsV11,
    ) -> Result<InitializeResult, RpcErrorObject> {
        self.on_initialize(ctx, &params.as_v1_0())
    }

    fn on_initialized(&mut self, _ctx: &PluginContext) {}

    fn on_command(
        &mut self,
        _ctx: &PluginContext,
        command_id: &str,
        _args: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        Err(RpcErrorObject::method_not_found(command_id))
    }

    fn on_policy_evaluate(
        &mut self,
        _ctx: &PluginContext,
        _req: &PolicyEvaluationRequest,
    ) -> Result<PolicyVerdictResult, RpcErrorObject> {
        Ok(PolicyVerdictResult::allow())
    }

    /// Evaluates a `"1.1"` `execution/evaluate` hook across any of the 19 `ExecutionHookKind`s.
    fn on_execution_evaluate(
        &mut self,
        _ctx: &PluginContext,
        _params: &ExecutionEvaluateParams,
    ) -> Result<ExecutionVerdictResult, RpcErrorObject> {
        Ok(ExecutionVerdictResult::allow())
    }

    /// Optional `"1.1"` handler for `execution/coverage` queries/updates pushed to a plugin.
    fn on_execution_coverage(
        &mut self,
        _ctx: &PluginContext,
        _params: &ExecutionCoverageParams,
    ) -> Result<ExecutionCoverageResult, RpcErrorObject> {
        Err(RpcErrorObject::method_not_found(METHOD_EXECUTION_COVERAGE))
    }

    fn on_event(&mut self, _ctx: &PluginContext, _event: &DispatchedEvent) {}

    fn on_cancel(&mut self, _id: &RpcId) {}

    fn on_shutdown(&mut self, _ctx: &PluginContext) {}
}

/// Ergonomic `"1.1"` trait for cross-host Execution API policy plugins (such as AWS Shield v2)
/// that negotiate `host_capabilities` and `scopes` across Edda and headless/Workspace hosts.
pub trait ExecutionPluginHandler {
    fn on_initialize(
        &mut self,
        _ctx: &PluginContext,
        params: &InitializeParamsV11,
    ) -> Result<InitializeResult, RpcErrorObject> {
        Ok(InitializeResult {
            protocol_version: Some(RPC_PROTOCOL_VERSION_1_1.to_owned()),
            name: None,
            version: None,
            capabilities: params.granted_capabilities.clone(),
            policies: Vec::new(),
        })
    }

    fn on_initialized(&mut self, _ctx: &PluginContext) {}

    fn on_execution_evaluate(
        &mut self,
        ctx: &PluginContext,
        params: &ExecutionEvaluateParams,
    ) -> Result<ExecutionVerdictResult, RpcErrorObject>;

    fn on_policy_evaluate(
        &mut self,
        _ctx: &PluginContext,
        _req: &PolicyEvaluationRequest,
    ) -> Result<PolicyVerdictResult, RpcErrorObject> {
        Ok(PolicyVerdictResult::allow())
    }

    fn on_command(
        &mut self,
        _ctx: &PluginContext,
        command_id: &str,
        _args: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        Err(RpcErrorObject::method_not_found(command_id))
    }

    fn on_event(&mut self, _ctx: &PluginContext, _event: &DispatchedEvent) {}

    fn on_cancel(&mut self, _id: &RpcId) {}

    fn on_shutdown(&mut self, _ctx: &PluginContext) {}
}

/// Adapter wrapping an [`ExecutionPluginHandler`] as a [`PluginHandler`].
pub struct ExecutionPluginAdapter<'a, H: ExecutionPluginHandler> {
    inner: &'a mut H,
}

impl<'a, H: ExecutionPluginHandler> ExecutionPluginAdapter<'a, H> {
    pub fn new(inner: &'a mut H) -> Self {
        Self { inner }
    }
}

impl<H: ExecutionPluginHandler> PluginHandler for ExecutionPluginAdapter<'_, H> {
    fn on_initialize(
        &mut self,
        ctx: &PluginContext,
        params: &InitializeParams,
    ) -> Result<InitializeResult, RpcErrorObject> {
        let v11 = InitializeParamsV11::from(params.clone());
        self.inner.on_initialize(ctx, &v11)
    }

    fn on_initialize_v11(
        &mut self,
        ctx: &PluginContext,
        params: &InitializeParamsV11,
    ) -> Result<InitializeResult, RpcErrorObject> {
        self.inner.on_initialize(ctx, params)
    }

    fn on_initialized(&mut self, ctx: &PluginContext) {
        self.inner.on_initialized(ctx);
    }

    fn on_command(
        &mut self,
        ctx: &PluginContext,
        command_id: &str,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        self.inner.on_command(ctx, command_id, args)
    }

    fn on_policy_evaluate(
        &mut self,
        ctx: &PluginContext,
        req: &PolicyEvaluationRequest,
    ) -> Result<PolicyVerdictResult, RpcErrorObject> {
        self.inner.on_policy_evaluate(ctx, req)
    }

    fn on_execution_evaluate(
        &mut self,
        ctx: &PluginContext,
        params: &ExecutionEvaluateParams,
    ) -> Result<ExecutionVerdictResult, RpcErrorObject> {
        self.inner.on_execution_evaluate(ctx, params)
    }

    fn on_event(&mut self, ctx: &PluginContext, event: &DispatchedEvent) {
        self.inner.on_event(ctx, event);
    }

    fn on_cancel(&mut self, id: &RpcId) {
        self.inner.on_cancel(id);
    }

    fn on_shutdown(&mut self, ctx: &PluginContext) {
        self.inner.on_shutdown(ctx);
    }
}
