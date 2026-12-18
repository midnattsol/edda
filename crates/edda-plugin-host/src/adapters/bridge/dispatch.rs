mod authorization;
mod results;
mod sessions;
use super::*;

impl<B: BridgeHostBackend> AdapterBridgeHandler for HostAdapterBridgeHandler<B> {
    fn handle_bridge_request(
        &self,
        peer: &BridgePeerIdentity,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        self.handle_authenticated_request(peer, None, method, params)
    }

    fn handle_authenticated_request(
        &self,
        peer: &BridgePeerIdentity,
        auth: Option<&ScopedTokenGrant>,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        let method_trimmed = method.trim();
        if is_forbidden_adapter_method(method_trimmed) {
            return Err(RpcErrorObject::new(
                ERR_CAPABILITY_DENIED,
                format!(
                    "adapters cannot invoke privileged or policy-mutating method '{method_trimmed}'"
                ),
            ));
        }

        match method_trimmed {
            METHOD_AGENT_REGISTER | "agent.register" => {
                self.handle_register(peer, auth, method_trimmed, params)
            }
            METHOD_AGENT_SESSION | "agent.session" => {
                self.handle_session(peer, auth, method_trimmed, params)
            }
            "agent/turn" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Turn {
                    adapter_id: String,
                    session_id: ExecutionSessionId,
                    state: AgentTurnState,
                }
                let req: Turn = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                self.verify_peer_and_scope(
                    peer,
                    auth,
                    method_trimmed,
                    Some(&req.adapter_id),
                    Some(&req.session_id),
                    &[PluginCapability::AgentObserve],
                )?;
                let grant = auth
                    .filter(|g| self.backend.is_adapter_consented(&g.adapter_id))
                    .ok_or_else(|| {
                        RpcErrorObject::new(
                            ERR_CAPABILITY_DENIED,
                            "consented scoped session required",
                        )
                    })?;
                Ok(serde_json::json!({"recorded": self.backend.report_turn(grant, req.state)}))
            }
            METHOD_AGENT_OBSERVE | "agent.observe" => {
                self.handle_observe(peer, auth, method_trimmed, params)
            }
            METHOD_AGENT_AUTHORIZE | "agent.authorize" => {
                self.handle_authorize(peer, auth, method_trimmed, params)
            }
            METHOD_AGENT_TOOL_CALL | "agent.tool_call" => {
                self.handle_tool_call(peer, auth, method_trimmed, params)
            }
            METHOD_AGENT_CANCEL | "agent.cancel" => {
                self.handle_cancel(peer, auth, method_trimmed, params)
            }
            METHOD_AGENT_COMPLETE | "agent.complete" => {
                self.handle_complete(peer, auth, method_trimmed, params)
            }
            METHOD_AGENT_CONFIRM_STATUS | "agent.confirm_status" => {
                self.handle_confirm_status(peer, auth, method_trimmed, params)
            }
            METHOD_EXECUTION_COVERAGE | "execution.coverage" => {
                self.handle_coverage(peer, auth, method_trimmed, params)
            }
            other => Err(RpcErrorObject::new(
                ERR_METHOD_NOT_FOUND,
                format!("unknown bridge method '{other}'"),
            )),
        }
    }
}
