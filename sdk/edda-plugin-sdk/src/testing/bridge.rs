use super::*;

impl FakeHost {
    pub(super) fn drive_until_response<R: Read, W: Write>(
        &mut self,
        reader: &mut BufReader<R>,
        writer: &mut W,
        expected_id: &RpcId,
    ) -> Result<RpcResponse, ClientError> {
        loop {
            let line = read_ndjson_line_bounded(reader)
                .map_err(|e| ClientError::Io(e.to_string()))?
                .ok_or(ClientError::TransportClosed)?;
            match parse_incoming_rpc_line(&line).map_err(ClientError::Remote)? {
                IncomingRpcMessage::Response(resp) if &resp.id == expected_id => return Ok(resp),
                IncomingRpcMessage::Response(_) => {}
                IncomingRpcMessage::Notification(_) => {}
                IncomingRpcMessage::Request(req) => {
                    let resp = match self.handle_rpc_method(&req.method, req.params) {
                        Ok(val) => RpcResponse::ok(req.id, val),
                        Err(err) => RpcResponse::err(req.id, err),
                    };
                    send_frame(writer, &resp)?;
                }
            }
        }
    }

    /// Handles an authenticated `BridgeRequestFrame` from an adapter (`AdapterClient`).
    pub fn handle_bridge_frame(
        &mut self,
        expected_token: &str,
        frame: BridgeRequestFrame,
    ) -> BridgeResponseFrame {
        if frame.jsonrpc != JSONRPC_VERSION {
            return BridgeResponseFrame::err(
                frame.id,
                RpcErrorObject::new(ERR_INVALID_REQUEST, "expected jsonrpc \"2.0\""),
            );
        }
        if !constant_time_eq(frame.token.as_bytes(), expected_token.as_bytes()) {
            return BridgeResponseFrame::err(
                frame.id,
                RpcErrorObject::new(ERR_CAPABILITY_DENIED, "invalid adapter bearer token"),
            );
        }
        match self.handle_rpc_method(&frame.method, frame.params) {
            Ok(val) => BridgeResponseFrame::ok(frame.id, val),
            Err(err) => BridgeResponseFrame::err(frame.id, err),
        }
    }

    /// Serves one authenticated bridge request frame from `reader` and writes the response to `writer`.
    pub fn serve_bridge_once<R: Read, W: Write>(
        &mut self,
        expected_token: &str,
        reader: R,
        mut writer: W,
    ) -> Result<(), ClientError> {
        let mut buf_reader = BufReader::new(reader);
        let Some(line) = read_ndjson_line_bounded(&mut buf_reader)
            .map_err(|e| ClientError::Io(e.to_string()))?
        else {
            return Err(ClientError::TransportClosed);
        };
        let frame: BridgeRequestFrame =
            serde_json::from_slice(&line).map_err(|e| ClientError::Deserialize(e.to_string()))?;
        let resp = self.handle_bridge_frame(expected_token, frame);
        send_frame(&mut writer, &resp)
    }

    /// Dispatches a single host RPC method against this `FakeHost` state.
    pub fn handle_rpc_method(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        match method.trim() {
            "context.get_active" | "context.get_snapshot" | "context/get_snapshot" => {
                serde_json::to_value(&self.snapshot_v1)
                    .map_err(|e| RpcErrorObject::internal(e.to_string()))
            }
            METHOD_CONTEXT_GET_HOST_SNAPSHOT => serde_json::to_value(&self.host_snapshot)
                .map_err(|e| RpcErrorObject::internal(e.to_string())),
            "terminal.read_buffer" => {
                let pane_id = params
                    .get("pane_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| RpcErrorObject::invalid_params("pane_id string required"))?;
                let buf = self
                    .terminal_buffers
                    .get(pane_id)
                    .cloned()
                    .unwrap_or_else(|| ReadBufferResult {
                        pane_id: pane_id.to_owned(),
                        text: String::new(),
                        redaction_count: 0,
                    });
                serde_json::to_value(buf).map_err(|e| RpcErrorObject::internal(e.to_string()))
            }
            "terminal.send" | "terminal.propose_send" => {
                let pane_id = params
                    .get("pane_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| RpcErrorObject::invalid_params("pane_id string required"))?;
                let text = params
                    .get("text")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| RpcErrorObject::invalid_params("text string required"))?;
                let propose_only = method.trim() == "terminal.propose_send";
                self.sent_writes
                    .push((pane_id.to_owned(), text.to_owned(), propose_only));
                Ok(serde_json::json!({
                    "pane_id": pane_id,
                    "outcome": if propose_only {
                        TerminalWriteOutcome::ProposalQueued
                    } else {
                        TerminalWriteOutcome::Sent
                    },
                }))
            }
            "ui.notify" => {
                let level = match params.get("level").and_then(|v| v.as_str()) {
                    Some("warn") => NotificationLevel::Warn,
                    Some("danger") => NotificationLevel::Danger,
                    _ => NotificationLevel::Info,
                };
                let title = params
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                let body = params
                    .get("body")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                self.notifications.push((level, title, body));
                Ok(serde_json::json!({ "ok": true }))
            }
            METHOD_AGENT_REGISTER | "agent.register" => {
                let req: AgentRegisterParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::invalid_params(e.to_string()))?;
                let res = AgentRegisterResult {
                    registered: true,
                    adapter_id: req.adapter_id.clone(),
                    host_app_id: self.host_app_id.as_str().to_owned(),
                    coverage: req.reported_coverage,
                };
                self.registered_adapters.insert(req.adapter_id.clone(), req);
                serde_json::to_value(res).map_err(|e| RpcErrorObject::internal(e.to_string()))
            }
            METHOD_AGENT_SESSION | "agent.session" => {
                let req: AgentSessionParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::invalid_params(e.to_string()))?;
                let aggregate_coverage = match req.action {
                    AgentSessionAction::Start | AgentSessionAction::Update => {
                        let min = req.coverage.minimum_coverage();
                        self.sessions.insert(req.session_id.clone(), req.coverage);
                        min
                    }
                    AgentSessionAction::Close => {
                        let prev = self.sessions.remove(&req.session_id);
                        prev.map_or(ExecutionCoverage::Unknown, |s| s.minimum_coverage())
                    }
                };
                let res = AgentSessionResult {
                    ok: true,
                    session_id: req.session_id,
                    aggregate_coverage,
                };
                serde_json::to_value(res).map_err(|e| RpcErrorObject::internal(e.to_string()))
            }
            METHOD_AGENT_OBSERVE | "agent.observe" => {
                let req: AgentObserveParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::invalid_params(e.to_string()))?;
                self.observed_actions.push(req);
                serde_json::to_value(AgentObserveResult { recorded: true })
                    .map_err(|e| RpcErrorObject::internal(e.to_string()))
            }
            METHOD_AGENT_AUTHORIZE | "agent.authorize" => {
                let req: AgentAuthorizeParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::invalid_params(e.to_string()))?;
                let decision = if req.request.any_protected {
                    ExecutionDecision::Confirm
                } else {
                    ExecutionDecision::Allow
                };
                let authorized = decision == ExecutionDecision::Allow
                    || (decision == ExecutionDecision::Confirm
                        && !req.require_human_confirm
                        && self.auto_confirm_for_test);
                let res = AgentAuthorizeResult {
                    decision,
                    authorized,
                    authorization_id: None,
                    reason: (decision != ExecutionDecision::Allow)
                        .then(|| "protected scope requires human authorization".to_owned()),
                    code: (decision != ExecutionDecision::Allow)
                        .then(|| "fake_host_protected_confirm".to_owned()),
                    coverage: req.request.observed_coverage,
                };
                serde_json::to_value(res).map_err(|e| RpcErrorObject::internal(e.to_string()))
            }
            METHOD_AGENT_TOOL_CALL | "agent.tool_call" => {
                let req: AgentToolCallParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::invalid_params(e.to_string()))?;
                let decision = if req.coverage.can_block_pre_exec() {
                    ExecutionDecision::Allow
                } else {
                    ExecutionDecision::Confirm
                };
                let res = AgentToolCallResult {
                    decision,
                    allowed: decision == ExecutionDecision::Allow,
                    reason: (decision != ExecutionDecision::Allow)
                        .then(|| "coverage cannot enforce pre-execution".to_owned()),
                    code: (decision != ExecutionDecision::Allow)
                        .then(|| "coverage_insufficient".to_owned()),
                    coverage: req.coverage,
                };
                serde_json::to_value(res).map_err(|e| RpcErrorObject::internal(e.to_string()))
            }
            METHOD_EXECUTION_COVERAGE | "execution.coverage" => {
                let req: ExecutionCoverageParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::invalid_params(e.to_string()))?;
                if let (Some(sid), Some(domain), Some(cov)) =
                    (&req.session_id, req.domain, req.coverage)
                {
                    let entry = self.sessions.entry(sid.clone()).or_default();
                    let _ = entry.update(
                        domain,
                        cov,
                        req.reason.as_deref().unwrap_or("fake host coverage update"),
                    );
                }
                let snapshot = req
                    .session_id
                    .as_ref()
                    .and_then(|sid| self.sessions.get(sid).cloned());
                let aggregate_coverage = snapshot.as_ref().map_or(
                    ExecutionCoverage::Unknown,
                    SessionCoverageSnapshot::minimum_coverage,
                );
                let res = ExecutionCoverageResult {
                    session_id: req.session_id,
                    snapshot,
                    aggregate_coverage,
                };
                serde_json::to_value(res).map_err(|e| RpcErrorObject::internal(e.to_string()))
            }
            METHOD_EXECUTION_EVALUATE | "execution.evaluate" => {
                let req: ExecutionEvaluateParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::invalid_params(e.to_string()))?;
                let verdict = if req.request.any_protected {
                    ExecutionVerdictResult::confirm(
                        "Protected scope confirmation required",
                        "fake_host_confirm",
                    )
                    .with_coverage(req.request.observed_coverage)
                } else {
                    ExecutionVerdictResult::allow().with_coverage(req.request.observed_coverage)
                };
                serde_json::to_value(verdict).map_err(|e| RpcErrorObject::internal(e.to_string()))
            }
            other => Err(RpcErrorObject {
                code: ERR_METHOD_NOT_FOUND,
                message: format!("unknown method '{other}'"),
                data: None,
            }),
        }
    }
}
