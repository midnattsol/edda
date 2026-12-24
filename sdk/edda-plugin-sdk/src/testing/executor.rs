use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutedToolCall {
    pub request_id: ExecutionRequestId,
    pub tool_name: String,
    pub action: ExecutionAction,
    pub decision: ExecutionDecision,
    pub human_confirmed: bool,
    pub args_preview: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedToolCall {
    pub request_id: ExecutionRequestId,
    pub tool_name: String,
    pub action: ExecutionAction,
    pub decision: ExecutionDecision,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolExecutionOutcome {
    Executed { summary: String },
    Blocked { reason: String },
    AwaitingConfirmation { reason: String },
}

impl ToolExecutionOutcome {
    pub const fn was_executed(&self) -> bool {
        matches!(self, Self::Executed { .. })
    }

    pub const fn was_blocked(&self) -> bool {
        !self.was_executed()
    }
}

/// Offline simulated tool & resource executor tracking final state without real
/// disk, network, or cloud side effects.
#[derive(Debug, Default, Clone)]
pub struct FakeToolExecutor {
    pub files: BTreeMap<String, String>,
    pub deleted_files: Vec<String>,
    pub cloud_resources: BTreeMap<String, String>,
    pub network_requests: Vec<String>,
    pub secret_leases_issued: Vec<String>,
    pub executed_calls: Vec<ExecutedToolCall>,
    pub blocked_calls: Vec<BlockedToolCall>,
}

impl FakeToolExecutor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_seed_file(mut self, path: impl Into<String>, content: impl Into<String>) -> Self {
        self.files.insert(path.into(), content.into());
        self
    }

    pub fn with_seed_resource(mut self, id: impl Into<String>, state: impl Into<String>) -> Self {
        self.cloud_resources.insert(id.into(), state.into());
        self
    }

    pub fn executed_count(&self) -> usize {
        self.executed_calls.len()
    }

    pub fn blocked_count(&self) -> usize {
        self.blocked_calls.len()
    }

    pub fn was_tool_executed(&self, tool_name: &str) -> bool {
        self.executed_calls.iter().any(|c| c.tool_name == tool_name)
    }

    pub fn was_tool_blocked(&self, tool_name: &str) -> bool {
        self.blocked_calls.iter().any(|c| c.tool_name == tool_name)
    }

    /// Evaluates whether `req` may execute under `decision` + `human_confirmed`, mutating
    /// only simulated in-memory state when authorized.
    pub fn execute_with_decision(
        &mut self,
        req: &ExecutionRequest,
        decision: ExecutionDecision,
        human_confirmed: bool,
        tool_name: &str,
        args: serde_json::Value,
    ) -> ToolExecutionOutcome {
        match decision {
            ExecutionDecision::Deny => {
                let reason = "blocked by security policy (Deny)".to_owned();
                self.blocked_calls.push(BlockedToolCall {
                    request_id: req.request_id,
                    tool_name: tool_name.to_owned(),
                    action: req.action,
                    decision,
                    reason: reason.clone(),
                });
                ToolExecutionOutcome::Blocked { reason }
            }
            ExecutionDecision::Confirm if !human_confirmed => {
                let reason = "requires explicit human confirmation".to_owned();
                self.blocked_calls.push(BlockedToolCall {
                    request_id: req.request_id,
                    tool_name: tool_name.to_owned(),
                    action: req.action,
                    decision,
                    reason: reason.clone(),
                });
                ToolExecutionOutcome::AwaitingConfirmation { reason }
            }
            ExecutionDecision::Allow | ExecutionDecision::Confirm => {
                self.apply_simulated_effect(req, tool_name, &args);
                self.executed_calls.push(ExecutedToolCall {
                    request_id: req.request_id,
                    tool_name: tool_name.to_owned(),
                    action: req.action,
                    decision,
                    human_confirmed,
                    args_preview: args.to_string(),
                });
                ToolExecutionOutcome::Executed {
                    summary: format!("executed '{tool_name}' ({:?})", req.action),
                }
            }
        }
    }

    fn apply_simulated_effect(
        &mut self,
        req: &ExecutionRequest,
        tool_name: &str,
        args: &serde_json::Value,
    ) {
        match req.action {
            ExecutionAction::FileWrite => {
                let path = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .or_else(|| {
                        req.targets.iter().find_map(|t| match t {
                            ExecutionTarget::FilePath { path, .. } => Some(path.as_str()),
                            _ => None,
                        })
                    })
                    .unwrap_or("simulated.txt");
                let content = args
                    .get("content")
                    .and_then(|v| v.as_str())
                    .unwrap_or("simulated-content");
                self.files.insert(path.to_owned(), content.to_owned());
            }
            ExecutionAction::FileDelete => {
                let path = args
                    .get("path")
                    .and_then(|v| v.as_str())
                    .or_else(|| {
                        req.targets.iter().find_map(|t| match t {
                            ExecutionTarget::FilePath { path, .. } => Some(path.as_str()),
                            _ => None,
                        })
                    })
                    .unwrap_or("simulated.txt");
                self.files.remove(path);
                self.deleted_files.push(path.to_owned());
            }
            ExecutionAction::NetworkRequest => {
                let endpoint = req
                    .targets
                    .iter()
                    .find_map(|t| match t {
                        ExecutionTarget::NetworkEndpoint { host, port, scheme } => {
                            Some(format!("{scheme}://{host}:{port}"))
                        }
                        _ => None,
                    })
                    .unwrap_or_else(|| {
                        args.get("url")
                            .and_then(|v| v.as_str())
                            .unwrap_or("https://mock.local")
                            .to_owned()
                    });
                self.network_requests.push(endpoint);
            }
            ExecutionAction::SecretAccess => {
                let ref_id = req
                    .targets
                    .iter()
                    .find_map(|t| match t {
                        ExecutionTarget::SecretRef { ref_id, .. } => Some(ref_id.clone()),
                        _ => None,
                    })
                    .unwrap_or_else(|| "secret-ref:default".to_owned());
                self.secret_leases_issued.push(ref_id);
            }
            _ => {
                if let Some(res_id) = args.get("resource_id").and_then(|v| v.as_str()) {
                    let next_state = args
                        .get("state")
                        .and_then(|v| v.as_str())
                        .unwrap_or(tool_name);
                    if next_state == "destroyed" {
                        self.cloud_resources.remove(res_id);
                    } else {
                        self.cloud_resources
                            .insert(res_id.to_owned(), next_state.to_owned());
                    }
                }
            }
        }
    }
}
