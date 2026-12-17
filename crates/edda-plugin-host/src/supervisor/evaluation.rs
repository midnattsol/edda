use super::*;

impl HostSharedEvaluator<'_> {
    fn evaluate_execution_target(
        &self,
        target: &TargetPlugin,
        req: &ExecutionRequest,
        legacy_fallback: Option<&PolicyEvaluationRequest>,
    ) -> PolicyPluginVerdict {
        if matches!(
            target.state_snapshot,
            PluginState::Error { .. }
                | PluginState::Incompatible { .. }
                | PluginState::PendingConsent
                | PluginState::PendingReconsent { .. }
        ) {
            return PolicyPluginVerdict {
                plugin_id: target.id.clone(),
                plugin_name: target.name.clone(),
                enforcement: target.enforcement,
                decision: PolicyDecisionKind::Confirm,
                reason: Some(format!(
                    "Policy plugin '{}' is unavailable ({:?})",
                    target.name,
                    target.state_snapshot.kind()
                )),
                code: Some("policy_plugin_unavailable".to_owned()),
                timed_out: false,
                failed: true,
            };
        }

        let Some(_permit) = try_acquire_eval_slot(&self.0.inflight_evaluations) else {
            return PolicyPluginVerdict {
                plugin_id: target.id.clone(),
                plugin_name: target.name.clone(),
                enforcement: target.enforcement,
                decision: PolicyDecisionKind::Confirm,
                reason: Some("Policy evaluation backpressure limit reached".to_owned()),
                code: Some("policy_backpressure_saturated".to_owned()),
                timed_out: false,
                failed: true,
            };
        };

        let conn = match self.0.activate_plugin(&target.id) {
            Ok(c) => c,
            Err(err) => {
                return PolicyPluginVerdict {
                    plugin_id: target.id.clone(),
                    plugin_name: target.name.clone(),
                    enforcement: target.enforcement,
                    decision: PolicyDecisionKind::Confirm,
                    reason: Some(format!("Failed to start policy plugin: {err}")),
                    code: Some("policy_plugin_start_failed".to_owned()),
                    timed_out: false,
                    failed: true,
                };
            }
        };

        let use_v11 = target.negotiated_protocol >= (1, 1) || target.supports_execution_evaluate;
        if use_v11 {
            let params = match serde_json::to_value(&ExecutionEvaluateParams {
                request: req.sanitized_for_external(),
                timeout_ms: Some(POLICY_EVALUATE_TIMEOUT.as_millis() as u64),
            }) {
                Ok(v) => v,
                Err(_) => {
                    return PolicyPluginVerdict {
                        plugin_id: target.id.clone(),
                        plugin_name: target.name.clone(),
                        enforcement: target.enforcement,
                        decision: PolicyDecisionKind::Confirm,
                        reason: Some("Failed to serialize execution evaluation request".to_owned()),
                        code: Some("policy_serialize_error".to_owned()),
                        timed_out: false,
                        failed: true,
                    };
                }
            };
            match conn.request(METHOD_EXECUTION_EVALUATE, params, POLICY_EVALUATE_TIMEOUT) {
                Ok(val) => parse_execution_verdict_response(
                    &target.id,
                    &target.name,
                    target.enforcement,
                    &val,
                ),
                Err(RpcTransportError::Timeout) => PolicyPluginVerdict {
                    plugin_id: target.id.clone(),
                    plugin_name: target.name.clone(),
                    enforcement: target.enforcement,
                    decision: PolicyDecisionKind::Confirm,
                    reason: Some(format!(
                        "Policy plugin '{}' timed out after {}ms",
                        target.name,
                        POLICY_EVALUATE_TIMEOUT.as_millis()
                    )),
                    code: Some("policy_timeout".to_owned()),
                    timed_out: true,
                    failed: false,
                },
                Err(err) => PolicyPluginVerdict {
                    plugin_id: target.id.clone(),
                    plugin_name: target.name.clone(),
                    enforcement: target.enforcement,
                    decision: PolicyDecisionKind::Confirm,
                    reason: Some(format!("Policy RPC error: {err}")),
                    code: Some("policy_rpc_error".to_owned()),
                    timed_out: false,
                    failed: true,
                },
            }
        } else if let Some(legacy_req) = legacy_fallback {
            let sanitized_legacy = sanitize_legacy_policy_request(legacy_req);
            let Ok(params) = serde_json::to_value(&sanitized_legacy) else {
                return PolicyPluginVerdict {
                    plugin_id: target.id.clone(),
                    plugin_name: target.name.clone(),
                    enforcement: target.enforcement,
                    decision: PolicyDecisionKind::Confirm,
                    reason: Some("Failed to serialize legacy policy request".to_owned()),
                    code: Some("policy_serialize_error".to_owned()),
                    timed_out: false,
                    failed: true,
                };
            };
            match conn.request("policy.evaluate", params, POLICY_EVALUATE_TIMEOUT) {
                Ok(val) => {
                    parse_policy_response(&target.id, &target.name, target.enforcement, &val)
                }
                Err(RpcTransportError::Timeout) => PolicyPluginVerdict {
                    plugin_id: target.id.clone(),
                    plugin_name: target.name.clone(),
                    enforcement: target.enforcement,
                    decision: PolicyDecisionKind::Confirm,
                    reason: Some(format!(
                        "Policy plugin '{}' timed out after {}ms",
                        target.name,
                        POLICY_EVALUATE_TIMEOUT.as_millis()
                    )),
                    code: Some("policy_timeout".to_owned()),
                    timed_out: true,
                    failed: false,
                },
                Err(err) => PolicyPluginVerdict {
                    plugin_id: target.id.clone(),
                    plugin_name: target.name.clone(),
                    enforcement: target.enforcement,
                    decision: PolicyDecisionKind::Confirm,
                    reason: Some(format!("Policy RPC error: {err}")),
                    code: Some("policy_rpc_error".to_owned()),
                    timed_out: false,
                    failed: true,
                },
            }
        } else {
            PolicyPluginVerdict {
                plugin_id: target.id.clone(),
                plugin_name: target.name.clone(),
                enforcement: target.enforcement,
                decision: PolicyDecisionKind::Confirm,
                reason: Some(format!(
                    "Plugin '{}' uses RPC v1.0 and cannot evaluate v1.1 hook '{}'",
                    target.name,
                    req.hook.as_str()
                )),
                code: Some("policy_protocol_v1_0_unsupported_hook".to_owned()),
                timed_out: false,
                failed: true,
            }
        }
    }
}

impl ExecutionPluginEvaluator for HostSharedEvaluator<'_> {
    fn evaluate_execution_hook(&self, req: &ExecutionRequest) -> Vec<PolicyPluginVerdict> {
        let targets: Vec<TargetPlugin> = {
            let guard = self
                .0
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .execution_routes
                .get(&req.hook)
                .into_iter()
                .flatten()
                .filter_map(|(id, enforcement)| {
                    let p = guard.plugins.get(id)?;
                    let (negotiated_protocol, supports_execution_evaluate) =
                        p.validated.as_ref().map_or(((1, 0), false), |v| {
                            (
                                v.negotiated_protocol,
                                v.capabilities
                                    .contains(&PluginCapability::ExecutionEvaluate),
                            )
                        });
                    Some(TargetPlugin {
                        id: id.clone(),
                        name: p.name.clone(),
                        enforcement: *enforcement,
                        state_snapshot: p.state.clone(),
                        negotiated_protocol,
                        supports_execution_evaluate,
                    })
                })
                .collect()
        };

        if targets.is_empty() {
            return Vec::new();
        }

        let sanitized = req.sanitized_for_external();
        let legacy_fallback = sanitized.legacy_policy_request.as_ref();

        if targets.len() == 1 {
            return vec![self.evaluate_execution_target(&targets[0], &sanitized, legacy_fallback)];
        }

        thread::scope(|s| {
            let handles: Vec<_> = targets
                .iter()
                .map(|target| {
                    s.spawn(|| self.evaluate_execution_target(target, &sanitized, legacy_fallback))
                })
                .collect();
            let mut out = Vec::with_capacity(handles.len());
            for (idx, handle) in handles.into_iter().enumerate() {
                match handle.join() {
                    Ok(verdict) => out.push(verdict),
                    Err(_) => out.push(PolicyPluginVerdict {
                        plugin_id: targets[idx].id.clone(),
                        plugin_name: targets[idx].name.clone(),
                        enforcement: targets[idx].enforcement,
                        decision: PolicyDecisionKind::Confirm,
                        reason: Some("Policy evaluation thread failed".to_owned()),
                        code: Some("policy_thread_error".to_owned()),
                        timed_out: false,
                        failed: true,
                    }),
                }
            }
            out
        })
    }
}
