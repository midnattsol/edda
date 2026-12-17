use super::*;

pub(super) fn sanitize_legacy_policy_request(
    req: &PolicyEvaluationRequest,
) -> PolicyEvaluationRequest {
    let mut outbound = req.clone();
    if let Some(scan) = &mut outbound.paste_scan {
        if scan.truncated_preview || scan.truncated_scan {
            scan.preview.clear();
        } else {
            scan.preview = edda_security_core::redact::redact_secrets(&scan.preview).0;
        }
    }
    if let Some(text) = &mut outbound.command_preview {
        if outbound
            .paste_scan
            .as_ref()
            .is_some_and(|s| s.truncated_preview || s.truncated_scan)
            || text.len() > 4 * edda_security_core::policy::PASTE_PREVIEW_MAX_CHARS
        {
            text.clear();
        } else {
            *text = edda_security_core::redact::redact_secrets(text).0;
        }
    }
    outbound
}

impl PolicyPluginEvaluator for PluginHost {
    fn evaluate_hook(&self, req: &PolicyEvaluationRequest) -> Vec<PolicyPluginVerdict> {
        let targets: Vec<TargetPlugin> = {
            let guard = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .policy_routes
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

        let outbound = sanitize_legacy_policy_request(req);
        let params = serde_json::to_value(&outbound);
        let eval_one = |target: &TargetPlugin| -> PolicyPluginVerdict {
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

            let Some(_permit) = try_acquire_eval_slot(&self.shared.inflight_evaluations) else {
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

            let conn = match self.activate_plugin(&target.id) {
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

            let Ok(params) = &params else {
                return PolicyPluginVerdict {
                    plugin_id: target.id.clone(),
                    plugin_name: target.name.clone(),
                    enforcement: target.enforcement,
                    decision: PolicyDecisionKind::Confirm,
                    reason: Some("Failed to serialize policy request".to_owned()),
                    code: Some("policy_serialize_error".to_owned()),
                    timed_out: false,
                    failed: true,
                };
            };

            match conn.request("policy.evaluate", params.clone(), POLICY_EVALUATE_TIMEOUT) {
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
        };

        if targets.len() == 1 {
            return vec![eval_one(&targets[0])];
        }

        thread::scope(|s| {
            let handles: Vec<_> = targets
                .iter()
                .map(|target| s.spawn(|| eval_one(target)))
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

/// Bridges an arbitrary `ExecutionRequest` from a legacy `PolicyEvaluationRequest` when needed.
pub fn execution_request_from_legacy(
    host_config: &HostAppConfig,
    req: &PolicyEvaluationRequest,
) -> ExecutionRequest {
    let hook = ExecutionHookKind::from(req.hook);
    let action = match req.hook {
        PolicyHookKind::BeforePaste => ExecutionAction::Paste,
        PolicyHookKind::BeforeBroadcast => ExecutionAction::Broadcast,
        PolicyHookKind::BeforeAgentWrite => ExecutionAction::AgentWrite,
        PolicyHookKind::BeforeExternalWrite => ExecutionAction::ExternalWrite,
        PolicyHookKind::BeforeClose => ExecutionAction::CloseSession,
        PolicyHookKind::BeforeProtectionChange => ExecutionAction::ProtectionChange,
        PolicyHookKind::BeforeCommand => ExecutionAction::ShellCommand,
    };
    let origin = match req.source {
        WriteSource::ControlApi => edda_security_core::execution::ExecutionOrigin::ControlSocket,
        WriteSource::Mcp => edda_security_core::execution::ExecutionOrigin::McpStdio,
        WriteSource::Plugin => edda_security_core::execution::ExecutionOrigin::PluginRpc,
        _ => edda_security_core::execution::ExecutionOrigin::InteractiveUi,
    };
    let scopes: Vec<ScopeRef> = req.targets.iter().map(|t| t.to_scope_ref()).collect();
    let active_scope = scopes.first().cloned();
    let scope_target_digest = req.target_digest.to_scope_digest(&req.targets);
    let actor_id = req.plugin_id_actor.as_deref().unwrap_or("human:local");
    let actor_kind = if req.plugin_id_actor.is_some() {
        ExecutionActorKind::Plugin
    } else {
        ExecutionActorKind::HumanUser
    };
    ExecutionRequest {
        request_id: ExecutionRequestId::next(),
        hook,
        action,
        session_id: edda_security_core::execution::ExecutionSessionId::new("edda-legacy"),
        actor: ExecutionActor::new(actor_id, actor_kind),
        identity: ExecutionIdentity::declared(actor_id, actor_kind),
        context: ExecutionContext {
            host_app_id: host_config.app_id.clone(),
            host_capabilities: host_config.host_capabilities.clone(),
            origin,
            scopes,
            active_scope,
            scope_target_digest,
            policy_epoch: req.target_digest.epoch,
            snapshot: None,
        },
        targets: req
            .targets
            .iter()
            .map(|t| edda_security_core::execution::ExecutionTarget::Pane {
                window_id: t.window_id,
                tab_id: t.tab_id,
                pane_id: t.pane_id,
                protection: t.protection,
            })
            .collect(),
        resources: Vec::new(),
        required_capability: None,
        payload_hash: req.payload_hash.clone(),
        payload_bytes: req.payload_bytes,
        preview: req.command_preview.clone(),
        coverage_domain: CoverageDomain::CommandExec,
        observed_coverage: if req.shell_capable_preexec {
            ExecutionCoverage::Cooperative
        } else {
            ExecutionCoverage::Observed
        },
        policy_hash: ProtectionTargetDigest::compute(req.target_digest.epoch, &req.targets)
            .sha256_hex,
        any_protected: req.any_target_protected(),
        shell_capable_preexec: req.shell_capable_preexec,
        is_protection_downgrade: req.protection_change.is_some_and(|c| c.is_downgrade),
        legacy_policy_request: Some(req.clone()),
    }
}

pub(super) fn parse_execution_verdict_response(
    plugin_id: &str,
    plugin_name: &str,
    enforcement: PolicyEnforcement,
    val: &serde_json::Value,
) -> PolicyPluginVerdict {
    match serde_json::from_value::<ExecutionVerdictResult>(val.clone()) {
        Ok(parsed) => PolicyPluginVerdict {
            plugin_id: plugin_id.to_owned(),
            plugin_name: plugin_name.to_owned(),
            enforcement,
            decision: parsed.decision.into(),
            reason: parsed.reason,
            code: parsed.code,
            timed_out: false,
            failed: false,
        },
        Err(err) => PolicyPluginVerdict {
            plugin_id: plugin_id.to_owned(),
            plugin_name: plugin_name.to_owned(),
            enforcement,
            decision: PolicyDecisionKind::Confirm,
            reason: Some(format!("Malformed execution verdict response: {err}")),
            code: Some("policy_malformed_response".to_owned()),
            timed_out: false,
            failed: true,
        },
    }
}

pub(super) fn parse_policy_response(
    plugin_id: &str,
    plugin_name: &str,
    enforcement: PolicyEnforcement,
    val: &serde_json::Value,
) -> PolicyPluginVerdict {
    #[derive(Deserialize)]
    struct RawVerdict {
        decision: PolicyDecisionKind,
        #[serde(default)]
        reason: Option<String>,
        #[serde(default)]
        code: Option<String>,
    }

    match serde_json::from_value::<RawVerdict>(val.clone()) {
        Ok(parsed) => PolicyPluginVerdict {
            plugin_id: plugin_id.to_owned(),
            plugin_name: plugin_name.to_owned(),
            enforcement,
            decision: parsed.decision,
            reason: parsed.reason,
            code: parsed.code,
            timed_out: false,
            failed: false,
        },
        Err(err) => PolicyPluginVerdict {
            plugin_id: plugin_id.to_owned(),
            plugin_name: plugin_name.to_owned(),
            enforcement,
            decision: PolicyDecisionKind::Confirm,
            reason: Some(format!("Malformed policy response: {err}")),
            code: Some("policy_malformed_response".to_owned()),
            timed_out: false,
            failed: true,
        },
    }
}
