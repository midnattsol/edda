//! Local `tieline/1` IPC server lifecycle, structured MCP/Control context propagation,
//! multi-target resolution, non-blocking `ExecutionCoordinator` evaluation, and Wave 2
//! `launch_supervised_pty` / `PendingOperation` integration boundaries.

mod access;
mod audit;
mod commands;
mod completion;
mod dispatch;
mod request;
mod spawn;
mod targets;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use gpui::Context;
use serde_json::json;

use crate::config::ControlScope;
use crate::control::{ControlRequest, ControlResponse, ControlServer, PendingControlRequest};
use crate::llm::redact_secrets;
use crate::pane::{PaneId, PaneNode, SplitAxis, SplitId};
use crate::pty::{PaneActivity, PtySession};
use crate::theme::TAB_GROUP_COLOR_COUNT;

use super::{EddaApp, PaneProposal, Tab, TabGroup};

const MAX_CONTROL_PREVIEW_CHARS: usize = 512;

fn redact_proposal_payload(text: &str, reason: Option<&str>) -> (String, Option<String>) {
    let (redacted_text, _) = redact_secrets(text);
    let redacted_reason = reason.map(|r| redact_secrets(r).0);
    (redacted_text, redacted_reason)
}

fn bound_redacted_preview(raw: &str, max_chars: usize) -> (String, bool) {
    let (redacted, _) = redact_secrets(raw);
    if redacted.chars().count() <= max_chars {
        return (redacted, false);
    }
    let keep = max_chars.saturating_sub(3);
    let end = redacted
        .char_indices()
        .nth(keep)
        .map_or(redacted.len(), |(idx, _)| idx);
    let mut out = redacted[..end].to_owned();
    out.push_str("...");
    (out, true)
}

fn check_pane_ownership_then_access(
    pane_exists: bool,
    access_allowed: bool,
    pane_id: u64,
    private_msg: impl FnOnce() -> String,
) -> Result<(), ControlResponse> {
    if !pane_exists {
        return Err(ControlResponse::err(format!("pane {pane_id} not found")));
    }
    if !access_allowed {
        return Err(ControlResponse::err(private_msg()));
    }
    Ok(())
}

#[cfg(test)]
fn verdict_to_control_result(verdict: &edda::policy::PolicyVerdict) -> Result<(), ControlResponse> {
    match verdict.decision {
        edda::policy::PolicyDecisionKind::Allow => Ok(()),
        edda::policy::PolicyDecisionKind::Deny => {
            let reason = verdict
                .reasons
                .first()
                .map(|r| r.reason.clone())
                .unwrap_or_else(|| "write to protected terminal denied".to_owned());
            Err(ControlResponse::protected_denied(reason))
        }
        edda::policy::PolicyDecisionKind::Confirm => {
            let reason = verdict
                .reasons
                .first()
                .map(|r| r.reason.clone())
                .unwrap_or_else(|| "write to protected terminal requires confirmation".to_owned());
            Err(ControlResponse::requires_confirmation(reason))
        }
    }
}

#[cfg(test)]
fn evaluate_control_write_policy(
    req: &edda::policy::PolicyEvaluationRequest,
    settings: &edda::policy::PolicyHostSettings,
) -> Result<(), ControlResponse> {
    let verdict = edda::policy::PolicyEngine::evaluate_sync(req, settings);
    verdict_to_control_result(&verdict)
}

/// Sanitized, bounded metadata context extracted from `PendingControlRequest.metadata`.
#[derive(Debug, Clone)]
pub(super) struct ControlMetaContext {
    retry_key: Option<String>,
    fields: Option<Vec<String>>,
    pub(super) origin_label: String,
    pub(super) tool_name: Option<String>,
    pub(super) provider: Option<String>,
    pub(super) client_id: Option<String>,
    pub(super) operation: String,
    pub(super) correlation_id: String,
    pub(super) adapter_id: Option<String>,
    pub(super) verified_caller_identity: Option<String>,
    pub(super) args_preview: Option<String>,
    pub(super) args_truncated: bool,
    pub(super) payload_sha256: Option<String>,
    pub(super) payload_bytes: usize,
    pub(super) target_panes: Vec<u64>,
    pub(super) target_groups: Vec<String>,
    pub(super) target_profile: Option<String>,
    pub(super) target_tab: Option<u64>,
    pub(super) risk_hint: String,
}

impl ControlMetaContext {
    fn from_pending(pending: &PendingControlRequest) -> Self {
        let m = &pending.metadata;
        let default_origin = if pending.origin == edda::execution::ExecutionOrigin::McpStdio {
            "mcp"
        } else {
            "control_api"
        };
        Self {
            retry_key: m.retry_key.clone(),
            fields: m.fields.clone(),
            origin_label: m
                .origin
                .clone()
                .unwrap_or_else(|| default_origin.to_owned()),
            tool_name: m.tool_name.clone(),
            provider: m.provider.clone(),
            client_id: m.client_id.clone(),
            operation: m
                .operation
                .clone()
                .unwrap_or_else(|| pending.request.op_name().to_owned()),
            correlation_id: m.correlation_id.clone().unwrap_or_else(|| {
                format!("{default_origin}:pid:{}", pending.peer_pid.unwrap_or(0))
            }),
            adapter_id: m.adapter_id.clone(),
            verified_caller_identity: m.verified_caller_identity.clone(),
            args_preview: m.args_preview.clone(),
            args_truncated: m.args_truncated,
            payload_sha256: m.payload_sha256.clone(),
            payload_bytes: m.payload_bytes,
            target_panes: m.target_panes.clone(),
            target_groups: m.target_groups.clone(),
            target_profile: m.target_profile.clone(),
            target_tab: m.target_tab,
            risk_hint: m
                .risk_hint
                .clone()
                .unwrap_or_else(|| pending.request.default_risk_hint().to_owned()),
        }
    }
}

/// Multi-target resolution result across panes, tabs, groups, and profiles.
#[derive(Debug, Clone)]
pub(super) struct ResolvedControlTargets {
    pub(super) panes: Vec<PaneId>,
    pub(super) tab_ids: Vec<u64>,
    pub(super) group_names: Vec<String>,
    pub(super) profile_names: Vec<String>,
    pub(super) any_protected: bool,
    pub(super) primary_protection: edda::protection::EffectiveProtection,
}

pub(super) struct ControlSpawnPlan {
    pub(super) dir: PathBuf,
    pub(super) command: Option<(String, Vec<String>)>,
    pub(super) group_name: Option<String>,
    pub(super) color: Option<u8>,
    pub(super) share: bool,
    pub(super) peer_pid: Option<u32>,
    pub(super) identity: edda::identity::ExecutionIdentity,
    pub(super) origin: edda::execution::ExecutionOrigin,
    pub(super) meta: ControlMetaContext,
}

struct ControlSpawnSplitArgs {
    axis: String,
    pane_id: Option<u64>,
    cwd: Option<String>,
    cmd: Option<String>,
    share: bool,
    peer_pid: Option<u32>,
    identity: edda::identity::ExecutionIdentity,
    origin: edda::execution::ExecutionOrigin,
    meta: ControlMetaContext,
}

fn push_unique_pane(dst: &mut Vec<PaneId>, pid: PaneId) {
    if !dst.contains(&pid) {
        dst.push(pid);
    }
}

fn push_unique_u64(dst: &mut Vec<u64>, v: u64) {
    if !dst.contains(&v) {
        dst.push(v);
    }
}

fn push_unique_str(dst: &mut Vec<String>, s: &str) {
    let trimmed = s.trim();
    if !trimmed.is_empty() && !dst.iter().any(|existing| existing == trimmed) {
        dst.push(trimmed.to_owned());
    }
}

fn build_spawn_cmd_policy_req(
    target_protected: bool,
    origin: edda::protection::ProtectionOrigin,
    window_id: u64,
    epoch: u64,
    cmd_str: &str,
) -> edda::policy::PolicyEvaluationRequest {
    let eff = edda::protection::EffectiveProtection {
        protected: target_protected,
        origin,
        override_mode: if target_protected {
            edda::protection::ProtectionOverride::Protected
        } else {
            edda::protection::ProtectionOverride::Inherit
        },
    };
    let target = edda::protection::ProtectionTarget {
        window_id,
        tab_id: 0,
        pane_id: 0,
        protection: eff,
    };
    let scan = edda::policy::scan_and_format_paste_preview(cmd_str);
    edda::policy::PolicyEvaluationRequest {
        hook: edda::policy::PolicyHookKind::BeforeExternalWrite,
        source: edda::policy::WriteSource::SpawnCommand,
        target_digest: edda::protection::ProtectionTargetDigest::compute(epoch, &[target]),
        targets: vec![target],
        payload_hash: edda::policy::PolicyEvaluationRequest::hash_payload(cmd_str.as_bytes()),
        payload_bytes: cmd_str.len(),
        command_preview: Some(scan.preview.clone()),
        paste_scan: Some(scan),
        has_running_process: false,
        explicit_broadcast_opt_in: false,
        has_protected_grant: false,
        protection_change: None,
        shell_capable_preexec: false,
        plugin_id_actor: None,
    }
}

#[cfg(test)]
fn evaluate_spawn_cmd_policy(
    target_protected: bool,
    origin: edda::protection::ProtectionOrigin,
    window_id: u64,
    epoch: u64,
    cmd_str: &str,
    settings: &edda::policy::PolicyHostSettings,
) -> Result<(), ControlResponse> {
    let req = build_spawn_cmd_policy_req(target_protected, origin, window_id, epoch, cmd_str);
    let verdict = edda::policy::PolicyEngine::evaluate_sync(&req, settings);
    verdict_to_control_result(&verdict)
}

#[derive(Clone)]
struct PreparedControlEval {
    tool_call_req: Option<edda::execution::ExecutionRequest>,
    tool_policies: Vec<edda::execution::ExecutionPolicy>,
    tool_rules: Vec<edda::policy::ScopedPolicyRule>,
    op_exec_req: Option<edda::execution::ExecutionRequest>,
    op_policies: Vec<edda::execution::ExecutionPolicy>,
    op_rules: Vec<edda::policy::ScopedPolicyRule>,
    adapter_req: Option<edda::execution::ExecutionRequest>,
    adapter_policies: Vec<edda::execution::ExecutionPolicy>,
    adapter_rules: Vec<edda::policy::ScopedPolicyRule>,
    legacy_policy_req: Option<edda::policy::PolicyEvaluationRequest>,
    policy_settings: edda::policy::PolicyHostSettings,
    is_propose: bool,
}

struct ControlEvalOutcome {
    decision: edda::execution::ExecutionDecision,
    hook: edda::execution::ExecutionHookKind,
    action: edda::execution::ExecutionAction,
    coverage: edda::execution::ExecutionCoverage,
    reason: Option<String>,
    exec_request: Option<edda::execution::ExecutionRequest>,
    exec_verdict: Option<edda::execution::ExecutionEvaluationVerdict>,
}

pub(super) struct ControlExecCtx<'a> {
    peer_pid: Option<u32>,
    identity: &'a edda::identity::ExecutionIdentity,
    origin: edda::execution::ExecutionOrigin,
    meta: &'a ControlMetaContext,
    targets: &'a ResolvedControlTargets,
}

fn run_prepared_control_eval(
    coordinator: &edda::execution::ExecutionCoordinator,
    prepared: &PreparedControlEval,
    plugin_host: Option<&edda::plugin_host::PluginHost>,
) -> ControlEvalOutcome {
    let exec_eval = plugin_host.map(|h| h as &dyn edda::execution::ExecutionPluginEvaluator);
    let legacy_eval = plugin_host.map(|h| h as &dyn edda::policy::PolicyPluginEvaluator);

    if let Some(ref tool_req) = prepared.tool_call_req {
        let verdict = coordinator.evaluate(
            tool_req,
            &prepared.tool_policies,
            &prepared.tool_rules,
            exec_eval,
        );
        if verdict.decision != edda::execution::ExecutionDecision::Allow {
            return ControlEvalOutcome {
                decision: verdict.decision,
                hook: tool_req.hook,
                action: tool_req.action,
                coverage: verdict.coverage_at_eval,
                reason: verdict.reasons.first().map(|r| r.reason.clone()),
                exec_request: Some(tool_req.clone()),
                exec_verdict: Some(verdict),
            };
        }
    }

    if let Some(ref adapter_req) = prepared.adapter_req {
        let verdict = coordinator.evaluate(
            adapter_req,
            &prepared.adapter_policies,
            &prepared.adapter_rules,
            exec_eval,
        );
        if verdict.decision != edda::execution::ExecutionDecision::Allow {
            return ControlEvalOutcome {
                decision: verdict.decision,
                hook: adapter_req.hook,
                action: adapter_req.action,
                coverage: verdict.coverage_at_eval,
                reason: verdict.reasons.first().map(|r| r.reason.clone()),
                exec_request: Some(adapter_req.clone()),
                exec_verdict: Some(verdict),
            };
        }
    }

    if let Some(ref legacy_req) = prepared.legacy_policy_req {
        let legacy_verdict = match legacy_eval {
            Some(eval) => edda::policy::PolicyEngine::evaluate_with_plugins(
                legacy_req,
                &prepared.policy_settings,
                Some(eval),
            ),
            None => {
                edda::policy::PolicyEngine::evaluate_sync(legacy_req, &prepared.policy_settings)
            }
        };
        let dec: edda::execution::ExecutionDecision = legacy_verdict.decision.into();
        let blocked = if prepared.is_propose {
            dec == edda::execution::ExecutionDecision::Deny
        } else {
            dec != edda::execution::ExecutionDecision::Allow
        };
        if blocked {
            let reason = legacy_verdict.reasons.first().map(|r| r.reason.clone());
            let (exec_request, exec_verdict) = if let Some(ref op_req) = prepared.op_exec_req {
                let mut rules = prepared.op_rules.clone();
                if dec == edda::execution::ExecutionDecision::Confirm {
                    rules.push(edda::policy::ScopedPolicyRule {
                        rule_id: "host:protected_control_confirm".to_owned(),
                        scope_level: edda::policy::PolicyScopeLevel::Global,
                        scope_id: None,
                        enforcement: edda::policy::PolicyEnforcement::Mandatory,
                        decision: edda::policy::PolicyDecisionKind::Confirm,
                        reason: reason.clone().unwrap_or_else(|| {
                            "Control operation requires confirmation".to_owned()
                        }),
                        reason_es: None,
                        code: Some("control_confirm".to_owned()),
                    });
                }
                let ev = coordinator.evaluate(op_req, &prepared.op_policies, &rules, None);
                (Some(op_req.clone()), Some(ev))
            } else {
                (None, None)
            };
            return ControlEvalOutcome {
                decision: dec,
                hook: legacy_req.hook.into(),
                action: edda::execution::ExecutionAction::ExternalWrite,
                coverage: prepared
                    .op_exec_req
                    .as_ref()
                    .map_or(edda::execution::ExecutionCoverage::Observed, |r| {
                        r.observed_coverage
                    }),
                reason,
                exec_request,
                exec_verdict,
            };
        }
    }

    if let Some(ref op_req) = prepared.op_exec_req {
        let verdict =
            coordinator.evaluate(op_req, &prepared.op_policies, &prepared.op_rules, exec_eval);
        return ControlEvalOutcome {
            decision: verdict.decision,
            hook: op_req.hook,
            action: op_req.action,
            coverage: verdict.coverage_at_eval,
            reason: verdict.reasons.first().map(|r| r.reason.clone()),
            exec_request: Some(op_req.clone()),
            exec_verdict: Some(verdict),
        };
    }

    ControlEvalOutcome {
        decision: edda::execution::ExecutionDecision::Allow,
        hook: edda::execution::ExecutionHookKind::BeforeToolCall,
        action: edda::execution::ExecutionAction::ToolCall,
        coverage: prepared
            .tool_call_req
            .as_ref()
            .map_or(edda::execution::ExecutionCoverage::Observed, |r| {
                r.observed_coverage
            }),
        reason: None,
        exec_request: None,
        exec_verdict: None,
    }
}

#[cfg(test)]
mod tests;
