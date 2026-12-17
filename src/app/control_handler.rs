//! Local `tieline/1` IPC server lifecycle, structured MCP/Control context propagation,
//! multi-target resolution, non-blocking `ExecutionCoordinator` evaluation, and Wave 2
//! `launch_supervised_pty` / `PendingOperation` integration boundaries.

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

impl EddaApp {
    pub(super) fn start_control_server(&mut self, cx: &mut Context<Self>) {
        if self.control_server.is_some() {
            return;
        }
        let (ctrl_tx, ctrl_rx) = async_channel::bounded::<PendingControlRequest>(32);
        match ControlServer::start(ctrl_tx) {
            Ok(server) => {
                self.control_server = Some(server);
                cx.spawn(async move |this, cx| {
                    while let Ok(pending) = ctrl_rx.recv().await {
                        let fallback_reply = pending.reply.clone();
                        if this
                            .update(cx, |app, cx| {
                                app.dispatch_control_request(pending, cx);
                            })
                            .is_err()
                        {
                            let _ = fallback_reply.send(ControlResponse::err("edda window closed"));
                        }
                    }
                })
                .detach();
            }
            Err(err) => eprintln!("edda: control server disabled: {err}"),
        }
    }

    pub(super) fn can_read_pane(&self, pane_id: PaneId) -> bool {
        match self.config.control.allow_read {
            ControlScope::None => false,
            ControlScope::Shared => self.pane_grant_scope(pane_id).allows_read(),
            ControlScope::All => true,
        }
    }

    pub(super) fn can_read_pane_for(&self, pane_id: PaneId, peer_pid: Option<u32>) -> bool {
        match self.config.control.allow_read {
            ControlScope::None => false,
            ControlScope::Shared => self
                .pane_grants
                .scope_for_full(
                    &pane_id.0.to_string(),
                    tieline::unix_now_secs(),
                    None,
                    peer_pid,
                )
                .allows_read(),
            ControlScope::All => true,
        }
    }

    pub(super) fn can_send_pane_for(&self, pane_id: PaneId, peer_pid: Option<u32>) -> bool {
        match self.config.control.allow_send {
            ControlScope::None => false,
            ControlScope::Shared => self
                .pane_grants
                .scope_for_full(
                    &pane_id.0.to_string(),
                    tieline::unix_now_secs(),
                    None,
                    peer_pid,
                )
                .allows_write(),
            ControlScope::All => true,
        }
    }

    /// Wave 2 M5 call-in boundary: builds the confirmation response for `ControlRequest`s.
    ///
    /// Preserves `ControlErrorCode::RequiresConfirmation` (`[requires_confirmation]` -> `Denied`)
    /// for backwards compatibility while optionally carrying a `pending_id` when deferred UI
    /// confirmation (`PendingOperation::ControlOperation`) is registered.
    pub(super) fn control_requires_confirmation_response(
        &self,
        reason: impl Into<String>,
        pending_id: Option<&str>,
    ) -> ControlResponse {
        match pending_id {
            Some(pid) if !pid.trim().is_empty() => {
                ControlResponse::requires_confirmation_with_pending(reason, pid)
            }
            _ => ControlResponse::requires_confirmation(reason),
        }
    }

    /// Wave 2 M5 call-in boundary: spawns a PTY for `SpawnTab`/`SpawnSplit` passing `command`
    /// directly into the unified `launch_supervised_pty` funnel (never `spawn_pane(..., None)` + post-spawn `write_input`).
    pub(super) fn spawn_control_pty_target(
        &mut self,
        dir: &Path,
        command: Option<(&str, &[String])>,
        group_name: Option<&str>,
        identity: &edda::identity::ExecutionIdentity,
        origin: edda::execution::ExecutionOrigin,
        meta: &ControlMetaContext,
    ) -> Result<PaneId, ControlResponse> {
        let cell_w = self.cell_width_px().round() as u16;
        let cell_h = self.line_height_px().round() as u16;
        let wsl_cwd = self.active_wsl_cwd();
        let target = if command.is_none() {
            // `cmd: None` shell launches are always UserShell, even if caller sent adapter metadata.
            edda::sandbox::LaunchTarget::UserShell
        } else if let Some(canonical_id) = meta
            .adapter_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .map(crate::plugins::canonical_adapter_id)
            .filter(|id| {
                id.starts_with("com.edda.adapter.")
                    && crate::plugins::is_adapter_consented(&self.config, id)
            })
        {
            edda::sandbox::LaunchTarget::AgentAdapter {
                adapter_id: canonical_id.to_owned(),
            }
        } else {
            self.resolve_launch_target_for(meta.target_profile.as_deref(), command.map(|(p, _)| p))
        };
        self.launch_supervised_pty(super::panes::LaunchPtyRequest {
            pane_id: None,
            cwd: dir.to_path_buf(),
            wsl_cwd,
            shell_override: self.config.terminal.shell.clone(),
            command: command.map(|(p, a)| (p.to_owned(), a.to_vec())),
            extra_env: Vec::new(),
            size: crate::pty::TerminalSize {
                cols: 100,
                rows: 30,
                cell_w,
                cell_h,
            },
            shell_integration: self.config.terminal.shell_integration,
            allow_daemon: true,
            profile: meta.target_profile.clone(),
            group_name: group_name.map(str::to_owned),
            target,
            skip_process_spawn_hook: true,
            actor_identity: identity.clone(),
            origin,
        })
        .map_err(|err| match err {
            super::panes::LaunchPtyError::NeedsConfirmation { program, .. } => self
                .control_requires_confirmation_response(
                    format!("Process spawn '{program}' requires confirmation by policy"),
                    None,
                ),
            super::panes::LaunchPtyError::Failed(msg) => {
                let lower = msg.to_ascii_lowercase();
                if lower.contains("requires confirmation") {
                    self.control_requires_confirmation_response(msg, None)
                } else if lower.contains("blocked by policy") || lower.contains("sandbox refused") {
                    ControlResponse::protected_denied(msg)
                } else {
                    ControlResponse::err(msg)
                }
            }
        })
    }

    fn resolve_control_command(&self, cmd: Option<&str>) -> Option<(String, Vec<String>)> {
        let trimmed = cmd.map(str::trim).filter(|s| !s.is_empty())?;
        let shell = self
            .config
            .terminal
            .shell
            .as_deref()
            .map(str::to_owned)
            .unwrap_or_else(crate::platform::default_shell);
        Some(crate::workspaces::workspace_command_args(&shell, trimmed))
    }

    /// Resolves ALL affected panes, tabs, groups, profiles, and protection states across the window
    /// without silently falling back to `self.active_pane_id()` when any explicit target was given.
    pub(super) fn resolve_control_targets(
        &self,
        req: &ControlRequest,
        meta: &ControlMetaContext,
    ) -> ResolvedControlTargets {
        let mut panes = Vec::new();
        let mut tab_ids = Vec::new();
        let mut group_names = Vec::new();
        let mut profile_names = Vec::new();

        let explicit_pane = match req {
            ControlRequest::Send { pane_id, .. } | ControlRequest::ProposeSend { pane_id, .. } => {
                Some(*pane_id)
            }
            ControlRequest::Read { pane_id, .. }
            | ControlRequest::Status { pane_id }
            | ControlRequest::Wait { pane_id, .. }
            | ControlRequest::SpawnSplit { pane_id, .. }
            | ControlRequest::Notify { pane_id, .. } => *pane_id,
            ControlRequest::Describe | ControlRequest::List | ControlRequest::SpawnTab { .. } => {
                None
            }
        };

        if let Some(pid) = explicit_pane {
            push_unique_pane(&mut panes, PaneId(pid));
        }
        for &pid in &meta.target_panes {
            push_unique_pane(&mut panes, PaneId(pid));
        }

        if let ControlRequest::SpawnTab { group: Some(g), .. } = req {
            push_unique_str(&mut group_names, g);
        }
        for g in &meta.target_groups {
            push_unique_str(&mut group_names, g);
        }
        if let Some(ref p) = meta.target_profile {
            push_unique_str(&mut profile_names, p);
        }
        if let Some(tid) = meta.target_tab {
            push_unique_u64(&mut tab_ids, tid);
        }

        // Expand tab, group, and profile targets to all matching panes inside this window.
        for tab in &self.tabs {
            let group_info = tab
                .group_id
                .and_then(|gid| self.tab_groups.iter().find(|g| g.id == gid));
            let tab_group_name = group_info.map(|g| g.name.as_str());
            let tab_group_profile = group_info.and_then(|g| g.profile.as_deref());

            let matches_tab = meta.target_tab == Some(tab.id);
            let matches_group =
                tab_group_name.is_some_and(|gn| group_names.iter().any(|target| target == gn));
            let matches_profile =
                tab_group_profile.is_some_and(|pn| profile_names.iter().any(|target| target == pn));

            if matches_tab || matches_group || matches_profile {
                push_unique_u64(&mut tab_ids, tab.id);
                tab.root
                    .for_each_leaf(&mut |pid| push_unique_pane(&mut panes, pid));
            } else if !profile_names.is_empty() {
                tab.root.for_each_leaf(&mut |pid| {
                    if let Some(sess) = self.panes.get(&pid)
                        && let Some(ref sp) = sess.profile
                        && profile_names.iter().any(|target| target == sp)
                    {
                        push_unique_pane(&mut panes, pid);
                    }
                });
            }
        }

        let has_explicit_target = explicit_pane.is_some()
            || !meta.target_panes.is_empty()
            || !group_names.is_empty()
            || !profile_names.is_empty()
            || meta.target_tab.is_some();

        // Only fall back to active_pane_id() when the request legitimately omits ALL targets.
        if !has_explicit_target
            && matches!(
                req,
                ControlRequest::Read { pane_id: None, .. }
                    | ControlRequest::Status { pane_id: None }
                    | ControlRequest::Notify { pane_id: None, .. }
                    | ControlRequest::SpawnSplit { pane_id: None, .. }
            )
            && let Some(active) = self.active_pane_id()
        {
            push_unique_pane(&mut panes, active);
        }

        // Enrich tab_ids, group_names, and profile_names from all resolved panes.
        for &pid in &panes {
            if let Some(sess) = self.panes.get(&pid)
                && let Some(ref prof) = sess.profile
            {
                push_unique_str(&mut profile_names, prof);
            }
            if let Some(tab) = self.tabs.iter().find(|t| t.root.contains(pid)) {
                push_unique_u64(&mut tab_ids, tab.id);
                if let Some(gid) = tab.group_id
                    && let Some(group) = self.tab_groups.iter().find(|g| g.id == gid)
                {
                    push_unique_str(&mut group_names, &group.name);
                    if let Some(ref prof) = group.profile {
                        push_unique_str(&mut profile_names, prof);
                    }
                }
            }
        }

        let mut any_protected = false;
        let mut primary_protection = edda::protection::EffectiveProtection::default();

        for &pid in &panes {
            let eff = self.pane_protection(pid);
            if eff.protected {
                if !any_protected {
                    primary_protection = eff;
                }
                any_protected = true;
            }
        }
        for gname in &group_names {
            let live_prot = self
                .tab_groups
                .iter()
                .find(|g| g.name == *gname)
                .is_some_and(|g| g.default_protected);
            let cfg_prot = self
                .config
                .groups
                .get(gname)
                .and_then(|g| g.default_protected)
                .unwrap_or(false);
            if live_prot || cfg_prot {
                if !any_protected {
                    primary_protection = edda::protection::EffectiveProtection {
                        protected: true,
                        origin: edda::protection::ProtectionOrigin::GroupDefault,
                        override_mode: edda::protection::ProtectionOverride::Inherit,
                    };
                }
                any_protected = true;
            }
        }
        for pname in &profile_names {
            if self
                .config
                .security
                .auto_protect_profile_ids
                .contains(pname)
            {
                if !any_protected {
                    primary_protection = edda::protection::EffectiveProtection {
                        protected: true,
                        origin: edda::protection::ProtectionOrigin::MigratedProfile,
                        override_mode: edda::protection::ProtectionOverride::Protected,
                    };
                }
                any_protected = true;
            }
        }

        ResolvedControlTargets {
            panes,
            tab_ids,
            group_names,
            profile_names,
            any_protected,
            primary_protection,
        }
    }

    fn collect_control_scoped_policy_rules(
        &self,
        hook: edda::execution::ExecutionHookKind,
        targets: &ResolvedControlTargets,
    ) -> Vec<edda::policy::ScopedPolicyRule> {
        let groups = targets
            .group_names
            .iter()
            .map(|name| super::PanePolicyScope {
                group: Some(name.clone()),
                profile: None,
            });
        let profiles = targets
            .profile_names
            .iter()
            .map(|id| super::PanePolicyScope {
                profile: Some(id.clone()),
                group: None,
            });
        Self::rules_for_scopes(&self.config, hook, groups.chain(profiles))
    }

    fn effective_control_minimum_coverage_policies(
        &self,
        targets: &ResolvedControlTargets,
    ) -> Vec<edda::execution::ExecutionPolicy> {
        let merge_cov = |slot: &mut Option<edda::execution::ExecutionCoverage>,
                         cand: Option<edda::execution::ExecutionCoverage>| {
            if let Some(c) = cand {
                *slot = Some(match *slot {
                    Some(prev) if prev.strength_rank() >= c.strength_rank() => prev,
                    _ => c,
                });
            }
        };

        let mut min_cov = self.config.security.policy.minimum_coverage;
        for pname in &targets.profile_names {
            if let Some(prof) = self.config.profiles.get(pname)
                && let Some(pol) = &prof.policy
            {
                merge_cov(&mut min_cov, pol.minimum_coverage);
            }
            let eff_sb = self
                .config
                .effective_sandbox(None, Some(pname.as_str()), None, None);
            merge_cov(&mut min_cov, eff_sb.minimum_coverage);
        }
        for gname in &targets.group_names {
            if let Some(grp) = self.config.groups.get(gname)
                && let Some(pol) = &grp.policy
            {
                merge_cov(&mut min_cov, pol.minimum_coverage);
            }
            let eff_sb = self
                .config
                .effective_sandbox(None, None, Some(gname.as_str()), None);
            merge_cov(&mut min_cov, eff_sb.minimum_coverage);
        }
        let global_sb = self.config.effective_sandbox(None, None, None, None);
        merge_cov(&mut min_cov, global_sb.minimum_coverage);

        let enforcement = match self.config.security.policy.enforcement {
            Some(edda::policy::PolicyEnforcement::Advisory) => {
                edda::execution::EnforcementLevel::Advisory
            }
            _ => edda::execution::EnforcementLevel::Mandatory,
        };
        match min_cov {
            Some(cov) => vec![edda::execution::ExecutionPolicy::new(
                "edda:configured-min-coverage",
                edda::execution::ExecutionScope::Global,
                enforcement,
                Some(cov),
            )],
            None => Vec::new(),
        }
    }

    fn control_observed_coverage(
        &self,
        session_id: &edda::execution::ExecutionSessionId,
        primary_pane: Option<PaneId>,
        domain: edda::execution::CoverageDomain,
    ) -> edda::execution::ExecutionCoverage {
        let reg_cov = self
            .execution_coordinator
            .coverage_registry()
            .snapshot(session_id)
            .get(domain);
        if reg_cov != edda::execution::ExecutionCoverage::Unknown {
            return reg_cov;
        }
        if let Some(pid) = primary_pane
            && self.panes.contains_key(&pid)
        {
            return self.pane_execution_coverage(Some(pid), domain);
        }
        if domain == edda::execution::CoverageDomain::ProcessTree {
            edda::execution::ExecutionCoverage::Observed
        } else {
            self.pane_execution_coverage(None, domain)
        }
    }

    pub(super) fn current_control_revalidation_state(
        &self,
        req: &ControlRequest,
        meta: &ControlMetaContext,
    ) -> (edda::protection::ScopeTargetDigest, bool) {
        let targets = self.resolve_control_targets(req, meta);
        let window_scope = edda::execution::ScopeRef::new(
            edda::execution::ScopeKind::Custom("window".to_owned()),
            edda::protection::format_external_id(edda::protection::ExternalEntityId::window(
                self.window_id,
            )),
        );
        let mut digest_pairs: Vec<(
            edda::execution::ScopeRef,
            edda::protection::EffectiveProtection,
        )> = Vec::new();
        for &pid in &targets.panes {
            let prot = self.pane_protection(pid);
            let pane_scope = edda::execution::ScopeRef::terminal(format!(
                "win:{}:pane:{}",
                self.window_id, pid.0
            ));
            digest_pairs.push((pane_scope, prot));
        }
        for &tid in &targets.tab_ids {
            let tab_scope =
                edda::execution::ScopeRef::tab(format!("win:{}:tab:{tid}", self.window_id));
            let prot = self
                .tabs
                .iter()
                .find(|t| t.id == tid)
                .map(|t| self.tab_protection_for(t))
                .unwrap_or_default();
            digest_pairs.push((tab_scope, prot));
        }
        for gname in &targets.group_names {
            let grp_scope = edda::execution::ScopeRef::group(gname.clone());
            let grp_prot_flag = self
                .tab_groups
                .iter()
                .find(|g| g.name == *gname)
                .is_some_and(|g| g.default_protected)
                || self
                    .config
                    .groups
                    .get(gname)
                    .and_then(|g| g.default_protected)
                    .unwrap_or(false);
            let prot = edda::protection::EffectiveProtection {
                protected: grp_prot_flag,
                origin: if grp_prot_flag {
                    edda::protection::ProtectionOrigin::GroupDefault
                } else {
                    edda::protection::ProtectionOrigin::None
                },
                override_mode: edda::protection::ProtectionOverride::Inherit,
            };
            digest_pairs.push((grp_scope, prot));
        }
        for pname in &targets.profile_names {
            let prof_scope = edda::execution::ScopeRef::custom("profile", pname.clone());
            let prot_flag = self
                .config
                .security
                .auto_protect_profile_ids
                .contains(pname);
            let prot = edda::protection::EffectiveProtection {
                protected: prot_flag,
                origin: if prot_flag {
                    edda::protection::ProtectionOrigin::MigratedProfile
                } else {
                    edda::protection::ProtectionOrigin::None
                },
                override_mode: if prot_flag {
                    edda::protection::ProtectionOverride::Protected
                } else {
                    edda::protection::ProtectionOverride::Inherit
                },
            };
            digest_pairs.push((prof_scope, prot));
        }
        if digest_pairs.is_empty() {
            digest_pairs.push((window_scope, targets.primary_protection));
        }
        (
            edda::protection::ScopeTargetDigest::compute(self.protection_epoch, &digest_pairs),
            targets.any_protected,
        )
    }

    fn build_control_execution_request(
        &self,
        req: &ControlRequest,
        exec_ctx: &ControlExecCtx<'_>,
        hook: edda::execution::ExecutionHookKind,
        action: edda::execution::ExecutionAction,
        identity_override: Option<edda::identity::ExecutionIdentity>,
        origin_override: Option<edda::execution::ExecutionOrigin>,
    ) -> edda::execution::ExecutionRequest {
        let meta = exec_ctx.meta;
        let targets = exec_ctx.targets;
        let identity = identity_override.unwrap_or_else(|| exec_ctx.identity.clone());
        let origin = origin_override.unwrap_or(exec_ctx.origin);
        let primary_pane = targets.panes.first().copied();
        let session_id = self.pane_execution_session_id(primary_pane);
        let domain = match hook {
            edda::execution::ExecutionHookKind::BeforeToolCall
            | edda::execution::ExecutionHookKind::BeforeAgentAction
            | edda::execution::ExecutionHookKind::BeforeAdapterActivation => {
                edda::execution::CoverageDomain::ToolCall
            }
            edda::execution::ExecutionHookKind::BeforeProcessSpawn => {
                edda::execution::CoverageDomain::ProcessTree
            }
            _ => edda::execution::CoverageDomain::CommandExec,
        };
        let observed_coverage = self.control_observed_coverage(&session_id, primary_pane, domain);

        let window_scope = edda::execution::ScopeRef::new(
            edda::execution::ScopeKind::Custom("window".to_owned()),
            edda::protection::format_external_id(edda::protection::ExternalEntityId::window(
                self.window_id,
            )),
        );
        let mut scopes = vec![window_scope.clone()];
        let mut digest_pairs: Vec<(
            edda::execution::ScopeRef,
            edda::protection::EffectiveProtection,
        )> = Vec::new();
        let mut exec_targets = Vec::new();
        let mut snapshot_nodes = Vec::new();

        for &pid in &targets.panes {
            let prot = self.pane_protection(pid);
            let tab_id = self
                .tabs
                .iter()
                .find(|t| t.root.contains(pid))
                .map_or(0, |t| t.id);
            let pane_scope = edda::execution::ScopeRef::terminal(format!(
                "win:{}:pane:{}",
                self.window_id, pid.0
            ));
            scopes.push(pane_scope.clone());
            digest_pairs.push((pane_scope.clone(), prot));
            exec_targets.push(edda::execution::ExecutionTarget::Pane {
                window_id: self.window_id,
                tab_id,
                pane_id: pid.0,
                protection: prot,
            });
            snapshot_nodes.push(edda::execution::HostScopeNode {
                scope: pane_scope,
                parent: Some(window_scope.clone()),
                label: format!("pane:{}", pid.0),
                is_active: self.active_pane_id() == Some(pid),
                protection: prot,
                metadata: BTreeMap::new(),
            });
        }

        for &tid in &targets.tab_ids {
            let tab_scope =
                edda::execution::ScopeRef::tab(format!("win:{}:tab:{tid}", self.window_id));
            let prot = self
                .tabs
                .iter()
                .find(|t| t.id == tid)
                .map(|t| self.tab_protection_for(t))
                .unwrap_or_default();
            scopes.push(tab_scope.clone());
            digest_pairs.push((tab_scope.clone(), prot));
            snapshot_nodes.push(edda::execution::HostScopeNode {
                scope: tab_scope,
                parent: Some(window_scope.clone()),
                label: format!("tab:{tid}"),
                is_active: self.tabs.get(self.active_tab).is_some_and(|t| t.id == tid),
                protection: prot,
                metadata: BTreeMap::new(),
            });
        }

        for gname in &targets.group_names {
            let grp_scope = edda::execution::ScopeRef::group(gname.clone());
            let grp_prot_flag = self
                .tab_groups
                .iter()
                .find(|g| g.name == *gname)
                .is_some_and(|g| g.default_protected)
                || self
                    .config
                    .groups
                    .get(gname)
                    .and_then(|g| g.default_protected)
                    .unwrap_or(false);
            let prot = edda::protection::EffectiveProtection {
                protected: grp_prot_flag,
                origin: if grp_prot_flag {
                    edda::protection::ProtectionOrigin::GroupDefault
                } else {
                    edda::protection::ProtectionOrigin::None
                },
                override_mode: edda::protection::ProtectionOverride::Inherit,
            };
            scopes.push(grp_scope.clone());
            digest_pairs.push((grp_scope.clone(), prot));
            exec_targets.push(edda::execution::ExecutionTarget::Scope {
                scope: grp_scope.clone(),
                protection: prot,
            });
            snapshot_nodes.push(edda::execution::HostScopeNode {
                scope: grp_scope,
                parent: Some(window_scope.clone()),
                label: gname.clone(),
                is_active: false,
                protection: prot,
                metadata: BTreeMap::new(),
            });
        }

        for pname in &targets.profile_names {
            let prof_scope = edda::execution::ScopeRef::custom("profile", pname.clone());
            let prot_flag = self
                .config
                .security
                .auto_protect_profile_ids
                .contains(pname);
            let prot = edda::protection::EffectiveProtection {
                protected: prot_flag,
                origin: if prot_flag {
                    edda::protection::ProtectionOrigin::MigratedProfile
                } else {
                    edda::protection::ProtectionOrigin::None
                },
                override_mode: if prot_flag {
                    edda::protection::ProtectionOverride::Protected
                } else {
                    edda::protection::ProtectionOverride::Inherit
                },
            };
            scopes.push(prof_scope.clone());
            digest_pairs.push((prof_scope.clone(), prot));
            exec_targets.push(edda::execution::ExecutionTarget::Scope {
                scope: prof_scope.clone(),
                protection: prot,
            });
            snapshot_nodes.push(edda::execution::HostScopeNode {
                scope: prof_scope,
                parent: Some(window_scope.clone()),
                label: pname.clone(),
                is_active: false,
                protection: prot,
                metadata: BTreeMap::new(),
            });
        }

        if let Some(ref aid) = meta.adapter_id {
            exec_targets.push(edda::execution::ExecutionTarget::Adapter {
                adapter_id: aid.clone(),
            });
        }

        let active_scope = snapshot_nodes
            .first()
            .map(|n| n.scope.clone())
            .unwrap_or_else(|| window_scope.clone());

        if digest_pairs.is_empty() {
            digest_pairs.push((window_scope.clone(), targets.primary_protection));
        }
        let scope_target_digest =
            edda::protection::ScopeTargetDigest::compute(self.protection_epoch, &digest_pairs);

        let mut ctx_metadata = BTreeMap::new();
        ctx_metadata.insert("origin".to_owned(), meta.origin_label.clone());
        ctx_metadata.insert("operation".to_owned(), meta.operation.clone());
        ctx_metadata.insert("correlation_id".to_owned(), meta.correlation_id.clone());
        ctx_metadata.insert("args_truncated".to_owned(), meta.args_truncated.to_string());
        ctx_metadata.insert("risk_hint".to_owned(), meta.risk_hint.clone());
        if let Some(ref tool) = meta.tool_name {
            ctx_metadata.insert("tool_name".to_owned(), tool.clone());
        }
        if let Some(ref prov) = meta.provider {
            ctx_metadata.insert("provider".to_owned(), prov.clone());
        }
        if let Some(ref cid) = meta.client_id {
            ctx_metadata.insert("client_id".to_owned(), cid.clone());
        }
        if let Some(ref vci) = meta.verified_caller_identity {
            ctx_metadata.insert("verified_caller_identity".to_owned(), vci.clone());
        }
        if let Some(ref sha) = meta.payload_sha256 {
            ctx_metadata.insert("payload_sha256".to_owned(), sha.clone());
        }
        if !targets.group_names.is_empty() {
            ctx_metadata.insert("target_groups".to_owned(), targets.group_names.join(","));
        }
        if !targets.profile_names.is_empty() {
            ctx_metadata.insert(
                "target_profile".to_owned(),
                targets.profile_names[0].clone(),
            );
        }
        if let Some(tid) = meta.target_tab.or_else(|| targets.tab_ids.first().copied()) {
            ctx_metadata.insert("target_tab".to_owned(), tid.to_string());
        }

        snapshot_nodes.push(edda::execution::HostScopeNode {
            scope: window_scope,
            parent: None,
            label: format!("win:{}", self.window_id),
            is_active: true,
            protection: targets.primary_protection,
            metadata: ctx_metadata,
        });

        let snapshot = edda::execution::HostContextSnapshot {
            schema_version: edda::execution::HostContextSnapshot::CURRENT_SCHEMA_VERSION,
            host_app_id: edda::execution::HostApplicationId::new("edda"),
            host_capabilities: vec![
                "terminal".to_owned(),
                "tab".to_owned(),
                "group".to_owned(),
                "workspace".to_owned(),
                "process".to_owned(),
                "pty".to_owned(),
            ],
            policy_epoch: self.protection_epoch,
            active_scope: Some(active_scope.clone()),
            scopes: snapshot_nodes,
        };

        let sensitivity = if targets.any_protected {
            edda::execution::SensitivityTier::Protected
        } else {
            edda::execution::SensitivityTier::Internal
        };
        let tool_uri = meta
            .tool_name
            .as_deref()
            .map(|t| format!("mcp://{t}/{}", meta.operation))
            .unwrap_or_else(|| format!("control://{}", meta.operation));
        let mut resources = vec![edda::execution::ExecutionResource::sanitized(
            edda::execution::ResourceKind::Tool,
            &tool_uri,
            active_scope.clone(),
            sensitivity,
        )];

        let raw_text_payload: String = match req {
            ControlRequest::Send { text, .. } => text.clone(),
            ControlRequest::ProposeSend { text, .. } => text.clone(),
            ControlRequest::SpawnTab { cmd, .. } | ControlRequest::SpawnSplit { cmd, .. } => {
                if let Some(c) = cmd.as_deref().filter(|s| !s.trim().is_empty()) {
                    resources.push(edda::execution::ExecutionResource::sanitized(
                        edda::execution::ResourceKind::Process,
                        c,
                        active_scope.clone(),
                        sensitivity,
                    ));
                    c.to_owned()
                } else {
                    req.canonical_payload_string()
                }
            }
            ControlRequest::Notify { message, .. } => message.clone(),
            _ => req.canonical_payload_string(),
        };

        let (payload_hash, payload_bytes) = if let Some(ref sha) = meta.payload_sha256
            && hook == edda::execution::ExecutionHookKind::BeforeToolCall
        {
            (sha.clone(), meta.payload_bytes.max(raw_text_payload.len()))
        } else {
            (
                edda::execution::ExecutionRequest::hash_payload(raw_text_payload.as_bytes()),
                raw_text_payload.len(),
            )
        };

        let (bounded_text, text_truncated) =
            bound_redacted_preview(&raw_text_payload, MAX_CONTROL_PREVIEW_CHARS);
        let effective_truncated = meta.args_truncated || text_truncated;
        let preview_base = meta.args_preview.as_deref().unwrap_or(&bounded_text);
        let (redacted_args, args_trunc_2) =
            bound_redacted_preview(preview_base, MAX_CONTROL_PREVIEW_CHARS);
        let effective_truncated = effective_truncated || args_trunc_2;

        let tool_label = meta.tool_name.as_deref().unwrap_or(&meta.operation);
        let preview = if effective_truncated {
            format!(
                "[{tool_label} op={} truncated] {redacted_args}",
                meta.operation
            )
        } else {
            format!("[{tool_label} op={}] {redacted_args}", meta.operation)
        };

        let required_capability = match req {
            ControlRequest::Describe
            | ControlRequest::List
            | ControlRequest::Read { .. }
            | ControlRequest::Status { .. }
            | ControlRequest::Wait { .. } => Some(edda::execution::ExecutionCapability::ReadScope),
            ControlRequest::SpawnTab { .. } | ControlRequest::SpawnSplit { .. } => {
                Some(edda::execution::ExecutionCapability::SpawnProcess)
            }
            ControlRequest::Send { .. }
            | ControlRequest::ProposeSend { .. }
            | ControlRequest::Notify { .. } => {
                if hook == edda::execution::ExecutionHookKind::BeforeToolCall {
                    Some(edda::execution::ExecutionCapability::InvokeTool)
                } else {
                    Some(edda::execution::ExecutionCapability::WriteScope)
                }
            }
        };

        let mut scan = edda::policy::scan_and_format_paste_preview(&raw_text_payload);
        if effective_truncated {
            scan.truncated_preview = true;
        }
        let legacy_source = if origin == edda::execution::ExecutionOrigin::McpStdio {
            edda::policy::WriteSource::Mcp
        } else if matches!(req, ControlRequest::ProposeSend { .. }) {
            edda::policy::WriteSource::AgentProposal
        } else if matches!(
            req,
            ControlRequest::SpawnTab { cmd: Some(_), .. }
                | ControlRequest::SpawnSplit { cmd: Some(_), .. }
        ) {
            edda::policy::WriteSource::SpawnCommand
        } else {
            edda::policy::WriteSource::ControlApi
        };
        let legacy_hook = match hook {
            edda::execution::ExecutionHookKind::BeforeAgentWrite => {
                edda::policy::PolicyHookKind::BeforeAgentWrite
            }
            _ => edda::policy::PolicyHookKind::BeforeExternalWrite,
        };
        let prot_targets: Vec<edda::protection::ProtectionTarget> = if targets.panes.is_empty() {
            vec![edda::protection::ProtectionTarget {
                window_id: self.window_id,
                tab_id: targets.tab_ids.first().copied().unwrap_or(0),
                pane_id: 0,
                protection: targets.primary_protection,
            }]
        } else {
            self.build_protection_targets(&targets.panes)
        };
        let prot_digest =
            edda::protection::ProtectionTargetDigest::compute(self.protection_epoch, &prot_targets);
        let cmd_preview = if effective_truncated {
            None
        } else {
            Some(bound_redacted_preview(&raw_text_payload, MAX_CONTROL_PREVIEW_CHARS).0)
        };
        let legacy_policy_request = Some(edda::policy::PolicyEvaluationRequest {
            hook: legacy_hook,
            source: legacy_source,
            target_digest: prot_digest,
            targets: prot_targets,
            payload_hash: payload_hash.clone(),
            payload_bytes,
            paste_scan: Some(scan),
            has_running_process: false,
            explicit_broadcast_opt_in: false,
            has_protected_grant: primary_pane.is_some_and(|p| self.pane_allows_protected_write(p)),
            protection_change: None,
            command_preview: cmd_preview,
            shell_capable_preexec: false,
            plugin_id_actor: meta.adapter_id.clone(),
        });

        let mut exec_actor =
            edda::identity::ExecutionActor::new(identity.actor_id.clone(), identity.actor_kind);
        if let Some(display) = meta
            .provider
            .as_deref()
            .or(identity.executable_path.as_deref())
        {
            exec_actor = exec_actor.with_display_name(display);
        }

        edda::execution::ExecutionRequest {
            request_id: edda::execution::ExecutionRequestId::next(),
            hook,
            action,
            session_id,
            actor: exec_actor,
            identity,
            context: edda::execution::ExecutionContext {
                host_app_id: edda::execution::HostApplicationId::new("edda"),
                host_capabilities: vec![
                    "terminal".to_owned(),
                    "tab".to_owned(),
                    "group".to_owned(),
                    "workspace".to_owned(),
                    "process".to_owned(),
                    "pty".to_owned(),
                ],
                origin,
                scopes,
                active_scope: Some(active_scope),
                scope_target_digest,
                policy_epoch: self.protection_epoch,
                snapshot: Some(snapshot),
            },
            targets: exec_targets,
            resources,
            required_capability,
            payload_hash,
            payload_bytes,
            preview: Some(preview),
            coverage_domain: domain,
            observed_coverage,
            policy_hash: self.resolved_config_policy_hash(),
            any_protected: targets.any_protected,
            shell_capable_preexec: false,
            is_protection_downgrade: false,
            legacy_policy_request,
        }
    }

    fn record_control_audit(
        &self,
        event_kind: edda::audit::AuditEventKind,
        outcome: (
            Option<edda::execution::ExecutionHookKind>,
            Option<edda::execution::ExecutionAction>,
            Option<edda::execution::ExecutionDecision>,
            Option<edda::execution::ExecutionCoverage>,
        ),
        exec_ctx: &ControlExecCtx<'_>,
        reason: Option<String>,
    ) {
        let Some(log) = &self.audit_log else {
            return;
        };
        let (hook, action, decision, coverage) = outcome;
        let mut rec = edda::audit::AuditRecord::new("edda", event_kind);
        rec.session_id =
            Some(self.pane_execution_session_id(exec_ctx.targets.panes.first().copied()));
        rec.actor_id = Some(exec_ctx.identity.actor_id.clone());
        rec.actor_kind = Some(exec_ctx.identity.actor_kind);
        rec.hook = hook;
        rec.action = action;
        rec.decision = decision;
        rec.coverage = coverage;
        rec.target_summary = exec_ctx.meta.args_preview.clone().or_else(|| {
            Some(format!(
                "{} panes={:?} groups={:?}",
                exec_ctx.meta.operation, exec_ctx.targets.panes, exec_ctx.targets.group_names
            ))
        });
        rec.reason = reason;
        rec.metadata
            .insert("origin".to_owned(), exec_ctx.meta.origin_label.clone());
        rec.metadata
            .insert("operation".to_owned(), exec_ctx.meta.operation.clone());
        rec.metadata.insert(
            "correlation_id".to_owned(),
            exec_ctx.meta.correlation_id.clone(),
        );
        rec.metadata.insert(
            "args_truncated".to_owned(),
            exec_ctx.meta.args_truncated.to_string(),
        );
        if let Some(ref tool) = exec_ctx.meta.tool_name {
            rec.metadata.insert("tool_name".to_owned(), tool.clone());
        }
        if let Some(ref prov) = exec_ctx.meta.provider {
            rec.metadata.insert("provider".to_owned(), prov.clone());
        }
        if let Some(ref vci) = exec_ctx.meta.verified_caller_identity {
            rec.metadata
                .insert("verified_caller_identity".to_owned(), vci.clone());
        }
        if let Some(ref sha) = exec_ctx.meta.payload_sha256 {
            rec.metadata
                .insert("payload_sha256".to_owned(), sha.clone());
        }
        let _ = log.record(rec);
    }

    fn emit_control_after_action(
        &self,
        action: edda::execution::ExecutionAction,
        exec_ctx: &ControlExecCtx<'_>,
        req: &ControlRequest,
        cx: &Context<Self>,
    ) {
        if !self
            .execution_coordinator
            .is_hook_interested(edda::execution::ExecutionHookKind::AfterAction)
        {
            return;
        }
        let exec_req = self.build_control_execution_request(
            req,
            exec_ctx,
            edda::execution::ExecutionHookKind::AfterAction,
            action,
            None,
            None,
        );
        let coordinator = Arc::clone(&self.execution_coordinator);
        let policies = self.effective_control_minimum_coverage_policies(exec_ctx.targets);
        let rules = self.collect_control_scoped_policy_rules(
            edda::execution::ExecutionHookKind::AfterAction,
            exec_ctx.targets,
        );
        cx.background_executor()
            .spawn(async move {
                let _ = coordinator.evaluate(
                    &exec_req,
                    &policies,
                    &rules,
                    Some(edda::plugin_host::global_plugin_host()),
                );
            })
            .detach();
    }

    pub(super) fn dispatch_control_request(
        &mut self,
        pending: PendingControlRequest,
        cx: &mut Context<Self>,
    ) {
        let meta = ControlMetaContext::from_pending(&pending);
        let PendingControlRequest {
            request: req,
            peer_pid,
            peer_identity,
            origin,
            reply,
            ..
        } = pending;

        if let Some(pid) = peer_pid
            && let Some(ident) = peer_identity.as_ref()
            && ident.process_start_time.is_some()
        {
            let observed = edda::process_supervision::ProcessSupervisor::read_fingerprint(pid);
            if !ident.verify_process_fingerprint(observed).is_verified() {
                let _ = reply.send(ControlResponse::err(
                    "peer process identity verification failed (PID reused or exited)",
                ));
                return;
            }
        }

        let mut resolved_identity = peer_identity.unwrap_or_else(|| {
            edda::identity::ExecutionIdentity::declared(
                format!("ctl:pid:{}", peer_pid.unwrap_or(0)),
                if origin == edda::execution::ExecutionOrigin::McpStdio {
                    edda::identity::ExecutionActorKind::McpClient
                } else {
                    edda::identity::ExecutionActorKind::ControlClient
                },
            )
        });
        if resolved_identity.adapter_id.is_none() {
            resolved_identity.adapter_id = meta.adapter_id.clone();
        }

        // Fast pass-through for discovery/status/wait polling when no evaluation hooks apply.
        if req.is_read_only() && !matches!(req, ControlRequest::Read { .. }) {
            let targets = self.resolve_control_targets(&req, &meta);
            let exec_ctx = ControlExecCtx {
                peer_pid,
                identity: &resolved_identity,
                origin,
                meta: &meta,
                targets: &targets,
            };
            let resp = self.handle_control_request(req, &exec_ctx, cx);
            let _ = reply.send(resp);
            return;
        }

        // Pre-validate ownership, privacy, and control enablement before running any policy hooks.
        let targets = self.resolve_control_targets(&req, &meta);
        if let Err(early_resp) = self.preflight_control_access(&req, peer_pid, &targets) {
            let _ = reply.send(early_resp);
            return;
        }

        let evaluate_tool_call =
            origin == edda::execution::ExecutionOrigin::McpStdio || meta.tool_name.is_some();

        let base_exec_ctx = ControlExecCtx {
            peer_pid,
            identity: &resolved_identity,
            origin,
            meta: &meta,
            targets: &targets,
        };

        let tool_call_req = evaluate_tool_call.then(|| {
            self.build_control_execution_request(
                &req,
                &base_exec_ctx,
                edda::execution::ExecutionHookKind::BeforeToolCall,
                edda::execution::ExecutionAction::ToolCall,
                None,
                None,
            )
        });
        let tool_policies = if tool_call_req.is_some() {
            self.effective_control_minimum_coverage_policies(&targets)
        } else {
            Vec::new()
        };
        let tool_rules = if tool_call_req.is_some() {
            self.collect_control_scoped_policy_rules(
                edda::execution::ExecutionHookKind::BeforeToolCall,
                &targets,
            )
        } else {
            Vec::new()
        };

        let adapter_req = (origin == edda::execution::ExecutionOrigin::McpStdio
            && matches!(req, ControlRequest::Send { .. }))
        .then(|| {
            let adapter_label = meta
                .adapter_id
                .clone()
                .unwrap_or_else(|| resolved_identity.actor_id.to_string());
            let mut adapter_ident = edda::identity::ExecutionIdentity::declared(
                format!("adapter:{adapter_label}"),
                edda::identity::ExecutionActorKind::AgentAdapter,
            );
            adapter_ident.adapter_id = Some(adapter_label);
            self.build_control_execution_request(
                &req,
                &base_exec_ctx,
                edda::execution::ExecutionHookKind::BeforeAdapterActivation,
                edda::execution::ExecutionAction::AdapterActivation,
                Some(adapter_ident),
                Some(edda::execution::ExecutionOrigin::AgentHook),
            )
        });
        let adapter_policies = if adapter_req.is_some() {
            self.effective_control_minimum_coverage_policies(&targets)
        } else {
            Vec::new()
        };
        let adapter_rules = if adapter_req.is_some() {
            self.collect_control_scoped_policy_rules(
                edda::execution::ExecutionHookKind::BeforeAdapterActivation,
                &targets,
            )
        } else {
            Vec::new()
        };

        let (op_exec_req, legacy_policy_req, is_propose) = match &req {
            ControlRequest::Send { pane_id, text } => {
                let target = PaneId(*pane_id);
                let exec_req = self.build_control_execution_request(
                    &req,
                    &base_exec_ctx,
                    edda::execution::ExecutionHookKind::BeforeExternalWrite,
                    edda::execution::ExecutionAction::ExternalWrite,
                    None,
                    None,
                );
                let legacy_req = edda::policy::PolicyEvaluationRequest {
                    hook: edda::policy::PolicyHookKind::BeforeExternalWrite,
                    source: if origin == edda::execution::ExecutionOrigin::McpStdio {
                        edda::policy::WriteSource::Mcp
                    } else {
                        edda::policy::WriteSource::ControlApi
                    },
                    target_digest: self.current_target_digest(&[target]),
                    targets: self.build_protection_targets(&[target]),
                    payload_hash: edda::policy::PolicyEvaluationRequest::hash_payload(
                        text.as_bytes(),
                    ),
                    payload_bytes: text.len(),
                    paste_scan: Some(edda::policy::scan_and_format_paste_preview(text)),
                    has_running_process: false,
                    explicit_broadcast_opt_in: false,
                    has_protected_grant: self.pane_allows_protected_write(target),
                    protection_change: None,
                    command_preview: None,
                    shell_capable_preexec: false,
                    plugin_id_actor: meta.adapter_id.clone(),
                };
                (Some(exec_req), Some(legacy_req), false)
            }
            ControlRequest::ProposeSend { pane_id, text, .. } => {
                let target = PaneId(*pane_id);
                let exec_req = self.build_control_execution_request(
                    &req,
                    &base_exec_ctx,
                    edda::execution::ExecutionHookKind::BeforeAgentAction,
                    edda::execution::ExecutionAction::AgentAction,
                    None,
                    None,
                );
                let legacy_req = edda::policy::PolicyEvaluationRequest {
                    hook: edda::policy::PolicyHookKind::BeforeAgentWrite,
                    source: edda::policy::WriteSource::AgentProposal,
                    target_digest: self.current_target_digest(&[target]),
                    targets: self.build_protection_targets(&[target]),
                    payload_hash: edda::policy::PolicyEvaluationRequest::hash_payload(
                        text.as_bytes(),
                    ),
                    payload_bytes: text.len(),
                    paste_scan: Some(edda::policy::scan_and_format_paste_preview(text)),
                    has_running_process: false,
                    explicit_broadcast_opt_in: false,
                    has_protected_grant: false,
                    protection_change: None,
                    command_preview: None,
                    shell_capable_preexec: false,
                    plugin_id_actor: meta.adapter_id.clone(),
                };
                (Some(exec_req), Some(legacy_req), true)
            }
            ControlRequest::SpawnTab { group, cmd, .. } => {
                let group_name = group.as_deref().map(str::trim).filter(|s| !s.is_empty());
                let target_group_protected = targets.any_protected
                    || group_name.is_some_and(|name| {
                        self.tab_groups
                            .iter()
                            .find(|g| g.name == name)
                            .is_some_and(|g| g.default_protected)
                            || self
                                .config
                                .groups
                                .get(name)
                                .and_then(|g| g.default_protected)
                                .unwrap_or(false)
                    });
                let prot_origin = if target_group_protected {
                    edda::protection::ProtectionOrigin::GroupDefault
                } else {
                    edda::protection::ProtectionOrigin::None
                };
                let cmd_trimmed = cmd.as_deref().map(str::trim).filter(|s| !s.is_empty());
                let exec_req = self.build_control_execution_request(
                    &req,
                    &base_exec_ctx,
                    edda::execution::ExecutionHookKind::BeforeProcessSpawn,
                    edda::execution::ExecutionAction::ProcessSpawn,
                    None,
                    None,
                );
                let legacy_req = cmd_trimmed.map(|cmd_str| {
                    build_spawn_cmd_policy_req(
                        target_group_protected,
                        prot_origin,
                        self.window_id,
                        self.protection_epoch,
                        cmd_str,
                    )
                });
                (Some(exec_req), legacy_req, false)
            }
            ControlRequest::SpawnSplit { cmd, .. } => {
                let cmd_trimmed = cmd.as_deref().map(str::trim).filter(|s| !s.is_empty());
                let exec_req = self.build_control_execution_request(
                    &req,
                    &base_exec_ctx,
                    edda::execution::ExecutionHookKind::BeforeProcessSpawn,
                    edda::execution::ExecutionAction::ProcessSpawn,
                    None,
                    None,
                );
                let legacy_req = cmd_trimmed.map(|cmd_str| {
                    let target_eff = targets
                        .panes
                        .first()
                        .and_then(|pid| self.tabs.iter().find(|t| t.root.contains(*pid)))
                        .map(|t| self.tab_protection_for(t))
                        .unwrap_or(targets.primary_protection);
                    build_spawn_cmd_policy_req(
                        target_eff.protected,
                        target_eff.origin,
                        self.window_id,
                        self.protection_epoch,
                        cmd_str,
                    )
                });
                (Some(exec_req), legacy_req, false)
            }
            _ => (None, None, false),
        };

        let op_policies = if op_exec_req.is_some() {
            self.effective_control_minimum_coverage_policies(&targets)
        } else {
            Vec::new()
        };
        let op_rules = op_exec_req
            .as_ref()
            .map(|r| self.collect_control_scoped_policy_rules(r.hook, &targets))
            .unwrap_or_default();

        let prepared = PreparedControlEval {
            tool_call_req,
            tool_policies,
            tool_rules,
            op_exec_req,
            op_policies,
            op_rules,
            adapter_req,
            adapter_policies,
            adapter_rules,
            legacy_policy_req,
            policy_settings: self.policy_host_settings(),
            is_propose,
        };

        let needs_plugin_eval = (prepared.tool_call_req.is_some()
            && self
                .execution_coordinator
                .is_hook_interested(edda::execution::ExecutionHookKind::BeforeToolCall))
            || (prepared.adapter_req.is_some()
                && self.execution_coordinator.is_hook_interested(
                    edda::execution::ExecutionHookKind::BeforeAdapterActivation,
                ))
            || prepared
                .op_exec_req
                .as_ref()
                .is_some_and(|r| self.execution_coordinator.is_hook_interested(r.hook))
            || prepared
                .legacy_policy_req
                .as_ref()
                .is_some_and(|r| self.has_consented_policy_plugin(r.hook));

        // Fast local-only evaluation first (never touches PluginHost on GPUI thread).
        let local_outcome = run_prepared_control_eval(&self.execution_coordinator, &prepared, None);
        if local_outcome.decision == edda::execution::ExecutionDecision::Deny
            || (!needs_plugin_eval
                && local_outcome.decision != edda::execution::ExecutionDecision::Allow)
        {
            let exec_ctx = ControlExecCtx {
                peer_pid,
                identity: &resolved_identity,
                origin,
                meta: &meta,
                targets: &targets,
            };
            let resp = self.finish_control_after_eval(req, &exec_ctx, local_outcome, cx);
            let _ = reply.send(resp);
            return;
        }

        if !needs_plugin_eval {
            let exec_ctx = ControlExecCtx {
                peer_pid,
                identity: &resolved_identity,
                origin,
                meta: &meta,
                targets: &targets,
            };
            let resp = self.finish_control_after_eval(req, &exec_ctx, local_outcome, cx);
            let _ = reply.send(resp);
            return;
        }

        // Offload all PluginHost RPCs off the GPUI thread cleanly, then revalidate TOCTOU on return.
        let expected_epoch = self.protection_epoch;
        let expected_policy_rev = self.execution_coordinator.policy_revision();
        let expected_digest = self.current_target_digest(&targets.panes);
        let coordinator = Arc::clone(&self.execution_coordinator);

        cx.spawn(async move |this, cx| {
            let outcome = cx
                .background_executor()
                .spawn(async move {
                    run_prepared_control_eval(
                        &coordinator,
                        &prepared,
                        Some(edda::plugin_host::global_plugin_host()),
                    )
                })
                .await;

            let resp = this
                .update(cx, |app, cx| {
                    let live_targets = app.resolve_control_targets(&req, &meta);
                    if app.protection_epoch != expected_epoch
                        || app.execution_coordinator.policy_revision() != expected_policy_rev
                        || app.current_target_digest(&live_targets.panes) != expected_digest
                    {
                        return app.control_requires_confirmation_response(
                            "target protection or policy changed during evaluation",
                            None,
                        );
                    }
                    if let Err(early_resp) =
                        app.preflight_control_access(&req, peer_pid, &live_targets)
                    {
                        return early_resp;
                    }
                    let exec_ctx = ControlExecCtx {
                        peer_pid,
                        identity: &resolved_identity,
                        origin,
                        meta: &meta,
                        targets: &live_targets,
                    };
                    app.finish_control_after_eval(req, &exec_ctx, outcome, cx)
                })
                .unwrap_or_else(|_| ControlResponse::err("edda window closed"));
            let _ = reply.send(resp);
        })
        .detach();
    }

    fn preflight_control_access(
        &self,
        req: &ControlRequest,
        peer_pid: Option<u32>,
        targets: &ResolvedControlTargets,
    ) -> Result<(), ControlResponse> {
        match req {
            ControlRequest::Send { pane_id, .. } => {
                let target = PaneId(*pane_id);
                check_pane_ownership_then_access(
                    self.panes.contains_key(&target),
                    self.can_send_pane_for(target, peer_pid),
                    target.0,
                    || {
                        let hint = crate::i18n::strings(self.language()).ctl_mcp_disabled_hint;
                        format!("pane {} is private ({hint})", target.0)
                    },
                )?;
            }
            ControlRequest::ProposeSend { pane_id, .. } => {
                let target = PaneId(*pane_id);
                check_pane_ownership_then_access(
                    self.panes.contains_key(&target),
                    self.can_read_pane_for(target, peer_pid)
                        || self.can_send_pane_for(target, peer_pid),
                    target.0,
                    || {
                        format!(
                            "pane {} is private (share pane as ReadOnly or ReadWrite to propose commands)",
                            target.0
                        )
                    },
                )?;
            }
            ControlRequest::Read { .. } => {
                let Some(&target) = targets.panes.first() else {
                    return Err(ControlResponse::err("no active pane"));
                };
                check_pane_ownership_then_access(
                    self.panes.contains_key(&target),
                    self.can_read_pane_for(target, peer_pid),
                    target.0,
                    || {
                        let hint = crate::i18n::strings(self.language()).ctl_mcp_disabled_hint;
                        format!("pane {} is private ({hint})", target.0)
                    },
                )?;
            }
            ControlRequest::SpawnTab { .. } => {
                if !self.config.control.allow_spawn {
                    return Err(ControlResponse::err(
                        "spawning tabs is disabled in [control]",
                    ));
                }
            }
            ControlRequest::SpawnSplit { .. } => {
                if !self.config.control.allow_spawn {
                    return Err(ControlResponse::err(
                        "spawning splits is disabled in [control]",
                    ));
                }
                let Some(&target) = targets.panes.first() else {
                    return Err(ControlResponse::err("no active pane to split"));
                };
                if !self.tabs.iter().any(|t| t.root.contains(target)) {
                    return Err(ControlResponse::err(format!("pane {} not found", target.0)));
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn finish_control_after_eval(
        &mut self,
        req: ControlRequest,
        exec_ctx: &ControlExecCtx<'_>,
        outcome: ControlEvalOutcome,
        cx: &mut Context<Self>,
    ) -> ControlResponse {
        self.record_control_audit(
            edda::audit::AuditEventKind::ExecutionEvaluated,
            (
                Some(outcome.hook),
                Some(outcome.action),
                Some(outcome.decision),
                Some(outcome.coverage),
            ),
            exec_ctx,
            outcome.reason.clone(),
        );

        match outcome.decision {
            edda::execution::ExecutionDecision::Deny => {
                let default_msg = match outcome.hook {
                    edda::execution::ExecutionHookKind::BeforeToolCall => {
                        "MCP tool call denied by policy"
                    }
                    edda::execution::ExecutionHookKind::BeforeAdapterActivation => {
                        "adapter activation blocked by execution policy"
                    }
                    edda::execution::ExecutionHookKind::BeforeAgentAction => {
                        "agent proposal blocked by execution policy"
                    }
                    edda::execution::ExecutionHookKind::BeforeProcessSpawn => {
                        "process spawn blocked by execution policy"
                    }
                    _ => "external write blocked by execution policy",
                };
                return ControlResponse::protected_denied(
                    outcome.reason.unwrap_or_else(|| default_msg.to_owned()),
                );
            }
            edda::execution::ExecutionDecision::Confirm => {
                let default_msg = match outcome.hook {
                    edda::execution::ExecutionHookKind::BeforeToolCall => {
                        "MCP tool call requires human confirmation"
                    }
                    edda::execution::ExecutionHookKind::BeforeAdapterActivation => {
                        "adapter activation requires human confirmation"
                    }
                    edda::execution::ExecutionHookKind::BeforeAgentAction => {
                        "agent proposal requires human confirmation"
                    }
                    edda::execution::ExecutionHookKind::BeforeProcessSpawn => {
                        "process spawn requires human confirmation"
                    }
                    _ => "external write requires human confirmation",
                };
                let reason = outcome.reason.unwrap_or_else(|| default_msg.to_owned());
                let pending_id = self.control_server.as_ref().map(|srv| {
                    let pid = srv.register_pending_confirmation(
                        &reason,
                        std::time::Duration::from_secs(120),
                    );
                    let _ = srv.pending_confirmation_status(&pid);
                    pid
                });
                if let Some(ref pid_str) = pending_id
                    && let (Some(eval_req), Some(eval_verdict)) =
                        (outcome.exec_request, outcome.exec_verdict)
                {
                    let target_panes = exec_ctx.targets.panes.clone();
                    let source = super::ControlOperationSource {
                        peer_pid: exec_ctx.peer_pid,
                        identity: exec_ctx.identity.clone(),
                        origin: exec_ctx.origin,
                        meta: exec_ctx.meta.clone(),
                    };
                    self.enqueue_pending_operation(
                        eval_req,
                        eval_verdict,
                        (
                            format!(
                                "Confirm {} ({})",
                                exec_ctx.meta.operation, exec_ctx.meta.origin_label
                            ),
                            reason.clone(),
                            exec_ctx
                                .meta
                                .args_preview
                                .clone()
                                .unwrap_or_else(|| req.op_name().to_owned()),
                            target_panes,
                        ),
                        super::PendingOperationKind::ControlOperation {
                            pending_id: pid_str.clone(),
                            request: Box::new(req),
                            source: Box::new(source),
                        },
                        cx,
                    );
                }
                let resp =
                    self.control_requires_confirmation_response(reason, pending_id.as_deref());
                let _ = resp.pending_id();
                return resp;
            }
            edda::execution::ExecutionDecision::Allow => {}
        }

        let after_action = match &req {
            ControlRequest::Read { .. } => edda::execution::ExecutionAction::ToolCall,
            ControlRequest::Send { .. } => edda::execution::ExecutionAction::ExternalWrite,
            ControlRequest::ProposeSend { .. } => edda::execution::ExecutionAction::AgentAction,
            ControlRequest::SpawnTab { .. } | ControlRequest::SpawnSplit { .. } => {
                edda::execution::ExecutionAction::ProcessSpawn
            }
            _ => edda::execution::ExecutionAction::ToolCall,
        };
        let req_snapshot = self
            .execution_coordinator
            .is_hook_interested(edda::execution::ExecutionHookKind::AfterAction)
            .then(|| req.clone());
        let resp = self.handle_control_request(req, exec_ctx, cx);
        if matches!(resp, ControlResponse::Ok { .. })
            && let Some(ref snap) = req_snapshot
        {
            self.emit_control_after_action(after_action, exec_ctx, snap, cx);
        }
        resp
    }

    fn finish_control_send(
        &mut self,
        target: PaneId,
        text: &str,
        peer_pid: Option<u32>,
    ) -> ControlResponse {
        let Some(session) = self.panes.get(&target) else {
            return ControlResponse::err(format!("pane {} not found", target.0));
        };
        if let Err(error) = session.try_write_input(text.as_bytes()) {
            return ControlResponse::err(format!("pane {}: {error}", target.0));
        }
        self.record_agent_audit(
            peer_pid,
            "send",
            format!("pane #{} ({}B)", target.0, text.len()),
        );
        ControlResponse::ok(json!({ "pane_id": target.0, "bytes": text.len() }))
    }

    pub(crate) fn resolve_control_confirm_status(
        srv: &ControlServer,
        pending_id: &str,
        res: super::state::ControlConfirmResolution,
        detail: Option<String>,
    ) -> bool {
        let tag = match res {
            super::state::ControlConfirmResolution::Approved => "\"approved\"",
            super::state::ControlConfirmResolution::Cancelled => "\"cancelled\"",
            super::state::ControlConfirmResolution::Denied => "\"denied\"",
            super::state::ControlConfirmResolution::Expired => "\"expired\"",
            super::state::ControlConfirmResolution::Invalidated => "\"invalidated\"",
        };
        if let Ok(status) = serde_json::from_str(tag) {
            srv.resolve_pending_confirmation(pending_id, status, detail)
        } else {
            false
        }
    }

    pub(crate) fn execute_confirmed_control_operation(
        &mut self,
        pending_id: String,
        req: ControlRequest,
        source: super::ControlOperationSource,
        _token: edda::execution::HumanAuthorizationToken,
        cx: &mut Context<Self>,
    ) {
        let targets = self.resolve_control_targets(&req, &source.meta);
        let exec_ctx = ControlExecCtx {
            peer_pid: source.peer_pid,
            identity: &source.identity,
            origin: source.origin,
            meta: &source.meta,
            targets: &targets,
        };
        let after_action = match &req {
            ControlRequest::Read { .. } => edda::execution::ExecutionAction::ToolCall,
            ControlRequest::Send { .. } => edda::execution::ExecutionAction::ExternalWrite,
            ControlRequest::ProposeSend { .. } => edda::execution::ExecutionAction::AgentAction,
            ControlRequest::SpawnTab { .. } | ControlRequest::SpawnSplit { .. } => {
                edda::execution::ExecutionAction::ProcessSpawn
            }
            _ => edda::execution::ExecutionAction::ToolCall,
        };
        let req_snapshot = self
            .execution_coordinator
            .is_hook_interested(edda::execution::ExecutionHookKind::AfterAction)
            .then(|| req.clone());
        let resp = self.handle_control_request(req, &exec_ctx, cx);
        let ok = matches!(resp, ControlResponse::Ok { .. });
        if ok && let Some(ref snap) = req_snapshot {
            self.emit_control_after_action(after_action, &exec_ctx, snap, cx);
        }
        if let Some(srv) = &self.control_server {
            let (status, detail) = match resp {
                ControlResponse::Ok { .. } => (
                    super::state::ControlConfirmResolution::Approved,
                    Some("confirmed and executed by host user".to_owned()),
                ),
                ControlResponse::Error { error, .. } => {
                    (super::state::ControlConfirmResolution::Denied, Some(error))
                }
            };
            Self::resolve_control_confirm_status(srv, &pending_id, status, detail);
        }
    }

    fn finish_control_propose_send(
        &mut self,
        target: PaneId,
        text: String,
        reason: Option<String>,
        peer_pid: Option<u32>,
        cx: &mut Context<Self>,
    ) -> ControlResponse {
        let eff = self.pane_protection(target);
        let target_digest = self.current_target_digest(&[target]);
        let payload_hash = super::grants::proposal_payload_hash(&text);
        let agent_name = peer_pid.and_then(crate::control::resolve_peer_name);
        let (redacted_text, redacted_reason) = redact_proposal_payload(&text, reason.as_deref());
        let preview = redacted_text.trim().to_owned();
        self.pending_proposals.insert(
            target,
            PaneProposal {
                text,
                reason,
                agent_name: agent_name.clone(),
                is_protected: eff.protected,
                protection_origin: eff.origin,
                target_digest,
                payload_hash,
            },
        );
        if let Some((tab_idx, tab)) = self
            .tabs
            .iter_mut()
            .enumerate()
            .find(|(_, t)| t.root.contains(target))
            && tab_idx != self.active_tab
        {
            tab.needs_attention = true;
        }
        if let Some(srv) = &self.control_server {
            srv.publish_event(
                "pane.proposal",
                json!({
                    "pane_id": target.0,
                    "text": redacted_text,
                    "reason": redacted_reason,
                    "agent": agent_name,
                    "protected": eff.protected,
                    "protection_origin": eff.origin,
                }),
            );
        }
        let s = crate::i18n::strings(self.language());
        let who = agent_name.as_deref().unwrap_or(s.agent_fallback);
        let audit_detail = match redacted_reason.as_deref() {
            Some(r) if !r.trim().is_empty() => {
                format!("pane #{}: {preview} ({})", target.0, r.trim())
            }
            _ => format!("pane #{}: {preview}", target.0),
        };
        self.record_agent_audit(peer_pid, "propose", audit_detail);
        self.show_toast(format!("⚡ {} ({who}): {preview}", s.proposal_prefix), cx);
        ControlResponse::ok(json!({
            "pane_id": target.0,
            "proposed": true,
            "pending_approval": true,
            "protected": eff.protected,
            "protection_origin": eff.origin,
        }))
    }

    fn finish_control_spawn_tab(
        &mut self,
        plan: ControlSpawnPlan,
        cx: &mut Context<Self>,
    ) -> ControlResponse {
        let ControlSpawnPlan {
            dir,
            command,
            group_name,
            color,
            share,
            peer_pid,
            identity,
            origin,
            meta,
        } = plan;
        let cmd_ref = command
            .as_ref()
            .map(|(prog, args)| (prog.as_str(), args.as_slice()));
        let pane_id = match self.spawn_control_pty_target(
            &dir,
            cmd_ref,
            group_name.as_deref(),
            &identity,
            origin,
            &meta,
        ) {
            Ok(id) => id,
            Err(resp) => return resp,
        };
        if share {
            let mut grant = tieline::Grant::permanent(tieline::CapabilityScope::ReadWrite);
            if let Some(pid) = peer_pid {
                grant = grant.with_pid(pid);
                let name =
                    crate::control::resolve_peer_name(pid).unwrap_or_else(|| format!("pid:{pid}"));
                self.pane_owners.insert(pane_id, (pid, name));
            }
            self.pane_grants.set(pane_id.0.to_string(), grant);
            self.has_pane_grants = true;
        }
        let group_id = group_name.map(|name| {
            if let Some(existing) = self.tab_groups.iter().find(|g| g.name == name) {
                existing.id
            } else {
                let gid = self.alloc_id();
                let color_idx = color
                    .unwrap_or((self.tab_groups.len() as u8) % TAB_GROUP_COLOR_COUNT)
                    % TAB_GROUP_COLOR_COUNT;
                let default_protected = self
                    .config
                    .groups
                    .get(&name)
                    .and_then(|g| g.default_protected)
                    .unwrap_or(false);
                self.tab_groups.push(TabGroup {
                    profile: None,
                    id: gid,
                    name,
                    color_idx,
                    collapsed: false,
                    default_protected,
                });
                gid
            }
        });
        if let Some(gid) = group_id
            && let Some(g) = self.tab_groups.iter_mut().find(|g| g.id == gid)
        {
            g.collapsed = false;
        }
        let tab_id = self.alloc_id();
        let insert_at = group_id
            .and_then(|gid| self.tabs.iter().rposition(|t| t.group_id == Some(gid)))
            .map_or(self.tabs.len(), |last| last + 1);
        self.tabs.insert(
            insert_at,
            Tab {
                keep_alive: false,
                id: tab_id,
                root: PaneNode::Leaf(pane_id),
                focused_pane: pane_id,
                zoomed: false,
                is_working: false,
                title_activity: Default::default(),
                needs_attention: false,
                progress: None,
                custom_title: None,
                active_process: None,
                group_id,
                protection_override: edda::protection::ProtectionOverride::Inherit,
                protection_origin_hint: edda::protection::ProtectionOrigin::None,
            },
        );
        self.sync_tab_panes_daemon_protection(insert_at);
        self.bump_protection_epoch();
        // An agent opening a terminal must not redirect the user's typing.
        if self.tabs.len() > 1 && insert_at <= self.active_tab {
            self.active_tab += 1;
        }
        self.record_agent_audit(
            peer_pid,
            "spawn_tab",
            format!("pane #{} (tab {})", pane_id.0, insert_at + 1),
        );
        self.bump_layout_version();
        self.sync_titlebar(cx);
        cx.notify();
        ControlResponse::ok(json!({
            "pane_id": pane_id.0,
            "tab_index": insert_at,
            "shared": share,
        }))
    }

    fn finish_control_spawn_split(
        &mut self,
        args: ControlSpawnSplitArgs,
        cx: &mut Context<Self>,
    ) -> ControlResponse {
        let ControlSpawnSplitArgs {
            axis,
            pane_id,
            cwd,
            cmd,
            share,
            peer_pid,
            identity,
            origin,
            meta,
        } = args;
        let split_axis = match axis.as_str() {
            "down" | "vertical" => SplitAxis::Vertical,
            _ => SplitAxis::Horizontal,
        };
        let Some(target) = pane_id.map(PaneId).or_else(|| self.active_pane_id()) else {
            return ControlResponse::err("no active pane to split");
        };
        let Some(tab_idx) = self.tabs.iter().position(|t| t.root.contains(target)) else {
            return ControlResponse::err(format!("pane {} not found", target.0));
        };
        let target_eff = self.tab_protection(tab_idx);
        let group_name = self.tabs[tab_idx]
            .group_id
            .and_then(|gid| self.tab_groups.iter().find(|g| g.id == gid))
            .map(|g| g.name.clone());
        let dir = cwd
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .or_else(|| self.panes.get(&target).and_then(PtySession::current_cwd))
            .unwrap_or_else(|| self.active_cwd());
        let command = self.resolve_control_command(cmd.as_deref());
        let cmd_ref = command
            .as_ref()
            .map(|(prog, argv)| (prog.as_str(), argv.as_slice()));
        let split_id = SplitId(self.alloc_id());
        let new_pane = match self.spawn_control_pty_target(
            &dir,
            cmd_ref,
            group_name.as_deref(),
            &identity,
            origin,
            &meta,
        ) {
            Ok(id) => id,
            Err(resp) => return resp,
        };
        if share {
            let mut grant = tieline::Grant::permanent(tieline::CapabilityScope::ReadWrite);
            if let Some(pid) = peer_pid {
                grant = grant.with_pid(pid);
                let name =
                    crate::control::resolve_peer_name(pid).unwrap_or_else(|| format!("pid:{pid}"));
                self.pane_owners.insert(new_pane, (pid, name));
            }
            self.pane_grants.set(new_pane.0.to_string(), grant);
            self.has_pane_grants = true;
        }
        let split_ok = self.tabs.get_mut(tab_idx).is_some_and(|tab| {
            if tab.root.split(target, split_axis, split_id, new_pane) {
                tab.zoomed = false;
                true
            } else {
                false
            }
        });
        if !split_ok {
            self.cleanup_pane(new_pane);
            return ControlResponse::err(format!("failed to split pane {}", target.0));
        }
        self.sync_daemon_pane_protection(new_pane, target_eff);
        self.bump_protection_epoch();
        self.record_agent_audit(
            peer_pid,
            "spawn_split",
            format!("pane #{} ← #{}", new_pane.0, target.0),
        );
        self.bump_layout_version();
        self.sync_titlebar(cx);
        cx.notify();
        ControlResponse::ok(json!({
            "pane_id": new_pane.0,
            "tab_index": tab_idx,
            "shared": share,
        }))
    }

    pub(super) fn handle_control_request(
        &mut self,
        req: ControlRequest,
        exec_ctx: &ControlExecCtx<'_>,
        cx: &mut Context<Self>,
    ) -> ControlResponse {
        use serde_json::json;
        let peer_pid = exec_ctx.peer_pid;
        let meta = exec_ctx.meta;
        let targets = exec_ctx.targets;

        match req {
            ControlRequest::Describe => {
                let ws = self.active_cwd().to_string_lossy().into_owned();
                let manifest = crate::control::edda_manifest(Some(ws));
                let protected_tabs = (0..self.tabs.len())
                    .filter(|&i| self.tab_protection(i).protected)
                    .count();
                ControlResponse::ok(json!({
                    "manifest": manifest,
                    "compact": manifest.to_compact_text(),
                    "any_protected": protected_tabs > 0,
                    "protected_tabs": protected_tabs,
                }))
            }
            ControlRequest::List => {
                let mut accessible = Vec::new();
                let mut private_count = 0usize;
                for (tab_idx, tab) in self.tabs.iter().enumerate() {
                    let group_name = tab
                        .group_id
                        .and_then(|gid| self.tab_group(gid))
                        .map(|g| g.name.clone());
                    let mut pane_ids = Vec::new();
                    tab.root.for_each_leaf(&mut |id| pane_ids.push(id));
                    for pane_id in pane_ids {
                        if !self.can_read_pane_for(pane_id, peer_pid)
                            && !self.can_send_pane_for(pane_id, peer_pid)
                        {
                            private_count += 1;
                            continue;
                        }
                        let title = self
                            .snapshots
                            .get(&pane_id)
                            .map(|s| s.title.clone())
                            .unwrap_or_default();
                        let cwd = self
                            .panes
                            .get(&pane_id)
                            .and_then(PtySession::current_cwd)
                            .map(|p| p.to_string_lossy().into_owned());
                        let activity =
                            self.panes
                                .get(&pane_id)
                                .map_or("idle", |s| match s.activity_state() {
                                    PaneActivity::Idle => "idle",
                                    PaneActivity::Working => "working",
                                    PaneActivity::NeedsAttention => "needs_attention",
                                });
                        let eff = self.tab_protection(tab_idx);
                        accessible.push(json!({
                            "pane_id": pane_id.0,
                            "tab_index": tab_idx,
                            "active": tab_idx == self.active_tab && tab.focused_pane == pane_id,
                            "title": title,
                            "cwd": cwd,
                            "group": group_name,
                            "shared": self.pane_grant_scope(pane_id) != tieline::CapabilityScope::None,
                            "scope": self.pane_grant_scope(pane_id),
                            "allow_protected": self.pane_allows_protected_write(pane_id),
                            "protected": eff.protected,
                            "protection_origin": eff.origin,
                            "activity": activity,
                        }));
                    }
                }
                ControlResponse::ok(json!({
                    "panes": accessible,
                    "private_panes": private_count,
                }))
            }
            ControlRequest::Read {
                pane_id,
                lines,
                redact,
                cursor,
                max_bytes,
            } => {
                let Some(target) = pane_id
                    .map(PaneId)
                    .or_else(|| targets.panes.first().copied())
                else {
                    return ControlResponse::err("no active pane");
                };
                let Some(session) = self.panes.get(&target) else {
                    return ControlResponse::err(format!("pane {} not found", target.0));
                };
                if let Err(resp) = check_pane_ownership_then_access(
                    true,
                    self.can_read_pane_for(target, peer_pid),
                    target.0,
                    || {
                        let hint = crate::i18n::strings(self.language()).ctl_mcp_disabled_hint;
                        format!("pane {} is private ({hint})", target.0)
                    },
                ) {
                    return resp;
                }
                let (raw, base_cursor) = session.recent_text_with_cursor(lines);
                let raw_lines: Vec<String> = raw.lines().map(str::to_owned).collect();
                let delta = tieline::slice_delta_lines(
                    &raw_lines,
                    base_cursor,
                    cursor,
                    max_bytes.unwrap_or(0),
                );
                let (text, redacted_count) = if redact {
                    redact_secrets(&delta.text)
                } else {
                    (delta.text, 0)
                };
                let eff = self.pane_protection(target);
                self.record_agent_audit(peer_pid, "read", format!("pane #{} ({lines}L)", target.0));
                ControlResponse::ok(json!({
                    "pane_id": target.0,
                    "text": text,
                    "cursor": delta.next_cursor,
                    "truncated": delta.truncated,
                    "redacted_secrets": redacted_count,
                    "protected": eff.protected,
                    "protection_origin": eff.origin,
                }))
            }
            ControlRequest::Status { pane_id } => {
                let Some(target) = pane_id
                    .map(PaneId)
                    .or_else(|| targets.panes.first().copied())
                else {
                    return ControlResponse::err("no active pane");
                };
                let Some(session) = self.panes.get(&target) else {
                    return ControlResponse::err(format!("pane {} not found", target.0));
                };
                if let Err(resp) = check_pane_ownership_then_access(
                    true,
                    self.can_read_pane_for(target, peer_pid),
                    target.0,
                    || format!("pane {} is private", target.0),
                ) {
                    return resp;
                }
                let snap = self.snapshots.get(&target).map(|s| s.as_ref());
                let live = session.live_status(snap, false);
                let status_str = match live {
                    crate::pty::PaneLiveStatus::Working { .. } => "working",
                    crate::pty::PaneLiveStatus::NeedsInput { .. } => "needs_input",
                    crate::pty::PaneLiveStatus::Failed { .. } => "failed",
                    crate::pty::PaneLiveStatus::Done => "done",
                    crate::pty::PaneLiveStatus::Idle => "idle",
                };
                let eff = self.pane_protection(target);
                let shell_cap = self.shell_capability_for_pane(target);
                let (tail, _) = redact_secrets(&session.recent_plain_text(12));
                let fidelity = shell_cap.map(|c| match c.osc133_preexec {
                    crate::pty::TelemetryFidelity::Exact => "exact",
                    crate::pty::TelemetryFidelity::Partial => "partial",
                    crate::pty::TelemetryFidelity::None => "none",
                });
                let transport = shell_cap.map(|c| match c.transport {
                    crate::pty::ShellTransport::Zsh => "zsh",
                    crate::pty::ShellTransport::Bash => "bash",
                    crate::pty::ShellTransport::Fish => "fish",
                    crate::pty::ShellTransport::Pwsh => "pwsh",
                    crate::pty::ShellTransport::Cmd => "cmd",
                    crate::pty::ShellTransport::Ssh => "ssh",
                    crate::pty::ShellTransport::Wsl => "wsl",
                    crate::pty::ShellTransport::Tmux => "tmux",
                    crate::pty::ShellTransport::Unknown => "unknown",
                });
                ControlResponse::ok(json!({
                    "pane_id": target.0,
                    "status": status_str,
                    "tail": tail,
                    "protected": eff.protected,
                    "protection_origin": eff.origin,
                    "shell_transport": transport,
                    "telemetry_fidelity": fidelity,
                    "can_prevent_command_exec": shell_cap.is_some_and(|c| c.can_prevent_command_exec),
                }))
            }
            ControlRequest::Wait { .. } => {
                ControlResponse::err("wait is handled on the control worker")
            }
            ControlRequest::Send { pane_id, text } => {
                let target = PaneId(pane_id);
                if let Err(resp) = check_pane_ownership_then_access(
                    self.panes.contains_key(&target),
                    self.can_send_pane_for(target, peer_pid),
                    target.0,
                    || {
                        let hint = crate::i18n::strings(self.language()).ctl_mcp_disabled_hint;
                        format!("pane {} is private ({hint})", target.0)
                    },
                ) {
                    return resp;
                }
                self.finish_control_send(target, &text, peer_pid)
            }
            ControlRequest::ProposeSend {
                pane_id,
                text,
                reason,
            } => {
                let target = PaneId(pane_id);
                if let Err(resp) = check_pane_ownership_then_access(
                    self.panes.contains_key(&target),
                    self.can_read_pane_for(target, peer_pid)
                        || self.can_send_pane_for(target, peer_pid),
                    target.0,
                    || {
                        format!(
                            "pane {} is private (share pane as ReadOnly or ReadWrite to propose commands)",
                            target.0
                        )
                    },
                ) {
                    return resp;
                }
                self.finish_control_propose_send(target, text, reason, peer_pid, cx)
            }
            ControlRequest::SpawnTab {
                group,
                color,
                cwd,
                cmd,
                share,
            } => {
                if !self.config.control.allow_spawn {
                    return ControlResponse::err("spawning tabs is disabled in [control]");
                }
                let group_name = group
                    .as_deref()
                    .map(|name| name.trim().to_owned())
                    .filter(|name| !name.is_empty());
                let dir = cwd
                    .map(PathBuf::from)
                    .filter(|p| p.is_dir())
                    .unwrap_or_else(|| self.active_cwd());
                let command = self.resolve_control_command(cmd.as_deref());
                self.finish_control_spawn_tab(
                    ControlSpawnPlan {
                        dir,
                        command,
                        group_name,
                        color,
                        share,
                        peer_pid,
                        identity: exec_ctx.identity.clone(),
                        origin: exec_ctx.origin,
                        meta: meta.clone(),
                    },
                    cx,
                )
            }
            ControlRequest::SpawnSplit {
                axis,
                pane_id,
                cwd,
                cmd,
                share,
            } => {
                if !self.config.control.allow_spawn {
                    return ControlResponse::err("spawning splits is disabled in [control]");
                }
                let target = pane_id
                    .map(PaneId)
                    .or_else(|| targets.panes.first().copied());
                let Some(target) = target else {
                    return ControlResponse::err("no active pane to split");
                };
                if !self.tabs.iter().any(|t| t.root.contains(target)) {
                    return ControlResponse::err(format!("pane {} not found", target.0));
                }
                self.finish_control_spawn_split(
                    ControlSpawnSplitArgs {
                        axis,
                        pane_id: Some(target.0),
                        cwd,
                        cmd,
                        share,
                        peer_pid,
                        identity: exec_ctx.identity.clone(),
                        origin: exec_ctx.origin,
                        meta: meta.clone(),
                    },
                    cx,
                )
            }
            ControlRequest::Notify { pane_id, message } => {
                let notify_panes: Vec<PaneId> = if let Some(pid) = pane_id {
                    vec![PaneId(pid)]
                } else {
                    targets.panes.clone()
                };
                for pid in notify_panes {
                    if let Some((idx, tab)) = self
                        .tabs
                        .iter_mut()
                        .enumerate()
                        .find(|(_, t)| t.root.contains(pid))
                        && idx != self.active_tab
                    {
                        tab.needs_attention = true;
                        self.sync_titlebar(cx);
                    }
                }
                self.show_toast(message, cx);
                ControlResponse::ok(json!({ "notified": true }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{check_pane_ownership_then_access, redact_proposal_payload};
    use crate::control::ControlResponse;

    #[test]
    fn propose_send_redacts_secrets_from_text_and_reason() {
        let (text, reason) = redact_proposal_payload(
            "export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            Some("Using SECRET_KEY=supersecretvalue123"),
        );
        assert!(!text.contains("wJalrXUtnFEMI"));
        assert!(text.contains("AWS_SECRET_ACCESS_KEY=[REDACTED]"));
        let reason = reason.unwrap();
        assert!(!reason.contains("supersecretvalue123"));
        assert!(reason.contains("SECRET_KEY=[REDACTED]"));
    }

    #[test]
    fn foreign_pane_returns_not_found_before_private_check() {
        // Window 1 does not own pane 2 -> must report `not found`, never `is private`,
        // even when ControlScope::Shared denies access to ungranted pane 2.
        let err =
            check_pane_ownership_then_access(false, false, 2, || "pane 2 is private".to_owned())
                .unwrap_err();
        assert!(matches!(
            err,
            ControlResponse::Error { ref error, .. } if error == "pane 2 not found"
        ));

        // Owned ungranted pane 1 still reports `is private`.
        let err =
            check_pane_ownership_then_access(true, false, 1, || "pane 1 is private".to_owned())
                .unwrap_err();
        assert!(matches!(
            err,
            ControlResponse::Error { ref error, .. } if error == "pane 1 is private"
        ));

        // Owned granted pane 2 passes.
        assert!(
            check_pane_ownership_then_access(true, true, 2, || "pane 2 is private".to_owned())
                .is_ok()
        );
    }

    #[test]
    fn control_write_and_spawn_cmd_gating_enforces_protected_mode_codes() {
        use edda::policy::{
            ExternalWritePolicy, PolicyEvaluationRequest, PolicyHookKind, PolicyHostSettings,
            WriteSource,
        };
        use edda::protection::{
            EffectiveProtection, ProtectionOrigin, ProtectionOverride, ProtectionTarget,
            ProtectionTargetDigest,
        };

        let prot = EffectiveProtection {
            protected: true,
            origin: ProtectionOrigin::TabOverride,
            override_mode: ProtectionOverride::Protected,
        };
        let target = ProtectionTarget {
            window_id: 1,
            tab_id: 2,
            pane_id: 9,
            protection: prot,
        };
        let req = |has_protected_grant: bool| PolicyEvaluationRequest {
            hook: PolicyHookKind::BeforeAgentWrite,
            source: WriteSource::ControlApi,
            target_digest: ProtectionTargetDigest::compute(1, &[target]),
            targets: vec![target],
            payload_hash: PolicyEvaluationRequest::hash_payload(b"ls\r"),
            payload_bytes: 3,
            paste_scan: None,
            has_running_process: false,
            explicit_broadcast_opt_in: false,
            has_protected_grant,
            protection_change: None,
            command_preview: None,
            shell_capable_preexec: false,
            plugin_id_actor: None,
        };

        // 1. Confirm policy blocks standard RW grant (`has_protected_grant = false`) with RequiresConfirmation.
        let confirm_settings = PolicyHostSettings {
            external_write_policy: ExternalWritePolicy::Confirm,
            ..PolicyHostSettings::default()
        };
        let err = super::evaluate_control_write_policy(&req(false), &confirm_settings).unwrap_err();
        assert_eq!(err.error_code_str(), Some("requires_confirmation"));
        // Explicit allow_protected grant succeeds under Confirm policy.
        assert!(super::evaluate_control_write_policy(&req(true), &confirm_settings).is_ok());

        // 2. Deny policy blocks even with allow_protected grant and returns ProtectedDenied.
        let deny_settings = PolicyHostSettings {
            external_write_policy: ExternalWritePolicy::Deny,
            ..PolicyHostSettings::default()
        };
        let err_deny =
            super::evaluate_control_write_policy(&req(true), &deny_settings).unwrap_err();
        assert_eq!(err_deny.error_code_str(), Some("protected_denied"));

        // 2b. Live ControlApi / SpawnCommand policy requests use BeforeExternalWrite while ProposeSend uses BeforeAgentWrite.
        let spawn_req =
            super::build_spawn_cmd_policy_req(true, ProtectionOrigin::GroupDefault, 1, 2, "whoami");
        assert_eq!(spawn_req.hook, PolicyHookKind::BeforeExternalWrite);

        // 3. SpawnTab / SpawnSplit with cmd: Some(_) gates protected targets cleanly without executing cmd.
        let spawn_err = super::evaluate_spawn_cmd_policy(
            true,
            ProtectionOrigin::GroupDefault,
            1,
            2,
            "whoami",
            &confirm_settings,
        )
        .unwrap_err();
        assert_eq!(spawn_err.error_code_str(), Some("requires_confirmation"));
        let spawn_deny = super::evaluate_spawn_cmd_policy(
            true,
            ProtectionOrigin::GroupDefault,
            1,
            2,
            "whoami",
            &deny_settings,
        )
        .unwrap_err();
        assert_eq!(spawn_deny.error_code_str(), Some("protected_denied"));
    }

    #[test]
    fn control_eval_runner_propagates_real_payload_and_respects_propose_semantics() {
        use edda::execution::{
            CoverageDomain, ExecutionAction, ExecutionContext, ExecutionCoordinator,
            ExecutionCoverage, ExecutionDecision, ExecutionHookKind, ExecutionOrigin,
            ExecutionRequest, ExecutionRequestId, ExecutionSessionId, ExecutionTarget,
            HostApplicationId, ScopeRef,
        };
        use edda::identity::{ExecutionActor, ExecutionActorKind, ExecutionIdentity};
        use edda::policy::{
            ExternalWritePolicy, PolicyEvaluationRequest, PolicyHookKind, PolicyHostSettings,
            WriteSource,
        };
        use edda::protection::{
            EffectiveProtection, ProtectionOrigin, ProtectionOverride, ProtectionTarget,
            ProtectionTargetDigest, ScopeTargetDigest,
        };

        let coord = ExecutionCoordinator::new();
        let prot = EffectiveProtection {
            protected: true,
            origin: ProtectionOrigin::TabOverride,
            override_mode: ProtectionOverride::Protected,
        };
        let scope = ScopeRef::terminal("win:1:pane:9");
        let exec_req = ExecutionRequest {
            request_id: ExecutionRequestId::next(),
            hook: ExecutionHookKind::BeforeToolCall,
            action: ExecutionAction::ToolCall,
            session_id: ExecutionSessionId::new("edda:win:1:pane:9"),
            actor: ExecutionActor::new("mcp:test", ExecutionActorKind::McpClient),
            identity: ExecutionIdentity::declared("mcp:test", ExecutionActorKind::McpClient),
            context: ExecutionContext {
                host_app_id: HostApplicationId::new("edda"),
                host_capabilities: vec!["terminal".to_owned()],
                origin: ExecutionOrigin::McpStdio,
                scopes: vec![scope.clone()],
                active_scope: Some(scope),
                scope_target_digest: ScopeTargetDigest::compute(1, &[]),
                policy_epoch: 1,
                snapshot: None,
            },
            targets: vec![ExecutionTarget::Pane {
                window_id: 1,
                tab_id: 2,
                pane_id: 9,
                protection: prot,
            }],
            resources: Vec::new(),
            required_capability: None,
            payload_hash: ExecutionRequest::hash_payload(b"aws s3 rm s3://b --recursive"),
            payload_bytes: 28,
            preview: Some("[tieline_write op=send] aws s3 rm s3://b --recursive".to_owned()),
            coverage_domain: CoverageDomain::ToolCall,
            observed_coverage: ExecutionCoverage::Observed,
            policy_hash: "rev:1:epoch:1".to_owned(),
            any_protected: true,
            shell_capable_preexec: false,
            is_protection_downgrade: false,
            legacy_policy_request: None,
        };
        let target = ProtectionTarget {
            window_id: 1,
            tab_id: 2,
            pane_id: 9,
            protection: prot,
        };
        let legacy_propose = PolicyEvaluationRequest {
            hook: PolicyHookKind::BeforeAgentWrite,
            source: WriteSource::AgentProposal,
            target_digest: ProtectionTargetDigest::compute(1, &[target]),
            targets: vec![target],
            payload_hash: PolicyEvaluationRequest::hash_payload(b"ls"),
            payload_bytes: 2,
            paste_scan: None,
            has_running_process: false,
            explicit_broadcast_opt_in: false,
            has_protected_grant: false,
            protection_change: None,
            command_preview: None,
            shell_capable_preexec: false,
            plugin_id_actor: None,
        };

        // ProposeSend under Confirm policy allows creating proposal (not blocked by Confirm on BeforeAgentWrite).
        let prepared_propose = super::PreparedControlEval {
            tool_call_req: Some(exec_req.clone()),
            tool_policies: Vec::new(),
            tool_rules: Vec::new(),
            op_exec_req: None,
            op_policies: Vec::new(),
            op_rules: Vec::new(),
            adapter_req: None,
            adapter_policies: Vec::new(),
            adapter_rules: Vec::new(),
            legacy_policy_req: Some(legacy_propose.clone()),
            policy_settings: PolicyHostSettings {
                external_write_policy: ExternalWritePolicy::Confirm,
                ..PolicyHostSettings::default()
            },
            is_propose: true,
        };
        let outcome = super::run_prepared_control_eval(&coord, &prepared_propose, None);
        assert_eq!(outcome.decision, ExecutionDecision::Allow);

        // ProposeSend under Deny policy is blocked with Deny.
        let mut prepared_deny = prepared_propose;
        prepared_deny.policy_settings.external_write_policy = ExternalWritePolicy::Deny;
        let deny_outcome = super::run_prepared_control_eval(&coord, &prepared_deny, None);
        assert_eq!(deny_outcome.decision, ExecutionDecision::Deny);
    }
}
