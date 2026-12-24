use super::*;

/// Stateless centralized Policy Engine evaluating native host rules and folding plugin verdicts.
pub struct PolicyEngine;

impl PolicyEngine {
    /// Evaluates native host rules synchronously with zero IPC and zero blocking.
    pub fn evaluate_sync(
        req: &PolicyEvaluationRequest,
        settings: &PolicyHostSettings,
    ) -> PolicyVerdict {
        let any_protected = req.any_target_protected();
        let mut reasons = Vec::new();

        let host_decision = match req.hook {
            PolicyHookKind::BeforePaste => {
                let needs_confirm = req
                    .paste_scan
                    .as_ref()
                    .is_some_and(|scan| scan.requires_host_confirmation(any_protected, settings));
                if needs_confirm {
                    let (code, msg, msg_es) = if any_protected
                        && settings.confirm_protected_multiline_paste
                    {
                        (
                            "protected_paste_confirm",
                            "Paste contains multiple lines or control sequences on a protected terminal",
                            "El pegado contiene múltiples líneas o secuencias de control en una terminal protegida",
                        )
                    } else {
                        (
                            "multiline_paste_confirm",
                            "Paste contains multiple lines",
                            "El pegado contiene múltiples líneas",
                        )
                    };
                    reasons.push(PolicyVerdictReason {
                        source_label: "host".to_owned(),
                        enforcement: PolicyEnforcement::Mandatory,
                        decision: PolicyDecisionKind::Confirm,
                        reason: msg.to_owned(),
                        reason_es: Some(msg_es.to_owned()),
                        code: Some(code.to_owned()),
                        capped_from_deny: false,
                    });
                    PolicyDecisionKind::Confirm
                } else {
                    PolicyDecisionKind::Allow
                }
            }
            PolicyHookKind::BeforeBroadcast => {
                if !any_protected {
                    PolicyDecisionKind::Allow
                } else if settings.exclude_protected_from_broadcast
                    && !req.explicit_broadcast_opt_in
                {
                    reasons.push(PolicyVerdictReason {
                        source_label: "host".to_owned(),
                        enforcement: PolicyEnforcement::Mandatory,
                        decision: PolicyDecisionKind::Deny,
                        reason: "Protected terminals are excluded from broadcast by default"
                            .to_owned(),
                        reason_es: Some(
                            "Las terminales protegidas se excluyen del envío colectivo por defecto"
                                .to_owned(),
                        ),
                        code: Some("broadcast_protected_excluded".to_owned()),
                        capped_from_deny: false,
                    });
                    PolicyDecisionKind::Deny
                } else if settings.require_broadcast_reconfirm && !req.explicit_broadcast_opt_in {
                    reasons.push(PolicyVerdictReason {
                        source_label: "host".to_owned(),
                        enforcement: PolicyEnforcement::Mandatory,
                        decision: PolicyDecisionKind::Confirm,
                        reason: "Broadcast targets include protected terminals".to_owned(),
                        reason_es: Some(
                            "Los destinos del envío colectivo incluyen terminales protegidas"
                                .to_owned(),
                        ),
                        code: Some("broadcast_protected_confirm".to_owned()),
                        capped_from_deny: false,
                    });
                    PolicyDecisionKind::Confirm
                } else {
                    PolicyDecisionKind::Allow
                }
            }
            PolicyHookKind::BeforeAgentWrite | PolicyHookKind::BeforeExternalWrite => {
                let exempt = req.source == WriteSource::InteractiveKeyboard
                    || !any_protected
                    || (req.source == WriteSource::SpawnCommand
                        && !settings.gate_spawn_cmd_on_protected);
                if exempt {
                    PolicyDecisionKind::Allow
                } else {
                    match settings.external_write_policy {
                        ExternalWritePolicy::Deny => {
                            reasons.push(PolicyVerdictReason {
                                source_label: "host".to_owned(),
                                enforcement: PolicyEnforcement::Mandatory,
                                decision: PolicyDecisionKind::Deny,
                                reason: "External/agent writes to protected terminals are denied by security policy".to_owned(),
                                reason_es: Some(
                                    "Las escrituras externas o de agentes en terminales protegidas están denegadas por la política de seguridad".to_owned(),
                                ),
                                code: Some("protected_external_write_denied".to_owned()),
                                capped_from_deny: false,
                            });
                            PolicyDecisionKind::Deny
                        }
                        ExternalWritePolicy::Confirm => {
                            if req.has_protected_grant {
                                PolicyDecisionKind::Allow
                            } else {
                                reasons.push(PolicyVerdictReason {
                                    source_label: "host".to_owned(),
                                    enforcement: PolicyEnforcement::Mandatory,
                                    decision: PolicyDecisionKind::Confirm,
                                    reason:
                                        "Write to protected terminal requires explicit confirmation"
                                            .to_owned(),
                                    reason_es: Some(
                                        "Escribir en una terminal protegida requiere confirmación explícita"
                                            .to_owned(),
                                    ),
                                    code: Some("protected_external_write_confirm".to_owned()),
                                    capped_from_deny: false,
                                });
                                PolicyDecisionKind::Confirm
                            }
                        }
                        ExternalWritePolicy::Allow => PolicyDecisionKind::Allow,
                    }
                }
            }
            PolicyHookKind::BeforeClose => {
                if any_protected
                    && req.has_running_process
                    && settings.confirm_close_protected_running
                {
                    reasons.push(PolicyVerdictReason {
                        source_label: "host".to_owned(),
                        enforcement: PolicyEnforcement::Mandatory,
                        decision: PolicyDecisionKind::Confirm,
                        reason: "Protected terminal has an active running process".to_owned(),
                        reason_es: Some(
                            "La terminal protegida tiene un proceso activo en ejecución".to_owned(),
                        ),
                        code: Some("protected_close_running".to_owned()),
                        capped_from_deny: false,
                    });
                    PolicyDecisionKind::Confirm
                } else {
                    PolicyDecisionKind::Allow
                }
            }
            PolicyHookKind::BeforeProtectionChange | PolicyHookKind::BeforeCommand => {
                PolicyDecisionKind::Allow
            }
        };

        PolicyVerdict {
            decision: host_decision,
            host_decision,
            reasons,
            target_digest: req.target_digest.clone(),
            payload_hash: req.payload_hash.clone(),
            blocked_by_host: host_decision == PolicyDecisionKind::Deny,
        }
    }

    /// Folds external plugin verdicts into a host verdict while preserving all security invariants:
    /// - Precedence: `Deny > Confirm > Allow`.
    /// - Host `Deny` is unoverridable.
    /// - `BeforeProtectionChange` upgrades/strengthening cannot be blocked or gated by plugins.
    /// - `Mandatory` failures/timeouts/unsupported `BeforeCommand` fail closed (never `Allow`).
    /// - `Advisory` `Deny` is capped at `Confirm`; `Advisory` failures degrade cleanly to `Allow`.
    pub fn fold_plugin_verdicts(
        req: &PolicyEvaluationRequest,
        mut host_verdict: PolicyVerdict,
        plugin_verdicts: &[PolicyPluginVerdict],
    ) -> PolicyVerdict {
        if host_verdict.host_decision == PolicyDecisionKind::Deny {
            host_verdict.blocked_by_host = true;
            return host_verdict;
        }

        if req.hook == PolicyHookKind::BeforeProtectionChange
            && !req.protection_change.is_some_and(|ctx| ctx.is_downgrade)
        {
            return host_verdict;
        }

        let mut combined = host_verdict.decision;

        for pv in plugin_verdicts {
            let label = if pv.plugin_name.trim().is_empty() {
                pv.plugin_id.clone()
            } else {
                pv.plugin_name.clone()
            };

            match pv.enforcement {
                PolicyEnforcement::Mandatory => {
                    if pv.timed_out || pv.failed {
                        let code = if pv.timed_out {
                            "mandatory_policy_timeout"
                        } else {
                            "mandatory_policy_failed"
                        };
                        let (reason, reason_es) = match pv.reason.as_deref() {
                            Some(custom) => (custom.to_owned(), None),
                            None if pv.timed_out => (
                                "Mandatory policy plugin timed out (fail-closed)".to_owned(),
                                Some(
                                    "El plugin de política obligatoria agotó el tiempo de espera (bloqueo seguro)"
                                        .to_owned(),
                                ),
                            ),
                            None => (
                                "Mandatory policy plugin failed or returned malformed output (fail-closed)"
                                    .to_owned(),
                                Some(
                                    "El plugin de política obligatoria falló o devolvió una respuesta inválida (bloqueo seguro)"
                                        .to_owned(),
                                ),
                            ),
                        };
                        combined = combined.max(PolicyDecisionKind::Confirm);
                        host_verdict.reasons.push(PolicyVerdictReason {
                            source_label: label,
                            enforcement: PolicyEnforcement::Mandatory,
                            decision: PolicyDecisionKind::Confirm,
                            reason,
                            reason_es,
                            code: pv.code.clone().or_else(|| Some(code.to_owned())),
                            capped_from_deny: false,
                        });
                        continue;
                    }

                    if req.hook == PolicyHookKind::BeforeCommand
                        && !req.shell_capable_preexec
                        && pv.decision == PolicyDecisionKind::Allow
                    {
                        combined = combined.max(PolicyDecisionKind::Confirm);
                        host_verdict.reasons.push(PolicyVerdictReason {
                            source_label: label,
                            enforcement: PolicyEnforcement::Mandatory,
                            decision: PolicyDecisionKind::Confirm,
                            reason: "Shell does not support pre-execution command blocking for mandatory policy".to_owned(),
                            reason_es: Some(
                                "La shell no admite bloqueo previo a la ejecución para una política obligatoria".to_owned(),
                            ),
                            code: Some("shell_preexec_unsupported".to_owned()),
                            capped_from_deny: false,
                        });
                        continue;
                    }

                    combined = combined.max(pv.decision);
                    if pv.decision != PolicyDecisionKind::Allow || pv.reason.is_some() {
                        let (reason, reason_es) = match pv.reason.as_deref() {
                            Some(custom) => (custom.to_owned(), None),
                            None => (
                                "Policy decision from plugin".to_owned(),
                                Some("Decisión de política del plugin".to_owned()),
                            ),
                        };
                        host_verdict.reasons.push(PolicyVerdictReason {
                            source_label: label,
                            enforcement: PolicyEnforcement::Mandatory,
                            decision: pv.decision,
                            reason,
                            reason_es,
                            code: pv.code.clone(),
                            capped_from_deny: false,
                        });
                    }
                }
                PolicyEnforcement::Advisory => {
                    if pv.timed_out || pv.failed {
                        let (reason, reason_es) = match pv.reason.as_deref() {
                            Some(custom) => (custom.to_owned(), None),
                            None if pv.timed_out => (
                                "Advisory policy plugin timed out (degraded)".to_owned(),
                                Some(
                                    "El plugin de política informativa agotó el tiempo de espera (degradado)"
                                        .to_owned(),
                                ),
                            ),
                            None => (
                                "Advisory policy plugin failed (degraded)".to_owned(),
                                Some("El plugin de política informativa falló (degradado)".to_owned()),
                            ),
                        };
                        host_verdict.reasons.push(PolicyVerdictReason {
                            source_label: label,
                            enforcement: PolicyEnforcement::Advisory,
                            decision: PolicyDecisionKind::Allow,
                            reason,
                            reason_es,
                            code: pv
                                .code
                                .clone()
                                .or_else(|| Some("advisory_policy_degraded".to_owned())),
                            capped_from_deny: false,
                        });
                        continue;
                    }

                    let capped_from_deny = pv.decision == PolicyDecisionKind::Deny;
                    let effective_decision = if capped_from_deny {
                        PolicyDecisionKind::Confirm
                    } else {
                        pv.decision
                    };
                    combined = combined.max(effective_decision);
                    if effective_decision != PolicyDecisionKind::Allow || pv.reason.is_some() {
                        let (reason, reason_es) = match pv.reason.as_deref() {
                            Some(custom) => (custom.to_owned(), None),
                            None => (
                                "Advisory warning from plugin".to_owned(),
                                Some("Aviso informativo del plugin".to_owned()),
                            ),
                        };
                        host_verdict.reasons.push(PolicyVerdictReason {
                            source_label: label,
                            enforcement: PolicyEnforcement::Advisory,
                            decision: effective_decision,
                            reason,
                            reason_es,
                            code: pv.code.clone(),
                            capped_from_deny,
                        });
                    }
                }
            }
        }

        host_verdict.decision = combined;
        host_verdict
    }

    /// Evaluates host rules and optional external plugin policies together.
    pub fn evaluate_with_plugins(
        req: &PolicyEvaluationRequest,
        settings: &PolicyHostSettings,
        evaluator: Option<&dyn PolicyPluginEvaluator>,
    ) -> PolicyVerdict {
        let host_verdict = Self::evaluate_sync(req, settings);
        if host_verdict.host_decision == PolicyDecisionKind::Deny {
            return host_verdict;
        }
        if req.hook == PolicyHookKind::BeforeProtectionChange
            && !req.protection_change.is_some_and(|ctx| ctx.is_downgrade)
        {
            return host_verdict;
        }
        let Some(eval) = evaluator else {
            return host_verdict;
        };
        let plugin_verdicts = eval.evaluate_hook(req);
        Self::fold_plugin_verdicts(req, host_verdict, &plugin_verdicts)
    }
}
