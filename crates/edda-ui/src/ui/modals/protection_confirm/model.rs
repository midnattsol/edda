use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ModalSeverity {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone)]
pub(crate) struct ProtectionModalModel {
    pub actor: String,
    pub app_adapter: String,
    pub profile: String,
    pub session: String,
    pub action: String,
    pub plugins: Vec<String>,
    pub targets: Vec<String>,
    pub reasons: Vec<(Option<String>, String)>,
    pub severity: ModalSeverity,
    pub coverage: ExecutionCoverage,
    pub breakdown_line: Option<String>,
    pub masking_risk: bool,
    pub redacted_preview: Option<String>,
    pub can_authorize: bool,
    pub arming_ready: bool,
    pub policy_epoch: u64,
    pub digest_short: String,
}

fn hook_label(hook: ExecutionHookKind, en: bool) -> &'static str {
    match hook {
        ExecutionHookKind::BeforePaste => {
            if en {
                "Paste"
            } else {
                "Pegado"
            }
        }
        ExecutionHookKind::BeforeCommand => {
            if en {
                "Command"
            } else {
                "Comando"
            }
        }
        ExecutionHookKind::AfterAction => {
            if en {
                "Post-action"
            } else {
                "Pos-acción"
            }
        }
        ExecutionHookKind::BeforeAgentWrite => {
            if en {
                "Agent write"
            } else {
                "Escritura de agente"
            }
        }
        ExecutionHookKind::BeforeExternalWrite => {
            if en {
                "External write"
            } else {
                "Escritura externa"
            }
        }
        ExecutionHookKind::BeforeBroadcast => {
            if en {
                "Broadcast"
            } else {
                "Difusión"
            }
        }
        ExecutionHookKind::BeforeSecretAccess => {
            if en {
                "Secret access"
            } else {
                "Acceso a secretos"
            }
        }
        ExecutionHookKind::BeforeProtectionChange => {
            if en {
                "Protection change"
            } else {
                "Cambio de protección"
            }
        }
        ExecutionHookKind::BeforePolicyChange => {
            if en {
                "Policy change"
            } else {
                "Cambio de política"
            }
        }
        ExecutionHookKind::BeforePrivilegeChange => {
            if en {
                "Privilege change"
            } else {
                "Cambio de privilegios"
            }
        }
        ExecutionHookKind::BeforeAdapterActivation => {
            if en {
                "Adapter activation"
            } else {
                "Activación de adaptador"
            }
        }
        ExecutionHookKind::BeforeProcessSpawn => {
            if en {
                "Process spawn"
            } else {
                "Crear proceso"
            }
        }
        ExecutionHookKind::BeforeClose => {
            if en {
                "Session close"
            } else {
                "Cierre de sesión"
            }
        }
        ExecutionHookKind::BeforeToolCall => {
            if en {
                "Tool call"
            } else {
                "Llamada de herramienta"
            }
        }
        ExecutionHookKind::BeforeAgentAction => {
            if en {
                "Agent action"
            } else {
                "Acción de agente"
            }
        }
        ExecutionHookKind::BeforeFileRead => {
            if en {
                "File read"
            } else {
                "Lectura de archivo"
            }
        }
        ExecutionHookKind::BeforeFileWrite => {
            if en {
                "File write"
            } else {
                "Escritura de archivo"
            }
        }
        ExecutionHookKind::BeforeFileDelete => {
            if en {
                "File delete"
            } else {
                "Borrado de archivo"
            }
        }
        ExecutionHookKind::BeforeNetworkRequest => {
            if en {
                "Network request"
            } else {
                "Solicitud de red"
            }
        }
    }
}

fn action_label(action: ExecutionAction) -> &'static str {
    match action {
        ExecutionAction::Paste => "paste",
        ExecutionAction::Broadcast => "broadcast",
        ExecutionAction::AgentWrite => "agent_write",
        ExecutionAction::ExternalWrite => "external_write",
        ExecutionAction::CloseSession => "close_session",
        ExecutionAction::ProtectionChange => "protection_change",
        ExecutionAction::ShellCommand => "shell_command",
        ExecutionAction::ProcessSpawn => "process_spawn",
        ExecutionAction::ToolCall => "tool_call",
        ExecutionAction::AgentAction => "agent_action",
        ExecutionAction::NetworkRequest => "network_request",
        ExecutionAction::FileRead => "file_read",
        ExecutionAction::FileWrite => "file_write",
        ExecutionAction::FileDelete => "file_delete",
        ExecutionAction::SecretAccess => "secret_access",
        ExecutionAction::PrivilegeChange => "privilege_change",
        ExecutionAction::PolicyChange => "policy_change",
        ExecutionAction::AdapterActivation => "adapter_activation",
    }
}

pub(crate) fn build_protection_modal_model(
    pending: &PendingProtectionConfirm,
    display: Option<&ConfirmationDisplayMetadata>,
    fallback_breakdown: Option<&CoveragePostureBreakdown>,
    fallback_profile: Option<String>,
    resolved_target_labels: Vec<String>,
    lang: Language,
    now: Instant,
) -> ProtectionModalModel {
    let en = lang == Language::En;
    let is_es = !en;

    let coverage = display.map_or(pending.coverage, |d| d.coverage);
    let breakdown = display
        .and_then(|d| d.coverage_breakdown.as_ref())
        .or(fallback_breakdown);
    let masking_risk = breakdown.is_some_and(|b| b.has_adapter_masking_risk);
    let breakdown_line = breakdown.map(|b| {
        format!(
            "{} · os={} · coop={} · obs={} · deg={} · unavail={} · unsupp={}",
            crate::ui::titlebar::coverage_tier_label(b.headline, lang),
            b.os_enforced_domains.len(),
            b.cooperative_domains.len(),
            b.observed_domains.len(),
            b.degraded_domains.len(),
            b.unavailable_domains.len(),
            b.unsupported_domains.len(),
        )
    });

    let actor = display
        .map(|d| d.actor_display.clone())
        .unwrap_or_else(|| pending.actor_display.clone());

    let app_adapter = match display {
        Some(d) => match d.adapter_id.as_deref() {
            Some(adapter) if !adapter.is_empty() => format!("{} · {adapter}", d.host_app_id),
            _ => d.host_app_id.clone(),
        },
        None => "edda".to_owned(),
    };

    let profile = display
        .and_then(|d| d.profile_id.clone())
        .or(fallback_profile)
        .unwrap_or_else(|| "—".to_owned());

    let session = display
        .map(|d| d.session_id.clone())
        .or_else(|| pending.session_id.as_ref().map(|s| s.as_str().to_owned()))
        .unwrap_or_else(|| "—".to_owned());

    let action = match display {
        Some(d) => format!("{} ({})", hook_label(d.hook, en), action_label(d.action)),
        None => pending_hook_names(pending).join(", "),
    };

    let mut plugins = Vec::new();
    if let Some(d) = display {
        for p in &d.triggering_plugins {
            if !p.is_empty() && !plugins.contains(p) {
                plugins.push(p.clone());
            }
        }
    }
    if plugins.is_empty() {
        for r in &pending.policy_reasons {
            if !r.source_label.is_empty() && !plugins.contains(&r.source_label) {
                plugins.push(r.source_label.clone());
            }
        }
    }

    let mut targets: Vec<String> = display
        .map(|d| {
            d.target_summaries
                .iter()
                .map(|t| edda_security_core::redact::redact_secrets(t).0)
                .collect()
        })
        .unwrap_or_default();
    for t_lbl in resolved_target_labels {
        let safe = edda_security_core::redact::redact_secrets(&t_lbl).0;
        if !targets.contains(&safe) {
            targets.push(safe);
        }
    }

    let raw_reasons = display
        .map(|d| d.reasons.as_slice())
        .filter(|r| !r.is_empty())
        .unwrap_or(pending.policy_reasons.as_slice());

    let reasons: Vec<(Option<String>, String)> = if !raw_reasons.is_empty() {
        raw_reasons
            .iter()
            .take(6)
            .map(|r| {
                let src = (r.source_label != "host" && !r.source_label.is_empty())
                    .then(|| r.source_label.clone());
                (src, r.localized_reason(is_es).to_owned())
            })
            .collect()
    } else {
        pending
            .reasons
            .iter()
            .take(6)
            .map(|r| (None, edda_security_core::redact::redact_secrets(r).0))
            .collect()
    };

    let can_authorize =
        display.is_none_or(|d| d.decision != ExecutionDecision::Deny && d.can_authorize);

    let has_mandatory = raw_reasons
        .iter()
        .any(|r| r.enforcement == edda::policy::PolicyEnforcement::Mandatory);
    let severity = if !can_authorize {
        ModalSeverity::Critical
    } else if has_mandatory
        || pending.has_control_chars
        || !pending.protected_targets.is_empty()
        || !coverage.can_block_pre_exec()
    {
        ModalSeverity::High
    } else if display.is_none_or(|d| d.decision == ExecutionDecision::Confirm) {
        ModalSeverity::Medium
    } else {
        ModalSeverity::Low
    };

    let redacted_preview = display
        .and_then(|d| d.redacted_preview.as_deref())
        .or_else(|| (!pending.preview.is_empty()).then_some(pending.preview.as_str()))
        .map(|raw| edda_security_core::redact::redact_secrets(raw).0);

    let policy_epoch = display.map_or(pending.target_digest.epoch, |d| d.policy_epoch);
    let digest_short = display
        .map(|d| d.target_digest_hex.as_str())
        .filter(|h| !h.is_empty())
        .unwrap_or(pending.target_digest.sha256_hex.as_str())
        .chars()
        .take(10)
        .collect();

    ProtectionModalModel {
        actor,
        app_adapter,
        profile,
        session,
        action,
        plugins,
        targets,
        reasons,
        severity,
        coverage,
        breakdown_line,
        masking_risk,
        redacted_preview,
        can_authorize,
        arming_ready: now.duration_since(pending.opened_at) >= PendingProtectionConfirm::ARM_DELAY,
        policy_epoch,
        digest_short,
    }
}
