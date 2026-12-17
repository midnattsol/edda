//! Secure Authorization Modal for Protected Mode paste, broadcast opt-in, stop, and policy hooks.

use std::time::Instant;

use edda::execution::{
    ConfirmationDisplayMetadata, CoveragePostureBreakdown, ExecutionAction, ExecutionCoverage,
    ExecutionDecision, ExecutionHookKind,
};
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, px,
};

use crate::app::{
    EddaApp, PendingProtectionAction, PendingProtectionConfirm, PendingProtectionKind,
};
use crate::i18n::{Language, strings};
use crate::pane::PaneId;
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::{
    ButtonTone, ShieldVariant, action_button, modal_backdrop, modal_shell, shield_badge,
    shield_indicator, space, text,
};

pub(crate) fn is_cancel_focused(confirm_focused: bool) -> bool {
    !confirm_focused
}

pub(crate) fn should_warn_weak_coverage(coverage: ExecutionCoverage) -> bool {
    !coverage.can_block_pre_exec()
}

pub(crate) fn should_animate_for_preference(pref: edda::protection::MotionPreference) -> bool {
    !pref.is_reduced()
}

pub(crate) fn should_animate_protection_modal(app: &EddaApp) -> bool {
    should_animate_for_preference(app.config.security.reduced_motion)
}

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

fn severity_badge_label(sev: ModalSeverity, lang: Language) -> &'static str {
    let s = strings(lang);
    match sev {
        ModalSeverity::Critical => s.prot_sev_critical,
        ModalSeverity::High => s.prot_sev_high,
        ModalSeverity::Medium => s.prot_sev_medium,
        ModalSeverity::Low => s.prot_sev_low,
    }
}

fn paste_explanation(pending: &PendingProtectionConfirm, lang: Language) -> Option<&'static str> {
    let s = strings(lang);
    if pending.has_control_chars {
        Some(s.prot_paste_control)
    } else if pending.byte_len > edda::policy::PASTE_PRESCAN_MAX_BYTES {
        Some(s.prot_paste_limit)
    } else if pending.line_count > 1 {
        Some(s.prot_paste_multiline)
    } else {
        None
    }
}

fn paste_details(
    app: &EddaApp,
    pending: &PendingProtectionConfirm,
    model: &ProtectionModalModel,
    t: Theme,
) -> gpui::Div {
    let lang = app.language();
    let s = strings(lang);
    let row = |label: &'static str, value: String| {
        div()
            .flex()
            .items_center()
            .justify_between()
            .flex_wrap()
            .gap(space::sm())
            .border_t_1()
            .border_color(t.border_hsla())
            .py(space::md())
            .child(label)
            .child(
                div()
                    .text_size(text::xl())
                    .text_color(t.fg_hsla())
                    .child(value),
            )
    };
    let mut details = div()
        .flex()
        .flex_col()
        .flex_shrink_0()
        .child(row(s.prot_paste_source, s.prot_paste_clipboard.to_owned()));
    let lines = pending.line_count;
    if lines < edda::policy::PASTE_PRESCAN_MAX_LINES
        && pending.byte_len <= edda::policy::PASTE_PRESCAN_MAX_BYTES
    {
        let count = match (lang, lines) {
            (Language::Es, 1) => "1 línea".to_owned(),
            (Language::Es, _) => format!("{lines} líneas"),
            (Language::En, 1) => "1 line".to_owned(),
            (Language::En, _) => format!("{lines} lines"),
        };
        details = details.child(row(s.prot_paste_content, count));
    }
    if model.profile != "—" {
        let name = app
            .config
            .profiles
            .get(&model.profile)
            .map_or(&model.profile, |p| &p.name);
        details = details.child(row(
            s.prot_meta_profile,
            edda_security_core::redact::redact_secrets(name).0,
        ));
    }
    let plugins = model
        .plugins
        .iter()
        .map(String::as_str)
        .filter(|id| !matches!(*id, "host" | "host:write_confirm"))
        .collect::<Vec<_>>();
    if !plugins.is_empty() {
        details = details.child(row(s.prot_meta_plugin, plugins.join(", ")));
    }
    details
}

fn meta_kv_cell(label: &str, value: String, t: Theme) -> gpui::Div {
    div()
        .min_w(px(138.0))
        .flex()
        .flex_col()
        .gap(px(1.0))
        .child(
            div()
                .text_size(text::lg())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.muted_hsla())
                .child(SharedString::from(label.to_owned())),
        )
        .child(
            div()
                .min_w_0()
                .truncate()
                .text_size(text::xl())
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.fg_hsla())
                .child(SharedString::from(value)),
        )
}

pub(crate) fn format_expiration_countdown(
    expires_at: Instant,
    now: Instant,
    lang: Language,
) -> String {
    let s = strings(lang);
    if now >= expires_at {
        s.prot_meta_expired.to_owned()
    } else {
        let secs = expires_at.saturating_duration_since(now).as_secs().max(1);
        format!("{secs}s")
    }
}

fn pending_hook_names(pending: &PendingProtectionConfirm) -> Vec<&'static str> {
    let mut hooks = Vec::new();
    match &pending.action {
        PendingProtectionAction::ApplyProtectionChange { .. } => {
            hooks.push("before_protection_change");
        }
        PendingProtectionAction::EnableBroadcastProtected { .. }
        | PendingProtectionAction::EnableMcBroadcastProtected { .. } => {
            hooks.push("before_broadcast");
        }
        PendingProtectionAction::MissionControlStop { .. } => {
            hooks.push("before_command");
        }
        PendingProtectionAction::WriteBytes {
            source, send_cr, ..
        } => {
            match source {
                edda::policy::WriteSource::AgentGrant
                | edda::policy::WriteSource::AgentProposal => {
                    hooks.push("before_agent_write");
                }
                edda::policy::WriteSource::ControlApi | edda::policy::WriteSource::Mcp => {
                    hooks.push("before_external_write");
                }
                edda::policy::WriteSource::Broadcast => {
                    hooks.push("before_broadcast");
                }
                _ => {
                    if matches!(pending.kind, PendingProtectionKind::BroadcastWrite) {
                        hooks.push("before_broadcast");
                    } else {
                        hooks.push("before_paste");
                    }
                }
            }
            if *send_cr {
                hooks.push("before_command");
            }
        }
    }
    hooks
}

pub(crate) fn origin_label(
    origin: edda::protection::ProtectionOrigin,
    lang: Language,
) -> &'static str {
    let s = strings(lang);
    match origin {
        edda::protection::ProtectionOrigin::TabOverride
        | edda::protection::ProtectionOrigin::None => s.prot_origin_tab,
        edda::protection::ProtectionOrigin::GroupDefault => s.prot_origin_group,
        edda::protection::ProtectionOrigin::WorkspaceRule => s.prot_origin_workspace,
        edda::protection::ProtectionOrigin::MigratedProfile => s.prot_origin_migrated,
    }
}

fn pane_display_title(app: &EddaApp, pane_id: PaneId) -> String {
    app.tabs
        .iter()
        .find(|t| t.root.contains(pane_id))
        .and_then(|t| {
            t.custom_title.clone().or_else(|| {
                app.snapshots
                    .get(&pane_id)
                    .map(|s| s.title.clone())
                    .filter(|s| !s.is_empty())
            })
        })
        .unwrap_or_else(|| format!("Pane #{}", pane_id.0))
}

pub(crate) fn protection_dialog_max_width(viewport_width: f32) -> f32 {
    (viewport_width - 24.0).clamp(280.0, 464.0)
}

pub(crate) fn protection_dialog_max_height(viewport_height: f32) -> f32 {
    (viewport_height - 24.0).clamp(220.0, 680.0)
}

pub fn render_protection_confirm(
    app: &EddaApp,
    pending: &PendingProtectionConfirm,
    viewport: (f32, f32),
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let lang = app.language();
    let s = strings(lang);
    let en = lang == Language::En;
    let danger = t.danger_hsla();
    let warn = t.warning_hsla();
    let info = t.info_hsla();
    let now = Instant::now();

    let active_op = app
        .active_pending_op_id
        .and_then(|id| app.pending_operations.get(&id));
    let display = active_op.map(|op| &op.display);
    let first_target = pending.target_panes.first().copied();
    let fallback_cov =
        first_target.map(|pid| crate::ui::titlebar::pane_coverage_summary(app, Some(pid)));
    let fallback_profile = first_target.and_then(|pid| app.profile_of(pid).map(str::to_owned));
    let resolved_targets: Vec<String> = pending
        .protected_targets
        .iter()
        .map(|&(pid, origin)| {
            format!(
                "{} (#{}) — {}",
                pane_display_title(app, pid),
                pid.0,
                origin_label(origin, lang)
            )
        })
        .collect();

    let model = build_protection_modal_model(
        pending,
        display,
        fallback_cov.as_ref().map(|c| &c.breakdown),
        fallback_profile,
        resolved_targets,
        lang,
        now,
    );

    let cancel_focused = !model.can_authorize || is_cancel_focused(pending.confirm_focused);
    let shield_variant = ShieldVariant::from_posture(true, model.coverage);
    let expires_label = format_expiration_countdown(pending.expires_at, now, lang);
    let sev_label = severity_badge_label(model.severity, lang);

    let confirm_label = match pending.kind {
        PendingProtectionKind::PasteConfirm => s.prot_confirm_btn,
        PendingProtectionKind::BroadcastOptIn => s.prot_include_btn,
        PendingProtectionKind::MissionControlStop => s.prot_stop_btn,
        PendingProtectionKind::BroadcastWrite | PendingProtectionKind::PolicyConfirm => {
            s.prot_confirm_btn
        }
    };
    let local_paste = model.can_authorize
        && matches!(
            pending.action,
            PendingProtectionAction::WriteBytes {
                source: edda::policy::WriteSource::Paste,
                send_cr: false,
                ..
            }
        )
        && display.is_some_and(|d| d.action == ExecutionAction::Paste)
        && pending.target_panes.len() == 1;
    let title = if local_paste {
        if en {
            "Confirm paste"
        } else {
            "Confirmar pegado"
        }
    } else {
        &pending.title
    };
    let modal_w = protection_dialog_max_width(viewport.0);
    let modal_max_h = protection_dialog_max_height(viewport.1);
    let header = div()
        .flex_shrink_0()
        .flex()
        .items_center()
        .gap(space::md())
        .child(shield_indicator(
            "edda-prot-title-shield",
            shield_variant,
            19.,
            false,
            lang,
            t,
        ))
        .child(
            div()
                .min_w_0()
                .flex_1()
                .text_size(text::heading())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.fg_hsla())
                .child(title.to_owned()),
        )
        .child(
            div()
                .text_size(text::lg())
                .text_color(t.muted_hsla())
                .child(s.prot_host_auth_banner),
        );

    let mut body = div()
        .id("edda-protection-body")
        .min_h(px(0.))
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .gap(space::md())
        .text_size(text::lg())
        .text_color(t.muted_hsla());
    if !model.can_authorize {
        body = body.child(
            div()
                .id("edda-prot-deny-banner")
                .text_color(danger)
                .child(s.prot_deny_banner),
        );
    }
    if local_paste {
        if let Some(pid) = first_target {
            let name = edda_security_core::redact::redact_secrets(&pane_display_title(app, pid)).0;
            let label = match (en, pending.protected_targets.is_empty()) {
                (true, false) => "Protected terminal",
                (true, true) => "Terminal",
                (false, false) => "Terminal protegida",
                (false, true) => "Terminal",
            };
            body = body.child(div().flex_shrink_0().child(format!("{label} · {name}")));
        }
    } else {
        body = body
            .child(
                div()
                    .text_color(t.fg_hsla())
                    .text_size(text::xl())
                    .child(pending.summary.clone()),
            )
            .child(div().child(format!(
                "{} · {} · {}",
                s.prot_meta_actor, model.actor, model.app_adapter
            )));
    }
    if pending.has_control_chars {
        body = body.child(div().text_color(warn).child(s.prot_ctrl_chars_badge));
    }
    if let Some(preview) = &model.redacted_preview {
        body = body.child(
            div()
                .id("edda-protection-preview")
                .flex_shrink_0()
                .px(space::lg())
                .py(space::md())
                .rounded(ds::radius::md())
                .bg(t.bg_hsla())
                .font_family(app.font_family.clone())
                .text_size(text::xl())
                .text_color(t.fg_hsla())
                .child(if local_paste && preview.ends_with('\n') {
                    format!("{}↵", &preview[..preview.len() - 1])
                } else {
                    preview.clone()
                }),
        );
    }
    if should_warn_weak_coverage(model.coverage) || model.masking_risk {
        let message = if model.masking_risk {
            s.prot_masking_risk_warn
        } else {
            s.prot_low_coverage_warn
        };
        body = body.child(
            div()
                .id("edda-prot-weak-coverage-warn")
                .flex_shrink_0()
                .child(message),
        );
    }
    for (source, reason) in &model.reasons {
        if model.can_authorize
            && source.as_deref() == Some("host:write_confirm")
            && reason == &pending.summary
        {
            continue;
        }
        let label = source.as_deref().unwrap_or(s.prot_reasons_heading);
        body = body.child(
            div()
                .text_color(t.fg_hsla())
                .child(format!("{label} · {reason}")),
        );
    }
    let is_es = !en;
    let plugins_snapshot = if !pending.policy_reasons.is_empty() || !model.plugins.is_empty() {
        edda::plugin_host::global_plugin_host().list_plugins()
    } else {
        Vec::new()
    };

    if !plugins_snapshot.is_empty() {
        let hooks = pending_hook_names(pending);
        let mut matched_contribs = Vec::new();
        for plugin in &plugins_snapshot {
            let plugin_participated = pending.policy_reasons.iter().any(|r| {
                r.source_label != "host"
                    && (r.source_label == plugin.id || r.source_label == plugin.name)
            }) || model
                .plugins
                .iter()
                .any(|p| p == &plugin.id || p == &plugin.name);
            if !plugin_participated {
                continue;
            }
            if let Some(manifest) = &plugin.manifest {
                for contrib in &manifest.contributions.policy_confirmations {
                    if hooks.contains(&contrib.hook.as_str()) {
                        matched_contribs.push((plugin, contrib));
                    }
                }
            }
        }
        if !matched_contribs.is_empty() {
            let mut contrib_box = div()
                .px(space::md())
                .py(space::sm())
                .rounded(ds::radius::md())
                .bg(info.opacity(0.08))
                .border_1()
                .border_color(info.opacity(0.32))
                .flex()
                .flex_col()
                .gap(space::xs());
            for (plugin, contrib) in matched_contribs.into_iter().take(4) {
                let title_txt = if is_es {
                    &contrib.title_es
                } else {
                    &contrib.title_en
                };
                let detail_txt = if is_es {
                    &contrib.detail_es
                } else {
                    &contrib.detail_en
                };
                contrib_box = contrib_box.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(space::xxs())
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .flex_wrap()
                                .gap(space::xs())
                                .child(ds::tinted_badge(
                                    format!("[Plugin: {} · {}]", plugin.name, plugin.id),
                                    info,
                                ))
                                .child(
                                    div()
                                        .text_size(text::sm())
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(t.fg_hsla())
                                        .child(SharedString::from(title_txt.clone())),
                                ),
                        )
                        .child(
                            div()
                                .text_size(text::xl())
                                .text_color(t.muted_hsla())
                                .child(SharedString::from(detail_txt.clone())),
                        ),
                );
            }
            body = body.child(contrib_box);
        }
    }

    if !local_paste && !model.targets.is_empty() {
        let label = if pending.protected_targets.is_empty() {
            s.prot_meta_targets
        } else {
            s.prot_targets_heading
        };
        body = body.child(
            div().flex_shrink_0().child(label).child(
                div()
                    .text_color(t.fg_hsla())
                    .child(model.targets.join("\n")),
            ),
        );
    }
    if app.protection_details_open && local_paste {
        if let Some(explanation) = paste_explanation(pending, lang) {
            body = body.child(
                div()
                    .flex_shrink_0()
                    .text_color(t.fg_hsla())
                    .child(explanation),
            );
        }
        body = body.child(paste_details(app, pending, &model, t));
    } else if app.protection_details_open {
        let plugins_label = if model.plugins.is_empty() {
            "host".to_owned()
        } else {
            model.plugins.join(", ")
        };

        let mut meta_box = div()
            .pt(space::md())
            .border_t_1()
            .border_color(t.border_hsla())
            .flex()
            .flex_col()
            .gap(space::sm())
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(space::md())
                    .child(meta_kv_cell(s.prot_meta_actor, model.actor.clone(), t))
                    .child(meta_kv_cell(
                        s.prot_meta_app_adapter,
                        model.app_adapter.clone(),
                        t,
                    ))
                    .child(meta_kv_cell(s.prot_meta_profile, model.profile.clone(), t))
                    .child(meta_kv_cell(s.prot_meta_session, model.session.clone(), t))
                    .child(meta_kv_cell(s.prot_meta_action, model.action.clone(), t))
                    .child(meta_kv_cell(s.prot_meta_plugin, plugins_label, t))
                    .child(meta_kv_cell(s.prot_meta_severity, sev_label.to_owned(), t))
                    .child(meta_kv_cell(s.prot_meta_expires, expires_label, t)),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .flex_wrap()
                    .gap(space::sm())
                    .child(
                        div()
                            .text_size(text::lg())
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.muted_hsla())
                            .child(SharedString::from(format!("{}:", s.prot_meta_coverage))),
                    )
                    .child(shield_badge(
                        "edda-prot-modal-coverage",
                        shield_variant,
                        lang,
                        t,
                    )),
            );

        if let Some(bd) = &model.breakdown_line {
            meta_box = meta_box.child(
                div()
                    .text_size(text::lg())
                    .text_color(t.muted_hsla())
                    .child(SharedString::from(format!(
                        "{}: {bd}",
                        s.prot_meta_breakdown
                    ))),
            );
        }

        meta_box = meta_box.child(div().child(format!(
            "{} · {} L · {} B · epoch {} · #{}",
            s.prot_meta_redacted_preview,
            pending.line_count,
            pending.byte_len,
            model.policy_epoch,
            model.digest_short
        )));
        body = body.child(meta_box.flex_shrink_0());
    }
    let primary_dismiss_label = if model.can_authorize {
        s.btn_cancel
    } else {
        s.prot_close_btn
    };
    let mut cancel_btn = action_button(
        "edda-prot-cancel",
        primary_dismiss_label,
        if cancel_focused {
            ButtonTone::Accent
        } else {
            ButtonTone::Neutral
        },
        t,
    )
    .h(px(32.0))
    .text_size(text::xl());
    if cancel_focused {
        cancel_btn = cancel_btn
            .border_2()
            .border_color(t.accent_hsla())
            .shadow(ds::shadow::focus(t.accent_hsla()));
    }

    let mut buttons_row =
        div()
            .flex()
            .items_center()
            .gap(space::md())
            .child(cancel_btn.on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| {
                    cx.stop_propagation();
                    this.dismiss_pending_protection(cx);
                    window.focus(&this.focus, cx);
                }),
            ));

    if model.can_authorize {
        let confirm_tone = if (!local_paste && !pending.protected_targets.is_empty())
            || pending.has_control_chars
        {
            ButtonTone::DangerSolid
        } else {
            ButtonTone::Accent
        };
        let confirm_btn_label = if local_paste {
            s.prot_paste_btn
        } else {
            confirm_label
        };
        let mut confirm_btn =
            action_button("edda-prot-confirm", confirm_btn_label, confirm_tone, t)
                .h(px(32.0))
                .text_size(text::xl());
        if !cancel_focused {
            confirm_btn = confirm_btn
                .border_2()
                .border_color(t.accent_hsla())
                .shadow(ds::shadow::focus(t.accent_hsla()));
        }
        if !model.arming_ready {
            confirm_btn = confirm_btn.opacity(0.5);
        }

        buttons_row = buttons_row.child(confirm_btn.on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                cx.stop_propagation();
                let arming_ready = this
                    .pending_protection_confirm
                    .as_ref()
                    .is_some_and(|p| p.opened_at.elapsed() >= PendingProtectionConfirm::ARM_DELAY);
                let still_can_auth = this
                    .active_pending_op_id
                    .and_then(|id| this.pending_operations.get(&id))
                    .is_none_or(|op| {
                        op.verdict.decision != ExecutionDecision::Deny && op.display.can_authorize
                    });
                if arming_ready && still_can_auth {
                    this.confirm_pending_protection(cx);
                    window.focus(&this.focus, cx);
                }
            }),
        ));
    }

    let details_label = match (en, app.protection_details_open) {
        (true, false) => "Details",
        (true, true) => "Hide",
        (false, false) => "Detalles",
        (false, true) => "Ocultar",
    };
    let footer = div()
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_between()
        .flex_wrap()
        .gap(space::xs())
        .child(
            ds::button::quiet_action("edda-prot-details", t)
                .px(space::xs())
                .text_size(text::lg())
                .text_color(t.muted_hsla())
                .child(details_label)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.protection_details_open = !this.protection_details_open;
                    cx.notify();
                })),
        )
        .child(buttons_row);
    let dialog = modal_shell("edda-protection-dialog", px(modal_w), t)
        .max_h(px(modal_max_h))
        .overflow_hidden()
        .p(px(if modal_w < 340. { 10. } else { 18. }))
        .gap(space::lg())
        .child(header)
        .child(body)
        .child(footer);

    let backdrop = modal_backdrop("edda-protection-backdrop", true)
        .occlude()
        .p(space::sm())
        .items_center()
        .justify_center()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                this.dismiss_pending_protection(cx);
                window.focus(&this.focus, cx);
            }),
        )
        .on_mouse_down(
            MouseButton::Right,
            cx.listener(|this, _, window, cx| {
                this.dismiss_pending_protection(cx);
                window.focus(&this.focus, cx);
            }),
        )
        .child(dialog);

    if should_animate_protection_modal(app) {
        ds::surface::fade_in("edda-protection-open", backdrop).into_any_element()
    } else {
        backdrop.into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use edda::execution::{CoverageDomain, ExecutionSessionId, SessionCoverageSnapshot};
    use edda::policy::{PolicyDecisionKind, PolicyEnforcement, PolicyVerdictReason};
    use edda::protection::{ProtectionOrigin, ProtectionTargetDigest};

    use super::*;

    fn sample_pending(now: Instant) -> PendingProtectionConfirm {
        PendingProtectionConfirm {
            kind: PendingProtectionKind::PasteConfirm,
            title: "Confirm write".into(),
            summary: "Target pane is protected".into(),
            actor_display: "agent-alpha".into(),
            session_id: Some(ExecutionSessionId::new("edda:win:1:pane:7")),
            coverage: ExecutionCoverage::Observed,
            target_digest: ProtectionTargetDigest {
                epoch: 3,
                target_count: 1,
                sha256_hex: "abcdef1234567890".into(),
            },
            token: None,
            opened_at: now - Duration::from_millis(500),
            expires_at: now + Duration::from_secs(60),
            confirm_focused: false,
            human_token: None,
            has_control_chars: false,
            reasons: Vec::new(),
            policy_reasons: vec![PolicyVerdictReason {
                source_label: "aws-shield".into(),
                enforcement: PolicyEnforcement::Mandatory,
                decision: PolicyDecisionKind::Confirm,
                reason: "Production AWS command requires confirmation".into(),
                reason_es: Some("Comando AWS en producción requiere confirmación".into()),
                code: Some("aws.prod".into()),
                capped_from_deny: false,
            }],
            preview: "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            line_count: 1,
            byte_len: 62,
            target_panes: vec![PaneId(7)],
            protected_targets: vec![(PaneId(7), ProtectionOrigin::WorkspaceRule)],
            action: PendingProtectionAction::MissionControlStop {
                panes: vec![PaneId(7)],
                include_protected: true,
            },
            daemon_confirm_key: None,
        }
    }

    fn sample_display(decision: ExecutionDecision) -> ConfirmationDisplayMetadata {
        let mut snap = SessionCoverageSnapshot::default();
        let _ = snap.update(
            CoverageDomain::CommandExec,
            ExecutionCoverage::Cooperative,
            "adapter",
        );
        let _ = snap.update(
            CoverageDomain::ToolCall,
            ExecutionCoverage::Cooperative,
            "adapter",
        );
        let _ = snap.update(
            CoverageDomain::FileSystem,
            ExecutionCoverage::Unavailable,
            "no landlock",
        );
        let breakdown = edda::execution::aggregate_coverage_headline(&snap);
        ConfirmationDisplayMetadata {
            actor_display: "claude-agent".into(),
            host_app_id: "edda".into(),
            adapter_id: Some("claude-code".into()),
            profile_id: Some("prod-aws".into()),
            session_id: "edda:win:1:pane:7".into(),
            hook: ExecutionHookKind::BeforeCommand,
            action: ExecutionAction::ShellCommand,
            target_summaries: vec!["win:1:tab:2:pane:7 (protected=true)".into()],
            triggering_plugins: vec!["aws-shield".into()],
            reasons: vec![PolicyVerdictReason {
                source_label: "aws-shield".into(),
                enforcement: PolicyEnforcement::Mandatory,
                decision: if decision == ExecutionDecision::Deny {
                    PolicyDecisionKind::Deny
                } else {
                    PolicyDecisionKind::Confirm
                },
                reason: "Production deploy blocked or gated".into(),
                reason_es: Some("Despliegue a producción bloqueado o restringido".into()),
                code: Some("aws.prod".into()),
                capped_from_deny: false,
            }],
            decision,
            can_authorize: decision == ExecutionDecision::Confirm,
            coverage: breakdown.headline,
            coverage_breakdown: Some(breakdown),
            redacted_preview: Some("AWS_SECRET_ACCESS_KEY=[REDACTED:aws_secret]".into()),
            policy_epoch: 9,
            target_digest_hex: "1122334455667788".into(),
        }
    }

    #[test]
    fn paste_explanation_matches_the_actual_input() {
        let mut pending = sample_pending(Instant::now());
        assert_eq!(paste_explanation(&pending, Language::Es), None);
        pending.line_count = 2;
        for lang in [Language::Es, Language::En] {
            let s = strings(lang);
            assert_eq!(
                paste_explanation(&pending, lang),
                Some(s.prot_paste_multiline)
            );
            pending.has_control_chars = true;
            assert_eq!(
                paste_explanation(&pending, lang),
                Some(s.prot_paste_control)
            );
            pending.has_control_chars = false;
        }
        pending.byte_len = edda::policy::PASTE_PRESCAN_MAX_BYTES + 1;
        assert_eq!(
            paste_explanation(&pending, Language::Es),
            Some(strings(Language::Es).prot_paste_limit)
        );
    }

    #[test]
    fn cancel_is_primary_and_focused_by_default() {
        assert!(is_cancel_focused(false));
        assert!(!is_cancel_focused(true));
    }

    #[test]
    fn weak_coverage_warns_honestly_while_enforced_and_cooperative_do_not() {
        assert!(!should_warn_weak_coverage(ExecutionCoverage::Enforced));
        assert!(!should_warn_weak_coverage(ExecutionCoverage::Cooperative));
        for weak in [
            ExecutionCoverage::Observed,
            ExecutionCoverage::Degraded,
            ExecutionCoverage::Unavailable,
            ExecutionCoverage::Unsupported,
            ExecutionCoverage::Unknown,
        ] {
            assert!(
                should_warn_weak_coverage(weak),
                "expected weak coverage warning for {weak:?}"
            );
        }
    }

    #[test]
    fn r6_model_exposes_all_required_metadata_and_redacts_secrets() {
        let now = Instant::now();
        let pending = sample_pending(now);
        let display = sample_display(ExecutionDecision::Confirm);
        let model_es = build_protection_modal_model(
            &pending,
            Some(&display),
            None,
            None,
            vec!["prod-shell (#7)".into()],
            Language::Es,
            now,
        );
        assert_eq!(model_es.actor, "claude-agent");
        assert_eq!(model_es.app_adapter, "edda · claude-code");
        assert_eq!(model_es.profile, "prod-aws");
        assert_eq!(model_es.session, "edda:win:1:pane:7");
        assert!(model_es.action.contains("shell_command"));
        assert_eq!(model_es.plugins, vec!["aws-shield".to_owned()]);
        assert!(!model_es.targets.is_empty());
        assert_eq!(
            model_es.reasons[0].1,
            "Despliegue a producción bloqueado o restringido"
        );
        assert_eq!(model_es.severity, ModalSeverity::High);
        assert!(model_es.masking_risk);
        assert!(model_es.can_authorize);
        assert!(model_es.arming_ready);
        assert!(model_es.breakdown_line.is_some());
        let preview = model_es.redacted_preview.as_deref().unwrap_or("");
        assert!(!preview.contains("wJalrXUtnFEMI"));

        // Verify fallback redaction even if display metadata is absent.
        let model_fallback =
            build_protection_modal_model(&pending, None, None, None, vec![], Language::En, now);
        let fb_preview = model_fallback.redacted_preview.as_deref().unwrap_or("");
        assert!(!fb_preview.contains("wJalrXUtnFEMI"));
    }

    #[test]
    fn deny_verdict_has_zero_authorization_and_critical_severity() {
        let now = Instant::now();
        let mut pending = sample_pending(now);
        pending.opened_at = now - Duration::from_millis(50);
        let display = sample_display(ExecutionDecision::Deny);
        let model = build_protection_modal_model(
            &pending,
            Some(&display),
            None,
            None,
            vec![],
            Language::En,
            now,
        );
        assert!(!model.can_authorize);
        assert_eq!(model.severity, ModalSeverity::Critical);
        assert!(!model.arming_ready);
    }

    #[test]
    fn all_eight_themes_and_es_en_strings_support_r6_modal() {
        for &theme in crate::theme::THEMES {
            let _ = theme.danger_hsla();
            let _ = theme.warning_hsla();
            let _ = theme.info_hsla();
            let _ = theme.accent_hsla();
            let _ = theme.bg_hsla();
            let _ = theme.fg_hsla();
        }
        for lang in [Language::En, Language::Es] {
            let s = strings(lang);
            assert!(!s.prot_deny_banner.is_empty());
            assert!(!s.prot_sev_critical.is_empty());
            assert!(!s.prot_sev_high.is_empty());
            assert!(!s.prot_sev_medium.is_empty());
            assert!(!s.prot_sev_low.is_empty());
            assert!(!s.prot_close_btn.is_empty());
            assert!(!s.prot_arming_wait.is_empty());
        }
    }

    #[test]
    fn reduced_motion_disables_modal_animation() {
        use edda::protection::MotionPreference;
        assert!(!should_animate_for_preference(MotionPreference::Reduced));
        assert!(should_animate_for_preference(MotionPreference::Full));
    }

    #[test]
    fn protection_dialog_bounds_fit_800x520_and_480x320_viewports() {
        let w_800 = protection_dialog_max_width(800.0);
        let h_520 = protection_dialog_max_height(520.0);
        assert!(w_800 <= 540.0);
        assert!((480.0..520.0).contains(&h_520));

        let w_480 = protection_dialog_max_width(480.0);
        let h_320 = protection_dialog_max_height(320.0);
        assert!((400.0..480.0).contains(&w_480));
        assert!((280.0..320.0).contains(&h_320));
    }

    #[test]
    fn expiration_countdown_formats_remaining_and_expired_states() {
        let now = Instant::now();
        let future = now + Duration::from_secs(45);
        assert_eq!(
            format_expiration_countdown(future, now, Language::En),
            "45s"
        );
        assert_eq!(
            format_expiration_countdown(future, now, Language::Es),
            "45s"
        );
        assert_eq!(
            format_expiration_countdown(now, now + Duration::from_secs(1), Language::En),
            "Expired"
        );
        assert_eq!(
            format_expiration_countdown(now, now + Duration::from_secs(1), Language::Es),
            "Expirado"
        );
    }
}
