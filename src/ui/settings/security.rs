//! Settings Security section: Protected Mode policies, Execution Sandbox, minimum coverage,
//! Audit Log status, broadcast/external write gates, plugin policy hooks, and migrated legacy profiles.

use std::sync::OnceLock;

use gpui::{
    Context, Div, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement,
    SharedString, StatefulInteractiveElement, Styled, div,
};

use crate::app::EddaApp;
use crate::config::{PolicyHookOverride, SandboxModeConfig, SandboxNetworkMode};
use crate::i18n::{Language, strings};
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::button::{ButtonTone, action_button, quiet_action_tone};
use crate::ui::ds::{ShieldVariant, shield_badge, text};

use super::controls::{checkbox, row_shell, seg_btn, seg_group};

fn cached_sandbox_caps() -> &'static edda::sandbox::SandboxCapabilities {
    static CAPS: OnceLock<edda::sandbox::SandboxCapabilities> = OnceLock::new();
    CAPS.get_or_init(edda::sandbox::ExecutionSandbox::probe_host_capabilities)
}

pub(super) fn gate_policy_mutation<F>(
    app: &mut EddaApp,
    target_key: &str,
    audit_summary: String,
    cx: &mut Context<EddaApp>,
    apply: F,
) where
    F: FnOnce(&mut EddaApp, &mut Context<EddaApp>) + 'static,
{
    let summary_for_apply = audit_summary.clone();
    let preview = format!("{target_key}: {audit_summary}");
    app.request_policy_mutation(
        audit_summary,
        preview,
        move |this, cx| {
            apply(this, cx);
            this.protection_epoch = this.protection_epoch.saturating_add(1);
            this.execution_coordinator.bump_policy_revision();
            if let Some(rt) = &this.security_runtime {
                let _ = rt.reload_policies_in_place(None);
            }
            this.invalidate_stale_pending_operations(cx);
            this.save_config_debounced(cx);
            this.sync_bridge_snapshot();
            this.sync_titlebar(cx);
            this.record_audit_event(
                edda::audit::AuditEventKind::ConfigReloaded,
                (
                    None,
                    Some(edda::execution::ExecutionAction::PolicyChange),
                    Some(edda::execution::ExecutionDecision::Allow),
                ),
                None,
                None,
                Some(summary_for_apply),
                None,
            );
            cx.notify();
        },
        cx,
    );
}

fn reload_plugin_host_async(app: &EddaApp, cx: &Context<EddaApp>) {
    let host_cfg = crate::plugins::build_plugin_host_config(&app.config);
    cx.background_executor()
        .spawn(async move {
            edda::plugin_host::global_plugin_host().reload(host_cfg);
        })
        .detach();
}

fn hook_label(hook: edda::policy::PolicyHookKind, is_en: bool) -> &'static str {
    match (hook, is_en) {
        (edda::policy::PolicyHookKind::BeforePaste, true) => "before_paste (Paste)",
        (edda::policy::PolicyHookKind::BeforePaste, false) => "before_paste (Pegado)",
        (edda::policy::PolicyHookKind::BeforeBroadcast, true) => "before_broadcast (Broadcast)",
        (edda::policy::PolicyHookKind::BeforeBroadcast, false) => "before_broadcast (Difusión)",
        (edda::policy::PolicyHookKind::BeforeAgentWrite, true) => "before_agent_write (AI Agent)",
        (edda::policy::PolicyHookKind::BeforeAgentWrite, false) => "before_agent_write (Agente IA)",
        (edda::policy::PolicyHookKind::BeforeExternalWrite, true) => {
            "before_external_write (Control / MCP)"
        }
        (edda::policy::PolicyHookKind::BeforeExternalWrite, false) => {
            "before_external_write (Control / MCP)"
        }
        (edda::policy::PolicyHookKind::BeforeClose, true) => "before_close (Close)",
        (edda::policy::PolicyHookKind::BeforeClose, false) => "before_close (Cierre)",
        (edda::policy::PolicyHookKind::BeforeProtectionChange, true) => {
            "before_protection_change (Protection)"
        }
        (edda::policy::PolicyHookKind::BeforeProtectionChange, false) => {
            "before_protection_change (Protección)"
        }
        (edda::policy::PolicyHookKind::BeforeCommand, true) => "before_command (Shell Command)",
        (edda::policy::PolicyHookKind::BeforeCommand, false) => "before_command (Comando Shell)",
    }
}

pub(super) fn render_security(
    app: &EddaApp,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let is_en = lang == Language::En;
    let s = strings(lang);
    let sec = &app.config.security;

    let ext_policy_control = seg_group(t)
        .child(seg_btn(
            5,
            "sec-ext-confirm",
            if is_en { "Confirm" } else { "Confirmar" },
            sec.external_write_policy == edda::policy::ExternalWritePolicy::Confirm,
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                gate_policy_mutation(
                    this,
                    "security.external_write_policy",
                    "external_write_policy=confirm".to_owned(),
                    cx,
                    |app, _| {
                        app.config.security.external_write_policy =
                            edda::policy::ExternalWritePolicy::Confirm;
                    },
                );
            }),
        ))
        .child(seg_btn(
            5,
            "sec-ext-deny",
            if is_en { "Deny" } else { "Denegar" },
            sec.external_write_policy == edda::policy::ExternalWritePolicy::Deny,
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                gate_policy_mutation(
                    this,
                    "security.external_write_policy",
                    "external_write_policy=deny".to_owned(),
                    cx,
                    |app, _| {
                        app.config.security.external_write_policy =
                            edda::policy::ExternalWritePolicy::Deny;
                    },
                );
            }),
        ))
        .child(seg_btn(
            5,
            "sec-ext-allow",
            if is_en { "Allow" } else { "Permitir" },
            sec.external_write_policy == edda::policy::ExternalWritePolicy::Allow,
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                gate_policy_mutation(
                    this,
                    "security.external_write_policy",
                    "external_write_policy=allow".to_owned(),
                    cx,
                    |app, _| {
                        app.config.security.external_write_policy =
                            edda::policy::ExternalWritePolicy::Allow;
                    },
                );
            }),
        ))
        .into_any_element();

    let motion_control = seg_group(t)
        .child(seg_btn(
            7,
            "sec-motion-auto",
            "Auto",
            sec.reduced_motion == edda::protection::MotionPreference::Auto,
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                this.config.security.reduced_motion = edda::protection::MotionPreference::Auto;
                this.save_config_debounced(cx);
                this.sync_titlebar(cx);
                cx.notify();
            }),
        ))
        .child(seg_btn(
            7,
            "sec-motion-reduced",
            if is_en { "Reduced" } else { "Reducido" },
            sec.reduced_motion == edda::protection::MotionPreference::Reduced,
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                this.config.security.reduced_motion = edda::protection::MotionPreference::Reduced;
                this.save_config_debounced(cx);
                this.sync_titlebar(cx);
                cx.notify();
            }),
        ))
        .child(seg_btn(
            7,
            "sec-motion-full",
            if is_en { "Full" } else { "Completo" },
            sec.reduced_motion == edda::protection::MotionPreference::Full,
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                this.config.security.reduced_motion = edda::protection::MotionPreference::Full;
                this.save_config_debounced(cx);
                this.sync_titlebar(cx);
                cx.notify();
            }),
        ))
        .into_any_element();

    let mut page = div()
        .flex()
        .flex_col()
        .child(
            div()
                .id("sec-architecture-boundaries")
                .mb(ds::space::md())
                .p(ds::space::md())
                .rounded(ds::radius::lg())
                .bg(t.info_hsla().opacity(0.08))
                .border_1()
                .border_color(t.info_hsla().opacity(0.35))
                .flex()
                .flex_col()
                .gap(ds::space::xs())
                .child(
                    div()
                        .text_size(text::xs())
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(t.info_hsla())
                        .child(s.sec_concepts_title),
                )
                .child(
                    div()
                        .text_size(text::xs())
                        .text_color(t.fg_hsla().opacity(0.85))
                        .child(s.sec_concepts_body),
                ),
        )
        .child(render_live_coverage_section(app, lang, t, cx))
        .child(row_shell(
            if is_en {
                "Confirm multiline / control-char paste in Protected Mode"
            } else {
                "Confirmar pegados multilínea o con control en Modo protegido"
            },
            Some(if is_en {
                "Shows a sanitized bounded preview when pasting newlines or ESC/control bytes"
            } else {
                "Muestra una vista previa saneada al pegar saltos de línea o bytes ESC/de control"
            }),
            checkbox(
                0,
                "sec-paste-protected",
                sec.confirm_protected_multiline_paste,
                t,
                cx.listener(|this, _, _, cx| {
                    cx.stop_propagation();
                    let next = !this.config.security.confirm_protected_multiline_paste;
                    gate_policy_mutation(
                        this,
                        "security.confirm_protected_multiline_paste",
                        format!("confirm_protected_multiline_paste={next}"),
                        cx,
                        move |app, _| {
                            app.config.security.confirm_protected_multiline_paste = next;
                        },
                    );
                }),
            ),
            false,
            t,
        ))
        .child(row_shell(
            if is_en {
                "Confirm multiline paste in all terminals"
            } else {
                "Confirmar pegados multilínea en todas las terminales"
            },
            None,
            checkbox(
                1,
                "sec-paste-all",
                sec.confirm_all_multiline_paste,
                t,
                cx.listener(|this, _, _, cx| {
                    cx.stop_propagation();
                    let next = !this.config.security.confirm_all_multiline_paste;
                    gate_policy_mutation(
                        this,
                        "security.confirm_all_multiline_paste",
                        format!("confirm_all_multiline_paste={next}"),
                        cx,
                        move |app, _| {
                            app.config.security.confirm_all_multiline_paste = next;
                        },
                    );
                }),
            ),
            false,
            t,
        ))
        .child(row_shell(
            if is_en {
                "Confirm closing protected terminals with active processes"
            } else {
                "Confirmar cierre de terminales protegidas con procesos activos"
            },
            None,
            checkbox(
                2,
                "sec-close-protected",
                sec.confirm_close_protected_running,
                t,
                cx.listener(|this, _, _, cx| {
                    cx.stop_propagation();
                    let next = !this.config.security.confirm_close_protected_running;
                    gate_policy_mutation(
                        this,
                        "security.confirm_close_protected_running",
                        format!("confirm_close_protected_running={next}"),
                        cx,
                        move |app, _| {
                            app.config.security.confirm_close_protected_running = next;
                        },
                    );
                }),
            ),
            false,
            t,
        ))
        .child(row_shell(
            if is_en {
                "Exclude protected terminals from broadcast by default"
            } else {
                "Excluir terminales protegidas de la difusión por defecto"
            },
            Some(if is_en {
                "Requires explicit opt-in before broadcast or Mission Control bulk writes reach protected panes"
            } else {
                "Requiere inclusión explícita antes de enviar difusión a paneles protegidos"
            }),
            checkbox(
                3,
                "sec-exclude-broadcast",
                sec.exclude_protected_from_broadcast,
                t,
                cx.listener(|this, _, _, cx| {
                    cx.stop_propagation();
                    let next = !this.config.security.exclude_protected_from_broadcast;
                    gate_policy_mutation(
                        this,
                        "security.exclude_protected_from_broadcast",
                        format!("exclude_protected_from_broadcast={next}"),
                        cx,
                        move |app, _| {
                            app.config.security.exclude_protected_from_broadcast = next;
                        },
                    );
                }),
            ),
            false,
            t,
        ))
        .child(row_shell(
            if is_en {
                "Require target reconfirmation on broadcast opt-in"
            } else {
                "Exigir reconfirmación de destinos al incluir protegidas"
            },
            None,
            checkbox(
                4,
                "sec-broadcast-reconfirm",
                sec.require_broadcast_reconfirm,
                t,
                cx.listener(|this, _, _, cx| {
                    cx.stop_propagation();
                    let next = !this.config.security.require_broadcast_reconfirm;
                    gate_policy_mutation(
                        this,
                        "security.require_broadcast_reconfirm",
                        format!("require_broadcast_reconfirm={next}"),
                        cx,
                        move |app, _| {
                            app.config.security.require_broadcast_reconfirm = next;
                        },
                    );
                }),
            ),
            false,
            t,
        ))
        .child(row_shell(
            if is_en {
                "External / agent writes on protected terminals"
            } else {
                "Escrituras externas / agentes en terminales protegidas"
            },
            Some(if is_en {
                "Applies to Control API, MCP, Grants, and plugin writes (reads remain separated with Secret Shield redaction)"
            } else {
                "Aplica a Control API, MCP, Grants y plugins (las lecturas siguen separadas con redacción Secret Shield)"
            }),
            ext_policy_control,
            false,
            t,
        ))
        .child(row_shell(
            if is_en {
                "Gate SpawnTab / SpawnSplit commands on protected targets"
            } else {
                "Validar comandos de inicio SpawnTab / SpawnSplit en protegidos"
            },
            None,
            checkbox(
                6,
                "sec-gate-spawn-cmd",
                sec.gate_spawn_cmd_on_protected,
                t,
                cx.listener(|this, _, _, cx| {
                    cx.stop_propagation();
                    let next = !this.config.security.gate_spawn_cmd_on_protected;
                    gate_policy_mutation(
                        this,
                        "security.gate_spawn_cmd_on_protected",
                        format!("gate_spawn_cmd_on_protected={next}"),
                        cx,
                        move |app, _| {
                            app.config.security.gate_spawn_cmd_on_protected = next;
                        },
                    );
                }),
            ),
            false,
            t,
        ))
        .child(row_shell(
            if is_en {
                "Protected Mode visual motion"
            } else {
                "Movimiento visual de Modo protegido"
            },
            Some(if is_en {
                "Auto follows EDDA_REDUCED_MOTION at startup"
            } else {
                "Auto respeta EDDA_REDUCED_MOTION al iniciar"
            }),
            motion_control,
            true,
            t,
        ));

    page = page.child(render_sandbox_and_coverage_section(app, lang, t, cx));
    page = page.child(render_audit_status_section(app, lang, t, cx));
    page = page.child(render_installed_policies_section(app, is_en, t, cx));
    page = page.child(render_migrated_profiles_section(app, is_en, t, cx));
    page
}

fn format_cap_support(cap: &edda::sandbox::CapabilitySupport) -> &'static str {
    match cap {
        edda::sandbox::CapabilitySupport::Supported => "ok",
        edda::sandbox::CapabilitySupport::Partial(_) => "partial",
        edda::sandbox::CapabilitySupport::Unavailable(_) => "unavail",
        edda::sandbox::CapabilitySupport::Unsupported(_) => "unsupp",
        edda::sandbox::CapabilitySupport::Deprecated(_) => "deprecated",
    }
}

fn render_live_coverage_section(
    app: &EddaApp,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let is_en = lang == Language::En;
    let s = strings(lang);
    let active_pane = app.active_pane_id();
    let cov = crate::ui::titlebar::pane_coverage_summary(app, active_pane);
    let is_protected = active_pane.is_some_and(|pid| app.pane_protection(pid).protected);
    let variant = ShieldVariant::from_posture(is_protected, cov.headline);
    let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let policy = app.build_sandbox_policy_for(&cwd, None, None, false);
    let sb_eval = edda::sandbox::ExecutionSandbox::new("edda").evaluate_policy(&policy);
    let sb_headline =
        edda::execution::aggregate_coverage_headline(&sb_eval.projected_coverage).headline;
    let adapters = edda::plugin_host::global_plugin_host()
        .adapters()
        .list_adapters();
    let adapter_line = if adapters.is_empty() {
        cov.active_adapter.as_deref().unwrap_or("none").to_owned()
    } else {
        adapters
            .iter()
            .map(|a| format!("{} ({:?})", a.adapter_id, a.reported_coverage))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let domain_line = crate::ui::titlebar::format_domain_breakdown(&cov.snapshot);

    let mut card = div()
        .mb(ds::space::lg())
        .p(ds::space::md())
        .rounded(ds::radius::lg())
        .bg(t.fg_hsla().opacity(0.03))
        .border_1()
        .border_color(t.border_hsla().opacity(0.45))
        .flex()
        .flex_col()
        .gap(ds::space::xs())
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap(ds::space::sm())
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(ds::space::sm())
                        .child(
                            div()
                                .text_size(text::xs())
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(t.muted_hsla())
                                .child(s.sec_live_coverage_heading),
                        )
                        .child(shield_badge("sec-live-cov-badge", variant, lang, t)),
                )
                .child(
                    action_button(
                        "sec-reload-cfg-btn",
                        s.sec_reload_cfg_btn,
                        ButtonTone::Neutral,
                        t,
                    )
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, window, cx| {
                            cx.stop_propagation();
                            this.reload_config(window, cx);
                        }),
                    ),
                ),
        )
        .child(
            div()
                .font_family(app.font_family.clone())
                .text_size(text::xs())
                .text_color(t.fg_hsla().opacity(0.88))
                .child(SharedString::from(domain_line)),
        )
        .child(
            div()
                .font_family(app.font_family.clone())
                .text_size(text::xs())
                .text_color(t.muted_hsla())
                .child(SharedString::from(format!(
                    "{}: {:?} · {}: {} · {}: {}",
                    s.cov_tip_sandbox,
                    sb_headline,
                    s.cov_tip_supervision,
                    cov.supervision_backend,
                    s.cov_tip_adapter,
                    adapter_line,
                ))),
        );

    if cov.breakdown.has_adapter_masking_risk {
        card = card.child(
            div()
                .text_size(text::xs())
                .text_color(t.warning_hsla())
                .child(s.prot_masking_risk_warn),
        );
    } else if !sb_eval.notes.is_empty() && is_en {
        card = card.child(
            div()
                .text_size(text::xs())
                .text_color(t.warning_hsla())
                .child(SharedString::from(sb_eval.notes.join(" · "))),
        );
    }

    card
}

fn render_sandbox_and_coverage_section(
    app: &EddaApp,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let is_en = lang == Language::En;
    let s = strings(lang);
    let sb = &app.config.security.sandbox;
    let min_cov = app.config.security.policy.minimum_coverage;
    let caps = cached_sandbox_caps();

    let level_control = seg_group(t)
        .child(seg_btn(
            20,
            "sec-sb-off",
            "Off",
            sb.mode == SandboxModeConfig::Off,
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                gate_policy_mutation(
                    this,
                    "security.sandbox.mode",
                    "sandbox.mode=off".to_owned(),
                    cx,
                    |app, _| {
                        app.config.security.sandbox.mode = SandboxModeConfig::Off;
                    },
                );
            }),
        ))
        .child(seg_btn(
            20,
            "sec-sb-observe",
            if is_en { "Observe" } else { "Observar" },
            sb.mode == SandboxModeConfig::Observe,
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                gate_policy_mutation(
                    this,
                    "security.sandbox.mode",
                    "sandbox.mode=observe".to_owned(),
                    cx,
                    |app, _| {
                        app.config.security.sandbox.mode = SandboxModeConfig::Observe;
                    },
                );
            }),
        ))
        .child(seg_btn(
            20,
            "sec-sb-restricted",
            if is_en { "Restricted" } else { "Restringido" },
            sb.mode == SandboxModeConfig::Restricted,
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                gate_policy_mutation(
                    this,
                    "security.sandbox.mode",
                    "sandbox.mode=restricted".to_owned(),
                    cx,
                    |app, _| {
                        app.config.security.sandbox.mode = SandboxModeConfig::Restricted;
                    },
                );
            }),
        ))
        .child(seg_btn(
            20,
            "sec-sb-strict",
            if is_en { "Strict" } else { "Estricto" },
            sb.mode == SandboxModeConfig::Strict,
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                gate_policy_mutation(
                    this,
                    "security.sandbox.mode",
                    "sandbox.mode=strict".to_owned(),
                    cx,
                    |app, _| {
                        app.config.security.sandbox.mode = SandboxModeConfig::Strict;
                    },
                );
            }),
        ))
        .into_any_element();

    let net_control = seg_group(t)
        .child(seg_btn(
            21,
            "sec-sb-net-disabled",
            if is_en { "Disabled" } else { "Sin red" },
            sb.network == SandboxNetworkMode::Disabled,
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                gate_policy_mutation(
                    this,
                    "security.sandbox.network",
                    "sandbox.network=disabled".to_owned(),
                    cx,
                    |app, _| {
                        app.config.security.sandbox.network = SandboxNetworkMode::Disabled;
                    },
                );
            }),
        ))
        .child(seg_btn(
            21,
            "sec-sb-net-loopback",
            "Loopback",
            sb.network == SandboxNetworkMode::LoopbackOnly,
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                gate_policy_mutation(
                    this,
                    "security.sandbox.network",
                    "sandbox.network=loopback".to_owned(),
                    cx,
                    |app, _| {
                        app.config.security.sandbox.network = SandboxNetworkMode::LoopbackOnly;
                    },
                );
            }),
        ))
        .child(seg_btn(
            21,
            "sec-sb-net-brokered",
            if is_en { "Brokered" } else { "Mediada" },
            sb.network == SandboxNetworkMode::BrokeredEndpoints,
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                gate_policy_mutation(
                    this,
                    "security.sandbox.network",
                    "sandbox.network=brokered".to_owned(),
                    cx,
                    |app, _| {
                        app.config.security.sandbox.network = SandboxNetworkMode::BrokeredEndpoints;
                    },
                );
            }),
        ))
        .into_any_element();

    let min_cov_control = seg_group(t)
        .child(seg_btn(
            22,
            "sec-min-cov-none",
            if is_en { "Any" } else { "Cualquiera" },
            min_cov.is_none(),
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                gate_policy_mutation(
                    this,
                    "security.policy.minimum_coverage",
                    "minimum_coverage=none".to_owned(),
                    cx,
                    |app, _| {
                        app.config.security.policy.minimum_coverage = None;
                    },
                );
            }),
        ))
        .child(seg_btn(
            22,
            "sec-min-cov-observed",
            s.cov_observed,
            min_cov == Some(edda::execution::ExecutionCoverage::Observed),
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                gate_policy_mutation(
                    this,
                    "security.policy.minimum_coverage",
                    "minimum_coverage=observed".to_owned(),
                    cx,
                    |app, _| {
                        app.config.security.policy.minimum_coverage =
                            Some(edda::execution::ExecutionCoverage::Observed);
                    },
                );
            }),
        ))
        .child(seg_btn(
            22,
            "sec-min-cov-coop",
            s.cov_cooperative,
            min_cov == Some(edda::execution::ExecutionCoverage::Cooperative),
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                gate_policy_mutation(
                    this,
                    "security.policy.minimum_coverage",
                    "minimum_coverage=cooperative".to_owned(),
                    cx,
                    |app, _| {
                        app.config.security.policy.minimum_coverage =
                            Some(edda::execution::ExecutionCoverage::Cooperative);
                    },
                );
            }),
        ))
        .child(seg_btn(
            22,
            "sec-min-cov-enforced",
            s.cov_enforced,
            min_cov == Some(edda::execution::ExecutionCoverage::Enforced),
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                gate_policy_mutation(
                    this,
                    "security.policy.minimum_coverage",
                    "minimum_coverage=enforced".to_owned(),
                    cx,
                    |app, _| {
                        app.config.security.policy.minimum_coverage =
                            Some(edda::execution::ExecutionCoverage::Enforced);
                    },
                );
            }),
        ))
        .into_any_element();

    let ws_writes_toggle = checkbox(
        23,
        "sec-sb-ws-writes",
        sb.allow_workspace_writes,
        t,
        cx.listener(|this, _, _, cx| {
            cx.stop_propagation();
            let next = !this.config.security.sandbox.allow_workspace_writes;
            gate_policy_mutation(
                this,
                "security.sandbox.allow_workspace_writes",
                format!("allow_workspace_writes={next}"),
                cx,
                move |app, _| {
                    app.config.security.sandbox.allow_workspace_writes = next;
                },
            );
        }),
    );

    let caps_summary = format!(
        "OS={} · landlock={} (abi={:?}) · userns={} · seccomp={} · pidfd={} · retroactive={}",
        caps.os,
        format_cap_support(&caps.landlock),
        caps.landlock_abi,
        format_cap_support(&caps.user_namespaces),
        format_cap_support(&caps.seccomp_bpf),
        format_cap_support(&caps.process_group_pidfd),
        caps.retroactive_isolation_possible
    );

    let mut legend = div().flex().flex_wrap().gap(ds::space::xs());
    for (idx, variant) in ShieldVariant::ALL.into_iter().enumerate() {
        legend = legend.child(shield_badge(("sec-shield-legend", idx), variant, lang, t));
    }

    div()
        .mt(ds::space::xxl())
        .pt(ds::space::lg())
        .border_t_1()
        .border_color(t.border_hsla().opacity(0.45))
        .flex()
        .flex_col()
        .gap(ds::space::xs())
        .child(
            div()
                .text_size(ds::text::xs())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.muted_hsla())
                .child(s.sec_sandbox_heading),
        )
        .child(row_shell(
            s.sec_sandbox_level,
            Some(s.sec_sandbox_level_hint),
            level_control,
            false,
            t,
        ))
        .child(row_shell(
            s.sec_sandbox_net,
            Some(s.sec_sandbox_net_hint),
            net_control,
            false,
            t,
        ))
        .child(row_shell(
            s.sec_min_coverage,
            Some(s.sec_min_coverage_hint),
            min_cov_control,
            false,
            t,
        ))
        .child(row_shell(
            s.sec_allow_ws_writes,
            None,
            ws_writes_toggle,
            false,
            t,
        ))
        .child(
            div()
                .py(ds::space::sm())
                .flex()
                .flex_col()
                .gap(ds::space::xs())
                .child(
                    div()
                        .font_family(app.font_family.clone())
                        .text_size(text::xs())
                        .text_color(t.muted_hsla())
                        .child(SharedString::from(caps_summary)),
                )
                .child(legend),
        )
}

fn render_audit_status_section(
    app: &EddaApp,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let is_en = lang == Language::En;
    let s = strings(lang);
    let stats = app.audit_log.as_ref().map(|l| l.stats());
    let (written, bytes, rotated, dropped) = stats.map_or((0, 0, 0, 0), |st| {
        (
            st.total_records_written,
            st.active_file_bytes,
            st.rotated_files_count,
            st.dropped_events_count,
        )
    });
    let summary = if is_en {
        format!(
            "records={written} · active_bytes={bytes} · rotated={rotated} · retention={}d · dropped={dropped}",
            app.config.security.audit.retention_days
        )
    } else {
        format!(
            "registros={written} · bytes_activos={bytes} · rotados={rotated} · retención={}d · descartados={dropped}",
            app.config.security.audit.retention_days
        )
    };
    let dropped_badge_color = if dropped > 0 {
        t.warning_hsla()
    } else {
        t.success_hsla()
    };

    div()
        .mt(ds::space::xxl())
        .pt(ds::space::lg())
        .border_t_1()
        .border_color(t.border_hsla().opacity(0.45))
        .flex()
        .flex_col()
        .gap(ds::space::sm())
        .child(
            div()
                .text_size(ds::text::xs())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.muted_hsla())
                .child(s.sec_audit_heading),
        )
        .child(
            div()
                .p(ds::space::md())
                .rounded(ds::radius::lg())
                .bg(t.fg_hsla().opacity(0.03))
                .border_1()
                .border_color(t.border_hsla().opacity(0.45))
                .flex()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap(ds::space::sm())
                .child(
                    div()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(ds::space::xs())
                        .child(div().flex().items_center().gap(ds::space::xs()).child(
                            ds::tinted_badge(
                                if is_en {
                                    format!("dropped: {dropped}")
                                } else {
                                    format!("descartados: {dropped}")
                                },
                                dropped_badge_color,
                            ),
                        ))
                        .child(
                            div()
                                .font_family(app.font_family.clone())
                                .text_size(text::xs())
                                .text_color(t.muted_hsla())
                                .child(SharedString::from(summary)),
                        ),
                )
                .child(
                    action_button(
                        "sec-open-audit-btn",
                        s.sec_open_audit_btn,
                        ButtonTone::Accent,
                        t,
                    )
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            cx.stop_propagation();
                            this.open_audit_history(cx);
                        }),
                    ),
                ),
        )
}

fn render_installed_policies_section(
    app: &EddaApp,
    is_en: bool,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let policy_plugins: Vec<_> = edda::plugin_host::global_plugin_host()
        .list_plugins()
        .into_iter()
        .filter(|p| !p.policies.is_empty())
        .collect();

    let mut section = div()
        .mt(ds::space::xxl())
        .pt(ds::space::lg())
        .border_t_1()
        .border_color(t.border_hsla().opacity(0.45))
        .flex()
        .flex_col()
        .gap(ds::space::sm())
        .child(
            div()
                .text_size(ds::text::xs())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.muted_hsla())
                .child(if is_en {
                    "INSTALLED ADDITIONAL POLICIES"
                } else {
                    "POLÍTICAS ADICIONALES INSTALADAS"
                }),
        );

    if policy_plugins.is_empty() {
        return section.child(
            div()
                .py(ds::space::md())
                .text_size(text::xs())
                .text_color(t.muted_hsla())
                .child(if is_en {
                    "No policy plugins are currently installed. Policy hooks from external plugins appear here."
                } else {
                    "No hay plugins de políticas instalados. Los hooks de política de plugins externos aparecerán aquí."
                }),
        );
    }

    let mut idx_counter = 0usize;
    for plugin in &policy_plugins {
        let total_hooks = plugin.policies.len();
        for (h_idx, &hook) in plugin.policies.iter().enumerate() {
            let hook_key = format!("{}:{}", plugin.id, hook.as_str());
            let current = app
                .config
                .security
                .policy_overrides
                .get(&hook_key)
                .or_else(|| app.config.security.policy_overrides.get(&plugin.id))
                .cloned()
                .unwrap_or_default();

            let key_toggle = hook_key.clone();
            let key_mand = hook_key.clone();
            let key_adv = hook_key.clone();
            let enabled = current.enabled;
            let enforcement = current.enforcement;
            let row_seq = idx_counter;
            idx_counter += 1;

            let title_el = div()
                .flex()
                .items_center()
                .gap(ds::space::sm())
                .min_w_0()
                .child(div().min_w_0().truncate().child(SharedString::from(format!(
                    "{} · {}",
                    plugin.name,
                    hook_label(hook, is_en)
                ))))
                .when_not_consented_badge(&plugin.state, is_en, t);

            let controls = div()
                .flex()
                .items_center()
                .gap(ds::space::sm())
                .flex_shrink_0()
                .child(
                    seg_group(t)
                        .child(seg_btn(
                            100 + row_seq as isize,
                            ("sec-pol-mand", row_seq),
                            if is_en { "Mandatory" } else { "Obligatoria" },
                            enforcement == edda::policy::PolicyEnforcement::Mandatory,
                            t,
                            cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                let k = key_mand.clone();
                                let k_apply = k.clone();
                                gate_policy_mutation(
                                    this,
                                    &k,
                                    format!("policy_override={k}:mandatory"),
                                    cx,
                                    move |app, cx| {
                                        let entry = app
                                            .config
                                            .security
                                            .policy_overrides
                                            .entry(k_apply)
                                            .or_insert_with(PolicyHookOverride::default);
                                        entry.enforcement =
                                            edda::policy::PolicyEnforcement::Mandatory;
                                        reload_plugin_host_async(app, cx);
                                    },
                                );
                            }),
                        ))
                        .child(seg_btn(
                            100 + row_seq as isize,
                            ("sec-pol-adv", row_seq),
                            if is_en { "Advisory" } else { "Informativa" },
                            enforcement == edda::policy::PolicyEnforcement::Advisory,
                            t,
                            cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                let k = key_adv.clone();
                                let k_apply = k.clone();
                                gate_policy_mutation(
                                    this,
                                    &k,
                                    format!("policy_override={k}:advisory"),
                                    cx,
                                    move |app, cx| {
                                        let entry = app
                                            .config
                                            .security
                                            .policy_overrides
                                            .entry(k_apply)
                                            .or_insert_with(PolicyHookOverride::default);
                                        entry.enforcement =
                                            edda::policy::PolicyEnforcement::Advisory;
                                        reload_plugin_host_async(app, cx);
                                    },
                                );
                            }),
                        )),
                )
                .child(checkbox(
                    100 + row_seq as isize,
                    SharedString::from(format!("sec-pol-enable:{row_seq}")),
                    enabled,
                    t,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        let k = key_toggle.clone();
                        let k_apply = k.clone();
                        gate_policy_mutation(
                            this,
                            &k,
                            format!("policy_override={k}:toggle"),
                            cx,
                            move |app, cx| {
                                let entry = app
                                    .config
                                    .security
                                    .policy_overrides
                                    .entry(k_apply)
                                    .or_insert_with(PolicyHookOverride::default);
                                entry.enabled = !entry.enabled;
                                reload_plugin_host_async(app, cx);
                            },
                        );
                    }),
                ))
                .into_any_element();

            let is_last = h_idx + 1 == total_hooks
                && policy_plugins
                    .last()
                    .is_some_and(|last| last.id == plugin.id);
            section = section.child(row_shell(title_el, None, controls, is_last, t));
        }
    }
    section
}

trait PolicyPluginStateBadge {
    fn when_not_consented_badge(
        self,
        state: &edda::plugin_host::PluginState,
        is_en: bool,
        t: Theme,
    ) -> Self;
}

impl PolicyPluginStateBadge for Div {
    fn when_not_consented_badge(
        self,
        state: &edda::plugin_host::PluginState,
        is_en: bool,
        t: Theme,
    ) -> Self {
        match state {
            edda::plugin_host::PluginState::PendingConsent
            | edda::plugin_host::PluginState::PendingReconsent { .. } => {
                self.child(ds::tinted_badge(
                    if is_en {
                        "Pending consent"
                    } else {
                        "Pendiente de permiso"
                    },
                    t.warning_hsla(),
                ))
            }
            edda::plugin_host::PluginState::Disabled => self.child(ds::tinted_badge(
                if is_en { "Disabled" } else { "Deshabilitado" },
                t.muted_hsla(),
            )),
            edda::plugin_host::PluginState::Error { .. }
            | edda::plugin_host::PluginState::Incompatible { .. } => {
                self.child(ds::tinted_badge("Error", t.error_hsla()))
            }
            _ => self,
        }
    }
}

fn render_migrated_profiles_section(
    app: &EddaApp,
    is_en: bool,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let ids: Vec<String> = app
        .config
        .security
        .auto_protect_profile_ids
        .iter()
        .cloned()
        .collect();

    let mut section = div()
        .mt(ds::space::xxl())
        .pt(ds::space::lg())
        .border_t_1()
        .border_color(t.border_hsla().opacity(0.45))
        .flex()
        .flex_col()
        .gap(ds::space::sm())
        .child(
            div()
                .text_size(ds::text::xs())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.muted_hsla())
                .child(if is_en {
                    "AUTO-PROTECTED LEGACY PROFILES"
                } else {
                    "PERFILES LEGACY AUTO-PROTEGIDOS"
                }),
        );

    if ids.is_empty() {
        return section.child(
            div()
                .py(ds::space::md())
                .text_size(text::xs())
                .text_color(t.muted_hsla())
                .child(if is_en {
                    "No legacy profiles are configured for automatic Protected Mode on spawn."
                } else {
                    "Ningún perfil legacy está configurado para activar Modo protegido automáticamente al abrir."
                }),
        );
    }

    let total = ids.len();
    for (idx, id) in ids.into_iter().enumerate() {
        let remove_id = id.clone();
        let label = app.profile_label(&id);
        let btn = quiet_action_tone(("sec-rm-prof", idx), t.error_hsla())
            .child(if is_en { "Remove" } else { "Quitar" })
            .on_click(cx.listener(move |this, _, _, cx| {
                cx.stop_propagation();
                let rid = remove_id.clone();
                gate_policy_mutation(
                    this,
                    &format!("auto_protect_profile:{rid}"),
                    format!("remove_auto_protect_profile={rid}"),
                    cx,
                    move |app, _| {
                        app.config.security.auto_protect_profile_ids.remove(&rid);
                    },
                );
            }))
            .into_any_element();
        section = section.child(row_shell(
            SharedString::from(format!("{label} ({id})")),
            Some(if is_en {
                "Starts new tabs in Protected Mode (origin: migrated profile)"
            } else {
                "Inicia nuevas pestañas en Modo protegido (origen: perfil migrado)"
            }),
            btn,
            idx + 1 == total,
            t,
        ));
    }
    section
}
