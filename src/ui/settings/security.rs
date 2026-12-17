//! Settings Security section: Protected Mode policies, Execution Sandbox, minimum coverage,
//! Audit Log status, broadcast/external write gates, plugin policy hooks, and migrated legacy profiles.

use gpui::{
    Context, Div, FontWeight, IntoElement, ParentElement, SharedString, StatefulInteractiveElement,
    Styled, div,
};

use super::controls::quiet_action_tone;
use crate::app::EddaApp;
use crate::config::{PolicyHookOverride, SandboxModeConfig, SandboxNetworkMode};
use crate::i18n::{Language, strings};
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::{ShieldVariant, text};

use super::controls::{
    DropdownIds, checkbox, dropdown_control, dropdown_option, plain_label, row_shell, seg_btn,
    seg_group,
};
use super::{SettingsDropdown, SettingsOverlayState};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityMenu {
    External,
    Motion,
    Isolation,
    Network,
    Coverage,
}

struct OptionSpec {
    en: &'static str,
    es: &'static str,
    selected: fn(&crate::config::SecurityConfig) -> bool,
    apply: fn(&mut EddaApp, &mut Context<EddaApp>),
}

impl SecurityMenu {
    fn options(self) -> &'static [OptionSpec] {
        match self {
            Self::External => &[
                OptionSpec {
                    en: "Confirm",
                    es: "Confirmar",
                    selected: |sec| {
                        sec.external_write_policy == edda::policy::ExternalWritePolicy::Confirm
                    },
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.external_write_policy",
                            "external_write_policy=confirm".to_owned(),
                            cx,
                            |app, _| {
                                app.config.security.external_write_policy =
                                    edda::policy::ExternalWritePolicy::Confirm
                            },
                        )
                    },
                },
                OptionSpec {
                    en: "Deny",
                    es: "Denegar",
                    selected: |sec| {
                        sec.external_write_policy == edda::policy::ExternalWritePolicy::Deny
                    },
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.external_write_policy",
                            "external_write_policy=deny".to_owned(),
                            cx,
                            |app, _| {
                                app.config.security.external_write_policy =
                                    edda::policy::ExternalWritePolicy::Deny
                            },
                        )
                    },
                },
                OptionSpec {
                    en: "Allow",
                    es: "Permitir",
                    selected: |sec| {
                        sec.external_write_policy == edda::policy::ExternalWritePolicy::Allow
                    },
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.external_write_policy",
                            "external_write_policy=allow".to_owned(),
                            cx,
                            |app, _| {
                                app.config.security.external_write_policy =
                                    edda::policy::ExternalWritePolicy::Allow
                            },
                        )
                    },
                },
            ],
            Self::Motion => &[
                OptionSpec {
                    en: "Auto",
                    es: "Auto",
                    selected: |sec| sec.reduced_motion == edda::protection::MotionPreference::Auto,
                    apply: |app, cx| {
                        app.config.security.reduced_motion =
                            edda::protection::MotionPreference::Auto;
                        app.save_config_debounced(cx);
                        app.sync_titlebar(cx);
                    },
                },
                OptionSpec {
                    en: "Reduced",
                    es: "Reducidas",
                    selected: |sec| {
                        sec.reduced_motion == edda::protection::MotionPreference::Reduced
                    },
                    apply: |app, cx| {
                        app.config.security.reduced_motion =
                            edda::protection::MotionPreference::Reduced;
                        app.save_config_debounced(cx);
                        app.sync_titlebar(cx);
                    },
                },
                OptionSpec {
                    en: "Full",
                    es: "Completas",
                    selected: |sec| sec.reduced_motion == edda::protection::MotionPreference::Full,
                    apply: |app, cx| {
                        app.config.security.reduced_motion =
                            edda::protection::MotionPreference::Full;
                        app.save_config_debounced(cx);
                        app.sync_titlebar(cx);
                    },
                },
            ],
            Self::Isolation => &[
                OptionSpec {
                    en: "Off",
                    es: "Desactivado",
                    selected: |sec| sec.sandbox.mode == SandboxModeConfig::Off,
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.sandbox.mode",
                            "sandbox.mode=off".to_owned(),
                            cx,
                            |app, _| app.config.security.sandbox.mode = SandboxModeConfig::Off,
                        )
                    },
                },
                OptionSpec {
                    en: "Observe",
                    es: "Observar",
                    selected: |sec| sec.sandbox.mode == SandboxModeConfig::Observe,
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.sandbox.mode",
                            "sandbox.mode=observe".to_owned(),
                            cx,
                            |app, _| app.config.security.sandbox.mode = SandboxModeConfig::Observe,
                        )
                    },
                },
                OptionSpec {
                    en: "Restricted",
                    es: "Restringido",
                    selected: |sec| sec.sandbox.mode == SandboxModeConfig::Restricted,
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.sandbox.mode",
                            "sandbox.mode=restricted".to_owned(),
                            cx,
                            |app, _| {
                                app.config.security.sandbox.mode = SandboxModeConfig::Restricted
                            },
                        )
                    },
                },
                OptionSpec {
                    en: "Strict",
                    es: "Estricto",
                    selected: |sec| sec.sandbox.mode == SandboxModeConfig::Strict,
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.sandbox.mode",
                            "sandbox.mode=strict".to_owned(),
                            cx,
                            |app, _| app.config.security.sandbox.mode = SandboxModeConfig::Strict,
                        )
                    },
                },
            ],
            Self::Network => &[
                OptionSpec {
                    en: "Disabled",
                    es: "Sin red",
                    selected: |sec| sec.sandbox.network == SandboxNetworkMode::Disabled,
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.sandbox.network",
                            "sandbox.network=disabled".to_owned(),
                            cx,
                            |app, _| {
                                app.config.security.sandbox.network = SandboxNetworkMode::Disabled
                            },
                        )
                    },
                },
                OptionSpec {
                    en: "Local only",
                    es: "Solo local",
                    selected: |sec| sec.sandbox.network == SandboxNetworkMode::LoopbackOnly,
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.sandbox.network",
                            "sandbox.network=loopback".to_owned(),
                            cx,
                            |app, _| {
                                app.config.security.sandbox.network =
                                    SandboxNetworkMode::LoopbackOnly
                            },
                        )
                    },
                },
                OptionSpec {
                    en: "Brokered",
                    es: "Mediada",
                    selected: |sec| sec.sandbox.network == SandboxNetworkMode::BrokeredEndpoints,
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.sandbox.network",
                            "sandbox.network=brokered".to_owned(),
                            cx,
                            |app, _| {
                                app.config.security.sandbox.network =
                                    SandboxNetworkMode::BrokeredEndpoints
                            },
                        )
                    },
                },
            ],
            Self::Coverage => &[
                OptionSpec {
                    en: "Any",
                    es: "Cualquiera",
                    selected: |sec| sec.policy.minimum_coverage.is_none(),
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.policy.minimum_coverage",
                            "minimum_coverage=none".to_owned(),
                            cx,
                            |app, _| app.config.security.policy.minimum_coverage = None,
                        )
                    },
                },
                OptionSpec {
                    en: "Observed",
                    es: "Observada",
                    selected: |sec| {
                        sec.policy.minimum_coverage
                            == Some(edda::execution::ExecutionCoverage::Observed)
                    },
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.policy.minimum_coverage",
                            "minimum_coverage=observed".to_owned(),
                            cx,
                            |app, _| {
                                app.config.security.policy.minimum_coverage =
                                    Some(edda::execution::ExecutionCoverage::Observed)
                            },
                        )
                    },
                },
                OptionSpec {
                    en: "Cooperative",
                    es: "Cooperativa",
                    selected: |sec| {
                        sec.policy.minimum_coverage
                            == Some(edda::execution::ExecutionCoverage::Cooperative)
                    },
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.policy.minimum_coverage",
                            "minimum_coverage=cooperative".to_owned(),
                            cx,
                            |app, _| {
                                app.config.security.policy.minimum_coverage =
                                    Some(edda::execution::ExecutionCoverage::Cooperative)
                            },
                        )
                    },
                },
                OptionSpec {
                    en: "Enforced",
                    es: "Obligatoria",
                    selected: |sec| {
                        sec.policy.minimum_coverage
                            == Some(edda::execution::ExecutionCoverage::Enforced)
                    },
                    apply: |app, cx| {
                        gate_policy_mutation(
                            app,
                            "security.policy.minimum_coverage",
                            "minimum_coverage=enforced".to_owned(),
                            cx,
                            |app, _| {
                                app.config.security.policy.minimum_coverage =
                                    Some(edda::execution::ExecutionCoverage::Enforced)
                            },
                        )
                    },
                },
            ],
        }
    }
    pub(crate) fn position(self, sec: &crate::config::SecurityConfig) -> (usize, usize) {
        let options = self.options();
        (
            options.iter().position(|o| (o.selected)(sec)).unwrap_or(0),
            options.len(),
        )
    }
    pub(crate) fn choose(self, idx: usize, app: &mut EddaApp, cx: &mut Context<EddaApp>) {
        if let Some(option) = self.options().get(idx) {
            (option.apply)(app, cx);
        }
    }
    fn render(
        self,
        app: &EddaApp,
        state: &SettingsOverlayState,
        t: Theme,
        cx: &mut Context<EddaApp>,
    ) -> gpui::AnyElement {
        let ids = match self {
            Self::External => DropdownIds {
                row: 5,
                trigger_id: "sec-external",
                menu_id: "sec-external-menu",
            },
            Self::Motion => DropdownIds {
                row: 7,
                trigger_id: "sec-motion",
                menu_id: "sec-motion-menu",
            },
            Self::Isolation => DropdownIds {
                row: 20,
                trigger_id: "sec-isolation",
                menu_id: "sec-isolation-menu",
            },
            Self::Network => DropdownIds {
                row: 21,
                trigger_id: "sec-network",
                menu_id: "sec-network-menu",
            },
            Self::Coverage => DropdownIds {
                row: 22,
                trigger_id: "sec-coverage",
                menu_id: "sec-coverage-menu",
            },
        };
        let kind = SettingsDropdown::Security(self);
        let en = app.language() == Language::En;
        let label = |item: &OptionSpec| if en { item.en } else { item.es };
        let selected = |item: &OptionSpec| (item.selected)(&app.config.security);
        let current = self
            .options()
            .iter()
            .find(|item| selected(item))
            .map(label)
            .unwrap_or(if en { "Custom" } else { "Personalizado" });
        let items = if state.open_dropdown == Some(kind) {
            self.options()
                .iter()
                .map(|item| {
                    dropdown_option(
                        selected(item),
                        plain_label(label(item), FontWeight::NORMAL, t.fg_hsla()),
                        t,
                    )
                })
                .collect()
        } else {
            Vec::new()
        };
        dropdown_control(
            ids,
            state,
            kind,
            plain_label(current, FontWeight::MEDIUM, t.fg_hsla()),
            items,
            t,
            cx,
        )
    }
}

pub(super) fn render_security(
    app: &EddaApp,
    state: &SettingsOverlayState,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let is_en = lang == Language::En;
    let sec = &app.config.security;

    let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let policy = app.build_sandbox_policy_for(&cwd, None, None, false);
    let sb_eval = edda::sandbox::ExecutionSandbox::new("edda").evaluate_policy(&policy);
    let mut page = div()
        .flex()
        .flex_col()
        .child(render_live_coverage_section(app, lang, t, &sb_eval))
        .child(row_shell(
            if is_en {
                "Review pastes in protected terminals"
            } else {
                "Revisar el pegado en terminales protegidas"
            },
            Some(if is_en {
                "Ask before pasting multiple lines or control characters"
            } else {
                "Pide confirmación si hay varias líneas o caracteres de control"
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
                "Confirmar el pegado de varias líneas en todas las terminales"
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
                "Avisar al cerrar terminales protegidas con procesos activos"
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
                "Excluir las terminales protegidas de la difusión"
            },
            Some(if is_en {
                "Requires explicit opt-in before broadcast or Mission Control bulk writes reach protected panes"
            } else {
                "Puedes incluirlas manualmente antes de enviar"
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
                "Volver a confirmar los destinos al incluir terminales protegidas"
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
                "Write access to protected terminals"
            } else {
                "Acceso de escritura a terminales protegidas"
            },
            Some(if is_en {
                "For agents, plugins, MCP and the control API"
            } else {
                "Para agentes, plugins, MCP y la API de control"
            }),
            SecurityMenu::External.render(app, state, t, cx),
            false,
            t,
        ))
        .child(row_shell(
            if is_en {
                "Check startup commands for new protected tabs and panes"
            } else {
                "Validar comandos al abrir pestañas y paneles protegidos"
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
                "Protected mode animations"
            } else {
                "Animaciones del modo protegido"
            },
            None,
            SecurityMenu::Motion.render(app, state, t, cx),
            false,
            t,
        ));

    page = page.child(render_sandbox_and_coverage_section(app, state, lang, t, cx));
    page = page.child(render_audit_status_section(app, lang, t, cx));
    page = page.child(render_installed_policies_section(app, is_en, t, cx));
    page = page.child(render_migrated_profiles_section(app, is_en, t, cx));
    page.child(render_details(app, state, lang, t, &sb_eval, cx))
}

// The CLI keeps the raw probe notes. Settings describes the impact on the
// current platform using the same capabilities as the projected coverage.
fn sandbox_details(eval: &edda::sandbox::SandboxPlan, lang: Language) -> Vec<String> {
    use edda::sandbox::CapabilitySupport;
    let caps = &eval.capabilities;
    let tr = |en, es| if lang == Language::En { en } else { es };
    if caps.os == "macos" {
        let mut lines = Vec::new();
        if !caps.macos_endpoint_security.is_supported() {
            lines.push(tr(
                "This build of Edda for macOS cannot fully isolate file and network access.",
                "Esta versión de Edda para macOS no puede aislar por completo el acceso a los archivos y a la red.",
            ).to_owned());
        }
        if !eval.can_launch {
            lines.push(
                tr(
                    "The selected isolation requirements prevent new processes from starting.",
                    "Los requisitos de aislamiento seleccionados impiden iniciar nuevos procesos.",
                )
                .to_owned(),
            );
        }
        return lines;
    }

    let mut lines = Vec::new();
    if caps.os == "linux" {
        let status = |cap: &CapabilitySupport| match cap {
            CapabilitySupport::Supported => tr("available", "disponible"),
            CapabilitySupport::Partial(_) => tr("partial", "parcial"),
            CapabilitySupport::Unavailable(_) => tr("unavailable", "no disponible"),
            CapabilitySupport::Unsupported(_) => tr("unsupported", "no compatible"),
            CapabilitySupport::Deprecated(_) => tr("obsolete", "obsoleto"),
        };
        let abi = caps
            .landlock_abi
            .map(|v| format!(" (ABI {v})"))
            .unwrap_or_default();
        lines.push(format!(
            "Landlock {}{abi} · userns {} · seccomp {} · pidfd {}",
            status(&caps.landlock),
            status(&caps.user_namespaces),
            status(&caps.seccomp_bpf),
            status(&caps.process_group_pidfd)
        ));
    }
    lines.extend(eval.notes.iter().cloned());
    lines
}

fn render_live_coverage_section(
    app: &EddaApp,
    lang: Language,
    t: Theme,
    eval: &edda::sandbox::SandboxPlan,
) -> Div {
    let is_en = lang == Language::En;
    let s = strings(lang);
    let active_pane = app.active_pane_id();
    let cov = crate::ui::titlebar::pane_coverage_summary(app, active_pane);
    let is_protected = active_pane.is_some_and(|pid| app.pane_protection(pid).protected);
    let variant = ShieldVariant::from_posture(is_protected, cov.headline);

    let status = ds::shield_indicator("sec-live-cov", variant, 14., false, lang, t)
        .text_size(text::xl())
        .text_color(variant.color(t))
        .gap(ds::space::sm())
        .child(variant.label(lang));
    let mut card = div().flex().flex_col().child(row_shell(
        s.sec_live_coverage_heading,
        None,
        status.into_any_element(),
        false,
        t,
    ));
    if cov.breakdown.has_adapter_masking_risk {
        card = card.child(
            div()
                .text_size(text::lg())
                .text_color(t.warning_hsla())
                .child(s.prot_masking_risk_warn),
        );
    }
    if eval.level != edda::sandbox::SandboxLevel::Off && !eval.notes.is_empty() {
        card = card.child(
            div()
                .text_size(text::lg())
                .text_color(t.warning_hsla())
                .child(if is_en {
                    "Review isolation limits in Technical details".to_owned()
                } else {
                    "Revisa las limitaciones de aislamiento en Detalles técnicos".to_owned()
                }),
        );
    }

    card
}

fn render_details(
    app: &EddaApp,
    state: &SettingsOverlayState,
    lang: Language,
    t: Theme,
    eval: &edda::sandbox::SandboxPlan,
    cx: &mut Context<EddaApp>,
) -> Div {
    let s = strings(lang);
    let is_en = lang == Language::En;
    let toggle = quiet_action_tone("sec-details", t.accent_hsla())
        .child(match (state.security_details, is_en) {
            (true, true) => "Hide",
            (true, false) => "Ocultar",
            (false, true) => "Show",
            (false, false) => "Mostrar",
        })
        .on_click(cx.listener(|app, _, _, cx| {
            if let Some(state) = &mut app.settings_overlay {
                state.security_details = !state.security_details;
                cx.notify();
            }
        }));
    let mut section = div().flex().flex_col().child(row_shell(
        s.pl_host_isolation_heading,
        None,
        toggle.into_any_element(),
        true,
        t,
    ));
    if !state.security_details {
        return section;
    }
    let isolation = if eval.level == edda::sandbox::SandboxLevel::Off {
        s.ctx_access_off
    } else {
        let projected =
            edda::execution::aggregate_coverage_headline(&eval.projected_coverage).headline;
        ShieldVariant::from_posture(true, projected).label(lang)
    };
    let adapters = edda::plugin_host::global_plugin_host()
        .adapters()
        .list_adapters()
        .into_iter()
        .map(|rec| {
            format!(
                "{} · {}",
                rec.adapter_id,
                ShieldVariant::from_posture(true, rec.reported_coverage).label(lang)
            )
        })
        .collect::<Vec<_>>();

    let cov = crate::ui::titlebar::pane_coverage_summary(app, app.active_pane_id());
    use edda::execution::CoverageDomain;
    let domains = [
        (CoverageDomain::CommandExec, "Commands", "Comandos"),
        (CoverageDomain::ToolCall, "Tools", "Herramientas"),
        (CoverageDomain::FileSystem, "Files", "Archivos"),
        (CoverageDomain::Network, "Network", "Red"),
        (CoverageDomain::ProcessTree, "Processes", "Procesos"),
        (
            CoverageDomain::CredentialAccess,
            "Credentials",
            "Credenciales",
        ),
    ];
    for (idx, variant) in ShieldVariant::ALL.into_iter().enumerate() {
        let names = domains
            .iter()
            .filter(|(domain, _, _)| {
                ShieldVariant::from_posture(true, cov.snapshot.get(*domain)) == variant
            })
            .map(|(_, en, es)| if is_en { *en } else { *es })
            .collect::<Vec<_>>();
        if names.is_empty() {
            continue;
        }
        let status = ds::shield_indicator(("sec-domain", idx), variant, 14., false, lang, t)
            .gap(ds::space::sm())
            .text_size(text::lg())
            .text_color(variant.color(t))
            .child(variant.label(lang));
        section = section.child(row_shell(
            SharedString::from(names.join(", ")),
            None,
            status.into_any_element(),
            false,
            t,
        ));
    }
    let mut supervision = format!("{} · {}", s.cov_tip_supervision, cov.supervision_backend);
    if let Some(adapter) = cov.active_adapter {
        supervision.push_str(&format!(" · {} · {adapter}", s.cov_tip_adapter));
    }
    section = section.child(
        div()
            .flex()
            .flex_col()
            .gap(ds::space::md())
            .text_size(text::lg())
            .text_color(t.muted_hsla())
            .pt(ds::space::md())
            .child(supervision)
            .child(format!("{} · {isolation}", s.cov_tip_sandbox))
            .children(adapters)
            .children(sandbox_details(eval, lang)),
    );
    if let Some(log) = &app.audit_log {
        let stats = log.stats();
        let days = app.config.security.audit.retention_days;
        let (written, bytes, rotated) = (
            stats.total_records_written,
            stats.active_file_bytes,
            stats.rotated_files_count,
        );
        let summary = if is_en {
            format!(
                "{written} records · {bytes} bytes · {rotated} rotated files · {days} days retention"
            )
        } else {
            format!(
                "{written} registros · {bytes} bytes · {rotated} archivos rotados · {days} días de retención"
            )
        };
        section = section.child(
            div()
                .pt(ds::space::md())
                .text_size(text::lg())
                .text_color(t.muted_hsla())
                .child(summary),
        );
    }
    section.child(row_shell(
        if is_en {
            "Configuration"
        } else {
            "Configuración"
        },
        None,
        quiet_action_tone("sec-reload-cfg-btn", t.accent_hsla())
            .child(s.sec_reload_cfg_btn)
            .on_click(cx.listener(|app, _, window, cx| app.reload_config(window, cx)))
            .into_any_element(),
        true,
        t,
    ))
}

fn render_sandbox_and_coverage_section(
    app: &EddaApp,
    state: &SettingsOverlayState,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let s = strings(lang);
    let sb = &app.config.security.sandbox;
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

    div()
        .flex()
        .flex_col()
        .child(row_shell(
            s.sec_sandbox_level,
            Some(s.sec_sandbox_level_hint),
            SecurityMenu::Isolation.render(app, state, t, cx),
            false,
            t,
        ))
        .child(row_shell(
            s.sec_sandbox_net,
            Some(s.sec_sandbox_net_hint),
            SecurityMenu::Network.render(app, state, t, cx),
            false,
            t,
        ))
        .child(row_shell(
            s.sec_min_coverage,
            Some(s.sec_min_coverage_hint),
            SecurityMenu::Coverage.render(app, state, t, cx),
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
}

fn render_audit_status_section(
    app: &EddaApp,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let is_en = lang == Language::En;
    let s = strings(lang);
    let dropped = app
        .audit_log
        .as_ref()
        .map_or(0, |log| log.stats().dropped_events_count);
    let hint = if app.audit_log.is_none() {
        Some(if is_en { "Disabled" } else { "Desactivado" })
    } else {
        None
    };
    let label = div()
        .flex()
        .flex_col()
        .gap(ds::space::xxs())
        .child(s.sec_audit_heading);
    let label = if dropped > 0 {
        label.child(
            div()
                .text_size(text::lg())
                .text_color(t.warning_hsla())
                .child(if is_en {
                    format!("Dropped events · {dropped}")
                } else {
                    format!("Eventos descartados · {dropped}")
                }),
        )
    } else {
        label
    };
    let open = quiet_action_tone("sec-open-audit-btn", t.accent_hsla())
        .child(s.sec_open_audit_btn)
        .on_click(cx.listener(|app, _, _, cx| app.open_audit_history(cx)));
    row_shell(label, hint, open.into_any_element(), false, t)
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
        .pt(ds::space::lg())
        .flex()
        .flex_col()
        .gap(ds::space::sm())
        .child(
            div()
                .text_size(ds::text::lg())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.muted_hsla())
                .child(if is_en {
                    "Plugin policies"
                } else {
                    "Políticas de plugins"
                }),
        );

    if policy_plugins.is_empty() {
        return div();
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
        .pt(ds::space::lg())
        .flex()
        .flex_col()
        .gap(ds::space::sm())
        .child(
            div()
                .text_size(ds::text::lg())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.muted_hsla())
                .child(if is_en {
                    "Automatically protected profiles"
                } else {
                    "Perfiles con protección automática"
                }),
        );

    if ids.is_empty() {
        return div();
    }
    let total = ids.len();
    for (idx, id) in ids.into_iter().enumerate() {
        let remove_id = id.clone();
        let label = app.profile_label(&id);
        let btn = quiet_action_tone(("sec-rm-prof", idx), t.error_hsla())
            .child(if is_en { "Remove" } else { "Eliminar" })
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

#[cfg(test)]
mod tests {
    use super::*;
    use edda::sandbox::{SandboxCapabilities, SandboxLevel, SandboxPlan};

    #[test]
    fn macos_details_explain_limits_without_raw_probe_notes_or_linux_features() {
        let mut plan = SandboxPlan {
            level: SandboxLevel::Off,
            capabilities: SandboxCapabilities::base_for_os("macos"),
            can_launch: true,
            missing_requirements: vec![],
            projected_coverage: Default::default(),
            notes: vec!["sandbox-exec is deprecated".into()],
        };
        let es = sandbox_details(&plan, Language::Es);
        assert_eq!(es.len(), 1);
        assert!(es[0].contains("archivos") && es[0].contains("red"));
        assert!(!es[0].contains("deprecated") && !es[0].contains("Landlock"));
        plan.level = SandboxLevel::Strict;
        plan.can_launch = false;
        let en = sandbox_details(&plan, Language::En);
        assert!(en.iter().any(|line| line.contains("prevent new processes")));
    }
}
