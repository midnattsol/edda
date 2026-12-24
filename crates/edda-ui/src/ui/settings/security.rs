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

mod menu;
mod plugins;
mod sandbox;
pub use menu::SecurityMenu;
use plugins::{render_installed_policies_section, render_migrated_profiles_section};
use sandbox::{render_details, render_live_coverage_section, render_sandbox_and_coverage_section};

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
