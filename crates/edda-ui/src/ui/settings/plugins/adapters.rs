use super::*;
use crate::adapter_config::HookStatus;
use edda_agents::catalog::Access;

pub(super) fn render_adapters_section(
    app: &EddaApp,
    ui: &PluginsUiState,
    lang: Language,
    compact: bool,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let is_en = lang == Language::En;
    let s = strings(lang);
    let registered = edda::plugin_host::global_plugin_host()
        .adapters()
        .list_adapters();
    let live_cov = crate::ui::titlebar::pane_coverage_summary(app, app.active_pane_id());
    let live_variant = ShieldVariant::from_posture(
        app.active_pane_id()
            .is_some_and(|pid| app.pane_protection(pid).protected),
        live_cov.headline,
    );

    let coverage = div()
        .id("plugin-coverage")
        .pr(space::md())
        .flex()
        .items_center()
        .gap(space::xs())
        .text_size(text::lg())
        .font_weight(FontWeight::NORMAL)
        .text_color(live_variant.color(t))
        .child(ds::shield_indicator(
            "pl-live-cov-badge",
            live_variant,
            14.,
            false,
            lang,
            t,
        ))
        .child(live_variant.label(lang))
        .tooltip(ds::tooltip(s.pl_live_coverage_label, t));
    let mut section = div().flex().flex_col().flex_shrink_0().child(
        heading(s.pl_adapters_heading, t)
            .pt(space::xxl())
            .child(coverage),
    );
    for (idx, item) in ui.adapter_statuses.iter().enumerate() {
        let adapter = item.adapter;
        let installed = item.status == HookStatus::Configured;
        let path_clone = item.config_path.clone();
        let adapter_id = adapter.adapter_id;
        let key_name = adapter.key;

        let btn = if installed {
            quiet_action_tone(
                SharedString::from(format!("adapter-uninst-{key_name}-{idx}")),
                t.error_hsla(),
            )
            .child(s.pl_adapter_uninstall)
            .on_click(cx.listener(move |_, _, _, cx| {
                cx.stop_propagation();
                let path_bg = path_clone.clone();
                cx.spawn(async move |this, cx| {
                    let res = cx
                        .background_executor()
                        .spawn(async move {
                            let consent = edda::plugin_host::InstallConsent::allow_update();
                            adapter.update_hooks(&path_bg, false, &consent)
                        })
                        .await;
                    let statuses = cx
                        .background_executor()
                        .spawn(async move { scan_adapter_statuses() })
                        .await;
                    let _ = this.update(cx, |app, cx| {
                        let en = app.language() == Language::En;
                        let (msg, is_err) = match res {
                            Ok(_) => (
                                if en {
                                    format!("Uninstalled {adapter_id} hook")
                                } else {
                                    format!("Hook {adapter_id} desinstalado")
                                },
                                false,
                            ),
                            Err(err) => (err.to_string(), true),
                        };
                        if let Some(st) = app.settings_overlay.as_mut() {
                            st.plugins_ui.adapter_statuses = statuses;
                            st.plugins_ui.status_banner = Some((msg.clone(), is_err));
                        }
                        app.show_toast(msg, cx);
                        cx.notify();
                    });
                })
                .detach();
            }))
        } else {
            quiet_action_tone(
                SharedString::from(format!("adapter-inst-{key_name}-{idx}")),
                t.accent_hsla(),
            )
            .child(if item.status == HookStatus::Stale {
                if is_en { "Repair hook" } else { "Reparar hook" }
            } else {
                s.pl_adapter_install
            })
            .on_click(cx.listener(move |_, _, _, cx| {
                cx.stop_propagation();
                let path_bg = path_clone.clone();
                cx.spawn(async move |this, cx| {
                    let res = cx
                        .background_executor()
                        .spawn(async move {
                            let consent = edda::plugin_host::InstallConsent::allow_update();
                            adapter.update_hooks(&path_bg, true, &consent)
                        })
                        .await;
                    let statuses = cx
                        .background_executor()
                        .spawn(async move { scan_adapter_statuses() })
                        .await;
                    let _ = this.update(cx, |app, cx| {
                        let en = app.language() == Language::En;
                        let (msg, is_err) = match res {
                            Ok(_) => (
                                if en {
                                    format!("Installed {adapter_id} hook")
                                } else {
                                    format!("Hook {adapter_id} instalado")
                                },
                                false,
                            ),
                            Err(err) => (err.to_string(), true),
                        };
                        if let Some(st) = app.settings_overlay.as_mut() {
                            st.plugins_ui.adapter_statuses = statuses;
                            st.plugins_ui.status_banner = Some((msg.clone(), is_err));
                        }
                        app.show_toast(msg, cx);
                        cx.notify();
                    });
                })
                .detach();
            }))
        };

        let status = if item.status == HookStatus::Stale {
            if is_en {
                "Hook needs repair"
            } else {
                "El hook necesita reparación"
            }
        } else if installed {
            s.pl_adapter_installed
        } else {
            s.pl_adapter_not_installed
        };
        let row = inventory_row(adapter.label, status, btn, compact, t);
        section = section.child(row.border_b_0());
        {
            let enabled = crate::plugins::is_adapter_consented(&app.config, key_name);
            let label = match (is_en, enabled) {
                (true, true) => "Revoke access",
                (true, false) => "Allow access",
                (false, true) => "Revocar acceso",
                (false, false) => "Permitir acceso",
            };
            let btn = quiet_action_tone(
                SharedString::from(format!("{key_name}-bridge-access")),
                t.accent_hsla(),
            )
            .child(label)
            .on_click(cx.listener(move |app, _, _, cx| {
                cx.stop_propagation();
                super::super::security::gate_policy_mutation(
                    app,
                    "plugins.consented_adapters",
                    format!("{key_name}={}", !enabled),
                    cx,
                    move |app, cx| {
                        let id = crate::plugins::canonical_adapter_id(key_name);
                        let set = &mut app.config.plugins.consented_adapters;
                        if enabled {
                            set.retain(|entry| crate::plugins::canonical_adapter_id(entry) != id);
                        } else {
                            set.insert(id.to_owned());
                        }
                        if let Some(rt) = &app.security_runtime {
                            crate::plugins::sync_adapter_runtime_from_config(rt, &app.config);
                        }
                        cx.notify();
                    },
                );
            }));
            let hint = if adapter.access == Access::TurnsOnly {
                if is_en {
                    "Report turn state for managed launches. No tool checks."
                } else {
                    "Informa del estado del turno en sesiones gestionadas. Sin revisión de herramientas."
                }
            } else if adapter.access != Access::ManagedGuard {
                if is_en {
                    "Allow the adapter bridge when a profile launches this agent."
                } else {
                    "Permite el puente del adaptador cuando un perfil inicia este agente."
                }
            } else if is_en {
                "Tool checks apply to launches from a profile. Manual launches skip them."
            } else {
                "Las herramientas se revisan al iniciar el agente desde un perfil. El inicio manual omite esa revisión."
            };
            let access = div()
                .id(SharedString::from(format!("{key_name}-access-label")))
                .flex()
                .items_center()
                .gap(space::xs())
                .text_size(text::lg())
                .text_color(t.muted_hsla())
                .child(if is_en {
                    format!("{} access", adapter.label)
                } else {
                    format!("Acceso de {}", adapter.label)
                })
                .child(icons::icon(icons::INFO, 14., t.muted_hsla()))
                .tooltip(ds::tooltip(hint, t));
            let status = match (is_en, enabled) {
                (true, true) => "Allowed",
                (true, false) => "Not granted",
                (false, true) => "Permitido",
                (false, false) => "Sin conceder",
            };
            section = section.child(inventory_row(access, status, btn, compact, t));
        }
    }

    if !registered.is_empty() {
        for rec in registered {
            let (kind_lbl, kind_col) = plugin_kind_badge(rec.kind, is_en, t);
            section = section.child(
                div()
                    .py(ds::space::md())
                    .border_b_1()
                    .border_color(t.border_hsla())
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(ds::space::sm())
                    .child(
                        div()
                            .min_w_0()
                            .flex()
                            .items_center()
                            .flex_wrap()
                            .gap(ds::space::xs())
                            .child(
                                div()
                                    .text_size(text::xl())
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(t.fg_hsla())
                                    .child(SharedString::from(format!(
                                        "{} ({})",
                                        rec.agent_name, rec.adapter_id
                                    ))),
                            )
                            .child(ds::tinted_badge(kind_lbl, kind_col))
                            .child(shield_badge(
                                SharedString::from(format!("live-adapter-{}", rec.adapter_id)),
                                ShieldVariant::from_posture(true, rec.reported_coverage),
                                lang,
                                t,
                            )),
                    )
                    .child(ds::subtle_badge(
                        format!(
                            "sessions={} · hooks={}",
                            rec.active_session_ids.len(),
                            rec.supported_hooks.len()
                        ),
                        t,
                    )),
            );
        }
    }

    section
}
