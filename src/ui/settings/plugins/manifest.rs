use super::*;

pub(super) fn render_manifest_plugin_card(
    app: &EddaApp,
    ui: &PluginsUiState,
    plugin: &edda::plugin_host::PluginRecordSnapshot,
    is_en: bool,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let pid = plugin.id.clone();
    let (badge_lbl, badge_col) = state_badge(&plugin.state, is_en, t);
    let is_consented = app.config.plugins.consented_plugins.contains_key(&pid);
    let needs_consent = matches!(
        plugin.state,
        edda::plugin_host::PluginState::PendingConsent
            | edda::plugin_host::PluginState::PendingReconsent { .. }
    );
    let logs_open = ui.expanded_logs.contains(&pid);
    let settings_open = ui.expanded_settings.contains(&pid);
    let declared_settings = plugin
        .manifest
        .as_ref()
        .map(|m| m.contributions.settings.as_slice())
        .unwrap_or(&[]);

    let mut caps_row = div().flex().flex_wrap().gap(ds::space::xs());
    for cap in &plugin.capabilities {
        let tier = cap.risk_tier();
        caps_row = caps_row.child(ds::tinted_badge(
            format!("{} ({})", cap.as_str(), risk_label(tier, is_en)),
            risk_color(tier, t),
        ));
    }
    for hook in &plugin.policies {
        caps_row = caps_row.child(ds::tinted_badge(
            format!(
                "{}: {}",
                if is_en { "policy" } else { "política" },
                hook.as_str()
            ),
            t.warning_hsla(),
        ));
    }
    for exec_hook in &plugin.execution_policies {
        if exec_hook.to_legacy_policy_hook().is_none() {
            caps_row = caps_row.child(ds::tinted_badge(
                format!("exec: {}", exec_hook.as_str()),
                t.warning_hsla(),
            ));
        }
    }
    for ev in &plugin.events {
        caps_row = caps_row.child(ds::tinted_badge(
            format!(
                "{}: {}",
                if is_en { "event" } else { "evento" },
                ev.as_topic()
            ),
            t.info_hsla(),
        ));
    }

    let mut actions = div().flex().items_center().flex_wrap().gap(ds::space::xs());
    if needs_consent {
        let pid_approve = pid.clone();
        actions = actions.child(
            compact_button(
                SharedString::from(format!("pl-approve-{pid}")),
                if is_en {
                    "Approve permissions"
                } else {
                    "Aprobar permisos"
                },
                ButtonTone::Warning,
                t,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                cx.stop_propagation();
                if let Some(st) = this.settings_overlay.as_mut() {
                    st.plugins_ui.pending_consent_plugin = Some(pid_approve.clone());
                }
                cx.notify();
            })),
        );
    }
    let key = format!("manifest-{pid}");
    let mut items = div().flex().flex_col();
    if ui.menu.as_ref() == Some(&key) {
        if !matches!(
            plugin.state,
            edda::plugin_host::PluginState::Incompatible { .. }
        ) {
            let pid_toggle = pid.clone();
            let currently_enabled = plugin.enabled;
            items = items.child(
                menu::item(
                    SharedString::from(format!("pl-toggle-{pid}")),
                    if currently_enabled {
                        if is_en { "Disable" } else { "Deshabilitar" }
                    } else if is_en {
                        "Enable"
                    } else {
                        "Habilitar"
                    },
                    ButtonTone::Neutral,
                    t,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    menu::close(this, cx);
                    let pid_cfg = pid_toggle.clone();
                    let pid_bg = pid_toggle.clone();
                    let disable = currently_enabled;
                    crate::ui::settings::security::gate_policy_mutation(
                        this,
                        &format!("plugins.enabled.{pid_cfg}"),
                        format!(
                            "plugin_toggle={pid_cfg}:{}",
                            if disable { "disable" } else { "enable" }
                        ),
                        cx,
                        move |app, cx| {
                            if disable {
                                app.config.plugins.enabled_plugins.remove(&pid_cfg);
                            } else {
                                app.config.plugins.enabled_plugins.insert(pid_cfg);
                            }
                            let host_cfg = crate::plugins::build_plugin_host_config(&app.config);
                            cx.spawn(async move |this, cx| {
                                cx.background_executor()
                                    .spawn(async move {
                                        let host = edda::plugin_host::global_plugin_host();
                                        if disable {
                                            host.disable_plugin(&pid_bg);
                                        } else {
                                            let _ = host.enable_plugin(&pid_bg);
                                        }
                                        host.reload(host_cfg);
                                    })
                                    .await;
                                let _ = this.update(cx, |_, cx| cx.notify());
                            })
                            .detach();
                        },
                    );
                })),
            );
        }
        if plugin.enabled && is_consented && !needs_consent {
            let pid_restart = pid.clone();
            items = items.child(
                menu::item(
                    SharedString::from(format!("pl-restart-{pid}")),
                    if is_en { "Restart" } else { "Reiniciar" },
                    ButtonTone::Neutral,
                    t,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    menu::close(this, cx);
                    let pid_bg = pid_restart.clone();
                    cx.spawn(async move |this, cx| {
                        let res = cx
                            .background_executor()
                            .spawn(async move {
                                edda::plugin_host::global_plugin_host().restart_plugin(&pid_bg)
                            })
                            .await;
                        let _ = this.update(cx, |app, cx| {
                            let (msg, is_err) = match res {
                                Ok(()) => (
                                    if app.language() == Language::En {
                                        "Plugin restarted".to_owned()
                                    } else {
                                        "Plugin reiniciado".to_owned()
                                    },
                                    false,
                                ),
                                Err(err) => (err.to_string(), true),
                            };
                            if let Some(st) = app.settings_overlay.as_mut() {
                                st.plugins_ui.status_banner = Some((msg.clone(), is_err));
                            }
                            app.show_toast(msg, cx);
                            cx.notify();
                        });
                    })
                    .detach();
                })),
            );
        }
        if is_consented {
            let pid_revoke = pid.clone();
            items = items.child(
                menu::item(
                    SharedString::from(format!("pl-revoke-{pid}")),
                    if is_en {
                        "Revoke permissions"
                    } else {
                        "Revocar permisos"
                    },
                    ButtonTone::Warning,
                    t,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    menu::close(this, cx);
                    let pid_cfg = pid_revoke.clone();
                    crate::ui::settings::security::gate_policy_mutation(
                        this,
                        &format!("plugins.revoke.{pid_cfg}"),
                        format!("revoke_consent={pid_cfg}"),
                        cx,
                        move |app, cx| {
                            app.config.plugins.consented_plugins.remove(&pid_cfg);
                            app.config.plugins.enabled_plugins.remove(&pid_cfg);
                            let host_cfg = crate::plugins::build_plugin_host_config(&app.config);
                            let pid_bg = pid_cfg.clone();
                            let pid_msg = pid_cfg;
                            cx.spawn(async move |this, cx| {
                                cx.background_executor()
                                    .spawn(async move {
                                        let host = edda::plugin_host::global_plugin_host();
                                        host.revoke_consent(&pid_bg);
                                        host.reload(host_cfg);
                                    })
                                    .await;
                                let _ = this.update(cx, |app, cx| {
                                    let msg = if app.language() == Language::En {
                                        format!("Revoked permissions for {pid_msg}")
                                    } else {
                                        format!("Permisos revocados para {pid_msg}")
                                    };
                                    app.show_toast(msg, cx);
                                    cx.notify();
                                });
                            })
                            .detach();
                        },
                    );
                })),
            );
        }
        let pid_logs = pid.clone();
        items = items.child(
            menu::item(
                SharedString::from(format!("pl-logs-{pid}")),
                format!(
                    "{} ({})",
                    if is_en { "Logs" } else { "Registros" },
                    plugin.stderr_lines.len()
                ),
                ButtonTone::Neutral,
                t,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                cx.stop_propagation();
                menu::close(this, cx);
                if let Some(st) = this.settings_overlay.as_mut() {
                    if !st.plugins_ui.expanded_logs.remove(&pid_logs) {
                        st.plugins_ui.expanded_logs.insert(pid_logs.clone());
                    }
                    cx.notify();
                }
            })),
        );
        if !declared_settings.is_empty() {
            let pid_set = pid.clone();
            items = items.child(
                menu::item(
                    SharedString::from(format!("pl-settings-{pid}")),
                    format!(
                        "{} ({})",
                        if is_en { "Settings" } else { "Ajustes" },
                        declared_settings.len()
                    ),
                    ButtonTone::Neutral,
                    t,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    menu::close(this, cx);
                    if let Some(st) = this.settings_overlay.as_mut() {
                        if !st.plugins_ui.expanded_settings.remove(&pid_set) {
                            st.plugins_ui.expanded_settings.insert(pid_set.clone());
                        }
                        cx.notify();
                    }
                })),
            );
        }
        let pid_uninst = pid.clone();
        items = items.child(
            menu::item(
                SharedString::from(format!("pl-uninst-{pid}")),
                if is_en { "Uninstall" } else { "Desinstalar" },
                ButtonTone::Danger,
                t,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                cx.stop_propagation();
                menu::close(this, cx);
                let Some(plugins_dir) = crate::plugins::plugins_dir() else {
                    return;
                };
                let pid_cfg = pid_uninst.clone();
                crate::ui::settings::security::gate_policy_mutation(
                    this,
                    &format!("plugins.uninstall.{pid_cfg}"),
                    format!("uninstall_plugin={pid_cfg}"),
                    cx,
                    move |app, cx| {
                        let pid_bg = pid_cfg.clone();
                        let pid_msg = pid_cfg.clone();
                        app.config.plugins.consented_plugins.remove(&pid_cfg);
                        app.config.plugins.enabled_plugins.remove(&pid_cfg);
                        app.config.plugins.plugin_settings.remove(&pid_cfg);
                        let host_cfg = crate::plugins::build_plugin_host_config(&app.config);
                        cx.spawn(async move |this, cx| {
                            let res = cx
                                .background_executor()
                                .spawn(async move {
                                    let host = edda::plugin_host::global_plugin_host();
                                    host.revoke_consent(&pid_bg);
                                    let res = edda::plugin_host::uninstall_local_plugin(
                                        &pid_bg,
                                        &plugins_dir,
                                    );
                                    host.reload(host_cfg);
                                    res
                                })
                                .await;
                            let _ = this.update(cx, |app, cx| {
                                let (msg, is_err) = match res {
                                    Ok(()) => (
                                        if app.language() == Language::En {
                                            format!("Uninstalled {pid_msg}")
                                        } else {
                                            format!("Desinstalado {pid_msg}")
                                        },
                                        false,
                                    ),
                                    Err(err) => (err.to_string(), true),
                                };
                                if let Some(st) = app.settings_overlay.as_mut() {
                                    st.plugins_ui.status_banner = Some((msg.clone(), is_err));
                                }
                                app.show_toast(msg, cx);
                                cx.notify();
                            });
                        })
                        .detach();
                    },
                );
            })),
        );
    }
    actions = actions.child(menu::trigger(key, items, ui, t, cx));
    let (kind_lbl, kind_col) = plugin_kind_badge(plugin.kind, is_en, t);
    let proto_lbl = negotiated_protocol_label(plugin);

    let mut card = div()
        .flex_shrink_0()
        .py(ds::space::md())
        .border_b_1()
        .border_color(t.border_hsla())
        .flex()
        .flex_col()
        .gap(ds::space::sm())
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap(ds::space::md())
                .child(
                    div()
                        .min_w(px(210.))
                        .flex_1()
                        .flex()
                        .items_center()
                        .flex_wrap()
                        .gap(ds::space::sm())
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_size(text::xl())
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(t.fg_hsla())
                                .child(SharedString::from(plugin.name.clone())),
                        )
                        .child(ds::tinted_badge(kind_lbl, kind_col))
                        .child(ds::subtle_badge(proto_lbl, t))
                        .child(
                            div()
                                .min_w_0()
                                .truncate()
                                .text_size(text::lg())
                                .text_color(t.muted_hsla())
                                .child(SharedString::from(format!(
                                    "v{} · {} · {}",
                                    plugin.version, plugin.author, plugin.id
                                ))),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .flex_wrap()
                        .gap(ds::space::xs())
                        .child(ds::tinted_badge(badge_lbl, badge_col))
                        .child(actions),
                ),
        )
        .child(
            div()
                .text_size(text::lg())
                .text_color(t.fg_hsla().opacity(0.8))
                .child(SharedString::from(plugin.description.clone())),
        );

    let detail_msg = match &plugin.state {
        edda::plugin_host::PluginState::Error { message, .. } => Some(message.clone()),
        edda::plugin_host::PluginState::Incompatible { reason } => Some(reason.clone()),
        edda::plugin_host::PluginState::PendingReconsent { reasons } => Some(reasons.join("; ")),
        _ => None,
    };
    if let Some(detail) = detail_msg {
        card = card.child(
            div()
                .px(ds::space::sm())
                .py(ds::space::xs())
                .rounded(ds::radius::sm())
                .bg(badge_col.opacity(0.10))
                .text_size(text::lg())
                .text_color(badge_col)
                .child(SharedString::from(detail)),
        );
    }

    if !plugin.capabilities.is_empty()
        || !plugin.policies.is_empty()
        || !plugin.execution_policies.is_empty()
        || !plugin.events.is_empty()
    {
        card = card.child(caps_row);
    }

    if logs_open {
        let mut logs_box = div()
            .p(ds::space::sm())
            .rounded(ds::radius::md())
            .bg(t.bg_hsla())
            .border_1()
            .border_color(t.border_hsla().opacity(0.5))
            .flex()
            .flex_col()
            .gap(ds::space::xxs())
            .child(
                div()
                    .text_size(text::lg())
                    .text_color(t.muted_hsla())
                    .child(SharedString::from(format!(
                        "stderr ({}) · dropped: {} · frame_too_large: {}",
                        plugin.stderr_lines.len(),
                        plugin.outbound_dropped,
                        plugin.frame_too_large_count
                    ))),
            );
        if plugin.stderr_lines.is_empty() {
            logs_box = logs_box.child(
                div()
                    .font_family(app.font_family.clone())
                    .text_size(text::lg())
                    .text_color(t.muted_hsla())
                    .child(if is_en {
                        "(no stderr output)"
                    } else {
                        "(sin salida en stderr)"
                    }),
            );
        } else {
            for line in plugin.stderr_lines.iter().rev().take(20).rev() {
                logs_box = logs_box.child(
                    div()
                        .font_family(app.font_family.clone())
                        .text_size(text::lg())
                        .text_color(t.fg_hsla().opacity(0.85))
                        .child(SharedString::from(line.clone())),
                );
            }
        }
        card = card.child(logs_box);
    }

    if settings_open && !declared_settings.is_empty() {
        card = card.child(fields::render_fields(app, ui, plugin, is_en, t, cx));
    }

    card
}
