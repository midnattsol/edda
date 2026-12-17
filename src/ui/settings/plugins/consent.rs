use super::*;

pub(super) fn render_consent_confirmation_card(
    plugin: &edda::plugin_host::PluginRecordSnapshot,
    is_en: bool,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let plugin_id = plugin.id.clone();
    let plugin_id_cancel = plugin.id.clone();
    let sha_preview = plugin
        .entrypoint_sha256
        .as_deref()
        .map(|s| s.chars().take(16).collect::<String>())
        .unwrap_or_else(|| "—".to_owned());

    let (kind_lbl, kind_col) = plugin_kind_badge(plugin.kind, is_en, t);
    let proto_lbl = negotiated_protocol_label(plugin);

    let mut cap_list = div().flex().flex_wrap().gap(ds::space::xs());
    if plugin.capabilities.is_empty()
        && plugin.policies.is_empty()
        && plugin.execution_policies.is_empty()
        && plugin.events.is_empty()
    {
        cap_list = cap_list.child(ds::tinted_badge(
            if is_en {
                "No special capabilities"
            } else {
                "Sin capacidades especiales"
            },
            t.muted_hsla(),
        ));
    } else {
        for cap in &plugin.capabilities {
            let tier = cap.risk_tier();
            cap_list = cap_list.child(ds::tinted_badge(
                format!("{} [{}]", cap.as_str(), risk_label(tier, is_en)),
                risk_color(tier, t),
            ));
        }
        for hook in &plugin.policies {
            cap_list = cap_list.child(ds::tinted_badge(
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
                cap_list = cap_list.child(ds::tinted_badge(
                    format!("exec: {}", exec_hook.as_str()),
                    t.warning_hsla(),
                ));
            }
        }
        for ev in &plugin.events {
            cap_list = cap_list.child(ds::tinted_badge(
                format!(
                    "{}: {}",
                    if is_en { "event" } else { "evento" },
                    ev.as_topic()
                ),
                t.info_hsla(),
            ));
        }
    }

    div()
        .p(ds::space::lg())
        .rounded(ds::radius::lg())
        .bg(t.warning_hsla().opacity(0.08))
        .border_1()
        .border_color(t.warning_hsla().opacity(0.55))
        .flex()
        .flex_col()
        .gap(ds::space::sm())
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(ds::space::sm())
                .child(
                    div()
                        .text_size(text::xl())
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(t.fg_hsla())
                        .child(if is_en {
                            "Host Security Permission Review"
                        } else {
                            "Revisión de permisos de seguridad del host"
                        }),
                )
                .child(ds::tinted_badge(
                    if is_en { "CONSENT" } else { "PERMISO" },
                    t.warning_hsla(),
                )),
        )
        .child(
            div()
                .flex()
                .items_center()
                .flex_wrap()
                .gap(ds::space::xs())
                .child(ds::tinted_badge(kind_lbl, kind_col))
                .child(ds::subtle_badge(proto_lbl, t))
                .child(div().text_size(text::lg()).text_color(t.fg_hsla()).child(
                    SharedString::from(format!(
                        "{} ({}) v{} · {} {} · sha256:{sha_preview}…",
                        plugin.name,
                        plugin.id,
                        plugin.version,
                        if is_en { "by" } else { "por" },
                        plugin.author
                    )),
                )),
        )
        .child(cap_list)
        .child(
            div()
                .flex()
                .justify_end()
                .gap(ds::space::sm())
                .pt(ds::space::xs())
                .child(
                    action_button(
                        "plugin-consent-cancel",
                        if is_en { "Cancel" } else { "Cancelar" },
                        ButtonTone::Neutral,
                        t,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        if let Some(st) = this.settings_overlay.as_mut()
                            && st.plugins_ui.pending_consent_plugin.as_deref()
                                == Some(plugin_id_cancel.as_str())
                        {
                            st.plugins_ui.pending_consent_plugin = None;
                        }
                        cx.notify();
                    })),
                )
                .child(
                    action_button(
                        "plugin-consent-confirm",
                        if is_en {
                            "Confirm & Grant Permissions"
                        } else {
                            "Confirmar y conceder permisos"
                        },
                        ButtonTone::Warning,
                        t,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        let pid = plugin_id.clone();
                        crate::ui::settings::security::gate_policy_mutation(
                            this,
                            &format!("plugins.consent.{pid}"),
                            format!("approve_consent={pid}"),
                            cx,
                            move |_, cx| {
                                let pid_bg = pid.clone();
                                cx.spawn(async move |this, cx| {
                                    let res = cx
                                        .background_executor()
                                        .spawn({
                                            let pid = pid_bg.clone();
                                            async move {
                                                edda::plugin_host::global_plugin_host()
                                                    .approve_consent(&pid)
                                            }
                                        })
                                        .await;
                                    let _ = this.update(cx, |app, cx| {
                                        match res {
                                            Ok(rec) => {
                                                app.config
                                                    .plugins
                                                    .enabled_plugins
                                                    .insert(pid_bg.clone());
                                                app.config
                                                    .plugins
                                                    .consented_plugins
                                                    .insert(pid_bg.clone(), consent_to_config(rec));
                                                app.save_config_debounced(cx);
                                                let host_cfg =
                                                    crate::plugins::build_plugin_host_config(
                                                        &app.config,
                                                    );
                                                cx.background_executor()
                                                    .spawn(async move {
                                                        edda::plugin_host::global_plugin_host()
                                                            .reload(host_cfg);
                                                    })
                                                    .detach();
                                                let msg = if app.language() == Language::En {
                                                    format!("Permissions approved for {pid_bg}")
                                                } else {
                                                    format!("Permisos aprobados para {pid_bg}")
                                                };
                                                if let Some(st) = app.settings_overlay.as_mut() {
                                                    st.plugins_ui.pending_consent_plugin = None;
                                                    st.plugins_ui.status_banner =
                                                        Some((msg.clone(), false));
                                                }
                                                app.show_toast(msg, cx);
                                            }
                                            Err(err) => {
                                                if let Some(st) = app.settings_overlay.as_mut() {
                                                    st.plugins_ui.status_banner =
                                                        Some((err.to_string(), true));
                                                }
                                                app.show_toast(err.to_string(), cx);
                                            }
                                        }
                                        cx.notify();
                                    });
                                })
                                .detach();
                            },
                        );
                    })),
                ),
        )
}
