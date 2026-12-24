use super::*;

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

pub(super) fn render_installed_policies_section(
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

pub(super) fn render_migrated_profiles_section(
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
