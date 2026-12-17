use super::*;

pub(super) fn render_fields(
    app: &EddaApp,
    ui: &PluginsUiState,
    plugin: &edda::plugin_host::PluginRecordSnapshot,
    is_en: bool,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let pid = plugin.id.clone();
    let declared_settings = plugin
        .manifest
        .as_ref()
        .map(|m| m.contributions.settings.as_slice())
        .unwrap_or(&[]);

    let mut settings_box = div()
        .pt(ds::space::xs())
        .border_t_1()
        .border_color(t.border_hsla().opacity(0.35))
        .flex()
        .flex_col();
    let persisted_map = app.config.plugins.plugin_settings.get(&pid);
    for (s_idx, setting) in declared_settings.iter().enumerate() {
        let label = if is_en {
            setting.label_en.clone()
        } else {
            setting.label_es.clone()
        };
        let current_val = persisted_map
            .and_then(|m| m.get(&setting.key))
            .unwrap_or(&setting.default);
        let is_last = s_idx + 1 == declared_settings.len();
        let key_owned = setting.key.clone();
        let pid_owned = pid.clone();

        let control = match setting.kind {
            edda::plugin_host::SettingKind::Bool => {
                let cur_bool = current_val.as_bool().unwrap_or(false);
                checkbox(
                    200 + s_idx as isize,
                    SharedString::from(format!("pl-set-bool:{}:{}", plugin.id, setting.key)),
                    cur_bool,
                    t,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        apply_plugin_setting_value(
                            this,
                            &pid_owned,
                            &key_owned,
                            serde_json::json!(!cur_bool),
                            cx,
                        );
                    }),
                )
            }
            edda::plugin_host::SettingKind::Enum => {
                let cur_str = current_val.as_str().unwrap_or("");
                let mut grp = seg_group(t);
                for (o_idx, opt) in setting.options.iter().enumerate() {
                    let pid_opt = pid_owned.clone();
                    let key_opt = key_owned.clone();
                    let val_opt = opt.clone();
                    grp = grp.child(seg_btn(
                        200 + s_idx as isize,
                        SharedString::from(format!("pl-set-enum-{pid}-{key_owned}-{o_idx}")),
                        opt.clone(),
                        cur_str == opt.as_str(),
                        t,
                        cx.listener(move |this, _, _, cx| {
                            cx.stop_propagation();
                            apply_plugin_setting_value(
                                this,
                                &pid_opt,
                                &key_opt,
                                serde_json::json!(val_opt),
                                cx,
                            );
                        }),
                    ));
                }
                grp.into_any_element()
            }
            edda::plugin_host::SettingKind::String | edda::plugin_host::SettingKind::Int => {
                let pair = (pid.clone(), setting.key.clone());
                let focused = ui.focused_setting.as_ref() == Some(&pair);
                let fallback_str = match current_val {
                    serde_json::Value::String(s) => s.clone(),
                    serde_json::Value::Number(n) => n.to_string(),
                    other => other.to_string(),
                };
                let buf_input = ui
                    .setting_inputs
                    .get(&pair)
                    .cloned()
                    .unwrap_or_else(|| TextInput::new(fallback_str.clone(), false));
                let content = buf_input.render_styled_with_caret(None, false, focused, t);
                let pair_click = pair.clone();
                let pair_apply = pair.clone();
                let initial_text = fallback_str;
                div()
                    .flex()
                    .items_center()
                    .gap(ds::space::xs())
                    .child(
                        text_field(
                            SharedString::from(format!("pl-set-txt-{pid}-{key_owned}")),
                            focused,
                            t,
                        )
                        .w(px(170.0))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, window, cx| {
                                cx.stop_propagation();
                                window.focus(&this.focus, cx);
                                if let Some(st) = this.settings_overlay.as_mut() {
                                    st.plugins_ui.path_focused = false;
                                    st.plugins_ui
                                        .setting_inputs
                                        .entry(pair_click.clone())
                                        .or_insert_with(|| {
                                            TextInput::new(initial_text.clone(), false)
                                        });
                                    st.plugins_ui.focused_setting = Some(pair_click.clone());
                                    cx.notify();
                                }
                            }),
                        )
                        .child(content),
                    )
                    .child(
                        quiet_action_tone(
                            SharedString::from(format!("pl-set-save-{pid}-{key_owned}")),
                            t.accent_hsla(),
                        )
                        .child(if is_en { "Apply" } else { "Aplicar" })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cx.stop_propagation();
                            let text_val = this
                                .settings_overlay
                                .as_ref()
                                .and_then(|st| st.plugins_ui.setting_inputs.get(&pair_apply))
                                .map(|ti| ti.text.clone());
                            if let Some(raw) = text_val {
                                if let Some(st) = this.settings_overlay.as_mut() {
                                    st.plugins_ui.focused_setting = None;
                                }
                                apply_plugin_text_setting(
                                    this,
                                    &pair_apply.0,
                                    &pair_apply.1,
                                    &raw,
                                    cx,
                                );
                            }
                        })),
                    )
                    .into_any_element()
            }
        };
        settings_box = settings_box.child(row_shell(
            SharedString::from(label),
            None,
            control,
            is_last,
            t,
        ));
    }
    settings_box
}
