use super::*;

pub(super) struct PluginMenuContribution {
    pub(super) plugin_id: String,
    pub(super) command_id: String,
    pub(super) label: String,
}

pub(super) fn collect_plugin_menu_items(
    target: edda::plugin_host::ContextMenuTarget,
    is_protected: bool,
    lang: crate::i18n::Language,
) -> Vec<PluginMenuContribution> {
    let mut out = Vec::new();
    for plugin in edda::plugin_host::global_plugin_host().list_plugins() {
        if !plugin.enabled
            || !matches!(
                plugin.state,
                edda::plugin_host::PluginState::Available | edda::plugin_host::PluginState::Active
            )
            || !plugin
                .capabilities
                .contains(&edda::plugin_host::PluginCapability::CommandsRegister)
        {
            continue;
        }
        let Some(manifest) = &plugin.manifest else {
            continue;
        };
        for item in &manifest.contributions.context_menu {
            if item.target != target {
                continue;
            }
            let prot_ok = match item.when_protected {
                edda::plugin_host::ProtectionFilter::Any => true,
                edda::plugin_host::ProtectionFilter::Protected => is_protected,
                edda::plugin_host::ProtectionFilter::Unprotected => !is_protected,
            };
            if !prot_ok {
                continue;
            }
            let label = match lang {
                crate::i18n::Language::En => item.title_en.clone(),
                crate::i18n::Language::Es => item.title_es.clone(),
            };
            out.push(PluginMenuContribution {
                plugin_id: plugin.id.clone(),
                command_id: item.command_id.clone(),
                label,
            });
        }
    }
    out
}

pub(super) fn trigger_plugin_command_async(
    app: &mut EddaApp,
    plugin_id: String,
    command_id: String,
    label: String,
    args: serde_json::Value,
    cx: &mut Context<EddaApp>,
) {
    app.sync_bridge_snapshot();
    cx.spawn(async move |this, cx| {
        let result = cx
            .background_executor()
            .spawn(async move {
                edda::plugin_host::global_plugin_host().trigger_command(
                    &plugin_id,
                    &command_id,
                    args,
                )
            })
            .await;
        let _ = this.update(cx, |app, cx| {
            let notifs = edda::plugin_host::global_plugin_host().drain_notifications();
            for n in &notifs {
                app.show_toast(format!("{}: {}", n.title, n.body), cx);
            }
            if let Err(err) = result {
                app.show_toast(format!("{label}: {err}"), cx);
            } else if notifs.is_empty() {
                app.show_toast(label, cx);
            }
            cx.notify();
        });
    })
    .detach();
}

pub(super) fn render_plugin_menu_rows(
    mut popup: Stateful<Div>,
    rows: &ds::surface::MenuRows,
    parent_tab_stop: bool,
    items: Vec<PluginMenuContribution>,
    args: serde_json::Value,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Stateful<Div> {
    if items.is_empty() {
        return popup;
    }
    popup = popup.child(rows.separator(t));
    for (idx, item) in items.into_iter().enumerate() {
        let plugin_id = item.plugin_id;
        let command_id = item.command_id;
        let label = item.label;
        let args = args.clone();
        let mut row = ds::menu_row(rows.next(), ("ctx-plugin-item", idx), true, false, t)
            .child(div().min_w_0().truncate().child(label.clone()))
            .on_click(cx.listener(move |this, _, window, cx| {
                cx.stop_propagation();
                this.context_menu = None;
                trigger_plugin_command_async(
                    this,
                    plugin_id.clone(),
                    command_id.clone(),
                    label.clone(),
                    args.clone(),
                    cx,
                );
                window.focus(&this.focus, cx);
                cx.notify();
            }));
        if !parent_tab_stop {
            row = row.tab_stop(false);
        }
        popup = popup.child(row);
    }
    popup
}
