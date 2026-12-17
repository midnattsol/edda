//! Settings Plugins section: Manifest v1 external plugins lifecycle, host security
//! permission consent/revocation, diagnostic stderr logs, declarative Edda-rendered
//! settings, and Legacy executable plugin inventory.

mod adapters;
mod badges;
mod consent;
mod fields;
mod manifest;
mod operations;

use adapters::render_adapters_section;
use badges::{negotiated_protocol_label, plugin_kind_badge, risk_color, risk_label, state_badge};
use consent::render_consent_confirmation_card;
use manifest::render_manifest_plugin_card;
use operations::{
    apply_plugin_setting_value, apply_plugin_text_setting, consent_to_config, run_local_plugin_op,
};

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;

use gpui::{
    Context, Div, FontWeight, InteractiveElement, IntoElement, KeyDownEvent, MouseButton,
    ParentElement, SharedString, StatefulInteractiveElement, Styled, div, px,
};

use super::controls::quiet_action_tone;
use crate::app::EddaApp;
use crate::config::ConsentedPluginRecord;
use crate::i18n::{Language, strings};
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::button::{ButtonTone, action_button, compact_button};
use crate::ui::ds::controls::{checkbox, row_shell, seg_btn, seg_group, text_field};
use crate::ui::ds::{ShieldVariant, shield_badge, text};

use crate::ui::text_input::{TextInput, TextInputOutcome};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdapterConfigStatus {
    adapter: crate::adapter_config::Adapter,
    config_path: PathBuf,
    installed: bool,
}

fn scan_adapter_statuses() -> Vec<AdapterConfigStatus> {
    crate::adapter_config::ADAPTERS
        .into_iter()
        .filter_map(|adapter| {
            let config_path = adapter.config_path()?;
            let installed = std::fs::read_to_string(&config_path)
                .is_ok_and(|raw| raw.contains(adapter.adapter_id));
            Some(AdapterConfigStatus {
                adapter,
                config_path,
                installed,
            })
        })
        .collect()
}

#[derive(Debug, Clone, Default)]
pub(crate) struct PluginsUiState {
    show_details: bool,
    pub(crate) path_input: TextInput,
    pub(crate) path_focused: bool,
    pub(crate) expanded_logs: BTreeSet<String>,
    pub(crate) expanded_settings: BTreeSet<String>,
    pub(crate) pending_consent_plugin: Option<String>,
    pub(crate) setting_inputs: HashMap<(String, String), TextInput>,
    pub(crate) focused_setting: Option<(String, String)>,
    pub(crate) status_banner: Option<(String, bool)>,
    pub(crate) op_in_flight: bool,
    pub(crate) legacy_plugins: Vec<crate::plugins::LegacyPluginInfo>,
    pub(crate) adapter_statuses: Vec<AdapterConfigStatus>,
    pub(crate) legacy_loaded: bool,
    pub(crate) legacy_loading: bool,
    pub(crate) legacy_scan_scheduled: std::cell::Cell<bool>,
}

pub(crate) fn refresh_legacy_plugins_async(app: &mut EddaApp, cx: &mut Context<EddaApp>) {
    if let Some(st) = app.settings_overlay.as_mut() {
        if st.plugins_ui.legacy_loading {
            return;
        }
        st.plugins_ui.legacy_loading = true;
        st.plugins_ui.legacy_scan_scheduled.set(true);
    }
    cx.spawn(async move |this, cx| {
        let (found, adapters) = cx
            .background_executor()
            .spawn(async move {
                (
                    crate::plugins::discover_legacy_plugins(),
                    scan_adapter_statuses(),
                )
            })
            .await;
        let _ = this.update(cx, |app, cx| {
            if let Some(st) = app.settings_overlay.as_mut() {
                st.plugins_ui.legacy_plugins = found;
                st.plugins_ui.adapter_statuses = adapters;
                st.plugins_ui.legacy_loaded = true;
                st.plugins_ui.legacy_loading = false;
                st.plugins_ui.legacy_scan_scheduled.set(false);
            }
            cx.notify();
        });
    })
    .detach();
}

pub(crate) fn ensure_legacy_plugins_loaded_async(app: &mut EddaApp, cx: &mut Context<EddaApp>) {
    let needs_load = app
        .settings_overlay
        .as_ref()
        .is_some_and(|st| !st.plugins_ui.legacy_loaded && !st.plugins_ui.legacy_loading);
    if needs_load {
        refresh_legacy_plugins_async(app, cx);
    }
}

pub(crate) fn handle_key(
    app: &mut EddaApp,
    event: &KeyDownEvent,
    cx: &mut Context<EddaApp>,
) -> bool {
    let Some(st) = app
        .settings_overlay
        .as_mut()
        .filter(|s| s.active_tab == super::SettingsTab::Plugins)
    else {
        return false;
    };
    let key = event.keystroke.key.as_str();
    if st.plugins_ui.path_focused {
        match key {
            "escape" | "enter" => {
                st.plugins_ui.path_focused = false;
                cx.notify();
                return true;
            }
            _ => {
                if st.plugins_ui.path_input.handle_key(event, cx) != TextInputOutcome::Ignored {
                    cx.notify();
                }
                return true;
            }
        }
    }
    if let Some(setting_key) = st.plugins_ui.focused_setting.clone() {
        match key {
            "escape" => {
                st.plugins_ui.focused_setting = None;
                cx.notify();
                return true;
            }
            "enter" => {
                let raw_val = st
                    .plugins_ui
                    .setting_inputs
                    .get(&setting_key)
                    .map(|t| t.text.clone())
                    .unwrap_or_default();
                st.plugins_ui.focused_setting = None;
                apply_plugin_text_setting(app, &setting_key.0, &setting_key.1, &raw_val, cx);
                return true;
            }
            _ => {
                if let Some(input) = st.plugins_ui.setting_inputs.get_mut(&setting_key)
                    && input.handle_key(event, cx) != TextInputOutcome::Ignored
                {
                    cx.notify();
                }
                return true;
            }
        }
    }
    false
}

pub(super) fn render_plugins(
    app: &EddaApp,
    state: &super::SettingsOverlayState,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let is_en = lang == Language::En;
    let s = strings(lang);
    let ui = &state.plugins_ui;
    let mut page = div().flex().flex_col();

    let path_content = ui.path_input.render_styled_with_caret(
        Some(if is_en {
            "/path/to/local-plugin"
        } else {
            "/ruta/al/plugin-local"
        }),
        false,
        ui.path_focused,
        t,
    );
    let install_actions = div()
        .flex()
        .gap(ds::space::sm())
        .child(
            quiet_action_tone("plugins-install-btn", t.accent_hsla())
                .child(if is_en { "Install" } else { "Instalar" })
                .on_click(cx.listener(|this, _, _, cx| {
                    cx.stop_propagation();
                    if !this
                        .settings_overlay
                        .as_ref()
                        .is_some_and(|s| s.plugins_ui.op_in_flight)
                    {
                        run_local_plugin_op(this, false, cx);
                    }
                })),
        )
        .child(
            quiet_action_tone("plugins-update-btn", t.fg_hsla())
                .child(if is_en { "Update" } else { "Actualizar" })
                .on_click(cx.listener(|this, _, _, cx| {
                    cx.stop_propagation();
                    if !this
                        .settings_overlay
                        .as_ref()
                        .is_some_and(|s| s.plugins_ui.op_in_flight)
                    {
                        run_local_plugin_op(this, true, cx);
                    }
                })),
        );
    let install_controls = div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(ds::space::sm())
        .child(
            text_field("plugins-local-path", ui.path_focused, t)
                .w(px(200.0))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, window, cx| {
                        cx.stop_propagation();
                        window.focus(&this.focus, cx);
                        if let Some(st) = this.settings_overlay.as_mut() {
                            st.plugins_ui.focused_setting = None;
                            st.plugins_ui.path_focused = true;
                            cx.notify();
                        }
                    }),
                )
                .child(path_content),
        )
        .child(install_actions);
    let reload = quiet_action_tone("plugins-reload-btn", t.accent_hsla())
        .child(if is_en { "Reload" } else { "Recargar" })
        .on_click(cx.listener(|this, _, _, cx| {
            cx.stop_propagation();
            refresh_legacy_plugins_async(this, cx);
            let host_cfg = crate::plugins::build_plugin_host_config(&this.config);
            cx.spawn(async move |this, cx| {
                cx.background_executor()
                    .spawn(async move {
                        edda::plugin_host::global_plugin_host().reload(host_cfg);
                    })
                    .await;
                let _ = this.update(cx, |app, cx| {
                    let msg = if app.language() == Language::En {
                        "Plugins reloaded".to_owned()
                    } else {
                        "Plugins recargados".to_owned()
                    };
                    if let Some(st) = app.settings_overlay.as_mut() {
                        st.plugins_ui.status_banner = Some((msg.clone(), false));
                    }
                    app.show_toast(msg, cx);
                    cx.notify();
                });
            })
            .detach();
        }));
    page = page.child(row_shell(
        if is_en {
            "Local plugin"
        } else {
            "Plugin local"
        },
        Some(if is_en {
            "Folder containing plugin.toml"
        } else {
            "Carpeta con plugin.toml"
        }),
        install_controls.into_any_element(),
        false,
        t,
    ));

    if let Some((banner_msg, is_err)) = &ui.status_banner {
        let color = if *is_err {
            t.error_hsla()
        } else {
            t.success_hsla()
        };
        page = page.child(
            div()
                .px(ds::space::md())
                .py(ds::space::sm())
                .rounded(ds::radius::md())
                .bg(color.opacity(0.12))
                .border_1()
                .border_color(color.opacity(0.45))
                .text_size(text::lg())
                .text_color(color)
                .child(SharedString::from(banner_msg.clone())),
        );
    }

    let manifest_plugins = edda::plugin_host::global_plugin_host().list_plugins();

    // Host security confirmation panel when approving permissions
    if let Some(pending_id) = &ui.pending_consent_plugin
        && let Some(target) = manifest_plugins.iter().find(|p| &p.id == pending_id)
    {
        page = page.child(render_consent_confirmation_card(target, is_en, t, cx));
    }

    let empty = ui.legacy_loaded && ui.legacy_plugins.is_empty() && manifest_plugins.is_empty();
    page = page.child(row_shell(
        if is_en {
            "Installed plugins"
        } else {
            "Plugins instalados"
        },
        empty.then_some(if is_en {
            "No plugins installed yet"
        } else {
            "Aún no hay plugins instalados"
        }),
        reload.into_any_element(),
        false,
        t,
    ));
    for plugin in &manifest_plugins {
        page = page.child(render_manifest_plugin_card(app, ui, plugin, is_en, t, cx));
    }

    // Legacy executable plugins section (cached off-thread in PluginsUiState)
    if !ui.legacy_loaded && !ui.legacy_loading && !ui.legacy_scan_scheduled.get() {
        ui.legacy_scan_scheduled.set(true);
        cx.spawn(async move |this, cx| {
            let (found, adapters) = cx
                .background_executor()
                .spawn(async move {
                    (
                        crate::plugins::discover_legacy_plugins(),
                        scan_adapter_statuses(),
                    )
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                if let Some(st) = app.settings_overlay.as_mut() {
                    st.plugins_ui.legacy_plugins = found;
                    st.plugins_ui.adapter_statuses = adapters;
                    st.plugins_ui.legacy_loaded = true;
                    st.plugins_ui.legacy_loading = false;
                    st.plugins_ui.legacy_scan_scheduled.set(false);
                }
                cx.notify();
            });
        })
        .detach();
    }
    for item in &ui.legacy_plugins {
        let source = match item.source {
            crate::plugins::LegacyPluginSource::PluginsDir => {
                if is_en {
                    "Plugins folder"
                } else {
                    "Carpeta de plugins"
                }
            }
            crate::plugins::LegacyPluginSource::PathEnv => "$PATH",
        };
        page = page.child(row_shell(
            SharedString::from(item.name.clone()),
            Some(if is_en {
                "Executable without platform capabilities"
            } else {
                "Ejecutable sin permisos de la plataforma"
            }),
            div()
                .text_size(text::xl())
                .text_color(t.muted_hsla())
                .child(source)
                .into_any_element(),
            false,
            t,
        ));
    }
    page = page.child(render_adapters_section(app, ui, lang, t, cx));
    let toggle = quiet_action_tone("plugins-details", t.accent_hsla())
        .child(match (ui.show_details, is_en) {
            (true, true) => "Hide",
            (true, false) => "Ocultar",
            (false, true) => "Show",
            (false, false) => "Mostrar",
        })
        .on_click(cx.listener(|app, _, _, cx| {
            if let Some(state) = &mut app.settings_overlay {
                state.plugins_ui.show_details = !state.plugins_ui.show_details;
                cx.notify();
            }
        }));
    page = page.child(row_shell(
        s.pl_host_isolation_heading,
        None,
        toggle.into_any_element(),
        true,
        t,
    ));
    if ui.show_details {
        let cfg = edda::plugin_host::global_plugin_host().app_config();
        let mut details = div()
            .flex()
            .flex_col()
            .gap(ds::space::sm())
            .text_size(text::lg())
            .text_color(t.muted_hsla())
            .child(format!("{} · {}", cfg.app_id, cfg.socket_prefix))
            .child(cfg.host_capabilities.join(", "))
            .child(cfg.config_dir.display().to_string());
        if let Some(dir) = crate::plugins::plugins_dir() {
            details = details.child(dir.display().to_string());
        }
        for item in &ui.adapter_statuses {
            details = details.child(format!(
                "{} · {} · {}",
                item.adapter.label,
                item.adapter.hook_event,
                item.config_path.display()
            ));
        }
        for item in &ui.legacy_plugins {
            details = details.child(item.path.display().to_string());
        }
        page = page.child(details);
    }
    page
}

#[cfg(test)]
mod tests;
