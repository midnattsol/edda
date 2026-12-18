//! Settings Plugins section: Manifest v1 external plugins lifecycle, host security
//! permission consent/revocation, diagnostic stderr logs, declarative Edda-rendered
//! settings, and Legacy executable plugin inventory.

mod adapters;
mod badges;
mod consent;
mod fields;
pub(super) mod installer;
mod manifest;
mod menu;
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
    Context, Div, FontWeight, InteractiveElement, IntoElement, KeyDownEvent, ParentElement,
    SharedString, StatefulInteractiveElement, Styled, div, px,
};

use super::controls::quiet_action_tone;
use crate::app::EddaApp;
use crate::config::ConsentedPluginRecord;
use crate::i18n::{Language, strings};
use crate::theme::Theme;
use crate::ui::ds::button::{ButtonTone, action_button, compact_button};
use crate::ui::ds::controls::{checkbox, row_shell, seg_btn, seg_group, text_field};
use crate::ui::ds::{self, space};
use crate::ui::ds::{ShieldVariant, shield_badge, text};
use crate::ui::titlebar::icons;

use crate::ui::text_input::{TextInput, TextInputOutcome};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdapterConfigStatus {
    adapter: crate::adapter_config::Adapter,
    config_path: PathBuf,
    status: crate::adapter_config::HookStatus,
}

fn scan_adapter_statuses() -> Vec<AdapterConfigStatus> {
    crate::adapter_config::ADAPTERS
        .into_iter()
        .filter_map(|adapter| {
            let config_path = adapter.config_path()?;
            let status = adapter.hook_status(&config_path);
            Some(AdapterConfigStatus {
                adapter,
                config_path,
                status,
            })
        })
        .collect()
}

#[derive(Debug, Clone, Default)]
pub(crate) struct PluginsUiState {
    show_details: bool,
    pub(super) installer: Option<installer::Installer>,
    menu: Option<String>,
    pub(crate) expanded_logs: BTreeSet<String>,
    pub(crate) expanded_settings: BTreeSet<String>,
    pub(crate) pending_consent_plugin: Option<String>,
    pub(crate) setting_inputs: HashMap<(String, String), TextInput>,
    pub(crate) focused_setting: Option<(String, String)>,
    pub(crate) status_banner: Option<(String, bool)>,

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
    if st.plugins_ui.installer.is_some() {
        installer::handle_key(app, event, cx);
        return true;
    }
    if st.plugins_ui.menu.is_some()
        && matches!(key, "escape" | "up" | "down" | "pageup" | "pagedown")
    {
        menu::close(app, cx);
        return key == "escape";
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

pub(super) fn header(lang: Language, t: Theme, cx: &mut Context<EddaApp>) -> Div {
    let is_en = lang == Language::En;
    let install = action_button(
        "plugins-install-btn",
        if is_en {
            "+ Install plugin"
        } else {
            "+ Instalar plugin"
        },
        ButtonTone::Accent,
        t,
    )
    .text_size(text::lg())
    .on_click(cx.listener(|app, _, window, cx| {
        window.focus(&app.focus, cx);
        if let Some(st) = app.settings_overlay.as_mut() {
            let ui = &mut st.plugins_ui;
            ui.focused_setting = None;
            ui.menu = None;
            ui.status_banner = None;
            ui.installer = Some(Default::default());
            cx.notify();
        }
    }));
    let reload = quiet_action_tone("plugins-reload-btn", t.muted_hsla())
        .w(px(30.))
        .px_0()
        .justify_center()
        .child(icons::icon(icons::RELOAD, 17., t.muted_hsla()))
        .tooltip(ds::tooltip(
            if is_en {
                "Reload plugins"
            } else {
                "Recargar plugins"
            },
            t,
        ))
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
                        st.plugins_ui.status_banner = None;
                    }
                    app.show_toast(msg, cx);
                    cx.notify();
                });
            })
            .detach();
        }));
    div()
        .flex_1()
        .flex()
        .justify_end()
        .items_center()
        .gap(space::md())
        .child(reload)
        .child(install)
}

fn heading(label: &'static str, t: Theme) -> Div {
    div()
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_between()
        .flex_wrap()
        .gap(space::xs())
        .pt(space::xl())
        .pb(space::sm())
        .text_size(text::lg())
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(t.muted_hsla())
        .child(label.to_uppercase())
}

// Share the status and action columns across plugins and agent integrations.
// At small widths the status sits directly under its label.
fn inventory_row(
    label: impl IntoElement,
    status: impl IntoElement,
    action: impl IntoElement,
    compact: bool,
    t: Theme,
) -> Div {
    let name = div()
        .min_w_0()
        .truncate()
        .text_size(text::xl())
        .text_color(t.fg_hsla())
        .child(label);
    let status = div()
        .flex()
        .items_center()
        .text_size(text::lg())
        .text_color(t.muted_hsla())
        .child(status);
    let mut info = div().flex().min_w_0().flex_1();
    info = if compact {
        info.flex_col().gap(space::xxs()).child(name).child(status)
    } else {
        info.items_center()
            .gap(space::md())
            .child(name.flex_1())
            .child(status.w(px(180.)).flex_shrink_0())
    };
    div()
        .flex_shrink_0()
        .min_h(px(48.))
        .py(space::sm())
        .flex()
        .items_center()
        .gap(space::md())
        .border_b_1()
        .border_color(t.border_hsla().opacity(0.45))
        .child(info)
        .child(
            div()
                .w(px(126.))
                .flex_shrink_0()
                .flex()
                .justify_end()
                .child(action),
        )
}

pub(super) fn render_plugins(
    app: &EddaApp,
    state: &super::SettingsOverlayState,
    lang: Language,
    compact: bool,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let is_en = lang == Language::En;
    let s = strings(lang);
    let ui = &state.plugins_ui;
    let mut page = div().flex().flex_col();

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
    page = page.child(
        heading(
            if is_en {
                "Installed plugins"
            } else {
                "Plugins instalados"
            },
            t,
        )
        .pt(space::md()),
    );
    if empty {
        page = page.child(
            div()
                .py(space::lg())
                .text_size(text::lg())
                .text_color(t.muted_hsla())
                .child(if is_en {
                    "No plugins installed yet"
                } else {
                    "Aún no hay plugins instalados"
                }),
        );
    }
    for plugin in &manifest_plugins {
        page = page.child(render_manifest_plugin_card(
            app, ui, plugin, is_en, compact, t, cx,
        ));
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
    for (index, item) in ui.legacy_plugins.iter().enumerate() {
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
        let origin = div()
            .id(("plugin-source", index))
            .child(source)
            .tooltip(ds::tooltip(
                if is_en {
                    "Executable without platform capabilities"
                } else {
                    "Ejecutable sin permisos de la plataforma"
                },
                t,
            ));
        page = page.child(inventory_row(
            SharedString::from(item.name.clone()),
            origin,
            menu::legacy(index, &item.path, ui, is_en, t, cx),
            compact,
            t,
        ));
    }
    page = page.child(render_adapters_section(app, ui, lang, compact, t, cx));
    let toggle = quiet_action_tone("plugins-details", t.muted_hsla())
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
