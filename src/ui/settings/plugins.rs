//! Settings Plugins section: Manifest v1 external plugins lifecycle, host security
//! permission consent/revocation, diagnostic stderr logs, declarative Edda-rendered
//! settings, and Legacy executable plugin inventory.

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;

use gpui::{
    Context, Div, FontWeight, InteractiveElement, IntoElement, KeyDownEvent, MouseButton,
    ParentElement, SharedString, StatefulInteractiveElement, Styled, div, px,
};

use crate::app::EddaApp;
use crate::config::ConsentedPluginRecord;
use crate::i18n::{Language, strings};
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::button::{ButtonTone, action_button, compact_button, quiet_action_tone};
use crate::ui::ds::controls::{checkbox, row_shell, seg_btn, seg_group, text_field};
use crate::ui::ds::{ShieldVariant, shield_badge, text};

use crate::ui::text_input::{TextInput, TextInputOutcome};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdapterConfigStatus {
    pub(crate) key: &'static str,
    pub(crate) label: &'static str,
    pub(crate) adapter_id: &'static str,
    pub(crate) hook_event: &'static str,
    pub(crate) config_path: PathBuf,
    pub(crate) installed: bool,
}

fn scan_adapter_statuses() -> Vec<AdapterConfigStatus> {
    let Some(home) = crate::platform::home_dir() else {
        return Vec::new();
    };
    let targets = [
        (
            "claude",
            "Claude Code",
            home.join(".claude").join("settings.json"),
            "edda-adapter-claude",
            "PreToolUse",
        ),
        (
            "gemini",
            "Gemini CLI",
            home.join(".gemini").join("settings.json"),
            "edda-adapter-gemini",
            "BeforeTool",
        ),
        (
            "codex",
            "OpenAI Codex CLI",
            home.join(".codex").join("hooks.json"),
            "edda-adapter-codex",
            "PreToolUse",
        ),
    ];
    targets
        .into_iter()
        .map(|(key, label, config_path, adapter_id, hook_event)| {
            let installed = std::fs::read_to_string(&config_path)
                .map(|raw| raw.contains(adapter_id))
                .unwrap_or(false);
            AdapterConfigStatus {
                key,
                label,
                adapter_id,
                hook_event,
                config_path,
                installed,
            }
        })
        .collect()
}

fn adapter_hook_command(target: &str) -> String {
    let bin = match target {
        "claude" | "claude-code" => "edda-adapter-claude-code",
        "gemini" | "gemini-cli" => "edda-adapter-gemini-cli",
        "codex" => "edda-adapter-codex",
        _ => "edda-adapter-claude-code",
    };
    let resolved = std::env::current_exe()
        .ok()
        .and_then(|exe| {
            exe.parent()
                .map(|dir| dir.join(format!("{bin}{}", std::env::consts::EXE_SUFFIX)))
        })
        .filter(|path| path.is_file())
        .map_or_else(
            || bin.to_owned(),
            |path| path.to_string_lossy().into_owned(),
        );
    format!("{resolved} hook")
}

fn build_adapter_hook_entry(target: &str) -> serde_json::Value {
    let hook_command = adapter_hook_command(target);
    serde_json::json!({
        "matcher": "*",
        "hooks": [{
            "type": "command",
            "command": hook_command
        }]
    })
}

#[derive(Debug, Clone, Default)]
pub(crate) struct PluginsUiState {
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

fn consent_to_config(rec: edda::plugin_host::ConsentRecord) -> ConsentedPluginRecord {
    ConsentedPluginRecord {
        capability_fingerprint: rec.capability_fingerprint,
        granted_capabilities: rec.granted_capabilities,
        granted_events: rec.granted_events,
        granted_policies: rec.granted_policies,
        granted_execution_hooks: rec.granted_execution_hooks,
        entrypoint_sha256: rec.entrypoint_sha256,
        entrypoint_path: rec.entrypoint_path,
    }
}

fn apply_plugin_setting_value(
    app: &mut EddaApp,
    plugin_id: &str,
    key: &str,
    val: serde_json::Value,
    cx: &mut Context<EddaApp>,
) {
    let pid = plugin_id.to_owned();
    let k = key.to_owned();
    super::security::gate_policy_mutation(
        app,
        &format!("plugins.plugin_settings.{pid}.{k}"),
        format!("plugin_setting={pid}.{k}"),
        cx,
        move |this, cx| {
            this.config
                .plugins
                .plugin_settings
                .entry(pid)
                .or_default()
                .insert(k, val);
            let host_cfg = crate::plugins::build_plugin_host_config(&this.config);
            cx.background_executor()
                .spawn(async move {
                    edda::plugin_host::global_plugin_host().reload(host_cfg);
                })
                .detach();
        },
    );
}

fn apply_plugin_text_setting(
    app: &mut EddaApp,
    plugin_id: &str,
    key: &str,
    raw: &str,
    cx: &mut Context<EddaApp>,
) {
    let is_int = edda::plugin_host::global_plugin_host()
        .plugin_snapshot(plugin_id)
        .and_then(|p| p.manifest)
        .and_then(|m| m.contributions.settings.into_iter().find(|s| s.key == key))
        .is_some_and(|s| s.kind == edda::plugin_host::SettingKind::Int);
    if is_int {
        match raw.trim().parse::<i64>() {
            Ok(num) => {
                apply_plugin_setting_value(app, plugin_id, key, serde_json::json!(num), cx);
            }
            Err(_) => {
                let msg = if app.language() == Language::En {
                    format!("Setting '{key}' must be an integer")
                } else {
                    format!("El ajuste '{key}' debe ser un número entero")
                };
                if let Some(st) = app.settings_overlay.as_mut() {
                    st.plugins_ui.status_banner = Some((msg.clone(), true));
                }
                app.show_toast(msg, cx);
                cx.notify();
            }
        }
    } else {
        apply_plugin_setting_value(app, plugin_id, key, serde_json::json!(raw), cx);
    }
}

fn run_local_plugin_op(app: &mut EddaApp, is_update: bool, cx: &mut Context<EddaApp>) {
    let raw_path = app
        .settings_overlay
        .as_ref()
        .map(|s| s.plugins_ui.path_input.text.trim().to_owned())
        .unwrap_or_default();
    let en = app.language() == Language::En;
    if raw_path.is_empty() {
        let msg = if en {
            "Enter a local plugin directory path first".to_owned()
        } else {
            "Introduce primero la ruta de un directorio de plugin local".to_owned()
        };
        if let Some(st) = app.settings_overlay.as_mut() {
            st.plugins_ui.status_banner = Some((msg, true));
        }
        cx.notify();
        return;
    }
    let Some(target_dir) = crate::plugins::plugins_dir() else {
        return;
    };
    if let Some(st) = app.settings_overlay.as_mut() {
        st.plugins_ui.op_in_flight = true;
        st.plugins_ui.status_banner = None;
    }
    let source = PathBuf::from(raw_path);
    let host_cfg = crate::plugins::build_plugin_host_config(&app.config);
    cx.spawn(async move |this, cx| {
        let outcome = cx
            .background_executor()
            .spawn(async move {
                let res = if is_update {
                    edda::plugin_host::update_local_plugin(&source, &target_dir)
                } else {
                    edda::plugin_host::install_local_plugin(&source, &target_dir)
                };
                if res.is_ok() {
                    edda::plugin_host::global_plugin_host().reload(host_cfg);
                }
                res
            })
            .await;
        let _ = this.update(cx, |app, cx| {
            let en = app.language() == Language::En;
            let (msg, is_err) = match outcome {
                Ok(v) => (
                    if is_update {
                        if en {
                            format!("Updated {} v{}", v.manifest.name, v.manifest.version)
                        } else {
                            format!("Actualizado {} v{}", v.manifest.name, v.manifest.version)
                        }
                    } else if en {
                        format!(
                            "Installed {} v{} (review and approve permissions below)",
                            v.manifest.name, v.manifest.version
                        )
                    } else {
                        format!(
                            "Instalado {} v{} (revisa y aprueba permisos abajo)",
                            v.manifest.name, v.manifest.version
                        )
                    },
                    false,
                ),
                Err(err) => (err.to_string(), true),
            };
            if let Some(st) = app.settings_overlay.as_mut() {
                st.plugins_ui.op_in_flight = false;
                st.plugins_ui.status_banner = Some((msg.clone(), is_err));
                if !is_err {
                    st.plugins_ui.path_input.clear();
                }
            }
            app.show_toast(msg, cx);
            cx.notify();
        });
    })
    .detach();
}

fn state_badge(
    state: &edda::plugin_host::PluginState,
    is_en: bool,
    t: Theme,
) -> (&'static str, gpui::Hsla) {
    match state {
        edda::plugin_host::PluginState::Disabled => (
            if is_en { "Disabled" } else { "Deshabilitado" },
            t.muted_hsla(),
        ),
        edda::plugin_host::PluginState::Available => (
            if is_en { "Available" } else { "Disponible" },
            t.info_hsla(),
        ),
        edda::plugin_host::PluginState::Active => {
            (if is_en { "Active" } else { "Activo" }, t.success_hsla())
        }
        edda::plugin_host::PluginState::PendingConsent => (
            if is_en {
                "Pending consent"
            } else {
                "Pendiente de autorización"
            },
            t.warning_hsla(),
        ),
        edda::plugin_host::PluginState::PendingReconsent { .. } => (
            if is_en {
                "Re-consent required"
            } else {
                "Requiere reautorización"
            },
            t.warning_hsla(),
        ),
        edda::plugin_host::PluginState::Error {
            crash_loop: true, ..
        } => ("CrashLoop", t.error_hsla()),
        edda::plugin_host::PluginState::Error { .. } => ("Error", t.error_hsla()),
        edda::plugin_host::PluginState::Incompatible { .. } => ("Incompatible", t.error_hsla()),
    }
}

fn risk_color(tier: edda::plugin_host::CapabilityRiskTier, t: Theme) -> gpui::Hsla {
    match tier {
        edda::plugin_host::CapabilityRiskTier::Low => t.muted_hsla(),
        edda::plugin_host::CapabilityRiskTier::Medium => t.info_hsla(),
        edda::plugin_host::CapabilityRiskTier::High => t.warning_hsla(),
        edda::plugin_host::CapabilityRiskTier::Critical => t.danger_hsla(),
    }
}

fn risk_label(tier: edda::plugin_host::CapabilityRiskTier, is_en: bool) -> &'static str {
    match (tier, is_en) {
        (edda::plugin_host::CapabilityRiskTier::Low, true) => "low",
        (edda::plugin_host::CapabilityRiskTier::Low, false) => "bajo",
        (edda::plugin_host::CapabilityRiskTier::Medium, true) => "medium",
        (edda::plugin_host::CapabilityRiskTier::Medium, false) => "medio",
        (edda::plugin_host::CapabilityRiskTier::High, true) => "high",
        (edda::plugin_host::CapabilityRiskTier::High, false) => "alto",
        (edda::plugin_host::CapabilityRiskTier::Critical, true) => "critical",
        (edda::plugin_host::CapabilityRiskTier::Critical, false) => "crítico",
    }
}

fn plugin_kind_badge(
    kind: edda::plugin_host::PluginKind,
    is_en: bool,
    t: Theme,
) -> (&'static str, gpui::Hsla) {
    match kind {
        edda::plugin_host::PluginKind::Adapter => {
            (if is_en { "Adapter" } else { "Adaptador" }, t.info_hsla())
        }
        edda::plugin_host::PluginKind::PolicyPlugin => (
            if is_en {
                "PolicyPlugin"
            } else {
                "Plugin de política"
            },
            t.warning_hsla(),
        ),
        edda::plugin_host::PluginKind::UtilityPlugin => (
            if is_en {
                "UtilityPlugin"
            } else {
                "Plugin de utilidad"
            },
            t.muted_hsla(),
        ),
        edda::plugin_host::PluginKind::SupervisedExecutionBackend => (
            if is_en {
                "SupervisedExecutionBackend"
            } else {
                "Backend supervisado"
            },
            t.accent_hsla(),
        ),
    }
}

fn negotiated_protocol_label(plugin: &edda::plugin_host::PluginRecordSnapshot) -> String {
    if let Some(proto) = &plugin.negotiated_protocol {
        format!("RPC v{proto}")
    } else if let Some(m) = &plugin.manifest {
        if m.min_edda_protocol == m.max_edda_protocol {
            format!("RPC v{}", m.min_edda_protocol)
        } else {
            format!("RPC v{}..{}", m.min_edda_protocol, m.max_edda_protocol)
        }
    } else {
        "RPC v1.0".to_owned()
    }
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
    let host_app_cfg = edda::plugin_host::global_plugin_host().app_config();
    let plugins_dir_str = crate::plugins::plugins_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "~/.config/edda/plugins".to_owned());

    let mut page = div().flex().flex_col().gap(ds::space::md());

    page = page.child(
        div()
            .id("plugins-host-isolation-card")
            .p(ds::space::md())
            .rounded(ds::radius::lg())
            .bg(t.info_hsla().opacity(0.08))
            .border_1()
            .border_color(t.info_hsla().opacity(0.35))
            .flex()
            .flex_col()
            .gap(ds::space::xs())
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(ds::space::sm())
                    .child(
                        div()
                            .text_size(text::xs())
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.info_hsla())
                            .child(s.pl_host_isolation_heading),
                    )
                    .child(ds::tinted_badge(
                        format!("host_app_id: {}", host_app_cfg.app_id),
                        t.info_hsla(),
                    )),
            )
            .child(
                div()
                    .font_family(app.font_family.clone())
                    .text_size(text::xs())
                    .text_color(t.fg_hsla().opacity(0.85))
                    .child(SharedString::from(format!(
                        "capabilities=[{}] · socket_prefix={} · isolated_store={}",
                        host_app_cfg.host_capabilities.join(", "),
                        host_app_cfg.socket_prefix,
                        host_app_cfg.config_dir.display()
                    ))),
            ),
    );

    // Local install / update / reload toolbar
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
    let install_controls = div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(ds::space::sm())
        .child(
            text_field("plugins-local-path", ui.path_focused, t)
                .w(px(240.0))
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
        .child(
            compact_button(
                "plugins-install-btn",
                if is_en { "Install" } else { "Instalar" },
                ButtonTone::Accent,
                t,
            )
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
            compact_button(
                "plugins-update-btn",
                if is_en { "Update" } else { "Actualizar" },
                ButtonTone::Neutral,
                t,
            )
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
        )
        .child(
            compact_button(
                "plugins-reload-btn",
                if is_en { "Reload" } else { "Recargar" },
                ButtonTone::Neutral,
                t,
            )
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
            })),
        );

    page = page.child(
        div()
            .p(ds::space::md())
            .rounded(ds::radius::lg())
            .bg(t.fg_hsla().opacity(0.03))
            .border_1()
            .border_color(t.border_hsla().opacity(0.45))
            .flex()
            .flex_col()
            .gap(ds::space::sm())
            .child(
                div()
                    .text_size(text::md())
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(t.fg_hsla())
                    .child(if is_en {
                        "Local plugin installation"
                    } else {
                        "Instalación local de plugins"
                    }),
            )
            .child(
                div()
                    .text_size(text::xs())
                    .text_color(t.muted_hsla())
                    .child(SharedString::from(format!(
                        "{}: {plugins_dir_str}",
                        if is_en { "Directory" } else { "Directorio" }
                    ))),
            )
            .child(install_controls),
    );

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
                .text_size(text::xs())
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

    // Manifest v1 plugins section
    page = page.child(
        div()
            .pt(ds::space::xs())
            .text_size(text::xs())
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(t.muted_hsla())
            .child(if is_en {
                "EXTERNAL PLUGINS (MANIFEST V1)"
            } else {
                "PLUGINS EXTERNOS (MANIFIESTO V1)"
            }),
    );

    if manifest_plugins.is_empty() {
        page = page.child(
            div()
                .py(ds::space::md())
                .text_size(text::xs())
                .text_color(t.muted_hsla())
                .child(if is_en {
                    "No manifest v1 plugins discovered."
                } else {
                    "No se encontraron plugins con manifiesto v1."
                }),
        );
    } else {
        for plugin in &manifest_plugins {
            page = page.child(render_manifest_plugin_card(app, ui, plugin, is_en, t, cx));
        }
    }

    // Agent Adapters (Consented config install/uninstall + live AdapterRegistry state)
    page = page.child(render_adapters_section(app, ui, lang, t, cx));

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
    let legacy = &ui.legacy_plugins;
    page = page.child(
        div()
            .mt(ds::space::lg())
            .pt(ds::space::lg())
            .border_t_1()
            .border_color(t.border_hsla().opacity(0.45))
            .flex()
            .flex_col()
            .gap(ds::space::sm())
            .child(
                div()
                    .text_size(text::xs())
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(t.muted_hsla())
                    .child(if is_en {
                        "LEGACY EXECUTABLE PLUGINS"
                    } else {
                        "PLUGINS EJECUTABLES LEGACY"
                    }),
            ),
    );
    if !ui.legacy_loaded && legacy.is_empty() {
        page = page.child(
            div()
                .py(ds::space::sm())
                .text_size(text::xs())
                .text_color(t.muted_hsla())
                .child(if is_en {
                    "Scanning legacy executable plugins…"
                } else {
                    "Buscando plugins ejecutables legacy…"
                }),
        );
    } else if legacy.is_empty() {
        page = page.child(
            div()
                .py(ds::space::sm())
                .text_size(text::xs())
                .text_color(t.muted_hsla())
                .child(if is_en {
                    "No legacy executable plugins found."
                } else {
                    "No se encontraron plugins ejecutables legacy."
                }),
        );
    } else {
        for item in legacy {
            let source_lbl = match item.source {
                crate::plugins::LegacyPluginSource::PluginsDir => "plugins dir",
                crate::plugins::LegacyPluginSource::PathEnv => "$PATH",
            };
            page = page.child(
                div()
                    .p(ds::space::md())
                    .rounded(ds::radius::md())
                    .bg(t.fg_hsla().opacity(0.025))
                    .border_1()
                    .border_color(t.border_hsla().opacity(0.35))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(ds::space::md())
                    .child(
                        div()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(ds::space::xxs())
                            .child(
                                div()
                                    .text_size(text::base())
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(t.fg_hsla())
                                    .child(SharedString::from(format!(
                                        "{} ({source_lbl})",
                                        item.name
                                    ))),
                            )
                            .child(
                                div()
                                    .truncate()
                                    .font_family(app.font_family.clone())
                                    .text_size(text::xs())
                                    .text_color(t.muted_hsla())
                                    .child(SharedString::from(item.path.display().to_string())),
                            ),
                    )
                    .child(ds::tinted_badge(
                        if is_en {
                            "Legacy (No Platform Capabilities)"
                        } else {
                            "Legacy (Sin capacidades de plataforma)"
                        },
                        t.muted_hsla(),
                    )),
            );
        }
    }

    page
}

fn render_consent_confirmation_card(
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
                        .text_size(text::md())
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
                .child(div().text_size(text::xs()).text_color(t.fg_hsla()).child(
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
                        super::security::gate_policy_mutation(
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

fn render_manifest_plugin_card(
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

    let mut actions = div().flex().flex_wrap().items_center().gap(ds::space::xs());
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
    if !matches!(
        plugin.state,
        edda::plugin_host::PluginState::Incompatible { .. }
    ) {
        let pid_toggle = pid.clone();
        let currently_enabled = plugin.enabled;
        actions = actions.child(
            compact_button(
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
                let pid_cfg = pid_toggle.clone();
                let pid_bg = pid_toggle.clone();
                let disable = currently_enabled;
                super::security::gate_policy_mutation(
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
        actions = actions.child(
            compact_button(
                SharedString::from(format!("pl-restart-{pid}")),
                if is_en { "Restart" } else { "Reiniciar" },
                ButtonTone::Neutral,
                t,
            )
            .on_click(cx.listener(move |_, _, _, cx| {
                cx.stop_propagation();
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
        actions = actions.child(
            compact_button(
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
                let pid_cfg = pid_revoke.clone();
                super::security::gate_policy_mutation(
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
    actions = actions.child(
        compact_button(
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
        actions = actions.child(
            compact_button(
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
    actions = actions.child(
        compact_button(
            SharedString::from(format!("pl-uninst-{pid}")),
            if is_en { "Uninstall" } else { "Desinstalar" },
            ButtonTone::Danger,
            t,
        )
        .on_click(cx.listener(move |this, _, _, cx| {
            cx.stop_propagation();
            let Some(plugins_dir) = crate::plugins::plugins_dir() else {
                return;
            };
            let pid_cfg = pid_uninst.clone();
            super::security::gate_policy_mutation(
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

    let (kind_lbl, kind_col) = plugin_kind_badge(plugin.kind, is_en, t);
    let proto_lbl = negotiated_protocol_label(plugin);

    let mut card = div()
        .p(ds::space::lg())
        .rounded(ds::radius::lg())
        .bg(t.fg_hsla().opacity(0.03))
        .border_1()
        .border_color(t.border_hsla().opacity(0.45))
        .flex()
        .flex_col()
        .gap(ds::space::sm())
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(ds::space::md())
                .child(
                    div()
                        .min_w_0()
                        .flex()
                        .items_center()
                        .flex_wrap()
                        .gap(ds::space::sm())
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_size(text::lg())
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
                                .text_size(text::xs())
                                .text_color(t.muted_hsla())
                                .child(SharedString::from(format!(
                                    "v{} · {} · {}",
                                    plugin.version, plugin.author, plugin.id
                                ))),
                        ),
                )
                .child(ds::tinted_badge(badge_lbl, badge_col)),
        )
        .child(
            div()
                .text_size(text::xs())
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
                .text_size(text::xs())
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

    card = card.child(actions);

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
                    .text_size(text::xxs())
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
                    .text_size(text::xs())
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
                        .text_size(text::xs())
                        .text_color(t.fg_hsla().opacity(0.85))
                        .child(SharedString::from(line.clone())),
                );
            }
        }
        card = card.child(logs_box);
    }

    if settings_open && !declared_settings.is_empty() {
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
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    let text_val = this
                                        .settings_overlay
                                        .as_ref()
                                        .and_then(|st| {
                                            st.plugins_ui.setting_inputs.get(&pair_apply)
                                        })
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
                                },
                            )),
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
        card = card.child(settings_box);
    }

    card
}

fn render_adapters_section(
    app: &EddaApp,
    ui: &PluginsUiState,
    lang: Language,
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

    let mut section = div()
        .mt(ds::space::lg())
        .pt(ds::space::lg())
        .border_t_1()
        .border_color(t.border_hsla().opacity(0.45))
        .flex()
        .flex_col()
        .gap(ds::space::sm())
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap(ds::space::sm())
                .child(
                    div()
                        .text_size(text::xs())
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(t.muted_hsla())
                        .child(s.pl_adapters_heading),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(ds::space::xs())
                        .child(
                            div()
                                .text_size(text::xs())
                                .text_color(t.muted_hsla())
                                .child(s.pl_live_coverage_label),
                        )
                        .child(shield_badge("pl-live-cov-badge", live_variant, lang, t)),
                ),
        );

    for (idx, item) in ui.adapter_statuses.iter().enumerate() {
        let installed = item.installed;
        let path_clone = item.config_path.clone();
        let adapter_id = item.adapter_id;
        let hook_event = item.hook_event;
        let key_name = item.key;

        let live_rec = registered.iter().find(|r| r.adapter_id == adapter_id);
        let item_cov = match live_rec {
            Some(_) if live_cov.breakdown.has_adapter_masking_risk => live_cov.headline,
            Some(rec) => rec.reported_coverage,
            None if installed => edda::execution::ExecutionCoverage::Observed,
            None => live_cov.headline,
        };
        let coverage_variant = ShieldVariant::from_posture(true, item_cov);

        let btn = if installed {
            compact_button(
                SharedString::from(format!("adapter-uninst-{key_name}-{idx}")),
                s.pl_adapter_uninstall,
                ButtonTone::Danger,
                t,
            )
            .on_click(cx.listener(move |_, _, _, cx| {
                cx.stop_propagation();
                let path_bg = path_clone.clone();
                cx.spawn(async move |this, cx| {
                    let res = cx
                        .background_executor()
                        .spawn(async move {
                            let consent = edda::plugin_host::InstallConsent::allow_update();
                            edda::plugin_host::uninstall_json_hook_entry(
                                &path_bg, adapter_id, hook_event, &consent,
                            )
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
            compact_button(
                SharedString::from(format!("adapter-inst-{key_name}-{idx}")),
                s.pl_adapter_install,
                ButtonTone::Accent,
                t,
            )
            .on_click(cx.listener(move |_, _, _, cx| {
                cx.stop_propagation();
                let path_bg = path_clone.clone();
                cx.spawn(async move |this, cx| {
                    let res = cx
                        .background_executor()
                        .spawn(async move {
                            let consent = edda::plugin_host::InstallConsent::allow_update();
                            let hook_entry = build_adapter_hook_entry(key_name);
                            edda::plugin_host::install_json_hook_entry(
                                &path_bg, adapter_id, hook_event, hook_entry, &consent,
                            )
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

        section = section.child(
            div()
                .p(ds::space::md())
                .rounded(ds::radius::md())
                .bg(t.fg_hsla().opacity(0.025))
                .border_1()
                .border_color(t.border_hsla().opacity(0.35))
                .flex()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap(ds::space::sm())
                .child(
                    div()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(ds::space::xxs())
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .flex_wrap()
                                .gap(ds::space::xs())
                                .child(
                                    div()
                                        .text_size(text::base())
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(t.fg_hsla())
                                        .child(SharedString::from(format!(
                                            "{} ({})",
                                            item.label, item.hook_event
                                        ))),
                                )
                                .child(ds::tinted_badge(
                                    if installed {
                                        s.pl_adapter_installed
                                    } else {
                                        s.pl_adapter_not_installed
                                    },
                                    if installed {
                                        t.success_hsla()
                                    } else {
                                        t.muted_hsla()
                                    },
                                ))
                                .child(shield_badge(
                                    ("adapter-cov-shield", idx),
                                    coverage_variant,
                                    lang,
                                    t,
                                )),
                        )
                        .child(
                            div()
                                .truncate()
                                .font_family(app.font_family.clone())
                                .text_size(text::xs())
                                .text_color(t.muted_hsla())
                                .child(SharedString::from(item.config_path.display().to_string())),
                        ),
                )
                .child(btn),
        );
    }

    if !registered.is_empty() {
        for rec in registered {
            let (kind_lbl, kind_col) = plugin_kind_badge(rec.kind, is_en, t);
            section = section.child(
                div()
                    .p(ds::space::md())
                    .rounded(ds::radius::md())
                    .bg(t.fg_hsla().opacity(0.03))
                    .border_1()
                    .border_color(t.border_hsla().opacity(0.4))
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
                                    .text_size(text::base())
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

#[cfg(test)]
mod tests {
    use super::consent_to_config;
    use edda::execution::ExecutionHookKind;
    use edda::plugin_host::ConsentRecord;
    use edda::policy::PolicyHookKind;

    #[test]
    fn consent_to_config_preserves_v11_granted_execution_hooks() {
        let rec = ConsentRecord {
            capability_fingerprint: "fp-v11".to_owned(),
            granted_capabilities: vec!["ui.toast".to_owned()],
            granted_events: vec!["pane.closed".to_owned()],
            granted_policies: vec![PolicyHookKind::BeforePaste],
            granted_execution_hooks: vec![
                ExecutionHookKind::BeforeToolCall,
                ExecutionHookKind::BeforeSecretAccess,
            ],
            entrypoint_sha256: "deadbeef".to_owned(),
            entrypoint_path: Some("/opt/plugins/aws-shield".to_owned()),
        };

        let cfg = consent_to_config(rec);
        assert_eq!(cfg.capability_fingerprint, "fp-v11");
        assert_eq!(cfg.granted_capabilities, vec!["ui.toast".to_owned()]);
        assert_eq!(cfg.granted_events, vec!["pane.closed".to_owned()]);
        assert_eq!(cfg.granted_policies, vec![PolicyHookKind::BeforePaste]);
        assert_eq!(
            cfg.granted_execution_hooks,
            vec![
                ExecutionHookKind::BeforeToolCall,
                ExecutionHookKind::BeforeSecretAccess,
            ]
        );
        assert_eq!(cfg.entrypoint_sha256, "deadbeef");
        assert_eq!(
            cfg.entrypoint_path.as_deref(),
            Some("/opt/plugins/aws-shield")
        );
    }

    #[test]
    fn adapter_install_builds_real_adapter_hook_command() {
        use super::{adapter_hook_command, build_adapter_hook_entry};

        let cases = [
            ("claude", "edda-adapter-claude-code"),
            ("gemini", "edda-adapter-gemini-cli"),
            ("codex", "edda-adapter-codex"),
        ];
        for (target, expected_bin) in cases {
            let cmd = adapter_hook_command(target);
            assert!(
                !cmd.contains("edda ctl describe"),
                "adapter {target} must never emit legacy ctl describe command: {cmd}"
            );
            let fallback = format!("{expected_bin} hook");
            let exe_suffix = format!("{expected_bin}{} hook", std::env::consts::EXE_SUFFIX);
            assert!(
                cmd == fallback || cmd.ends_with(&exe_suffix),
                "unexpected hook command for {target}: {cmd}"
            );

            let entry = build_adapter_hook_entry(target);
            let entry_cmd = entry["hooks"][0]["command"].as_str().unwrap_or_default();
            assert_eq!(entry_cmd, cmd);
            assert_ne!(entry_cmd, "edda ctl describe");
        }
    }
}
