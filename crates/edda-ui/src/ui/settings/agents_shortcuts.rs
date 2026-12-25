//! Settings sections for AI & Agents (tieline/MCP, runtime context, harness installer)
//! and Keyboard Shortcuts reference.

use std::path::Path;

use gpui::{
    Context, Div, FontWeight, ParentElement, SharedString, StatefulInteractiveElement, Styled, div,
    px,
};

use crate::app::EddaApp;
use crate::config::ControlScope;
use crate::i18n::Language;
use crate::pane::PaneId;
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::text;
use crate::ui::format_shortcut;

use super::controls::{
    checkbox, dropdown_control, dropdown_option, plain_label, quiet_action_tone, row_shell,
};
use super::{SettingsDropdown, SettingsOverlayState};

fn scope_label(scope: ControlScope, is_en: bool) -> &'static str {
    match (scope, is_en) {
        (ControlScope::None, _) => {
            if is_en {
                "Off"
            } else {
                "Desactivado"
            }
        }
        (ControlScope::Shared, true) => "Shared",
        (ControlScope::Shared, false) => "Compartidos",
        (ControlScope::All, true) => "All",
        (ControlScope::All, false) => "Todos",
    }
}

pub(super) fn format_runtime_socket(socket_path: Option<&Path>, is_en: bool) -> String {
    match socket_path {
        Some(path) => path.display().to_string(),
        None if is_en => "Not running (IPC disabled)".to_owned(),
        None => "No activo (IPC desactivado)".to_owned(),
    }
}

pub(super) fn format_active_pane_id(pane_id: Option<PaneId>, is_en: bool) -> String {
    match pane_id {
        Some(id) => id.0.to_string(),
        None if is_en => "None".to_owned(),
        None => "Ninguno".to_owned(),
    }
}

mod harnesses;
pub(super) use harnesses::ensure_harnesses_loaded_async;
use harnesses::render_harnesses_section;

pub(super) fn render_agents(
    app: &EddaApp,
    state: &SettingsOverlayState,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let is_en = lang == Language::En;
    let scopes = super::CONTROL_SCOPE_OPTIONS;

    let read_scope = app.config.control.allow_read;
    let read_open = state.open_dropdown == Some(SettingsDropdown::AllowRead);
    let read_items = if read_open {
        scopes
            .into_iter()
            .map(|sc| {
                let active = read_scope == sc;
                let weight = if active {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::NORMAL
                };
                dropdown_option(
                    active,
                    plain_label(scope_label(sc, is_en), weight, t.fg_hsla()),
                    t,
                )
            })
            .collect()
    } else {
        Vec::new()
    };
    let read_control = dropdown_control(
        super::controls::DropdownIds {
            row: 2,
            trigger_id: "settings-read-dropdown",
            menu_id: "settings-read-menu",
        },
        state,
        SettingsDropdown::AllowRead,
        plain_label(
            scope_label(read_scope, is_en),
            FontWeight::MEDIUM,
            t.fg_hsla(),
        ),
        read_items,
        t,
        cx,
    );

    let send_scope = app.config.control.allow_send;
    let send_open = state.open_dropdown == Some(SettingsDropdown::AllowSend);
    let send_items = if send_open {
        scopes
            .into_iter()
            .map(|sc| {
                let active = send_scope == sc;
                let weight = if active {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::NORMAL
                };
                dropdown_option(
                    active,
                    plain_label(scope_label(sc, is_en), weight, t.fg_hsla()),
                    t,
                )
            })
            .collect()
    } else {
        Vec::new()
    };
    let send_control = dropdown_control(
        super::controls::DropdownIds {
            row: 3,
            trigger_id: "settings-send-dropdown",
            menu_id: "settings-send-menu",
        },
        state,
        SettingsDropdown::AllowSend,
        plain_label(
            scope_label(send_scope, is_en),
            FontWeight::MEDIUM,
            t.fg_hsla(),
        ),
        send_items,
        t,
        cx,
    );

    div()
        .flex()
        .flex_col()
        .child(row_shell(
            if is_en {
                "Local IPC / MCP server (tieline)"
            } else {
                "Servidor local IPC / MCP (tieline)"
            },
            Some(if is_en {
                "Enables edda ctl and edda mcp over local socket"
            } else {
                "Habilita edda ctl y edda mcp sobre socket local"
            }),
            checkbox(
                0,
                "settings-ctrl-enabled",
                app.config.control.enabled,
                t,
                cx.listener(|this, _, _, cx| {
                    cx.stop_propagation();
                    let next = !this.config.control.enabled;
                    this.apply_settings_control_enabled(next, cx);
                }),
            ),
            false,
            t,
        ))
        .child(row_shell(
            if is_en {
                "Allow spawning tabs & panes"
            } else {
                "Permitir abrir pestañas y paneles"
            },
            None,
            checkbox(
                1,
                "settings-allow-spawn",
                app.config.control.allow_spawn,
                t,
                cx.listener(|this, _, _, cx| {
                    cx.stop_propagation();
                    let next = !this.config.control.allow_spawn;
                    this.apply_settings_allow_spawn(next, cx);
                }),
            ),
            false,
            t,
        ))
        .child(row_shell(
            if is_en {
                "Agent read access"
            } else {
                "Permiso de lectura (IA)"
            },
            None,
            read_control,
            false,
            t,
        ))
        .child(row_shell(
            if is_en {
                "Agent send/write access"
            } else {
                "Permiso de escritura (IA)"
            },
            None,
            send_control,
            true,
            t,
        ))
        .child(render_runtime_context_section(app, is_en, t))
        .child(render_harnesses_section(state, is_en, t, cx))
        .child(render_agent_audit_section(app, is_en, t))
}

fn render_runtime_context_section(app: &EddaApp, is_en: bool, t: Theme) -> Div {
    let socket_text = format_runtime_socket(app.control_socket_path(), is_en);
    let pane_text = format_active_pane_id(app.active_pane_id(), is_en);

    div()
        .mt(ds::space::xxl())
        .pt(ds::space::lg())
        .border_t_1()
        .border_color(t.border_hsla().opacity(0.45))
        .flex()
        .flex_col()
        .gap(ds::space::sm())
        .child(
            div()
                .text_size(ds::text::lg())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.muted_hsla())
                .child(if is_en {
                    "RUNTIME CONTEXT"
                } else {
                    "CONTEXTO EN EJECUCIÓN"
                }),
        )
        .child(runtime_kv_row(
            "EDDA_SOCKET",
            socket_text,
            app.font_family.clone(),
            t,
        ))
        .child(runtime_kv_row(
            if is_en {
                "Active pane_id (EDDA_PANE_ID)"
            } else {
                "pane_id activo (EDDA_PANE_ID)"
            },
            pane_text,
            app.font_family.clone(),
            t,
        ))
}

fn runtime_kv_row(label: &'static str, value: String, mono_font: SharedString, t: Theme) -> Div {
    div()
        .py(ds::space::xs())
        .flex()
        .items_center()
        .justify_between()
        .gap(ds::space::md())
        .child(
            div()
                .flex_shrink_0()
                .text_size(text::lg())
                .text_color(t.fg_hsla().opacity(0.85))
                .child(label),
        )
        .child(
            div()
                .min_w_0()
                .overflow_hidden()
                .whitespace_nowrap()
                .text_ellipsis()
                .font_family(mono_font)
                .text_size(text::base())
                .text_color(t.muted_hsla())
                .child(SharedString::from(value)),
        )
}

fn render_agent_audit_section(app: &EddaApp, is_en: bool, t: Theme) -> Div {
    let mut section = div()
        .mt(ds::space::xxl())
        .pt(ds::space::lg())
        .border_t_1()
        .border_color(t.border_hsla().opacity(0.45))
        .flex()
        .flex_col()
        .gap(ds::space::sm())
        .child(
            div()
                .text_size(ds::text::lg())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.muted_hsla())
                .child(if is_en {
                    "RECENT AGENT ACTIVITY"
                } else {
                    "ACTIVIDAD RECIENTE DE AGENTES"
                }),
        );

    if app.agent_audit_log.is_empty() {
        return section.child(
            div()
                .py(ds::space::md())
                .text_size(text::lg())
                .text_color(t.muted_hsla())
                .child(if is_en {
                    "No agent IPC / MCP activity recorded in this session yet."
                } else {
                    "Todavía no hay actividad de agentes IPC / MCP en esta sesión."
                }),
        );
    }

    for entry in app.agent_audit_log.iter().take(12) {
        section = section.child(
            div()
                .py(ds::space::xs())
                .flex()
                .items_center()
                .gap(ds::space::md())
                .text_size(text::lg())
                .child(
                    div()
                        .font_family(app.font_family.clone())
                        .text_color(t.muted_hsla())
                        .child(SharedString::from(entry.time.clone())),
                )
                .child(
                    div()
                        .px(ds::space::xs())
                        .py(ds::space::hairline())
                        .rounded(ds::radius::sm())
                        .bg(t.accent_hsla().opacity(0.16))
                        .text_color(t.accent_hsla())
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(entry.op),
                )
                .child(
                    div()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(t.fg_hsla().opacity(0.88))
                        .child(SharedString::from(entry.actor.clone())),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .text_color(t.fg_hsla().opacity(0.68))
                        .child(SharedString::from(entry.detail.clone())),
                ),
        );
    }
    section
}

pub(super) fn render_shortcuts(app: &EddaApp, lang: Language, t: Theme) -> Div {
    let kb = &app.config.keybindings;
    let s = crate::i18n::strings(lang);
    let is_en = lang == Language::En;
    let rows: &[(&str, &str)] = &[
        (
            if is_en { "Settings" } else { "Ajustes" },
            &kb.open_settings,
        ),
        (
            if is_en {
                "Command Palette"
            } else {
                "Paleta de comandos"
            },
            &kb.command_palette,
        ),
        ("Snippets", &kb.snippets),
        ("Mission Control", &kb.mission_control),
        (if is_en { "New tab" } else { "Nueva pestaña" }, &kb.new_tab),
        (
            if is_en { "Close pane" } else { "Cerrar panel" },
            &kb.close_pane,
        ),
        (
            if is_en {
                "Split right"
            } else {
                "Dividir a la derecha"
            },
            &kb.split_right,
        ),
        (
            if is_en { "Split down" } else { "Dividir abajo" },
            &kb.split_down,
        ),
        (
            if is_en { "Zoom pane" } else { "Zoom de panel" },
            &kb.toggle_zoom,
        ),
        (
            if is_en {
                "Broadcast to splits"
            } else {
                crate::i18n::strings(Language::Es).ctx_broadcast_splits
            },
            &kb.toggle_broadcast,
        ),
        (
            if is_en {
                "Search scrollback"
            } else {
                "Buscar en scrollback"
            },
            &kb.search,
        ),
        (
            if is_en {
                "Live filter"
            } else {
                "Filtrar salida en vivo"
            },
            &kb.live_filter,
        ),
        (
            if is_en {
                "History search"
            } else {
                "Historial de comandos"
            },
            &kb.history_search,
        ),
        (
            if is_en {
                "SSH connect"
            } else {
                "Conectar por SSH"
            },
            &kb.ssh_connect,
        ),
        (s.ctx_copy, &kb.copy),
        (s.ctx_paste, &kb.paste),
        (s.ctx_copy_llm, &kb.copy_for_llm),
        (
            if is_en {
                "Paste redacted"
            } else {
                "Pegar redactado"
            },
            &kb.paste_redacted,
        ),
        (
            if is_en { "Cycle theme" } else { "Cambiar tema" },
            &kb.cycle_theme,
        ),
        (
            if is_en {
                "Reopen closed tab"
            } else {
                "Reabrir pestaña cerrada"
            },
            if cfg!(target_os = "macos") {
                "cmd+shift+u"
            } else {
                "ctrl+shift+u"
            },
        ),
        (
            if is_en {
                "Resize split"
            } else {
                "Redimensionar split"
            },
            "alt+shift+arrows",
        ),
        (
            if is_en {
                "Select text in a TUI"
            } else {
                "Seleccionar texto en una TUI"
            },
            "shift+drag",
        ),
        (
            if is_en {
                "Block selection"
            } else {
                "Selección en bloque"
            },
            "alt+drag",
        ),
    ];

    let total = rows.len();
    let mut list = div().flex().flex_col();
    for (idx, (label, spec)) in rows.iter().enumerate() {
        let mut row = div()
            .flex_shrink_0()
            .h(px(34.0))
            .flex()
            .items_center()
            .justify_between()
            .gap(ds::space::md())
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_size(text::xl())
                    .text_color(t.fg_hsla().opacity(0.9))
                    .child(*label),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .font_family(app.font_family.clone())
                    .text_size(text::lg())
                    .text_color(t.fg_hsla().opacity(0.72))
                    .child(SharedString::from(format_shortcut(spec))),
            );
        if idx + 1 < total {
            row = row.border_b_1().border_color(t.border_hsla().opacity(0.35));
        }
        list = list.child(row);
    }
    list
}
