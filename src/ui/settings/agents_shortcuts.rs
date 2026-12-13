//! Settings sections for AI & Agents (tieline/MCP) and Keyboard Shortcuts reference.

use gpui::{Context, Div, FontWeight, ParentElement, SharedString, Styled, div, px};

use crate::app::EddaApp;
use crate::config::ControlScope;
use crate::i18n::Language;
use crate::theme::Theme;
use crate::ui::ds::text;
use crate::ui::format_shortcut;

use super::controls::{dropdown_control, dropdown_option, plain_label, row_shell, toggle_btn};
use super::{SettingsDropdown, SettingsOverlayState};

fn scope_label(scope: ControlScope, is_en: bool) -> &'static str {
    match (scope, is_en) {
        (ControlScope::None, _) => "Off",
        (ControlScope::Shared, true) => "Shared",
        (ControlScope::Shared, false) => "Compartidos",
        (ControlScope::All, true) => "All",
        (ControlScope::All, false) => "Todos",
    }
}

pub(super) fn render_agents(
    app: &EddaApp,
    state: &SettingsOverlayState,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let is_en = lang == Language::En;
    let scopes = [ControlScope::None, ControlScope::Shared, ControlScope::All];

    let read_scope = app.config.control.allow_read;
    let read_open = state.open_dropdown == Some(SettingsDropdown::AllowRead);
    let read_items = if read_open {
        scopes
            .into_iter()
            .enumerate()
            .map(|(idx, sc)| {
                let active = read_scope == sc;
                let weight = if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL };
                dropdown_option(
                    ("settings-read-opt", idx),
                    active,
                    plain_label(scope_label(sc, is_en), weight, t.fg_hsla()),
                    t,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.apply_settings_allow_read(sc, cx);
                        if let Some(st) = this.settings_overlay.as_mut() {
                            st.open_dropdown = None;
                        }
                        cx.notify();
                    }),
                )
            })
            .collect()
    } else {
        Vec::new()
    };
    let read_control = dropdown_control(
        "settings-read-dropdown",
        "settings-read-menu",
        read_open,
        SettingsDropdown::AllowRead,
        plain_label(scope_label(read_scope, is_en), FontWeight::MEDIUM, t.fg_hsla()),
        read_items,
        t,
        cx,
    );

    let send_scope = app.config.control.allow_send;
    let send_open = state.open_dropdown == Some(SettingsDropdown::AllowSend);
    let send_items = if send_open {
        scopes
            .into_iter()
            .enumerate()
            .map(|(idx, sc)| {
                let active = send_scope == sc;
                let weight = if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL };
                dropdown_option(
                    ("settings-send-opt", idx),
                    active,
                    plain_label(scope_label(sc, is_en), weight, t.fg_hsla()),
                    t,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.apply_settings_allow_send(sc, cx);
                        if let Some(st) = this.settings_overlay.as_mut() {
                            st.open_dropdown = None;
                        }
                        cx.notify();
                    }),
                )
            })
            .collect()
    } else {
        Vec::new()
    };
    let send_control = dropdown_control(
        "settings-send-dropdown",
        "settings-send-menu",
        send_open,
        SettingsDropdown::AllowSend,
        plain_label(scope_label(send_scope, is_en), FontWeight::MEDIUM, t.fg_hsla()),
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
            toggle_btn(
                "settings-ctrl-enabled",
                app.config.control.enabled,
                lang,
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
            toggle_btn(
                "settings-allow-spawn",
                app.config.control.allow_spawn,
                lang,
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
}

pub(super) fn render_shortcuts(app: &EddaApp, lang: Language, t: Theme) -> Div {
    let kb = &app.config.keybindings;
    let is_en = lang == Language::En;
    let rows: &[(&str, &str)] = &[
        (if is_en { "Settings" } else { "Ajustes" }, &kb.open_settings),
        (
            if is_en {
                "Command Palette"
            } else {
                "Paleta de comandos"
            },
            &kb.command_palette,
        ),
        ("Mission Control", &kb.mission_control),
        (if is_en { "New tab" } else { "Nueva pestaña" }, &kb.new_tab),
        (if is_en { "Close pane" } else { "Cerrar panel" }, &kb.close_pane),
        (
            if is_en {
                "Split right"
            } else {
                "Dividir a la derecha"
            },
            &kb.split_right,
        ),
        (
            if is_en {
                "Split down"
            } else {
                "Dividir abajo"
            },
            &kb.split_down,
        ),
        (if is_en { "Zoom pane" } else { "Zoom de panel" }, &kb.toggle_zoom),
        (
            if is_en {
                "Broadcast to splits"
            } else {
                "Broadcast a splits"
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
        (
            if is_en {
                "Copy for LLM"
            } else {
                "Copiar para LLM"
            },
            &kb.copy_for_llm,
        ),
        (
            if is_en {
                "Paste redacted"
            } else {
                "Pegar redactado"
            },
            &kb.paste_redacted,
        ),
        (if is_en { "Cycle theme" } else { "Cambiar tema" }, &kb.cycle_theme),
        (
            if is_en { "Reopen closed tab" } else { "Reabrir pestaña cerrada" },
            if cfg!(target_os = "macos") { "cmd+shift+u" } else { "ctrl+shift+u" },
        ),
        (if is_en { "Resize split" } else { "Redimensionar split" }, "alt+shift+arrows"),
        (if is_en { "Block selection" } else { "Selección en bloque" }, "alt+drag"),
    ];

    let total = rows.len();
    let mut list = div().flex().flex_col();
    for (idx, (label, spec)) in rows.iter().enumerate() {
        let mut row = div()
            .h(px(34.0))
            .flex()
            .items_center()
            .justify_between()
            .child(
                div()
                    .text_size(text::md())
                    .text_color(t.fg_hsla().opacity(0.9))
                    .child(*label),
            )
            .child(
                div()
                    .font_family(app.font_family.clone())
                    .text_size(text::xs())
                    .text_color(t.fg_hsla().opacity(0.72))
                    .child(SharedString::from(format_shortcut(spec))),
            );
        if idx + 1 < total {
            row = row
                .border_b_1()
                .border_color(t.border_hsla().opacity(0.35));
        }
        list = list.child(row);
    }
    list
}
