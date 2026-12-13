//! Settings Terminal section (cursor blink, scrollback, shell integration, session, notifications).

use gpui::{Context, Div, FontWeight, ParentElement, Styled, div};

use crate::app::EddaApp;
use crate::config::CursorBlinkConfig;
use crate::i18n::Language;
use crate::theme::Theme;

use super::controls::{dropdown_control, dropdown_option, plain_label, row_shell, toggle_btn};
use super::{SettingsDropdown, SettingsOverlayState};

fn blink_label(mode: CursorBlinkConfig) -> &'static str {
    match mode {
        CursorBlinkConfig::Auto => "Auto",
        CursorBlinkConfig::On => "On",
        CursorBlinkConfig::Off => "Off",
    }
}

fn scrollback_label(lines: usize, is_en: bool) -> String {
    if lines == 0 {
        if is_en { "Unlimited" } else { "Ilimitado" }.to_owned()
    } else {
        lines.to_string()
    }
}

fn notify_label(secs: u64) -> String {
    if secs == 0 {
        "Off".to_owned()
    } else {
        format!("{secs}s")
    }
}

pub(crate) fn shell_profile_options(is_en: bool) -> Vec<(Option<String>, String)> {
    let mut opts = vec![(
        None,
        if is_en { "Auto (Default)" } else { "Auto (Por defecto)" }.to_owned(),
    )];
    let distros = crate::wsl::wsl_distros();
    if cfg!(windows) || !distros.is_empty() {
        opts.push((Some("wsl.exe".to_owned()), "WSL".to_owned()));
        for d in distros {
            opts.push((Some(format!("wsl:{d}")), format!("WSL: {d}")));
        }
    }
    opts
}

fn current_shell_label(shell: Option<&str>, is_en: bool) -> String {
    match shell {
        None => if is_en { "Auto (Default)" } else { "Auto (Por defecto)" }.to_owned(),
        Some("wsl.exe") | Some("wsl") => "WSL".to_owned(),
        Some(s) if s.starts_with("wsl:") || s.starts_with("WSL:") => {
            format!("WSL: {}", &s[4..])
        }
        Some(other) => other.to_owned(),
    }
}

pub(super) fn render_terminal(
    app: &EddaApp,
    state: &SettingsOverlayState,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let is_en = lang == Language::En;

    let blink = app.config.terminal.cursor_blink;
    let blink_open = state.open_dropdown == Some(SettingsDropdown::CursorBlink);
    let blink_items = if blink_open {
        super::CURSOR_BLINK_OPTIONS
            .into_iter()
        .enumerate()
        .map(|(idx, mode)| {
            let active = blink == mode;
            let weight = if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL };
            dropdown_option(
                ("settings-blink-opt", idx),
                active,
                plain_label(blink_label(mode), weight, t.fg_hsla()),
                t,
                cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    this.apply_settings_cursor_blink(mode, cx);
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
    let blink_control = dropdown_control(
        "settings-blink-dropdown",
        "settings-blink-menu",
        blink_open,
        SettingsDropdown::CursorBlink,
        plain_label(blink_label(blink), FontWeight::MEDIUM, t.fg_hsla()),
        blink_items,
        t,
        cx,
    );

    let cur_sb = app.config.terminal.scrollback_lines;
    let sb_open = state.open_dropdown == Some(SettingsDropdown::Scrollback);
    let sb_items = if sb_open {
        super::SCROLLBACK_OPTIONS
            .into_iter()
            .map(|lines| {
                let active = cur_sb == lines;
                let weight = if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL };
                dropdown_option(
                    ("settings-sb-opt", lines),
                    active,
                    plain_label(scrollback_label(lines, is_en), weight, t.fg_hsla()),
                    t,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.apply_settings_scrollback(lines, cx);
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
    let sb_control = dropdown_control(
        "settings-sb-dropdown",
        "settings-sb-menu",
        sb_open,
        SettingsDropdown::Scrollback,
        plain_label(scrollback_label(cur_sb, is_en), FontWeight::MEDIUM, t.fg_hsla()),
        sb_items,
        t,
        cx,
    );

    let cur_notify = app.config.terminal.notify_long_command_secs;
    let notify_open = state.open_dropdown == Some(SettingsDropdown::NotifyLongCommand);
    let notify_items = if notify_open {
        super::NOTIFY_SECS_OPTIONS
            .into_iter()
            .map(|secs| {
                let active = cur_notify == secs;
                let weight = if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL };
                dropdown_option(
                    ("settings-notify-opt", secs as usize),
                    active,
                    plain_label(notify_label(secs), weight, t.fg_hsla()),
                    t,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.apply_settings_notify_secs(secs, cx);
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
    let notify_control = dropdown_control(
        "settings-notify-dropdown",
        "settings-notify-menu",
        notify_open,
        SettingsDropdown::NotifyLongCommand,
        plain_label(notify_label(cur_notify), FontWeight::MEDIUM, t.fg_hsla()),
        notify_items,
        t,
        cx,
    );

    let mut col = div().flex().flex_col();
    if cfg!(windows) || !crate::wsl::wsl_distros().is_empty() {
        let cur_shell = app.config.terminal.shell.as_deref();
        let shell_open = state.open_dropdown == Some(SettingsDropdown::Shell);
        let shell_items = if shell_open {
            shell_profile_options(is_en)
                .into_iter()
                .enumerate()
                .map(|(idx, (spec, lbl))| {
                    let active = cur_shell == spec.as_deref();
                    let weight = if active { FontWeight::SEMIBOLD } else { FontWeight::NORMAL };
                    dropdown_option(
                        ("settings-shell-opt", idx),
                        active,
                        plain_label(lbl, weight, t.fg_hsla()),
                        t,
                        cx.listener(move |this, _, _, cx| {
                            cx.stop_propagation();
                            this.apply_settings_shell(spec.clone(), cx);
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
        let shell_control = dropdown_control(
            "settings-shell-dropdown",
            "settings-shell-menu",
            shell_open,
            SettingsDropdown::Shell,
            plain_label(current_shell_label(cur_shell, is_en), FontWeight::MEDIUM, t.fg_hsla()),
            shell_items,
            t,
            cx,
        );
        col = col.child(row_shell(
            if is_en { "Default shell" } else { "Shell por defecto" },
            None,
            shell_control,
            false,
            t,
        ));
    }

    col.child(row_shell(
            if is_en { "Cursor blink" } else { "Parpadeo del cursor" },
            Some(if is_en {
                "Auto follows shell / Neovim DECSCUSR"
            } else {
                "Auto respeta DECSCUSR de shell / Neovim"
            }),
            blink_control,
            false,
            t,
        ))
        .child(row_shell(
            if is_en { "Scrollback lines" } else { "Líneas de historial" },
            None,
            sb_control,
            false,
            t,
        ))
        .child(row_shell(
            if is_en { "Auto shell integration" } else { "Integración de shell automática" },
            Some(if is_en {
                "Injects OSC 133 + OSC 7 hooks in new panes"
            } else {
                "Inyecta hooks OSC 133 + OSC 7 en nuevos paneles"
            }),
            toggle_btn(
                "settings-shell-int",
                app.config.terminal.shell_integration,
                lang,
                t,
                cx.listener(|this, _, _, cx| {
                    cx.stop_propagation();
                    let next = !this.config.terminal.shell_integration;
                    this.apply_settings_shell_integration(next, cx);
                }),
            ),
            false,
            t,
        ))
        .child(row_shell(
            if is_en { "Restore session on launch" } else { "Restaurar sesión al abrir" },
            None,
            toggle_btn(
                "settings-restore-sess",
                app.config.window.restore_session,
                lang,
                t,
                cx.listener(|this, _, _, cx| {
                    cx.stop_propagation();
                    let next = !this.config.window.restore_session;
                    this.apply_settings_restore_session(next, cx);
                }),
            ),
            false,
            t,
        ))
        .child(row_shell(
            if is_en { "Persistent PTY sessions (daemon)" } else { "Sesiones PTY persistentes (daemon)" },
            Some(if is_en {
                "Keep shells & AI agents alive when closing or upgrading Edda"
            } else {
                "Mantiene vivos los shells y agentes IA al cerrar o actualizar Edda"
            }),
            toggle_btn(
                "settings-persist-sess",
                app.config.window.persist_sessions,
                lang,
                t,
                cx.listener(|this, _, _, cx| {
                    cx.stop_propagation();
                    let next = !this.config.window.persist_sessions;
                    this.apply_settings_persist_sessions(next, cx);
                }),
            ),
            false,
            t,
        ))
        .child(row_shell(
            if is_en { "Confirm closing running processes" } else { "Confirmar al cerrar procesos activos" },
            None,
            toggle_btn(
                "settings-confirm-close",
                app.config.window.confirm_close_running,
                lang,
                t,
                cx.listener(|this, _, _, cx| {
                    cx.stop_propagation();
                    let next = !this.config.window.confirm_close_running;
                    this.apply_settings_confirm_close(next, cx);
                }),
            ),
            false,
            t,
        ))
        .child(row_shell(
            if is_en { "Close pane on shell exit" } else { "Cerrar panel al salir del shell" },
            None,
            toggle_btn(
                "settings-close-exit",
                app.config.window.close_on_exit,
                lang,
                t,
                cx.listener(|this, _, _, cx| {
                    cx.stop_propagation();
                    let next = !this.config.window.close_on_exit;
                    this.apply_settings_close_on_exit(next, cx);
                }),
            ),
            false,
            t,
        ))
        .child(row_shell(
            if is_en { "Long command notification" } else { "Notificar comandos largos" },
            None,
            notify_control,
            true,
            t,
        ))
}
