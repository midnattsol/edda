//! Settings Terminal section (cursor blink, scrollback, shell integration, session, notifications).

use gpui::{Context, Div, FontWeight, ParentElement, Styled, div};

use crate::app::EddaApp;
use crate::config::{CursorBlinkConfig, SessionPersistence};
use crate::i18n::Language;
use crate::theme::Theme;

use super::controls::{checkbox, dropdown_control, dropdown_option, plain_label, row_shell};
use super::{SettingsDropdown, SettingsOverlayState};

fn blink_label(mode: CursorBlinkConfig, is_en: bool) -> &'static str {
    match mode {
        CursorBlinkConfig::Auto => "Auto",
        CursorBlinkConfig::On => {
            if is_en {
                "On"
            } else {
                "Activado"
            }
        }
        CursorBlinkConfig::Off => {
            if is_en {
                "Off"
            } else {
                "Desactivado"
            }
        }
    }
}

fn scrollback_label(lines: usize, is_en: bool) -> String {
    if lines == 0 {
        if is_en { "Unlimited" } else { "Ilimitado" }.to_owned()
    } else {
        lines.to_string()
    }
}

fn notify_label(secs: u64, is_en: bool) -> String {
    if secs == 0 {
        if is_en { "Off" } else { "Desactivado" }.to_owned()
    } else {
        format!("{secs}s")
    }
}

pub(crate) fn shell_profile_options(is_en: bool) -> Vec<(Option<String>, String)> {
    let mut opts = vec![(
        None,
        if is_en {
            "Auto (Default)"
        } else {
            "Auto (Por defecto)"
        }
        .to_owned(),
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
        None => if is_en {
            "Auto (Default)"
        } else {
            "Auto (Por defecto)"
        }
        .to_owned(),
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

    let offset = isize::from(cfg!(windows) || !crate::wsl::wsl_distros().is_empty());
    let blink = app.config.terminal.cursor_blink;
    let blink_open = state.open_dropdown == Some(SettingsDropdown::CursorBlink);
    let blink_items = if blink_open {
        super::CURSOR_BLINK_OPTIONS
            .into_iter()
            .map(|mode| {
                let active = blink == mode;
                let weight = if active {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::NORMAL
                };
                dropdown_option(
                    active,
                    plain_label(blink_label(mode, is_en), weight, t.fg_hsla()),
                    t,
                )
            })
            .collect()
    } else {
        Vec::new()
    };
    let blink_control = dropdown_control(
        super::controls::DropdownIds {
            row: offset,
            trigger_id: "settings-blink-dropdown",
            menu_id: "settings-blink-menu",
        },
        state,
        SettingsDropdown::CursorBlink,
        plain_label(blink_label(blink, is_en), FontWeight::MEDIUM, t.fg_hsla()),
        blink_items,
        t,
        cx,
    );

    let persistence = app.config.window.persist_sessions;
    let label = |mode| match (mode, is_en) {
        (SessionPersistence::Never, true) => "Never",
        (SessionPersistence::Never, false) => "Nunca",
        (SessionPersistence::Selected, true) => "Selected only",
        (SessionPersistence::Selected, false) => "Solo seleccionadas",
        (SessionPersistence::Always, true) => "Always",
        (SessionPersistence::Always, false) => "Siempre",
    };
    let persistence_items = if state.open_dropdown == Some(SettingsDropdown::Persistence) {
        SessionPersistence::OPTIONS
            .into_iter()
            .map(|mode| {
                let active = mode == persistence;
                let weight = if active {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::NORMAL
                };
                dropdown_option(active, plain_label(label(mode), weight, t.fg_hsla()), t)
            })
            .collect()
    } else {
        Vec::new()
    };

    let cur_sb = app.config.terminal.scrollback_lines;
    let sb_open = state.open_dropdown == Some(SettingsDropdown::Scrollback);
    let sb_items = if sb_open {
        super::SCROLLBACK_OPTIONS
            .into_iter()
            .map(|lines| {
                let active = cur_sb == lines;
                let weight = if active {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::NORMAL
                };
                dropdown_option(
                    active,
                    plain_label(scrollback_label(lines, is_en), weight, t.fg_hsla()),
                    t,
                )
            })
            .collect()
    } else {
        Vec::new()
    };
    let sb_control = dropdown_control(
        super::controls::DropdownIds {
            row: offset + 1,
            trigger_id: "settings-sb-dropdown",
            menu_id: "settings-sb-menu",
        },
        state,
        SettingsDropdown::Scrollback,
        plain_label(
            scrollback_label(cur_sb, is_en),
            FontWeight::MEDIUM,
            t.fg_hsla(),
        ),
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
                let weight = if active {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::NORMAL
                };
                dropdown_option(
                    active,
                    plain_label(notify_label(secs, is_en), weight, t.fg_hsla()),
                    t,
                )
            })
            .collect()
    } else {
        Vec::new()
    };
    let notify_control = dropdown_control(
        super::controls::DropdownIds {
            row: offset + 7,
            trigger_id: "settings-notify-dropdown",
            menu_id: "settings-notify-menu",
        },
        state,
        SettingsDropdown::NotifyLongCommand,
        plain_label(
            notify_label(cur_notify, is_en),
            FontWeight::MEDIUM,
            t.fg_hsla(),
        ),
        notify_items,
        t,
        cx,
    );

    use crate::config::RightClick;
    let click = app.config.terminal.right_click;
    let click_label = |mode| match (mode, is_en) {
        (RightClick::Auto, _) => "Auto",
        (RightClick::Menu, true) => "Edda menu",
        (RightClick::Menu, false) => "Menú de Edda",
        (RightClick::Application, true) => "Application",
        (RightClick::Application, false) => "Aplicación",
    };
    let click_items = if state.open_dropdown == Some(SettingsDropdown::RightClick) {
        RightClick::OPTIONS
            .into_iter()
            .map(|mode| {
                let active = mode == click;
                let weight = if active {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::NORMAL
                };
                dropdown_option(
                    active,
                    plain_label(click_label(mode), weight, t.fg_hsla()),
                    t,
                )
            })
            .collect()
    } else {
        Vec::new()
    };
    let click_control = dropdown_control(
        super::controls::DropdownIds {
            row: offset + 8,
            trigger_id: "settings-right-click",
            menu_id: "settings-right-click-menu",
        },
        state,
        SettingsDropdown::RightClick,
        plain_label(click_label(click), FontWeight::MEDIUM, t.fg_hsla()),
        click_items,
        t,
        cx,
    );
    let mut col = div().flex().flex_col();
    if offset != 0 {
        let cur_shell = app.config.terminal.shell.as_deref();
        let shell_open = state.open_dropdown == Some(SettingsDropdown::Shell);
        let shell_items = if shell_open {
            shell_profile_options(is_en)
                .into_iter()
                .map(|(spec, lbl)| {
                    let active = cur_shell == spec.as_deref();
                    let weight = if active {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::NORMAL
                    };
                    dropdown_option(active, plain_label(lbl, weight, t.fg_hsla()), t)
                })
                .collect()
        } else {
            Vec::new()
        };
        let shell_control = dropdown_control(
            super::controls::DropdownIds {
                row: 0,
                trigger_id: "settings-shell-dropdown",
                menu_id: "settings-shell-menu",
            },
            state,
            SettingsDropdown::Shell,
            plain_label(
                current_shell_label(cur_shell, is_en),
                FontWeight::MEDIUM,
                t.fg_hsla(),
            ),
            shell_items,
            t,
            cx,
        );
        col = col.child(row_shell(
            if is_en {
                "Default shell"
            } else {
                "Shell por defecto"
            },
            None,
            shell_control,
            false,
            t,
        ));
    }

    col.child(row_shell(
        if is_en {
            "Cursor blink"
        } else {
            "Parpadeo del cursor"
        },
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
        if is_en {
            "Scrollback lines"
        } else {
            "Líneas de historial"
        },
        None,
        sb_control,
        false,
        t,
    ))
    .child(row_shell(
        if is_en {
            "Auto shell integration"
        } else {
            "Integración de shell automática"
        },
        Some(if is_en {
            "Injects OSC 133 + OSC 7 hooks in new panes"
        } else {
            "Inyecta hooks OSC 133 + OSC 7 en nuevos paneles"
        }),
        checkbox(
            offset + 2,
            "settings-shell-int",
            app.config.terminal.shell_integration,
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
        if is_en {
            "Restore session on launch"
        } else {
            "Restaurar sesión al abrir"
        },
        None,
        checkbox(
            offset + 3,
            "settings-restore-sess",
            app.config.window.restore_session,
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
        if is_en {
            "Keep tabs alive on window close"
        } else {
            "Mantener pestañas al cerrar la ventana"
        },
        Some(if is_en {
            "Right-click a tab to keep its processes running"
        } else {
            "Clic derecho en una pestaña para mantener sus procesos"
        }),
        dropdown_control(
            super::controls::DropdownIds {
                row: offset + 4,
                trigger_id: "settings-persist-sess",
                menu_id: "settings-persist-menu",
            },
            state,
            SettingsDropdown::Persistence,
            plain_label(label(persistence), FontWeight::MEDIUM, t.fg_hsla()),
            persistence_items,
            t,
            cx,
        ),
        false,
        t,
    ))
    .child(row_shell(
        if is_en {
            "Confirm closing running processes"
        } else {
            "Confirmar al cerrar procesos activos"
        },
        None,
        checkbox(
            offset + 5,
            "settings-confirm-close",
            app.config.window.confirm_close_running,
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
        if is_en {
            "Close pane on shell exit"
        } else {
            "Cerrar panel al salir del shell"
        },
        None,
        checkbox(
            offset + 6,
            "settings-close-exit",
            app.config.window.close_on_exit,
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
        if is_en {
            "Long command notification"
        } else {
            "Notificar comandos largos"
        },
        None,
        notify_control,
        false,
        t,
    ))
    .child(row_shell(
        if is_en { "Right-click" } else { "Clic derecho" },
        Some(if is_en {
            "Auto opens Edda’s menu in agent terminals"
        } else {
            "Auto abre el menú de Edda en agentes"
        }),
        click_control,
        true,
        t,
    ))
}
