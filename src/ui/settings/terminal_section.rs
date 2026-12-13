//! Settings Terminal section (cursor blink, scrollback, shell integration, session, notifications).

use gpui::{Context, Div, IntoElement, ParentElement, Styled, div};

use crate::app::EddaApp;
use crate::config::CursorBlinkConfig;
use crate::i18n::Language;
use crate::theme::Theme;

use super::controls::{row_shell, seg_btn, seg_group, toggle_btn};

pub(super) fn render_terminal(
    app: &EddaApp,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let is_en = lang == Language::En;
    let blink = app.config.terminal.cursor_blink;
    let blink_pills = seg_group(t)
        .child(seg_btn(
            "settings-blink-auto",
            "Auto",
            blink == CursorBlinkConfig::Auto,
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                this.apply_settings_cursor_blink(CursorBlinkConfig::Auto, cx);
            }),
        ))
        .child(seg_btn(
            "settings-blink-on",
            "On",
            blink == CursorBlinkConfig::On,
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                this.apply_settings_cursor_blink(CursorBlinkConfig::On, cx);
            }),
        ))
        .child(seg_btn(
            "settings-blink-off",
            "Off",
            blink == CursorBlinkConfig::Off,
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                this.apply_settings_cursor_blink(CursorBlinkConfig::Off, cx);
            }),
        ))
        .into_any_element();

    let cur_sb = app.config.terminal.scrollback_lines;
    let mut sb_pills = seg_group(t);
    for (lines, lbl) in [(2_000, "2k"), (5_000, "5k"), (10_000, "10k"), (25_000, "25k")] {
        sb_pills = sb_pills.child(seg_btn(
            ("settings-sb", lines),
            lbl,
            cur_sb == lines,
            t,
            cx.listener(move |this, _, _, cx| {
                cx.stop_propagation();
                this.apply_settings_scrollback(lines, cx);
            }),
        ));
    }

    let cur_notify = app.config.terminal.notify_long_command_secs;
    let mut notify_pills = seg_group(t);
    for (secs, lbl) in [(0u64, "Off"), (10, "10s"), (30, "30s"), (60, "60s")] {
        notify_pills = notify_pills.child(seg_btn(
            ("settings-notify", secs as usize),
            lbl,
            cur_notify == secs,
            t,
            cx.listener(move |this, _, _, cx| {
                cx.stop_propagation();
                this.apply_settings_notify_secs(secs, cx);
            }),
        ));
    }

    div()
        .flex()
        .flex_col()
        .child(row_shell(
            if is_en { "Cursor blink" } else { "Parpadeo del cursor" },
            Some(if is_en {
                "Auto follows shell / Neovim DECSCUSR"
            } else {
                "Auto respeta DECSCUSR de shell / Neovim"
            }),
            blink_pills,
            false,
            t,
        ))
        .child(row_shell(
            if is_en { "Scrollback lines" } else { "Líneas de historial" },
            None,
            sb_pills.into_any_element(),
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
            if is_en { "Long command notification" } else { "Notificar comandos largos" },
            None,
            notify_pills.into_any_element(),
            true,
            t,
        ))
}
