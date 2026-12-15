//! Titlebar right-side status pills, quick-action buttons, and window controls.

use gpui::{
    AnyElement, Context, Div, FontWeight, InteractiveElement, IntoElement, ParentElement,
    SharedString, StatefulInteractiveElement, Styled, Window, WindowControlArea, div, px,
};

use super::icons::{self, icon};
use crate::app::{BroadcastMode, EddaApp, group_color};
use crate::pane::SplitAxis;
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::button::icon_btn;

pub(super) fn render_status_and_actions(
    app: &EddaApp,
    width: f32,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> (Div, Div, Div, Div) {
    let en = app.language() == crate::i18n::Language::En;
    let compact = width < 900.;
    let narrow = width < 600.;
    let s = crate::i18n::strings(app.language());
    // Status pills (Failed command / Broadcast / Zoom) shown only when active
    let is_broadcast = app.broadcast != BroadcastMode::Off;
    let is_zoomed = app.tabs.get(app.active_tab).is_some_and(|tb| tb.zoomed);
    let failed_exit = app
        .settings_overlay
        .is_none()
        .then(|| app.active_pane_id())
        .flatten()
        .and_then(|pid| {
            let snap = app.snapshots.get(&pid)?;
            let code = snap.last_exit_code?;
            (code != 0 && !snap.exited).then_some((pid, code))
        });

    let mut status_pills = div()
        .flex_shrink_0()
        .overflow_hidden()
        .h_full()
        .flex()
        .items_center()
        .gap(ds::space::sm())
        .pr(if is_broadcast || is_zoomed || failed_exit.is_some() {
            ds::space::md()
        } else {
            px(0.)
        });

    if let Some((pid, code)) = failed_exit
        && !(compact && is_broadcast)
    {
        let lbl = if app.language() == crate::i18n::Language::En {
            format!("✗ Exit {code} · Copy for AI")
        } else {
            format!("✗ Exit {code} · Copiar para IA")
        };
        status_pills = status_pills.child(
            div()
                .id("edda-failed-exit-pill")
                .tooltip(ds::tooltip(lbl.clone(), t))
                .h(px(24.0))
                .px(ds::space::md())
                .rounded(ds::radius::pill())
                .bg(t.danger_hsla().opacity(0.14))
                .border_1()
                .border_color(t.danger_hsla().opacity(0.65))
                .hover(move |st| st.bg(t.danger_hsla().opacity(0.24)))
                .flex()
                .items_center()
                .cursor_pointer()
                .text_size(ds::text::xs())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.danger_hsla())
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.copy_pane_for_llm(pid, cx);
                    window.focus(&this.focus, cx);
                }))
                .child(SharedString::from(if compact {
                    format!("✗ {code}")
                } else {
                    lbl
                })),
        );
    }

    if is_broadcast {
        let (label, color) = match app.broadcast {
            BroadcastMode::Tab => (s.pill_broadcast_tab.to_owned(), t.danger_hsla()),
            BroadcastMode::Group(g) => (
                if en {
                    format!("BROADCAST · G{g}")
                } else {
                    format!("DIFUSIÓN · G{g}")
                },
                group_color(g, t),
            ),
            BroadcastMode::All => (s.pill_broadcast_all.to_owned(), t.danger_hsla()),
            BroadcastMode::Off => unreachable!(),
        };
        status_pills = status_pills.child(
            div()
                .id("edda-broadcast-pill")
                .tooltip(ds::tooltip(label.clone(), t))
                .h(px(24.0))
                .px(ds::space::md())
                .rounded(ds::radius::pill())
                .bg(color.opacity(0.2))
                .border_1()
                .border_color(color)
                .flex()
                .items_center()
                .cursor_pointer()
                .text_size(ds::text::xs())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(color)
                .on_click(cx.listener(|this, _, window, cx| {
                    this.disable_broadcast(cx);
                    window.focus(&this.focus, cx);
                }))
                .child(SharedString::from(if compact {
                    if en {
                        "Broadcast".to_owned()
                    } else {
                        "Difusión".to_owned()
                    }
                } else {
                    label
                })),
        );
    }

    if is_zoomed {
        status_pills = status_pills.child(
            div()
                .id("edda-zoom-pill")
                .tooltip(ds::tooltip(s.pill_zoom, t))
                .h(px(24.0))
                .px(ds::space::md())
                .rounded(ds::radius::pill())
                .bg(t.accent_hsla().opacity(0.18))
                .border_1()
                .border_color(t.accent_hsla())
                .flex()
                .items_center()
                .cursor_pointer()
                .text_size(ds::text::xs())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.accent_hsla())
                .on_click(cx.listener(|this, _, window, cx| {
                    this.toggle_zoom(window, cx);
                    window.focus(&this.focus, cx);
                }))
                .child(if compact { "⤢" } else { s.pill_zoom }),
        );
    }

    let stroke = t.fg_hsla().opacity(0.87);
    let symbol = |data, active| {
        let color = if active { t.accent_hsla() } else { stroke };
        icon(data, 18., color).into_any_element()
    };
    let kb = &app.config.keybindings;
    let hint =
        |label: &str, shortcut: &str| format!("{label} · {}", crate::ui::format_shortcut(shortcut));
    let splits = div()
        .flex()
        .items_center()
        .gap(ds::space::xs())
        .child(icon_btn(
            "edda-split-h",
            hint(s.ctx_split_right, &kb.split_right),
            symbol(icons::COLUMNS, false),
            t,
            cx.listener(|this, _, window, cx| {
                this.split_active(SplitAxis::Horizontal, window, cx);
                window.focus(&this.focus, cx);
            }),
        ))
        .child(icon_btn(
            "edda-split-v",
            hint(s.ctx_split_down, &kb.split_down),
            symbol(icons::ROWS, false),
            t,
            cx.listener(|this, _, window, cx| {
                this.split_active(SplitAxis::Vertical, window, cx);
                window.focus(&this.focus, cx);
            }),
        ));

    let actions = div()
        .flex_shrink_0()
        .h_full()
        .flex()
        .items_center()
        .gap(if narrow { px(0.) } else { ds::space::xs() })
        .pr(if narrow { px(3.) } else { px(12.) })
        .child(icon_btn(
            "edda-palette-btn",
            hint(
                if en {
                    "Command palette"
                } else {
                    "Paleta de comandos"
                },
                &kb.command_palette,
            ),
            symbol(icons::PALETTE, app.palette.is_some()),
            t,
            cx.listener(|this, _, window, cx| {
                window.focus(&this.focus, cx);
                this.toggle_palette(false, cx);
            }),
        ))
        .child(icon_btn(
            "edda-settings-btn",
            hint(if en { "Settings" } else { "Ajustes" }, &kb.open_settings),
            symbol(icons::SETTINGS, app.settings_overlay.is_some()),
            t,
            cx.listener(|this, _, window, cx| {
                window.focus(&this.focus, cx);
                this.toggle_settings(cx);
            }),
        ))
        .child(icon_btn(
            "edda-mission-control-btn",
            hint("Mission Control", &kb.mission_control),
            symbol(icons::GRID, app.mission_control.is_some()),
            t,
            cx.listener(|this, _, _, cx| {
                this.toggle_mission_control(cx);
            }),
        ))
        .child(splits);

    let sep = div().w(px(1.)).h(px(16.)).bg(t.fg_hsla().opacity(0.16));

    let win_controls = div()
        .flex_shrink_0()
        .h_full()
        .px(if narrow { px(4.) } else { ds::space::md() })
        .flex()
        .items_center()
        .gap(if narrow { px(2.) } else { ds::space::sm() })
        .child(win_btn(
            "edda-win-min",
            icon(icons::MIN, 14., stroke).into_any_element(),
            WindowControlArea::Min,
            false,
            t,
            cx.listener(|_, _, window, _| window.minimize_window()),
        ))
        .child(win_btn(
            "edda-win-max",
            icon(icons::MAX, 14., stroke).into_any_element(),
            WindowControlArea::Max,
            false,
            t,
            cx.listener(|_, _, window, _| window.zoom_window()),
        ))
        .child(win_btn(
            "edda-win-close",
            icon(icons::CLOSE, 15., stroke).into_any_element(),
            WindowControlArea::Close,
            true,
            t,
            cx.listener(|this, _, window, cx| {
                if this.prepare_window_close(window, cx) {
                    window.remove_window();
                }
            }),
        ));

    (status_pills, actions, sep, win_controls)
}

fn win_btn(
    id: &'static str,
    icon: AnyElement,
    area: WindowControlArea,
    danger: bool,
    t: Theme,
    on_click: impl Fn(&gpui::ClickEvent, &mut Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .w(px(26.0))
        .h(px(26.0))
        .rounded_full()
        .flex()
        .items_center()
        .justify_center()
        .cursor_pointer()
        .hover(move |s| {
            if danger {
                s.bg(t.danger_hsla().opacity(0.36))
            } else {
                s.bg(t.fg_hsla().opacity(0.1))
            }
        })
        .window_control_area(area)
        .on_click(move |event, window, cx| {
            // GPUI handles native Windows caption buttons on WM_NCLBUTTONUP.
            // Fullscreen uses client-area events instead.
            if !cfg!(windows) || window.is_fullscreen() {
                on_click(event, window, cx);
            }
        })
        .child(icon)
}
