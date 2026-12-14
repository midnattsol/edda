//! Titlebar right-side status pills, quick-action buttons, and window controls.

use gpui::{
    AnyElement, Context, Div, FontWeight, InteractiveElement, IntoElement, ParentElement,
    SharedString, StatefulInteractiveElement, Styled, Window, WindowControlArea, div, px,
};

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
    let op = app.window_opacity();
    let en = app.language() == crate::i18n::Language::En;
    let compact = width < 800.;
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

    // Give the active broadcast warning priority when space is limited.
    let detached_count = if app.settings_overlay.is_none() && !(compact && is_broadcast) {
        app.detached_sessions.len()
    } else {
        0
    };

    let mut status_pills = div()
        .flex_shrink_0()
        .overflow_hidden()
        .h_full()
        .border_b_1()
        .border_color(t.border_hsla())
        .flex()
        .items_center()
        .gap(ds::space::sm())
        .pr(
            if is_broadcast || is_zoomed || failed_exit.is_some() || detached_count > 0 {
                ds::space::md()
            } else {
                px(0.)
            },
        );

    if detached_count > 0 {
        let lbl = if app.language() == crate::i18n::Language::En {
            format!("⟲ {detached_count} detached")
        } else {
            format!("⟲ {detached_count} en 2º plano")
        };
        status_pills = status_pills.child(
            div()
                .id("edda-detached-pill")
                .tooltip(ds::tooltip(lbl.clone(), t))
                .h(px(22.0))
                .px(ds::space::md())
                .rounded(ds::radius::pill())
                .bg(t.accent_hsla().opacity(0.14))
                .border_1()
                .border_color(t.accent_hsla().opacity(0.55))
                .hover(move |st| st.bg(t.accent_hsla().opacity(0.24)))
                .flex()
                .items_center()
                .cursor_pointer()
                .text_size(ds::text::xs())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.accent_hsla())
                .on_click(cx.listener(|this, _, window, cx| {
                    this.open_mission_control_detached(cx);
                    window.focus(&this.focus, cx);
                }))
                .child(SharedString::from(if compact {
                    format!("⟲ {detached_count}")
                } else {
                    lbl
                })),
        );
    }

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
                .h(px(22.0))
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
                .h(px(22.0))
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
                .h(px(22.0))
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

    let icon_stroke = t.fg_hsla().opacity(0.78);

    let split_h_icon = div()
        .w(px(14.0))
        .h(px(11.0))
        .rounded(ds::radius::xs())
        .border_1()
        .border_color(icon_stroke)
        .flex()
        .items_center()
        .justify_center()
        .child(div().w(px(1.0)).h_full().bg(icon_stroke))
        .into_any_element();

    let split_v_icon = div()
        .w(px(14.0))
        .h(px(11.0))
        .rounded(ds::radius::xs())
        .border_1()
        .border_color(icon_stroke)
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .child(div().h(px(1.0)).w_full().bg(icon_stroke))
        .into_any_element();

    let mc_cell = || {
        div()
            .w(px(4.0))
            .h(px(4.0))
            .rounded(ds::radius::stroke())
            .border_1()
            .border_color(icon_stroke)
    };
    let mission_control_icon = div()
        .w(px(10.0))
        .h(px(10.0))
        .flex()
        .flex_col()
        .justify_between()
        .child(
            div()
                .flex()
                .justify_between()
                .child(mc_cell())
                .child(mc_cell()),
        )
        .child(
            div()
                .flex()
                .justify_between()
                .child(mc_cell())
                .child(mc_cell()),
        )
        .into_any_element();

    let kb = &app.config.keybindings;
    let hint =
        |label: &str, shortcut: &str| format!("{label} · {}", crate::ui::format_shortcut(shortcut));
    let mut actions = div()
        .flex_shrink_0()
        .h_full()
        .border_b_1()
        .border_color(t.border_hsla())
        .flex()
        .items_center()
        .gap(ds::space::xs())
        .pr(ds::space::md())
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
            div()
                .text_size(ds::text::lg())
                .text_color(icon_stroke)
                .child(">_")
                .into_any_element(),
            t,
            cx.listener(|this, _, window, cx| {
                window.focus(&this.focus, cx);
                this.toggle_palette(false, cx);
            }),
        ))
        .child(icon_btn(
            "edda-settings-btn",
            hint(if en { "Settings" } else { "Ajustes" }, &kb.open_settings),
            div()
                .text_size(ds::text::xl())
                .text_color(icon_stroke)
                .child("⚙")
                .into_any_element(),
            t,
            cx.listener(|this, _, window, cx| {
                window.focus(&this.focus, cx);
                this.toggle_settings(cx);
            }),
        ))
        .child(icon_btn(
            "edda-mission-control-btn",
            hint("Mission Control", &kb.mission_control),
            mission_control_icon,
            t,
            cx.listener(|this, _, _, cx| {
                this.toggle_mission_control(cx);
            }),
        ))
        .child(icon_btn(
            "edda-split-h",
            hint(s.ctx_split_right, &kb.split_right),
            split_h_icon,
            t,
            cx.listener(|this, _, window, cx| {
                this.split_active(SplitAxis::Horizontal, window, cx);
                window.focus(&this.focus, cx);
            }),
        ))
        .child(icon_btn(
            "edda-split-v",
            hint(s.ctx_split_down, &kb.split_down),
            split_v_icon,
            t,
            cx.listener(|this, _, window, cx| {
                this.split_active(SplitAxis::Vertical, window, cx);
                window.focus(&this.focus, cx);
            }),
        ));

    let mut sep = div()
        .h_full()
        .border_b_1()
        .border_color(t.border_hsla())
        .flex()
        .items_center()
        .child(div().w(px(1.0)).h(px(16.0)).bg(t.border_hsla()));

    let min_icon = div()
        .w(px(10.0))
        .h(px(1.5))
        .rounded(ds::radius::stroke())
        .bg(icon_stroke)
        .into_any_element();

    let max_icon = div()
        .w(px(9.0))
        .h(px(9.0))
        .rounded(ds::radius::stroke())
        .border_1()
        .border_color(icon_stroke)
        .into_any_element();

    let close_icon = div()
        .text_size(ds::text::xl())
        .line_height(px(15.0))
        .font_weight(FontWeight::MEDIUM)
        .child("×")
        .into_any_element();

    let mut win_controls = div()
        .flex_shrink_0()
        .h_full()
        .pl(ds::space::md())
        .pr(ds::space::md())
        .border_b_1()
        .border_color(t.border_hsla())
        .flex()
        .items_center()
        .gap(ds::space::sm())
        .child(win_btn(
            "edda-win-min",
            min_icon,
            WindowControlArea::Min,
            false,
            t,
            cx.listener(|_, _, window, _| window.minimize_window()),
        ))
        .child(win_btn(
            "edda-win-max",
            max_icon,
            WindowControlArea::Max,
            false,
            t,
            cx.listener(|_, _, window, _| window.zoom_window()),
        ))
        .child(win_btn(
            "edda-win-close",
            close_icon,
            WindowControlArea::Close,
            true,
            t,
            cx.listener(|this, _, window, cx| {
                if this.prepare_window_close(window, cx) {
                    window.remove_window();
                }
            }),
        ));

    if op < 1.0 {
        let bar_bg = t.bar_hsla().opacity(op);
        status_pills = status_pills.bg(bar_bg);
        actions = actions.bg(bar_bg);
        sep = sep.bg(bar_bg);
        win_controls = win_controls.bg(bar_bg);
    }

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
        .w(px(24.0))
        .h(px(24.0))
        .rounded_full()
        .bg(t.tab_active_hsla().opacity(0.65))
        .flex()
        .items_center()
        .justify_center()
        .cursor_pointer()
        .text_color(t.fg_hsla().opacity(0.85))
        .hover(move |s| {
            if danger {
                s.bg(t.danger_hsla()).text_color(t.on_danger_hsla())
            } else {
                s.bg(t.border_hsla()).text_color(t.fg_hsla())
            }
        })
        .window_control_area(area)
        .on_click(on_click)
        .child(icon)
}
