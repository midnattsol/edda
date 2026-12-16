//! Mission Control shortcuts drawer, footer bar, and new-pane ghost card.

use gpui::{
    Context, Div, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement,
    SharedString, StatefulInteractiveElement, Styled, div, px,
};

use crate::app::{EddaApp, TabGroupId};
use crate::i18n::{Language, strings};
use crate::theme::Theme;
use crate::ui::ds;

use super::state::{MissionControlState, StatusFilter};
use crate::ui::ds::toolbar::{kbd_chip, shortcut_group, shortcut_hint};

const KEYBOARD: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="none" stroke="black" stroke-width="1.5" stroke-linecap="round"><rect x="1.5" y="4" width="17" height="12" rx="2.5"/><path d="M5 7.5h.1m3.2 0h.1m3.2 0h.1m3.2 0h.1M5 10.3h.1m3.2 0h.1m3.2 0h.1m3.2 0h.1M7 13h6"/></svg>"#;

fn shortcut_popover(
    state: &MissionControlState,
    overflow: bool,
    daemon: crate::daemon::DaemonStatus,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let s = strings(lang);
    let en = lang == Language::En;
    let detached = state.status_filter == StatusFilter::Detached;
    let mut navigation = vec![
        ("← ↑ ↓ →", if en { "Navigate" } else { "Navegar" }),
        (
            "Enter",
            if detached {
                if en { "Reattach" } else { "Recuperar" }
            } else {
                s.mc_sc_open
            },
        ),
        ("/", s.mc_sc_filter),
        ("Alt+0–7", s.mc_sc_filters),
        ("Ctrl+S", s.mc_sc_sort),
        ("Ctrl+G", s.mc_sc_density),
    ];
    let mut actions = vec![("Ctrl+N", s.mc_sc_new)];
    if detached {
        if daemon.inventory_unknown() {
            navigation.retain(|(key, _)| *key != "Enter");
        }
        if daemon.can_terminate() {
            actions.push(("Del", if en { "Terminate" } else { "Terminar" }));
        }
    } else {
        navigation.extend([
            ("F", if en { "Pinned only" } else { "Solo fijados" }),
            (s.mc_sc_right_click, s.mc_sc_menu),
        ]);
        if overflow {
            navigation.push((s.mc_sc_wheel, s.mc_sc_scroll_desc));
        }
        navigation.push((
            if overflow {
                if en { "Shift+Wheel" } else { "Shift+Rueda" }
            } else {
                s.mc_sc_wheel
            },
            if en { "History" } else { "Historial" },
        ));
        actions.extend([
            (
                if en { "Click / I" } else { "Clic / I" },
                if en { "Interact" } else { "Interactuar" },
            ),
            (if en { "Space" } else { "Espacio" }, s.mc_sc_pin),
            ("Ctrl+R", if en { "Reply" } else { "Responder" }),
            ("Ctrl+B", if en { "Broadcast" } else { "Enviar a varios" }),
            ("Ctrl+M", if en { "MCP access" } else { "Acceso MCP" }),
            ("Ctrl+L", s.mc_sc_copy_llm),
            ("Ctrl+D", if en { "Toggle diff" } else { "Alternar diff" }),
            ("Ctrl+Y", s.mc_sc_approve),
            (
                "Ctrl+X",
                if en {
                    "Reject proposal"
                } else {
                    "Rechazar propuesta"
                },
            ),
            ("Ctrl+K", s.mc_sc_send_ctrlc),
            ("Ctrl+W", s.mc_sc_close),
        ]);
    }

    let narrow = state.width < 530.;
    let view = shortcut_group(if en { "View" } else { "Vista" }, &navigation, t);
    let pane = shortcut_group(if en { "Actions" } else { "Acciones" }, &actions, t);
    let groups = if narrow {
        div()
            .flex()
            .flex_col()
            .gap(ds::space::xl())
            .child(view)
            .child(pane)
    } else {
        div()
            .flex()
            .gap(px(32.))
            .child(view.flex_1())
            .child(pane.flex_1())
    };
    let panel = ds::popover_shell("mc-hint-scroll", t)
        .absolute()
        .bottom(px(44.))
        .right(ds::space::xl())
        .w(px((state.width - 32.).clamp(0., 496.)))
        .max_h(px((state.height - 64.).max(40.)))
        .overflow_y_scroll()
        .on_scroll(|_, _, cx| cx.stop_propagation())
        .p(ds::space::xl())
        .border_color(ds::backdrop::transparent())
        .child(groups.flex_shrink_0());
    div()
        .absolute()
        .inset_0()
        .occlude()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.show_shortcuts = false;
                    cx.notify();
                }
            }),
        )
        .child(ds::surface::fade_in("mc-shortcuts-open", panel))
}

pub(super) fn render_footer_and_drawer(
    state: &MissionControlState,
    overflow: bool,
    daemon: crate::daemon::DaemonStatus,
    is_live_any: bool,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> (Option<Div>, Div) {
    let s = strings(lang);
    let en = lang == Language::En;
    let shortcuts_open = state.show_shortcuts;
    let shortcuts_drawer =
        shortcuts_open.then(|| shortcut_popover(state, overflow, daemon, lang, t, cx));
    let mut hints = div().flex().items_center().gap(ds::space::xxl());
    let items: &[(&str, &str)] = if is_live_any {
        hints = hints.child(ds::status_dot(t.success_hsla(), 6.));
        &[
            ("Esc", s.mc_sc_exit_live),
            ("Shift+Esc", s.mc_sc_send_esc),
            (s.mc_sc_click_other, s.mc_sc_switch_pane),
            ("⤢", s.mc_sc_fullscreen),
        ]
    } else if state.filter_focused {
        &[("Enter", s.mc_sc_open), ("Esc", s.mc_sc_exit_filter)]
    } else if state.broadcast_mode {
        &[("Enter", s.mc_sc_send_visible), ("Esc", s.mc_sc_cancel)]
    } else if state.replying_pane.is_some() {
        &[("Enter", s.mc_sc_send), ("Esc", s.mc_sc_cancel)]
    } else if state.status_filter == StatusFilter::Detached && daemon.inventory_unknown() {
        &[]
    } else if state.status_filter == StatusFilter::Detached {
        &[
            ("Enter", if en { "Reattach" } else { "Recuperar" }),
            ("Del", if en { "Terminate" } else { "Terminar" }),
            ("/", s.mc_sc_filter),
        ]
    } else {
        &[
            (
                if en { "Click" } else { "Clic" },
                if en { "Interact" } else { "Interactuar" },
            ),
            ("Enter", s.mc_sc_open),
            (if en { "Space" } else { "Espacio" }, s.mc_sc_pin),
            ("/", s.mc_sc_filter),
        ]
    };
    for (&(key, label), min_width) in items.iter().zip([0., 420., 620., 760.]) {
        if key == "Del" && !daemon.can_terminate() {
            continue;
        }
        if state.width < min_width {
            break;
        }
        hints = hints.child(shortcut_hint(key, label, t));
    }

    let help_toggle = div()
        .id("mc-shortcuts-toggle")
        .flex_shrink_0()
        .h(px(28.))
        .px(ds::space::md())
        .rounded(ds::radius::md())
        .hover(move |style| style.bg(t.row_hover_hsla()).text_color(t.fg_hsla()))
        .cursor_pointer()
        .flex()
        .items_center()
        .gap(ds::space::sm())
        .text_size(ds::text::xs())
        .text_color(if shortcuts_open {
            t.fg_hsla()
        } else {
            t.muted_hsla()
        })
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.show_shortcuts = !mc.show_shortcuts;
                    cx.notify();
                }
            }),
        )
        .child(
            gpui::svg()
                .data(KEYBOARD)
                .size(px(16.))
                .text_color(t.muted_hsla()),
        )
        .child(if shortcuts_open {
            s.mc_sc_hide_shortcuts
        } else {
            s.mc_sc_more_shortcuts
        })
        .child(
            div()
                .text_color(t.muted_hsla())
                .child(if shortcuts_open { "Esc" } else { "?" }),
        );
    let footer_bar = div()
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_between()
        .pl(ds::space::xs())
        .gap(ds::space::md())
        .child(div().flex_1().min_w_0().overflow_hidden().child(hints))
        .child(help_toggle);
    (shortcuts_drawer, footer_bar)
}

pub(super) fn render_new_pane_ghost_card(
    group_for_new: Option<TabGroupId>,
    shortcut: &'static str,
    mono_font: SharedString,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let s = strings(lang);
    let accent = t.accent_hsla();
    div()
        .id("mc-ghost-new-card")
        .flex_1()
        .min_w(px(0.0))
        .min_h(px(0.0))
        .rounded(ds::radius::xl())
        .bg(t.panel_hsla().opacity(0.28))
        .border_1()
        .border_color(t.border_hsla().opacity(0.42))
        .hover(move |s| {
            s.bg(t.panel_hsla().opacity(0.55))
                .border_color(accent.opacity(0.55))
        })
        .cursor_pointer()
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap(ds::space::md())
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, _, window, cx| {
                cx.stop_propagation();
                if let Some(gid) = group_for_new {
                    this.new_tab_in_group(gid, window, cx);
                } else {
                    this.new_tab(window, cx);
                }
                cx.notify();
            }),
        )
        .child(
            div()
                .w(px(36.0))
                .h(px(36.0))
                .rounded_full()
                .bg(t.fg_hsla().opacity(0.06))
                .border_1()
                .border_color(t.border_hsla().opacity(0.6))
                .flex()
                .items_center()
                .justify_center()
                .text_size(ds::text::heading())
                .text_color(t.muted_hsla())
                .child("+"),
        )
        .child(
            div()
                .text_size(ds::text::md())
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.muted_hsla())
                .child(s.mc_ghost_new_pane),
        )
        .child(kbd_chip(shortcut, mono_font, t))
}
