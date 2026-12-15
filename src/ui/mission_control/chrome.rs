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
use super::widgets::{kbd_chip, shortcut_hint};

#[allow(clippy::too_many_arguments)]
pub(super) fn render_footer_and_drawer(
    state: &MissionControlState,
    total_rows: usize,
    vis_rows: usize,
    is_live_any: bool,
    mono_font: SharedString,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> (Option<Div>, Div) {
    let s = strings(lang);
    let green = t.success_hsla();
    let en = lang == Language::En;
    let live_label = if en { "interact" } else { "interactuar" };
    let pins_label = if en { "pinned only" } else { "solo fijados" };
    let shortcuts_drawer = if state.show_shortcuts {
        let items: &[(&str, &str)] = &[
            (if cfg!(target_os = "macos") { "⌥ ←/→" } else { "Alt ←/→" }, if en { "switch terminals in gallery" } else { "cambiar de terminal en galería" }),
            ("i", live_label),
            ("Space", s.mc_sc_pin),
            ("F", pins_label),
            ("/", s.mc_sc_filter),
            ("Ctrl+B", if en { "broadcast" } else { "enviar a varios" }),
            ("Ctrl+S", s.mc_sc_sort),
            ("Ctrl+G", s.mc_sc_density),
            ("Ctrl+M", "MCP"),
            ("Ctrl+L", s.mc_sc_copy_llm),
            ("Ctrl+D", "diff"),
            ("Ctrl+Y", s.mc_sc_approve),
            ("Ctrl+K", s.mc_sc_send_ctrlc),
            ("Ctrl+W", s.mc_sc_close),
            ("Ctrl+N", s.mc_sc_new),
            ("Alt+0–7", s.mc_sc_filters),
        ];
        let mut row = div()
            .flex_shrink_0()
            .px(ds::space::lg())
            .py(ds::space::md())
            .rounded(ds::radius::lg())
            .bg(t.tab_active_hsla().opacity(0.92))
            .border_1()
            .border_color(t.border_hsla().opacity(0.65))
            .flex()
            .items_center()
            .flex_wrap()
            .gap(ds::space::lg());
        for &(k, desc) in items {
            row = row.child(shortcut_hint(k, desc, mono_font.clone(), t));
        }
        Some(
            div().flex_shrink_0().child(
                div()
                    .id("mc-hint-scroll")
                    .max_h(px(if state.height < 500. { 58. } else { 100. }))
                    .overflow_y_scroll()
                    .child(row),
            ),
        )
    } else {
        None
    };

    let mut left_hints = div().flex().items_center().gap(ds::space::lg());
    if is_live_any {
        left_hints = left_hints
            .child(
                div()
                    .px(ds::space::sm())
                    .py(ds::space::xxs())
                    .rounded(ds::radius::pill())
                    .bg(green.opacity(0.18))
                    .border_1()
                    .border_color(green.opacity(0.5))
                    .flex()
                    .items_center()
                    .gap(ds::space::xs())
                    .text_size(ds::text::xxs())
                    .font_weight(FontWeight::BOLD)
                    .text_color(green)
                    .child(div().w(px(5.0)).h(px(5.0)).rounded_full().bg(green))
                    .child(if en { "LIVE" } else { "EN VIVO" }),
            )
            .child(shortcut_hint(
                "Esc",
                s.mc_sc_exit_live,
                mono_font.clone(),
                t,
            ))
            .child(shortcut_hint(
                "Shift+Esc",
                s.mc_sc_send_esc,
                mono_font.clone(),
                t,
            ))
            .child(shortcut_hint(
                s.mc_sc_click_other,
                s.mc_sc_switch_pane,
                mono_font.clone(),
                t,
            ))
            .child(shortcut_hint("⤢", s.mc_sc_fullscreen, mono_font.clone(), t));
    } else if state.filter_focused {
        left_hints = left_hints
            .child(shortcut_hint("Enter", s.mc_sc_open, mono_font.clone(), t))
            .child(shortcut_hint(
                "Esc",
                s.mc_sc_exit_filter,
                mono_font.clone(),
                t,
            ));
    } else if state.broadcast_mode {
        left_hints = left_hints
            .child(shortcut_hint(
                "Enter",
                s.mc_sc_send_visible,
                mono_font.clone(),
                t,
            ))
            .child(shortcut_hint("Esc", s.mc_sc_cancel, mono_font.clone(), t));
    } else if state.replying_pane.is_some() {
        left_hints = left_hints
            .child(shortcut_hint("Enter", s.mc_sc_send, mono_font.clone(), t))
            .child(shortcut_hint("Esc", s.mc_sc_cancel, mono_font.clone(), t));
    } else if state.status_filter == StatusFilter::Detached {
        let is_en = lang == Language::En;
        left_hints = left_hints
            .child(shortcut_hint(
                "Enter / 2×",
                if is_en { "reattach" } else { "recuperar" },
                mono_font.clone(),
                t,
            ))
            .child(shortcut_hint(
                "Del",
                if is_en { "terminate" } else { "terminar" },
                mono_font.clone(),
                t,
            ))
            .child(shortcut_hint("/", s.mc_sc_filter, mono_font.clone(), t));
    } else {
        left_hints = left_hints
            .child(shortcut_hint(
                if en { "Click / i" } else { "Clic / i" },
                live_label,
                mono_font.clone(),
                t,
            ))
            .child(shortcut_hint(
                "2× / Enter",
                s.mc_sc_open,
                mono_font.clone(),
                t,
            ))
            .child(shortcut_hint("Space", s.mc_sc_pin, mono_font.clone(), t))
            .child(shortcut_hint("F", pins_label, mono_font.clone(), t))
            .child(shortcut_hint("/", s.mc_sc_filter, mono_font.clone(), t))
            .child(shortcut_hint(
                s.mc_sc_right_click,
                s.mc_sc_menu,
                mono_font.clone(),
                t,
            ));
        let overflow = total_rows > vis_rows;
        if overflow {
            left_hints = left_hints.child(shortcut_hint(
                s.mc_sc_wheel, s.mc_sc_scroll_desc, mono_font.clone(), t,
            ));
        }
        left_hints = left_hints.child(shortcut_hint(
            if overflow {
                if en { "Shift+Wheel" } else { "Shift+Rueda" }
            } else { s.mc_sc_wheel },
            if en { "history" } else { "historial" },
            mono_font.clone(), t,
        ));
    }

    let shortcuts_open = state.show_shortcuts;
    let help_toggle = div()
        .id("mc-shortcuts-toggle")
        .px(ds::space::md())
        .py(ds::space::xs())
        .rounded(ds::radius::md())
        .bg(if shortcuts_open {
            t.accent_hsla().opacity(0.18)
        } else {
            t.fg_hsla().opacity(0.04)
        })
        .border_1()
        .border_color(if shortcuts_open {
            t.accent_hsla().opacity(0.5)
        } else {
            t.border_hsla().opacity(0.45)
        })
        .hover(move |s| s.bg(t.fg_hsla().opacity(0.09)))
        .cursor_pointer()
        .flex()
        .items_center()
        .gap(ds::space::xs())
        .text_size(ds::text::xs())
        .text_color(if shortcuts_open {
            t.accent_hsla()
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
        .child(kbd_chip("?", mono_font.clone(), t))
        .child(if shortcuts_open {
            s.mc_sc_hide_shortcuts
        } else {
            s.mc_sc_more_shortcuts
        });

    let footer_bar = div()
        .flex_shrink_0()
        .pt(ds::space::xxs())
        .flex()
        .items_center()
        .justify_between()
        .gap(ds::space::lg())
        .child(
            div()
                .id("mc-hints")
                .flex_1()
                .min_w_0()
                .overflow_x_scroll()
                .child(left_hints.whitespace_nowrap().flex_shrink_0()),
        )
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
        .bg(t.tab_active_hsla().opacity(0.28))
        .border_1()
        .border_color(t.border_hsla().opacity(0.42))
        .hover(move |s| {
            s.bg(t.tab_active_hsla().opacity(0.55))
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
