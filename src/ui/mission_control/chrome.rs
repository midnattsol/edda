//! Mission Control shortcuts drawer, footer bar, and new-pane ghost card.

use gpui::{
    Context, Div, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement,
    SharedString, Styled, div, px,
};

use crate::app::{EddaApp, TabGroupId};
use crate::i18n::{Language, strings};
use crate::theme::Theme;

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
    let shortcuts_drawer = if state.show_shortcuts {
        let items: &[(&str, &str)] = &[
            ("i", "live"),
            ("Space", s.mc_sc_pin),
            ("F", "focus"),
            ("/", s.mc_sc_filter),
            ("^B", "broadcast"),
            ("^S", s.mc_sc_sort),
            ("^G", s.mc_sc_density),
            ("^M", "MCP"),
            ("^L", s.mc_sc_copy_llm),
            ("^D", "diff"),
            ("^Y", s.mc_sc_approve),
            ("^K", s.mc_sc_send_ctrlc),
            ("^W", s.mc_sc_close),
            ("^N", s.mc_sc_new),
            ("Alt+0–7", s.mc_sc_filters),
        ];
        let mut row = div()
            .flex_shrink_0()
            .px(px(12.0))
            .py(px(7.0))
            .rounded(px(8.0))
            .bg(t.tab_active_hsla().opacity(0.92))
            .border_1()
            .border_color(t.border_hsla().opacity(0.65))
            .flex()
            .items_center()
            .flex_wrap()
            .gap(px(14.0));
        for &(k, desc) in items {
            row = row.child(shortcut_hint(k, desc, mono_font.clone(), t));
        }
        Some(row)
    } else {
        None
    };

    let mut left_hints = div().flex().items_center().gap(px(12.0));
    if is_live_any {
        left_hints = left_hints
            .child(
                div()
                    .px(px(6.5))
                    .py(px(1.5))
                    .rounded(px(999.0))
                    .bg(green.opacity(0.18))
                    .border_1()
                    .border_color(green.opacity(0.5))
                    .flex()
                    .items_center()
                    .gap(px(4.5))
                    .text_size(px(10.0))
                    .font_weight(FontWeight::BOLD)
                    .text_color(green)
                    .child(div().w(px(5.0)).h(px(5.0)).rounded_full().bg(green))
                    .child("LIVE"),
            )
            .child(shortcut_hint("Esc", s.mc_sc_exit_live, mono_font.clone(), t))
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
            .child(shortcut_hint("Esc", s.mc_sc_exit_filter, mono_font.clone(), t));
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
                if is_en { "kill" } else { "cerrar" },
                mono_font.clone(),
                t,
            ))
            .child(shortcut_hint("/", s.mc_sc_filter, mono_font.clone(), t));
    } else {
        left_hints = left_hints
            .child(shortcut_hint("Click / i", "live", mono_font.clone(), t))
            .child(shortcut_hint("2× / Enter", s.mc_sc_open, mono_font.clone(), t))
            .child(shortcut_hint("Space", s.mc_sc_pin, mono_font.clone(), t))
            .child(shortcut_hint("F", "focus", mono_font.clone(), t))
            .child(shortcut_hint("/", s.mc_sc_filter, mono_font.clone(), t))
            .child(shortcut_hint(s.mc_sc_right_click, s.mc_sc_menu, mono_font.clone(), t));
        if total_rows > vis_rows {
            left_hints = left_hints.child(shortcut_hint(s.mc_sc_wheel, s.mc_sc_scroll_desc, mono_font.clone(), t));
        }
    }

    let shortcuts_open = state.show_shortcuts;
    let help_toggle = div()
        .id("mc-shortcuts-toggle")
        .px(px(8.0))
        .py(px(3.0))
        .rounded(px(6.0))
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
        .gap(px(5.0))
        .text_size(px(10.5))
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
        .pt(px(2.0))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(12.0))
        .child(left_hints)
        .child(help_toggle);

    (shortcuts_drawer, footer_bar)
}

pub(super) fn render_new_pane_ghost_card(
    group_for_new: Option<TabGroupId>,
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
        .rounded(px(12.0))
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
        .gap(px(10.0))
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
                .text_size(px(18.0))
                .text_color(t.muted_hsla())
                .child("+"),
        )
        .child(
            div()
                .text_size(px(12.5))
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.muted_hsla())
                .child(s.mc_ghost_new_pane),
        )
        .child(kbd_chip("^N", mono_font, t))
}
