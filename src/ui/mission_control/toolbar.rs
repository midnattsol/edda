//! Mission Control top header toolbar, tab-group filter strip, and broadcast bar.

use gpui::{
Context, Div, FontWeight, Hsla, InteractiveElement, MouseButton, ParentElement,
    SharedString, Styled, div, px,
};

use crate::app::EddaApp;
use crate::pane::PaneId;
use crate::pty::PaneLiveStatus;
use crate::theme::Theme;

use super::state::{
    GridDensity, MissionCard, MissionControlState, MissionCounts, SortMode, StatusFilter,
};
use super::widgets::{filter_pill, status_badge, toolbar_toggle};

#[allow(clippy::too_many_arguments)]
pub(super) fn render_header_bar(
    app: &EddaApp,
    state: &MissionControlState,
    cards: &[MissionCard],
    counts: &MissionCounts,
    active_pins: usize,
    focus_active: bool,
    terminal_bg: Hsla,
    control_bg: Hsla,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let s = crate::i18n::strings(app.language());
    let total = cards.len();
    let green = t.success_hsla();
    let amber = t.warning_hsla();
    let red = t.error_hsla();
    let cyan = t.info_hsla();
    let mut summary_pills = div().flex().items_center().gap(px(5.0));
    summary_pills = summary_pills.child(filter_pill(
        "mc-sf-all",
        format!(
            "{} {}",
            counts.total,
            if counts.total == 1 { s.mc_pane_sg } else { s.mc_pane_pl }
        ),
        None,
        t.fg_hsla(),
        state.status_filter == StatusFilter::All && !focus_active,
        cx.listener(|this, _, _, cx| {
            cx.stop_propagation();
            if let Some(mc) = this.mission_control.as_mut() {
                mc.status_filter = StatusFilter::All;
                mc.focus_mode = false;
                mc.card_menu = None;
                mc.reset_view();
                cx.notify();
            }
        }),
    ));
    if active_pins > 0 {
        summary_pills = summary_pills.child(
            div()
                .flex()
                .items_center()
                .gap(px(2.0))
                .child(filter_pill(
                    "mc-focus-toggle",
                    format!("◎ Focus ({active_pins})"),
                    None,
                    t.accent_hsla(),
                    focus_active,
                    cx.listener(|this, _, _, cx| {
                        cx.stop_propagation();
                        if let Some(mc) = this.mission_control.as_mut() {
                            mc.focus_mode = !mc.focus_mode;
                            mc.card_menu = None;
                            mc.reset_view();
                            cx.notify();
                        }
                    }),
                ))
                .child(
                    div()
                        .id("mc-focus-clear")
                        .w(px(18.0))
                        .h(px(18.0))
                        .rounded_full()
                        .hover(move |s| s.bg(t.fg_hsla().opacity(0.10)).text_color(t.fg_hsla()))
                        .cursor_pointer()
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(px(10.5))
                        .text_color(t.muted_hsla())
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                cx.stop_propagation();
                                if let Some(mc) = this.mission_control.as_mut() {
                                    mc.pinned_panes.clear();
                                    mc.focus_mode = false;
                                    mc.card_menu = None;
                                    mc.reset_view();
                                    cx.notify();
                                }
                            }),
                        )
                        .child("×"),
                ),
        );
    }
    if counts.working > 0 || state.status_filter == StatusFilter::Working {
        summary_pills = summary_pills.child(filter_pill(
            "mc-sf-working",
            format!("{} {}", counts.working, s.mc_working),
            Some(green),
            green,
            state.status_filter == StatusFilter::Working,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.status_filter.toggle(StatusFilter::Working);
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ));
    }
    if counts.needs_input > 0 || state.status_filter == StatusFilter::NeedsInput {
        summary_pills = summary_pills.child(filter_pill(
            "mc-sf-input",
            format!("{} {}", counts.needs_input, s.mc_waiting),
            Some(amber),
            amber,
            state.status_filter == StatusFilter::NeedsInput,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.status_filter.toggle(StatusFilter::NeedsInput);
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ));
    }
    if counts.failed > 0 || state.status_filter == StatusFilter::Failed {
        summary_pills = summary_pills.child(filter_pill(
            "mc-sf-failed",
            format!(
                "{} {}",
                counts.failed,
                if counts.failed == 1 { s.mc_errors_singular } else { s.mc_errors_plural }
            ),
            Some(red),
            red,
            state.status_filter == StatusFilter::Failed,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.status_filter.toggle(StatusFilter::Failed);
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ));
    }
    if counts.done > 0 || state.status_filter == StatusFilter::Done {
        summary_pills = summary_pills.child(filter_pill(
            "mc-sf-done",
            format!("{} {}", counts.done, s.mc_done),
            Some(t.accent_hsla()),
            t.accent_hsla(),
            state.status_filter == StatusFilter::Done,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.status_filter.toggle(StatusFilter::Done);
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ));
    }
    if counts.shared > 0 || state.status_filter == StatusFilter::Shared {
        summary_pills = summary_pills.child(filter_pill(
            "mc-sf-shared",
            format!("{} MCP", counts.shared),
            Some(cyan),
            cyan,
            state.status_filter == StatusFilter::Shared,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.status_filter.toggle(StatusFilter::Shared);
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ));
    }
    if counts.proposals > 0 || state.status_filter == StatusFilter::Proposals {
        summary_pills = summary_pills.child(filter_pill(
            "mc-sf-proposals",
            format!(
                "{} {}",
                counts.proposals,
                if counts.proposals == 1 { s.mc_proposal_sg } else { s.mc_proposal_pl }
            ),
            Some(amber),
            amber,
            state.status_filter == StatusFilter::Proposals,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.status_filter.toggle(StatusFilter::Proposals);
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ));
    }
    if !app.detached_sessions.is_empty() || state.status_filter == StatusFilter::Detached {
        let detached_lbl = if app.language() == crate::i18n::Language::En {
            format!("⟲ {} detached", app.detached_sessions.len())
        } else {
            format!("⟲ {} en 2º plano", app.detached_sessions.len())
        };
        summary_pills = summary_pills.child(filter_pill(
            "mc-sf-detached",
            detached_lbl,
            None,
            t.accent_hsla(),
            state.status_filter == StatusFilter::Detached,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.status_filter.toggle(StatusFilter::Detached);
                    mc.reset_view();
                }
                this.refresh_detached_sessions(cx);
                cx.notify();
            }),
        ));
    }
    let subscribers = app.control_subscriber_count();
    if subscribers > 0 {
        summary_pills = summary_pills.child(status_badge(
            format!(
                "{subscribers} {}",
                if subscribers == 1 { s.mc_subscriber_sg } else { s.mc_subscriber_pl }
            ),
            cyan,
        ));
    }

    let view_controls = div()
        .flex()
        .items_center()
        .gap(px(2.0))
        .p(px(2.0))
        .rounded(px(7.0))
        .bg(control_bg)
        .border_1()
        .border_color(t.border_hsla().opacity(0.55))
        .child(toolbar_toggle(
            "mc-sort-toggle",
            match state.sort_mode {
                SortMode::Urgency => s.mc_sort_urgency.to_owned(),
                SortMode::TabOrder => s.mc_sort_tabs.to_owned(),
            },
            state.sort_mode == SortMode::Urgency,
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.sort_mode.toggle();
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ))
        .child(toolbar_toggle(
            "mc-density-toggle",
            match state.density {
                GridDensity::Normal => "⊞ 3×2".to_owned(),
                GridDensity::Compact => "⊞ 4×3".to_owned(),
            },
            state.density == GridDensity::Compact,
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.density.toggle();
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ));

    let active_pane_ids: Vec<PaneId> = cards
        .iter()
        .filter(|c| {
            matches!(
                c.status,
                PaneLiveStatus::Working { .. } | PaneLiveStatus::NeedsInput { .. }
            )
        })
        .map(|c| c.pane_id)
        .collect();
    let done_pane_ids: Vec<PaneId> = cards
        .iter()
        .filter(|c| matches!(c.status, PaneLiveStatus::Done))
        .map(|c| c.pane_id)
        .collect();

    let mut fleet_actions = div().flex().items_center().gap(px(5.0));
    if total > 1 || state.broadcast_mode {
        let broadcast_active = state.broadcast_mode;
        let accent = t.accent_hsla();
        fleet_actions = fleet_actions.child(
            div()
                .id("mc-broadcast-toggle")
                .h(px(28.0))
                .px(px(9.0))
                .rounded(px(7.0))
                .bg(if broadcast_active {
                    accent.opacity(0.22)
                } else {
                    t.fg_hsla().opacity(0.04)
                })
                .border_1()
                .border_color(if broadcast_active {
                    accent.opacity(0.65)
                } else {
                    t.border_hsla().opacity(0.55)
                })
                .hover(move |s| {
                    s.bg(if broadcast_active {
                        accent.opacity(0.28)
                    } else {
                        t.fg_hsla().opacity(0.09)
                    })
                })
                .cursor_pointer()
                .flex()
                .items_center()
                .text_size(px(11.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(if broadcast_active {
                    accent
                } else {
                    t.fg_hsla().opacity(0.85)
                })
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        cx.stop_propagation();
                        if let Some(mc) = this.mission_control.as_mut() {
                            mc.broadcast_mode = !mc.broadcast_mode;
                            mc.replying_pane = None;
                            if mc.broadcast_mode {
                                mc.broadcast_input.clear();
                            }
                            cx.notify();
                        }
                    }),
                )
                .child(SharedString::from(format!("⌘ Broadcast ({total})"))),
        );
    }
    if !active_pane_ids.is_empty() {
        let stop_ids = active_pane_ids;
        let count = stop_ids.len();
        fleet_actions = fleet_actions.child(
            div()
                .id("mc-stop-all")
                .h(px(28.0))
                .px(px(9.0))
                .rounded(px(7.0))
                .bg(red.opacity(0.11))
                .border_1()
                .border_color(red.opacity(0.35))
                .hover(move |s| s.bg(red.opacity(0.20)).border_color(red.opacity(0.6)))
                .cursor_pointer()
                .flex()
                .items_center()
                .text_size(px(11.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(red)
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        for pid in &stop_ids {
                            if let Some(session) = this.panes.get(pid) {
                                session.write_input(b"\x03");
                            }
                        }
                        let s = crate::i18n::strings(this.language());
                        this.show_toast(format!("{} {count} {}", s.mc_toast_ctrlc_sent, s.mc_pane_unit), cx);
                    }),
                )
                .child(SharedString::from(format!("^C ({count})"))),
        );
    }
    if !done_pane_ids.is_empty() {
        let close_ids = done_pane_ids;
        let count = close_ids.len();
        fleet_actions = fleet_actions.child(
            div()
                .id("mc-clean-done")
                .h(px(28.0))
                .px(px(9.0))
                .rounded(px(7.0))
                .bg(t.fg_hsla().opacity(0.04))
                .border_1()
                .border_color(t.border_hsla().opacity(0.55))
                .hover(move |s| s.bg(t.fg_hsla().opacity(0.10)))
                .cursor_pointer()
                .flex()
                .items_center()
                .text_size(px(11.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.fg_hsla().opacity(0.85))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, window, cx| {
                        cx.stop_propagation();
                        let mut closed = 0usize;
                        for pid in &close_ids {
                            if this.panes.len() <= 1 {
                                break;
                            }
                            if this.panes.contains_key(pid) {
                                this.close_pane(*pid, window, cx);
                                closed += 1;
                            }
                        }
                        if closed > 0 {
                            let s = crate::i18n::strings(this.language());
                            this.show_toast(format!("{} {closed} {}", s.mc_toast_closed_prefix, s.mc_toast_done_panes), cx);
                        }
                    }),
                )
                .child(SharedString::from(format!("{} ({count})", s.mc_clean))),
        );
    }

    let filter_active = state.filter_focused && state.replying_pane.is_none() && !state.broadcast_mode;
    let filter_box = div()
        .w(px(210.0))
        .h(px(28.0))
        .px(px(9.0))
        .rounded(px(7.0))
        .bg(terminal_bg)
        .border_1()
        .border_color(if filter_active {
            t.accent_hsla().opacity(0.75)
        } else if !state.filter.text.is_empty() {
            t.accent_hsla().opacity(0.45)
        } else {
            t.border_hsla().opacity(0.55)
        })
        .flex()
        .items_center()
        .gap(px(6.0))
        .text_size(px(11.5))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.filter_focused = true;
                    mc.interactive_pane = None;
                    mc.replying_pane = None;
                    mc.broadcast_mode = false;
                    mc.card_menu = None;
                    this.reset_cursor_blink(cx);
                    cx.notify();
                }
            }),
        )
        .child(
            div()
                .text_size(px(12.0))
                .text_color(if filter_active {
                    t.accent_hsla()
                } else {
                    t.muted_hsla().opacity(0.75)
                })
                .child("⌕"),
        )
        .child(
            div()
                .flex_1()
                .min_w(px(0.0))
                .overflow_hidden()
                .child(state.filter.render_styled_with_caret(
                    Some(s.mc_filter_placeholder),
                    false,
                    filter_active && app.cursor_blink_visible(),
                    t,
                )),
        );

    let group_for_new = state.group_filter;
    let accent = t.accent_hsla();
    let new_tab_btn = div()
        .id("mc-new-tab")
        .h(px(28.0))
        .px(px(10.0))
        .rounded(px(7.0))
        .bg(accent.opacity(0.18))
        .border_1()
        .border_color(accent.opacity(0.48))
        .hover(move |s| s.bg(accent.opacity(0.28)).border_color(accent.opacity(0.75)))
        .cursor_pointer()
        .flex()
        .items_center()
        .text_size(px(11.5))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(accent)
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
        .child(s.mc_new_btn);

    let close_mc_btn = div()
        .id("mc-close")
        .h(px(28.0))
        .px(px(9.0))
        .rounded(px(7.0))
        .bg(t.fg_hsla().opacity(0.04))
        .border_1()
        .border_color(t.border_hsla().opacity(0.55))
        .hover(move |s| s.bg(t.fg_hsla().opacity(0.10)).text_color(t.fg_hsla()))
        .cursor_pointer()
        .flex()
        .items_center()
        .gap(px(5.0))
        .text_size(px(11.0))
        .text_color(t.muted_hsla())
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                cx.stop_propagation();
                this.mission_control = None;
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        )
        .child("Esc");

    div()
        .flex_shrink_0()
        .pb(px(10.0))
        .border_b_1()
        .border_color(t.border_hsla().opacity(0.35))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(12.0))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(10.0))
                .child(
                    div()
                        .text_size(px(15.0))
                        .font_weight(FontWeight::BOLD)
                        .text_color(t.fg_hsla())
                        .child("Mission Control"),
                )
                .child(
                    div()
                        .w(px(1.0))
                        .h(px(15.0))
                        .bg(t.border_hsla().opacity(0.6)),
                )
                .child(summary_pills),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(7.0))
                .child(view_controls)
                .child(fleet_actions)
                .child(filter_box)
                .child(new_tab_btn)
                .child(close_mc_btn),
        )
}
