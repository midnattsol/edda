use super::*;

pub(super) fn controls(
    app: &EddaApp,
    state: &MissionControlState,
    OverviewCounts {
        cards,
        total,
        counts,
        active_pins,
        focus_active,
    }: OverviewCounts<'_>,
    control_bg: Hsla,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let s = crate::i18n::strings(app.language());
    let narrow = state.width < 1020.;
    let (cols, rows) = state.grid(total);
    let green = t.success_hsla();
    let amber = t.warning_hsla();
    let red = t.error_hsla();
    let cyan = t.info_hsla();
    let mut summary_pills = div().flex().items_center().gap(ds::space::xs());
    summary_pills = summary_pills.child(filter_pill(
        "mc-sf-all",
        format!(
            "{} {}",
            counts.total,
            if counts.total == 1 {
                s.mc_pane_sg
            } else {
                s.mc_pane_pl
            }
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
                .gap(ds::space::xxs())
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
                        .text_size(ds::text::xs())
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
                if counts.failed == 1 {
                    s.mc_errors_singular
                } else {
                    s.mc_errors_plural
                }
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
                if counts.proposals == 1 {
                    s.mc_proposal_sg
                } else {
                    s.mc_proposal_pl
                }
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
    let subscribers = app.control_subscriber_count();
    if subscribers > 0 {
        summary_pills = summary_pills.child(status_badge(
            format!(
                "{subscribers} {}",
                if subscribers == 1 {
                    s.mc_subscriber_sg
                } else {
                    s.mc_subscriber_pl
                }
            ),
            cyan,
        ));
    }

    let view_controls = div()
        .flex()
        .items_center()
        .gap(ds::space::xxs())
        .p(ds::space::xxs())
        .rounded(ds::radius::md())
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
            format!("⊞ {cols}×{rows}"),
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

    let mut fleet_actions = div().flex().items_center().gap(ds::space::xs());
    if narrow {
        fleet_actions = fleet_actions.flex_wrap();
    }
    if total > 1 || state.broadcast_mode {
        let broadcast_active = state.broadcast_mode;
        let all_panes: Vec<PaneId> = cards.iter().map(|card| card.pane_id).collect();
        let targets: Vec<PaneId> = all_panes
            .iter()
            .copied()
            .filter(|&id| app.is_mc_broadcast_pane_eligible(id, &all_panes))
            .collect();
        let send = if app.language() == crate::i18n::Language::Es {
            "Enviar a varios"
        } else {
            "Broadcast"
        };
        fleet_actions = fleet_actions.child(
            ds::compact_button(
                "mc-broadcast-toggle",
                format!("{send} ({total})"),
                if broadcast_active {
                    ds::ButtonTone::Accent
                } else {
                    ds::ButtonTone::Neutral
                },
                t,
            )
            .h(px(28.0))
            .text_size(ds::text::xs())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    let currently_active = this
                        .mission_control
                        .as_ref()
                        .is_some_and(|mc| mc.broadcast_mode);
                    if currently_active {
                        if let Some(mc) = this.mission_control.as_mut() {
                            mc.broadcast_mode = false;
                        }
                        this.revoke_mc_broadcast_protected_opt_in(cx);
                        cx.notify();
                    } else if targets.is_empty() {
                        this.request_mc_broadcast_protected_opt_in(cx);
                    } else if let Some(mc) = this.mission_control.as_mut() {
                        mc.start_broadcast(targets.clone());
                        cx.notify();
                    }
                }),
            ),
        );
    }
    if !active_pane_ids.is_empty() {
        let stop_ids = active_pane_ids;
        let count = stop_ids.len();
        fleet_actions = fleet_actions.child(
            ds::compact_button(
                "mc-stop-all",
                format!("Ctrl+C ({count})"),
                ds::ButtonTone::Danger,
                t,
            )
            .h(px(28.0))
            .text_size(ds::text::xs())
            .font_weight(FontWeight::MEDIUM)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    this.mc_stop_panes(stop_ids.clone(), false, cx);
                }),
            ),
        );
    }
    if !done_pane_ids.is_empty() {
        let close_ids = done_pane_ids;
        let count = close_ids.len();
        fleet_actions = fleet_actions.child(
            ds::compact_button(
                "mc-clean-done",
                format!("{} ({count})", s.mc_clean),
                ds::ButtonTone::Neutral,
                t,
            )
            .h(px(28.0))
            .text_size(ds::text::xs())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    cx.stop_propagation();
                    let mut env = (this, window, cx);
                    if let Some(closed) = run_clean_done(
                        &mut env,
                        &close_ids,
                        |(this, _, _)| this.panes.len(),
                        |(this, _, _), id| this.panes.contains_key(&id),
                        |(this, _, _)| this.pending_close.is_some(),
                        |(this, window, cx), id| this.close_pane(id, window, cx),
                    ) {
                        let (this, _, cx) = env;
                        let s = crate::i18n::strings(this.language());
                        this.show_toast(
                            format!(
                                "{} {closed} {}",
                                s.mc_toast_closed_prefix, s.mc_toast_done_panes
                            ),
                            cx,
                        );
                    }
                }),
            ),
        );
    }

    div()
        .flex()
        .flex_col()
        .gap(ds::space::md())
        .child(summary_pills.flex_wrap())
        .child(view_controls)
        .child(fleet_actions.flex_wrap())
}
