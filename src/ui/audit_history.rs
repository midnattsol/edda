//! Bounded Async Audit History overlay (`Ctrl+Shift+A` / Command Palette),
//! with search, decision/coverage filters, dropped-event warning, redacted export, and clear.

use std::time::{SystemTime, UNIX_EPOCH};

use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement, ScrollEvent,
    SharedString, Styled, div, px,
};

use crate::app::{AuditHistoryOverlayState, EddaApp};
use crate::i18n::{Language, strings};
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::{
    ButtonTone, ShieldVariant, compact_button, picker, shield_indicator, space, text,
};
use crate::ui::scroll_delta_steps;

const MAX_VISIBLE_ROWS: usize = 10;

pub fn format_dropped_events_banner(dropped_count: u64, lang: Language) -> Option<String> {
    if dropped_count == 0 {
        return None;
    }
    let s = strings(lang);
    Some(format!(
        "{} {dropped_count} {}",
        s.audit_dropped_prefix, s.audit_dropped_suffix
    ))
}

pub fn format_audit_timestamp(timestamp_ms: u64, now_ms: u64) -> String {
    let diff_secs = now_ms.saturating_sub(timestamp_ms) / 1000;
    if diff_secs < 60 {
        format!("{diff_secs}s")
    } else if diff_secs < 3600 {
        format!("{}m", diff_secs / 60)
    } else if diff_secs < 86_400 {
        format!("{}h", diff_secs / 3600)
    } else {
        format!("{}d", diff_secs / 86_400)
    }
}

fn decision_badge(
    decision: edda::execution::ExecutionDecision,
    lang: Language,
    t: Theme,
) -> (&'static str, gpui::Hsla) {
    let s = strings(lang);
    match decision {
        edda::execution::ExecutionDecision::Allow => (s.audit_filter_allow, t.success_hsla()),
        edda::execution::ExecutionDecision::Confirm => (s.audit_filter_confirm, t.warning_hsla()),
        edda::execution::ExecutionDecision::Deny => (s.audit_filter_deny, t.danger_hsla()),
    }
}

pub fn render(
    app: &EddaApp,
    state: &AuditHistoryOverlayState,
    height: f32,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let lang = app.language();
    let s = strings(lang);
    let total = state.records.len();
    let selected = state.selected.min(total.saturating_sub(1));
    let mono_font = app.font_family.clone();
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));

    let limit = ds::surface::visible_rows(height, 260., 46., MAX_VISIBLE_ROWS);
    let window_start = (selected + 1).saturating_sub(limit);
    let window_end = (window_start + limit).min(total);

    let header = div()
        .px(space::md())
        .pt(space::xs())
        .flex()
        .items_center()
        .justify_between()
        .flex_wrap()
        .gap(space::sm())
        .child(
            div()
                .flex()
                .items_center()
                .gap(space::sm())
                .child(shield_indicator(
                    "edda-audit-header-shield",
                    ShieldVariant::Observed,
                    16.0,
                    false,
                    lang,
                    t,
                ))
                .child(
                    div()
                        .text_size(text::title())
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(t.fg_hsla())
                        .child(s.audit_title),
                )
                .child(ds::subtle_badge(format!("{total}"), t)),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(space::xs())
                .child(
                    compact_button(
                        "edda-audit-refresh",
                        s.audit_refresh_btn,
                        ButtonTone::Neutral,
                        t,
                    )
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            cx.stop_propagation();
                            this.refresh_audit_history(cx);
                        }),
                    ),
                )
                .child(
                    compact_button(
                        "edda-audit-export",
                        s.audit_export_btn,
                        ButtonTone::Accent,
                        t,
                    )
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            cx.stop_propagation();
                            if let Err(err) = this.export_audit_history_redacted(cx) {
                                this.show_toast(err, cx);
                            }
                        }),
                    ),
                )
                .child(
                    compact_button("edda-audit-clear", s.audit_clear_btn, ButtonTone::Danger, t)
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                cx.stop_propagation();
                                if let Err(err) = this.clear_audit_history(cx) {
                                    this.show_toast(err, cx);
                                }
                            }),
                        ),
                )
                .child(
                    compact_button("edda-audit-close", s.btn_close, ButtonTone::Neutral, t)
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, window, cx| {
                                cx.stop_propagation();
                                this.close_audit_history(cx);
                                window.focus(&this.focus, cx);
                            }),
                        ),
                ),
        );

    let search_bar = picker::search(t)
        .child(
            div()
                .flex_1()
                .min_w_0()
                .font_family(mono_font.clone())
                .text_size(text::lg())
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.fg_hsla())
                .child(state.query.render_scrollable(
                    "audit-history-input",
                    Some(s.audit_placeholder),
                    true,
                    t,
                )),
        )
        .child(ds::shortcut_badge(
            format!("{total}"),
            mono_font.clone(),
            true,
            t,
        ));

    let all_active = state.filter.decision.is_none() && state.filter.coverage.is_none();
    let allow_active = state.filter.decision == Some(edda::execution::ExecutionDecision::Allow);
    let confirm_active = state.filter.decision == Some(edda::execution::ExecutionDecision::Confirm);
    let deny_active = state.filter.decision == Some(edda::execution::ExecutionDecision::Deny);
    let degraded_active =
        state.filter.coverage == Some(edda::execution::ExecutionCoverage::Degraded);

    let filters = div()
        .px(space::md())
        .flex()
        .flex_wrap()
        .items_center()
        .gap(space::xs())
        .child(ds::toolbar::filter_pill(
            "audit-filter-all",
            s.audit_filter_all.to_owned(),
            None,
            t.accent_hsla(),
            all_active,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(st) = this.audit_history.as_mut() {
                    st.filter.decision = None;
                    st.filter.coverage = None;
                }
                this.refresh_audit_history(cx);
            }),
        ))
        .child(ds::toolbar::filter_pill(
            "audit-filter-allow",
            s.audit_filter_allow.to_owned(),
            Some(t.success_hsla()),
            t.success_hsla(),
            allow_active,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(st) = this.audit_history.as_mut() {
                    st.filter.decision =
                        if st.filter.decision == Some(edda::execution::ExecutionDecision::Allow) {
                            None
                        } else {
                            Some(edda::execution::ExecutionDecision::Allow)
                        };
                }
                this.refresh_audit_history(cx);
            }),
        ))
        .child(ds::toolbar::filter_pill(
            "audit-filter-confirm",
            s.audit_filter_confirm.to_owned(),
            Some(t.warning_hsla()),
            t.warning_hsla(),
            confirm_active,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(st) = this.audit_history.as_mut() {
                    st.filter.decision = if st.filter.decision
                        == Some(edda::execution::ExecutionDecision::Confirm)
                    {
                        None
                    } else {
                        Some(edda::execution::ExecutionDecision::Confirm)
                    };
                }
                this.refresh_audit_history(cx);
            }),
        ))
        .child(ds::toolbar::filter_pill(
            "audit-filter-deny",
            s.audit_filter_deny.to_owned(),
            Some(t.danger_hsla()),
            t.danger_hsla(),
            deny_active,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(st) = this.audit_history.as_mut() {
                    st.filter.decision =
                        if st.filter.decision == Some(edda::execution::ExecutionDecision::Deny) {
                            None
                        } else {
                            Some(edda::execution::ExecutionDecision::Deny)
                        };
                }
                this.refresh_audit_history(cx);
            }),
        ))
        .child(ds::toolbar::filter_pill(
            "audit-filter-degraded",
            s.audit_filter_degraded.to_owned(),
            Some(t.warning_hsla()),
            t.warning_hsla(),
            degraded_active,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(st) = this.audit_history.as_mut() {
                    st.filter.coverage = if st.filter.coverage
                        == Some(edda::execution::ExecutionCoverage::Degraded)
                    {
                        None
                    } else {
                        Some(edda::execution::ExecutionCoverage::Degraded)
                    };
                }
                this.refresh_audit_history(cx);
            }),
        ));

    let mut list = picker::list();
    for (vis_idx, rec) in state.records[window_start..window_end].iter().enumerate() {
        let idx = window_start + vis_idx;
        let is_sel = idx == selected;
        let age = if now_ms > 0 && rec.timestamp_ms > 0 {
            format_audit_timestamp(rec.timestamp_ms, now_ms)
        } else {
            format!("#{}", rec.seq)
        };
        let detail = rec
            .reason
            .as_deref()
            .or(rec.target_summary.as_deref())
            .or(rec.outcome_code.as_deref())
            .unwrap_or("—");
        let hook_str = rec.hook.map_or("-", |h| h.as_str());
        let session_str = rec.session_id.as_ref().map_or("-", |sid| sid.as_str());
        let actor_str = rec.actor_id.as_ref().map_or("-", |a| a.as_str());
        let toast_summary = format!(
            "#{} {} {:?} ({detail})",
            rec.seq,
            rec.event_kind.as_str(),
            rec.decision
        );

        let top_line = div()
            .flex()
            .items_center()
            .justify_between()
            .gap(space::sm())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(space::xs())
                    .min_w_0()
                    .child(ds::subtle_badge(format!("#{}", rec.seq), t))
                    .child(
                        div()
                            .text_size(text::base())
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.fg_hsla())
                            .child(SharedString::from(rec.event_kind.as_str().to_owned())),
                    )
                    .children(rec.decision.map(|dec| {
                        let (lbl, col) = decision_badge(dec, lang, t);
                        ds::tinted_badge(lbl, col)
                    }))
                    .children(rec.coverage.map(|cov| {
                        ds::shield_indicator(
                            ("edda-audit-row-shield", rec.seq),
                            ShieldVariant::from_posture(true, cov),
                            12.0,
                            true,
                            lang,
                            t,
                        )
                    })),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .text_size(text::xs())
                    .text_color(t.muted_hsla())
                    .child(SharedString::from(age)),
            );

        let bottom_line = div()
            .min_w_0()
            .truncate()
            .font_family(mono_font.clone())
            .text_size(text::xs())
            .text_color(if is_sel {
                t.fg_hsla().opacity(0.85)
            } else {
                t.muted_hsla()
            })
            .child(SharedString::from(format!(
                "hook={hook_str} · actor={actor_str} · session={session_str} · {detail}"
            )));

        let row = picker::row(("edda-audit-item", rec.seq))
            .py(space::xs())
            .flex_col()
            .items_stretch()
            .gap(space::xxs())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    if let Some(st) = this.audit_history.as_mut() {
                        st.selected = idx;
                    }
                    this.show_toast(toast_summary.clone(), cx);
                    cx.notify();
                }),
            )
            .child(top_line)
            .child(bottom_line);

        list = list.child(picker::selection(
            row,
            ("audit-selection", rec.seq),
            is_sel,
            t,
        ));
    }

    if total == 0 {
        let empty_msg = if state.loading {
            s.audit_loading
        } else {
            s.audit_empty
        };
        list = list.child(
            div()
                .h(px(44.0))
                .px(space::md())
                .flex()
                .items_center()
                .text_size(text::md())
                .text_color(t.muted_hsla())
                .child(empty_msg),
        );
    }

    let footer_text = if total == 0 {
        s.hint_esc_close.to_owned()
    } else {
        format!("{}/{total} · {}", selected + 1, s.audit_footer_hint)
    };

    let mut modal = picker::panel("edda-audit-history-overlay", px(780.0), t)
        .on_scroll(cx.listener(|this, event: &ScrollEvent, _, cx| {
            cx.stop_propagation();
            let delta = scroll_delta_steps(event.delta);
            if delta != 0
                && let Some(st) = this.audit_history.as_mut()
                && st.move_selection(delta, false)
            {
                cx.notify();
            }
        }))
        .child(header)
        .child(search_bar)
        .child(filters);

    if let Some(dropped_msg) = format_dropped_events_banner(state.dropped_count, lang) {
        let warn = t.warning_hsla();
        modal = modal.child(
            div()
                .id("edda-audit-dropped-banner")
                .mx(space::md())
                .px(space::md())
                .py(space::xs())
                .rounded(ds::radius::md())
                .bg(warn.opacity(0.14))
                .border_1()
                .border_color(warn.opacity(0.5))
                .flex()
                .items_center()
                .gap(space::xs())
                .child(shield_indicator(
                    "edda-audit-dropped-shield",
                    ShieldVariant::Degraded,
                    13.0,
                    false,
                    lang,
                    t,
                ))
                .child(
                    div()
                        .text_size(text::xs())
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(warn)
                        .child(SharedString::from(dropped_msg)),
                ),
        );
    }

    modal = modal.child(list).child(picker::footer(footer_text, t));

    ds::surface::fade_in(
        "audit-history-open",
        picker::backdrop("edda-audit-history-backdrop", space::picker_top())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| {
                    this.close_audit_history(cx);
                    window.focus(&this.focus, cx);
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, _, window, cx| {
                    this.close_audit_history(cx);
                    window.focus(&this.focus, cx);
                }),
            )
            .child(modal),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropped_events_banner_formats_only_when_non_zero_in_en_and_es() {
        assert_eq!(format_dropped_events_banner(0, Language::En), None);
        assert_eq!(format_dropped_events_banner(0, Language::Es), None);

        let en = format_dropped_events_banner(7, Language::En).expect("non-zero dropped banner");
        assert!(en.contains("7"));
        assert!(en.to_ascii_lowercase().contains("dropped"));

        let es = format_dropped_events_banner(12, Language::Es).expect("non-zero dropped banner");
        assert!(es.contains("12"));
        assert!(es.to_ascii_lowercase().contains("descartaron"));
    }

    #[test]
    fn audit_timestamp_formats_relative_ages() {
        assert_eq!(format_audit_timestamp(100_000, 115_000), "15s");
        assert_eq!(format_audit_timestamp(0, 180_000), "3m");
        assert_eq!(format_audit_timestamp(0, 7_200_000), "2h");
        assert_eq!(format_audit_timestamp(0, 172_800_000), "2d");
    }
}
