//! Confirmation dialog shown before closing a pane/tab/group with active child processes.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, prelude::FluentBuilder, px,
};

use crate::app::{EddaApp, PendingClose};
use crate::i18n::{Language, strings};
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::{ButtonTone, action_button, modal_backdrop, modal_shell, space, text};

static PENDING_CLOSE_FOCUS: Mutex<Option<(Instant, bool)>> = Mutex::new(None);

pub(crate) fn resolve_close_focus(
    stored: Option<(Instant, bool)>,
    opened_at: Option<Instant>,
) -> bool {
    let Some(opened) = opened_at else {
        return false;
    };
    match stored {
        Some((t, focused)) if t == opened => focused,
        _ => false,
    }
}

pub(crate) fn close_confirm_is_confirm_focused(opened_at: Option<Instant>) -> bool {
    let guard = PENDING_CLOSE_FOCUS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    resolve_close_focus(*guard, opened_at)
}

pub(crate) fn set_close_confirm_focus(opened_at: Option<Instant>, confirm_focused: bool) {
    let mut guard = PENDING_CLOSE_FOCUS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = opened_at.map(|t| (t, confirm_focused));
}

pub(crate) fn is_close_arming_ready(opened_at: Option<Instant>, now: Instant) -> bool {
    opened_at
        .is_some_and(|opened| now.saturating_duration_since(opened) >= Duration::from_millis(300))
}

pub fn render_close_confirm(
    app: &EddaApp,
    pending: &PendingClose,
    procs: &[String],
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let lang = app.language();
    let s = strings(lang);
    let en = lang == Language::En;
    let detached = matches!(pending, PendingClose::Detached(_));
    let title = match pending {
        PendingClose::Window(_) => {
            if en {
                "Close window and stop active processes?"
            } else {
                "¿Cerrar la ventana y terminar los procesos activos?"
            }
        }
        PendingClose::Detached(_) => {
            if en {
                "Terminate background sessions?"
            } else {
                "¿Terminar sesiones en segundo plano?"
            }
        }
        PendingClose::Pane(_) => s.close_confirm_pane,
        PendingClose::Tab(_) => s.close_confirm_tab,
        PendingClose::Group(_) => s.close_confirm_group,
    };
    let body = if let PendingClose::Detached(targets) = pending {
        let count = targets.len();
        let ids = targets
            .iter()
            .take(6)
            .map(|(id, _)| format!("#{id}"))
            .collect::<Vec<_>>()
            .join(", ");
        let more = if count > 6 { "…" } else { "" };
        if en {
            format!(
                "Sessions to terminate ({count}): {ids}{more}. Unsaved work will be lost. Esc to cancel."
            )
        } else {
            format!(
                "Sesiones que se terminarán ({count}): {ids}{more}. Se perderá el trabajo sin guardar. Esc para cancelar."
            )
        }
    } else if matches!(pending, PendingClose::Window(_)) {
        if en {
            "Unsaved work in these processes will be lost. Press Enter to close or Esc to cancel."
        } else {
            "Se perderá el trabajo sin guardar de estos procesos. Pulsa Enter para cerrar o Esc para cancelar."
        }.to_owned()
    } else {
        s.close_confirm_body.to_owned()
    };
    let proc_line = (!procs.is_empty()).then(|| {
        let mut joined = procs
            .iter()
            .take(4)
            .map(|name| name.chars().take(22).collect::<String>())
            .collect::<Vec<_>>()
            .join(", ");
        if procs.len() > 4 {
            joined.push_str(&format!(" +{}", procs.len() - 4));
        }
        match (lang, procs.len()) {
            (Language::En, 1) => format!("Active process: {joined}"),
            (Language::En, _) => format!("Active processes: {joined}"),
            (Language::Es, 1) => format!("Proceso activo: {joined}"),
            (Language::Es, _) => format!("Procesos activos: {joined}"),
        }
    });

    let prot_line = app
        .pending_close_protection_info()
        .filter(|info| info.any_protected)
        .map(|info| {
            let origin = super::protection_confirm::origin_label(info.primary_origin, lang);
            if info.protected_tab_count > 1 {
                format!(
                    "{} ({} · {origin})",
                    s.prot_close_protected_label, info.protected_tab_count
                )
            } else {
                format!("{} ({origin})", s.prot_close_protected_label)
            }
        });
    let prot_coverage = close_coverage_headline(app, pending);

    let dialog = modal_shell("edda-confirm-dialog", px(396.0), t)
        .p(space::xl())
        .gap(space::lg())
        .child(
            div()
                .text_size(text::xl())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.fg_hsla())
                .child(title),
        )
        .when_some(prot_line, |d, line| {
            d.child(
                div()
                    .px(space::md())
                    .py(space::sm())
                    .rounded(ds::radius::md())
                    .bg(t.danger_hsla().opacity(0.14))
                    .border_1()
                    .border_color(t.danger_hsla().opacity(0.45))
                    .flex()
                    .items_center()
                    .gap(space::sm())
                    .child(ds::shield_indicator(
                        "edda-close-confirm-shield",
                        ds::ShieldVariant::from_posture(true, prot_coverage),
                        14.0,
                        false,
                        lang,
                        t,
                    ))
                    .child(
                        div()
                            .min_w_0()
                            .text_size(text::base())
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.danger_hsla())
                            .child(SharedString::from(line)),
                    ),
            )
        })
        .when_some(proc_line, |d, line| {
            d.child(
                div()
                    .px(space::md())
                    .py(space::sm())
                    .rounded(ds::radius::md())
                    .bg(t.danger_hsla().opacity(0.12))
                    .border_1()
                    .border_color(t.danger_hsla().opacity(0.35))
                    .font_family(app.font_family.clone())
                    .text_size(text::base())
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(t.fg_hsla())
                    .child(SharedString::from(line)),
            )
        })
        .child(
            div()
                .text_size(text::md())
                .text_color(t.muted_hsla())
                .child(body),
        );

    let opened_at = app.pending_close_opened_at();
    let confirm_focused = close_confirm_is_confirm_focused(opened_at);
    let cancel_focused = !confirm_focused;
    let arming_ready = is_close_arming_ready(opened_at, Instant::now());

    let cancel_label = if cancel_focused {
        format!("▶ {} [{}]", s.btn_cancel, s.prot_focused_tag)
    } else {
        s.btn_cancel.to_owned()
    };
    let ok_base_label = if detached {
        if en { "Terminate" } else { "Terminar" }
    } else {
        s.btn_close
    };
    let ok_label = if confirm_focused {
        format!("▶ {ok_base_label} [{}]", s.prot_focused_tag)
    } else {
        ok_base_label.to_owned()
    };

    let mut cancel_btn = action_button(
        "edda-confirm-cancel",
        cancel_label,
        if cancel_focused {
            ButtonTone::Accent
        } else {
            ButtonTone::Neutral
        },
        t,
    )
    .h(px(30.0))
    .text_size(text::md());
    if cancel_focused {
        cancel_btn = cancel_btn
            .border_2()
            .border_color(t.accent_hsla())
            .shadow(ds::shadow::focus(t.accent_hsla()));
    }

    let mut ok_btn = action_button("edda-confirm-ok", ok_label, ButtonTone::DangerSolid, t)
        .h(px(30.0))
        .text_size(text::md());
    if confirm_focused {
        ok_btn = ok_btn
            .border_2()
            .border_color(t.accent_hsla())
            .shadow(ds::shadow::focus(t.accent_hsla()));
    } else {
        ok_btn = ok_btn.opacity(0.72);
    }
    if !arming_ready {
        ok_btn = ok_btn.opacity(0.5);
    }

    let footer_hint = if !arming_ready {
        s.prot_arming_wait
    } else if cancel_focused {
        s.prot_focus_cancel_hint
    } else {
        s.prot_focus_confirm_hint
    };

    let dialog = dialog.child(
        div()
            .flex()
            .items_center()
            .justify_between()
            .flex_wrap()
            .gap(space::md())
            .pt(space::xs())
            .child(
                div()
                    .min_w_0()
                    .text_size(text::xs())
                    .text_color(t.muted_hsla())
                    .child(footer_hint),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(space::md())
                    .child(
                        cancel_btn
                            .on_hover(cx.listener(|this, &hovered, _, cx| {
                                if hovered {
                                    set_close_confirm_focus(this.pending_close_opened_at(), false);
                                    cx.notify();
                                }
                            }))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, window, cx| {
                                    cx.stop_propagation();
                                    this.pending_close = None;
                                    this.pending_close_protection = None;
                                    this.pending_close_opened_at = None;
                                    this.pending_close_revalidation = None;
                                    set_close_confirm_focus(None, false);
                                    window.focus(&this.focus, cx);
                                    cx.notify();
                                }),
                            ),
                    )
                    .child(
                        ok_btn
                            .on_hover(cx.listener(|this, &hovered, _, cx| {
                                if hovered {
                                    set_close_confirm_focus(this.pending_close_opened_at(), true);
                                    cx.notify();
                                }
                            }))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, window, cx| {
                                    cx.stop_propagation();
                                    if is_close_arming_ready(
                                        this.pending_close_opened_at(),
                                        Instant::now(),
                                    ) {
                                        set_close_confirm_focus(None, false);
                                        window.focus(&this.focus, cx);
                                        this.confirm_pending_close(window, cx);
                                    }
                                }),
                            ),
                    ),
            ),
    );

    modal_backdrop("edda-confirm-backdrop", false)
        .occlude()
        .p(space::sm())
        .items_center()
        .justify_center()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                this.pending_close = None;
                this.pending_close_protection = None;
                this.pending_close_opened_at = None;
                this.pending_close_revalidation = None;
                set_close_confirm_focus(None, false);
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        )
        .on_mouse_down(
            MouseButton::Right,
            cx.listener(|this, _, window, cx| {
                this.pending_close = None;
                this.pending_close_protection = None;
                this.pending_close_opened_at = None;
                this.pending_close_revalidation = None;
                set_close_confirm_focus(None, false);
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        )
        .child(dialog)
}

fn close_coverage_headline(
    app: &EddaApp,
    pending: &PendingClose,
) -> edda::execution::ExecutionCoverage {
    use edda::execution::{ExecutionCoverage, ExecutionSessionId, aggregate_coverage_headline};

    let pane_ids: Vec<crate::pane::PaneId> = match pending {
        PendingClose::Window(ids) => ids.clone(),
        PendingClose::Pane(pid) => vec![*pid],
        PendingClose::Tab(tid) => {
            let mut ids = Vec::new();
            if let Some(tb) = app.tabs.iter().find(|tb| tb.id == *tid) {
                tb.root.for_each_leaf(&mut |pid| ids.push(pid));
            }
            ids
        }
        PendingClose::Group(gid) => {
            let mut ids = Vec::new();
            for tb in app.tabs.iter().filter(|tb| tb.group_id == Some(*gid)) {
                tb.root.for_each_leaf(&mut |pid| ids.push(pid));
            }
            ids
        }
        PendingClose::Detached(targets) => {
            return targets
                .iter()
                .map(|(id, _)| {
                    let sid = ExecutionSessionId::new(format!("daemon-pane-{id}"));
                    let snap = app.execution_coordinator.coverage_registry().snapshot(&sid);
                    aggregate_coverage_headline(&snap).headline
                })
                .min_by_key(|c| c.strength_rank())
                .unwrap_or(ExecutionCoverage::Unknown);
        }
    };

    pane_ids
        .into_iter()
        .map(|pid| crate::ui::titlebar::pane_coverage_summary(app, Some(pid)).headline)
        .min_by_key(|c| c.strength_rank())
        .unwrap_or_else(|| crate::ui::titlebar::pane_coverage_summary(app, None).headline)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_confirm_defaults_to_cancel_and_enforces_300ms_arming_cooldown() {
        let now = Instant::now();
        let old_dialog = now - Duration::from_secs(10);
        let current_dialog = now - Duration::from_millis(150);

        // Fresh dialog defaults to Cancel focused (`false`), even if an older dialog had Confirm focused.
        assert!(!resolve_close_focus(None, Some(current_dialog)));
        assert!(!resolve_close_focus(
            Some((old_dialog, true)),
            Some(current_dialog)
        ));
        // Same dialog preserves explicit focus choice.
        assert!(resolve_close_focus(
            Some((current_dialog, true)),
            Some(current_dialog)
        ));
        // Missing opened_at fails closed for both focus and cooldown.
        assert!(!resolve_close_focus(Some((current_dialog, true)), None));
        assert!(!is_close_arming_ready(None, now));

        // 300ms arming cooldown blocks <300ms and allows >=300ms.
        assert!(!is_close_arming_ready(Some(current_dialog), now));
        let armed_dialog = now - Duration::from_millis(300);
        assert!(is_close_arming_ready(Some(armed_dialog), now));
    }
}
