//! Confirmation dialog shown before closing a pane/tab/group with active child processes.

use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement, SharedString,
    Styled, div, prelude::FluentBuilder, px,
};

use crate::app::{EddaApp, PendingClose};
use crate::i18n::{Language, strings};
use crate::theme::Theme;
use crate::ui::ds::{ButtonTone, action_button, modal_backdrop, modal_shell, space, text};

pub fn render_close_confirm(
    app: &EddaApp,
    pending: PendingClose,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let lang = app.language();
    let s = strings(lang);
    let title = match pending {
        PendingClose::Pane(_) => s.close_confirm_pane,
        PendingClose::Tab(_) => s.close_confirm_tab,
        PendingClose::Group(_) => s.close_confirm_group,
    };
    let procs = app.active_process_names_for_pending(pending);
    let proc_line = (!procs.is_empty()).then(|| {
        let joined = procs.join(", ");
        match (lang, procs.len()) {
            (Language::En, 1) => format!("Active process: {joined}"),
            (Language::En, _) => format!("Active processes: {joined}"),
            (Language::Es, 1) => format!("Proceso activo: {joined}"),
            (Language::Es, _) => format!("Procesos activos: {joined}"),
        }
    });

    let dialog = modal_shell("edda-confirm-dialog", px(380.0), t)
        .p(space::xl())
        .gap(space::lg())
        .child(
            div()
                .text_size(text::xl())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.fg_hsla())
                .child(title),
        )
        .when_some(proc_line, |d, line| {
            d.child(
                div()
                    .px(px(10.0))
                    .py(px(6.0))
                    .rounded(px(6.0))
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
                .child(s.close_confirm_body),
        )
        .child(
            div()
                .flex()
                .justify_end()
                .gap(space::md())
                .pt(space::xs())
                .child(
                    action_button("edda-confirm-cancel", s.btn_cancel, ButtonTone::Neutral, t)
                        .h(px(30.0))
                        .text_size(text::md())
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, window, cx| {
                                cx.stop_propagation();
                                this.pending_close = None;
                                window.focus(&this.focus, cx);
                                cx.notify();
                            }),
                        ),
                )
                .child(
                    action_button("edda-confirm-ok", s.btn_close, ButtonTone::DangerSolid, t)
                        .h(px(30.0))
                        .text_size(text::md())
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, window, cx| {
                                cx.stop_propagation();
                                this.confirm_pending_close(window, cx);
                                window.focus(&this.focus, cx);
                            }),
                        ),
                ),
        );

    modal_backdrop("edda-confirm-backdrop", false)
        .items_center()
        .justify_center()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                this.pending_close = None;
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        )
        .on_mouse_down(
            MouseButton::Right,
            cx.listener(|this, _, window, cx| {
                this.pending_close = None;
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        )
        .child(dialog)
}
