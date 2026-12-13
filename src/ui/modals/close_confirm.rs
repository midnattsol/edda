//! Confirmation dialog shown before closing a pane/tab/group with active child processes.

use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement, Styled, div,
    px,
};

use crate::app::{EddaApp, PendingClose};
use crate::theme::Theme;
use crate::ui::ds::{ButtonTone, action_button, modal_backdrop, modal_shell, space, text};

pub fn render_close_confirm(
    pending: PendingClose,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let title = match pending {
        PendingClose::Pane(_) => "Hay un proceso activo en este panel",
        PendingClose::Tab(_) => "Hay procesos activos en esta pestaña",
        PendingClose::Group(_) => "Hay procesos activos en este grupo",
    };

    let dialog = modal_shell("edda-confirm-dialog", px(360.0), t)
        .p(space::xl())
        .gap(space::lg())
        .child(
            div()
                .text_size(text::xl())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.fg_hsla())
                .child(title),
        )
        .child(
            div()
                .text_size(text::md())
                .text_color(t.muted_hsla())
                .child("¿Quieres cerrarlo igualmente? (Enter para confirmar, Esc para cancelar)"),
        )
        .child(
            div()
                .flex()
                .justify_end()
                .gap(space::md())
                .pt(space::xs())
                .child(
                    action_button("edda-confirm-cancel", "Cancelar", ButtonTone::Neutral, t)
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
                    action_button("edda-confirm-ok", "Cerrar", ButtonTone::DangerSolid, t)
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
