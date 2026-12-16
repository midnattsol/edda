//! Floating 1-click approval bar for AI agent command proposals (`propose_send`).

use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement, SharedString,
    Styled, div, px,
};

use crate::app::{EddaApp, PaneProposal};
use crate::i18n::{Language, strings};
use crate::pane::PaneId;
use crate::theme::Theme;
use crate::ui::ds::{ButtonTone, action_button, radius, shadow, space, text};

pub fn render_proposal_bar(
    pane_id: PaneId,
    proposal: &PaneProposal,
    mono_font: SharedString,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let s = strings(lang);
    let amber = t.warning_hsla();
    let who = proposal.agent_name.as_deref().unwrap_or(s.agent_fallback);
    let header_label = match proposal.reason.as_deref().filter(|r| !r.trim().is_empty()) {
        Some(reason) => format!("⚡ {} ({who}) · {reason}", s.proposal_prefix),
        None => format!("⚡ {} ({who})", s.proposal_prefix),
    };

    div()
        .id("edda-proposal-bar")
        .occlude()
        .absolute()
        .bottom(px(14.0))
        .left(space::xl())
        .right(space::xl())
        .px(space::lg())
        .py(space::md())
        .rounded(radius::lg())
        .bg(t.bar_hsla())
        .border_1()
        .border_color(amber.opacity(0.85))
        .shadow(shadow::toast())
        .flex()
        .items_center()
        .justify_between()
        .gap(space::lg())
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
        .child(
            div()
                .flex_1()
                .min_w(px(0.0))
                .flex()
                .flex_col()
                .gap(space::xs())
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .text_size(text::xs())
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(amber)
                        .child(SharedString::from(header_label)),
                )
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .px(space::md())
                        .py(space::xs())
                        .rounded(radius::md())
                        .bg(t.bg_hsla())
                        .border_1()
                        .border_color(t.border_hsla())
                        .font_family(mono_font)
                        .text_size(text::base())
                        .text_color(t.fg_hsla())
                        .child(SharedString::from(proposal.text.trim().to_owned())),
                ),
        )
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(space::md())
                .child(
                    action_button(
                        "edda-proposal-approve",
                        s.proposal_run_btn,
                        ButtonTone::Success,
                        t,
                    )
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.approve_pane_proposal(pane_id, cx);
                            window.focus(&this.focus, cx);
                        }),
                    ),
                )
                .child(
                    action_button(
                        "edda-proposal-reject",
                        s.proposal_discard_btn,
                        ButtonTone::Danger,
                        t,
                    )
                    .px(space::md())
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.reject_pane_proposal(pane_id, cx);
                            window.focus(&this.focus, cx);
                        }),
                    ),
                ),
        )
}
