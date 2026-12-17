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
    coverage: edda::execution::ExecutionCoverage,
    mono_font: SharedString,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let s = strings(lang);
    let accent = if proposal.is_protected {
        t.danger_hsla()
    } else {
        t.warning_hsla()
    };
    let who = proposal.agent_name.as_deref().unwrap_or(s.agent_fallback);
    let header_label = match proposal.reason.as_deref().filter(|r| !r.trim().is_empty()) {
        Some(reason) => format!("⚡ {} ({who}) · {reason}", s.proposal_prefix),
        None => format!("⚡ {} ({who})", s.proposal_prefix),
    };
    let prot_badge = proposal.is_protected.then(|| {
        format!(
            "{} · {}",
            s.prot_badge_label,
            super::protection_confirm::origin_label(proposal.protection_origin, lang)
        )
    });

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
        .border_color(accent.opacity(0.85))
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
                        .flex()
                        .items_center()
                        .gap(space::sm())
                        .min_w_0()
                        .children(prot_badge.map(|lbl| {
                            div()
                                .flex_shrink_0()
                                .px(space::sm())
                                .py(space::xxs())
                                .rounded(radius::sm())
                                .bg(t.danger_hsla().opacity(0.18))
                                .border_1()
                                .border_color(t.danger_hsla().opacity(0.55))
                                .flex()
                                .items_center()
                                .gap(space::xs())
                                .text_size(text::xxs())
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(t.danger_hsla())
                                .child(crate::ui::ds::shield_indicator(
                                    ("edda-proposal-shield", pane_id.0),
                                    crate::ui::ds::ShieldVariant::from_posture(true, coverage),
                                    12.0,
                                    false,
                                    lang,
                                    t,
                                ))
                                .child(SharedString::from(lbl))
                        }))
                        .child(
                            div()
                                .min_w_0()
                                .truncate()
                                .text_size(text::xs())
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(accent)
                                .child(SharedString::from(header_label)),
                        ),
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
