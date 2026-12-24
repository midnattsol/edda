//! Secure Authorization Modal for Protected Mode paste, broadcast opt-in, stop, and policy hooks.

use std::time::Instant;

use edda::execution::{
    ConfirmationDisplayMetadata, CoveragePostureBreakdown, ExecutionAction, ExecutionCoverage,
    ExecutionDecision, ExecutionHookKind,
};
use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, div, px,
};

use crate::app::{
    EddaApp, PendingProtectionAction, PendingProtectionConfirm, PendingProtectionKind,
};
use crate::i18n::{Language, strings};
use crate::pane::PaneId;
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::{
    ButtonTone, ShieldVariant, modal_backdrop, modal_shell, shield_badge, shield_indicator, space,
    text,
};

pub(crate) fn is_cancel_focused(confirm_focused: bool) -> bool {
    !confirm_focused
}

pub(crate) fn should_warn_weak_coverage(coverage: ExecutionCoverage) -> bool {
    !coverage.can_block_pre_exec()
}

pub(crate) fn should_animate_for_preference(pref: edda::protection::MotionPreference) -> bool {
    !pref.is_reduced()
}

pub(crate) fn should_animate_protection_modal(app: &EddaApp) -> bool {
    should_animate_for_preference(app.config.security.reduced_motion)
}

mod model;
mod render;
pub(crate) use model::*;
pub use render::render_protection_confirm;
#[cfg(test)]
mod tests;

fn severity_badge_label(sev: ModalSeverity, lang: Language) -> &'static str {
    let s = strings(lang);
    match sev {
        ModalSeverity::Critical => s.prot_sev_critical,
        ModalSeverity::High => s.prot_sev_high,
        ModalSeverity::Medium => s.prot_sev_medium,
        ModalSeverity::Low => s.prot_sev_low,
    }
}

fn paste_explanation(pending: &PendingProtectionConfirm, lang: Language) -> Option<&'static str> {
    let s = strings(lang);
    if pending.has_control_chars {
        Some(s.prot_paste_control)
    } else if pending.byte_len > edda::policy::PASTE_PRESCAN_MAX_BYTES {
        Some(s.prot_paste_limit)
    } else if pending.line_count > 1 {
        Some(s.prot_paste_multiline)
    } else {
        None
    }
}

fn paste_details(
    app: &EddaApp,
    pending: &PendingProtectionConfirm,
    model: &ProtectionModalModel,
    t: Theme,
) -> gpui::Div {
    let lang = app.language();
    let s = strings(lang);
    let row = |label: &'static str, value: String| {
        div()
            .flex()
            .items_center()
            .justify_between()
            .flex_wrap()
            .gap(space::sm())
            .border_t_1()
            .border_color(t.border_hsla())
            .py(space::md())
            .child(label)
            .child(
                div()
                    .text_size(text::xl())
                    .text_color(t.fg_hsla())
                    .child(value),
            )
    };
    let mut details = div()
        .flex()
        .flex_col()
        .flex_shrink_0()
        .child(row(s.prot_paste_source, s.prot_paste_clipboard.to_owned()));
    let lines = pending.line_count;
    if lines < edda::policy::PASTE_PRESCAN_MAX_LINES
        && pending.byte_len <= edda::policy::PASTE_PRESCAN_MAX_BYTES
    {
        let count = match (lang, lines) {
            (Language::Es, 1) => "1 línea".to_owned(),
            (Language::Es, _) => format!("{lines} líneas"),
            (Language::En, 1) => "1 line".to_owned(),
            (Language::En, _) => format!("{lines} lines"),
        };
        details = details.child(row(s.prot_paste_content, count));
    }
    if model.profile != "—" {
        let name = app
            .config
            .profiles
            .get(&model.profile)
            .map_or(&model.profile, |p| &p.name);
        details = details.child(row(
            s.prot_meta_profile,
            edda_security_core::redact::redact_secrets(name).0,
        ));
    }
    let plugins = model
        .plugins
        .iter()
        .map(String::as_str)
        .filter(|id| !matches!(*id, "host" | "host:write_confirm"))
        .collect::<Vec<_>>();
    if !plugins.is_empty() {
        details = details.child(row(s.prot_meta_plugin, plugins.join(", ")));
    }
    details
}

fn meta_kv_cell(label: &str, value: String, t: Theme) -> gpui::Div {
    div()
        .min_w(px(138.0))
        .flex()
        .flex_col()
        .gap(px(1.0))
        .child(
            div()
                .text_size(text::lg())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(t.muted_hsla())
                .child(SharedString::from(label.to_owned())),
        )
        .child(
            div()
                .min_w_0()
                .truncate()
                .text_size(text::xl())
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.fg_hsla())
                .child(SharedString::from(value)),
        )
}

pub(crate) fn format_expiration_countdown(
    expires_at: Instant,
    now: Instant,
    lang: Language,
) -> String {
    let s = strings(lang);
    if now >= expires_at {
        s.prot_meta_expired.to_owned()
    } else {
        let secs = expires_at.saturating_duration_since(now).as_secs().max(1);
        format!("{secs}s")
    }
}

fn pending_hook_names(pending: &PendingProtectionConfirm) -> Vec<&'static str> {
    let mut hooks = Vec::new();
    match &pending.action {
        PendingProtectionAction::ApplyProtectionChange { .. } => {
            hooks.push("before_protection_change");
        }
        PendingProtectionAction::EnableBroadcastProtected { .. }
        | PendingProtectionAction::EnableMcBroadcastProtected { .. } => {
            hooks.push("before_broadcast");
        }
        PendingProtectionAction::MissionControlStop { .. } => {
            hooks.push("before_command");
        }
        PendingProtectionAction::WriteBytes {
            source, send_cr, ..
        } => {
            match source {
                edda::policy::WriteSource::AgentGrant
                | edda::policy::WriteSource::AgentProposal => {
                    hooks.push("before_agent_write");
                }
                edda::policy::WriteSource::ControlApi | edda::policy::WriteSource::Mcp => {
                    hooks.push("before_external_write");
                }
                edda::policy::WriteSource::Broadcast => {
                    hooks.push("before_broadcast");
                }
                _ => {
                    if matches!(pending.kind, PendingProtectionKind::BroadcastWrite) {
                        hooks.push("before_broadcast");
                    } else {
                        hooks.push("before_paste");
                    }
                }
            }
            if *send_cr {
                hooks.push("before_command");
            }
        }
    }
    hooks
}

pub(crate) fn origin_label(
    origin: edda::protection::ProtectionOrigin,
    lang: Language,
) -> &'static str {
    let s = strings(lang);
    match origin {
        edda::protection::ProtectionOrigin::TabOverride
        | edda::protection::ProtectionOrigin::None => s.prot_origin_tab,
        edda::protection::ProtectionOrigin::GroupDefault => s.prot_origin_group,
        edda::protection::ProtectionOrigin::WorkspaceRule => s.prot_origin_workspace,
        edda::protection::ProtectionOrigin::MigratedProfile => s.prot_origin_migrated,
    }
}

fn pane_display_title(app: &EddaApp, pane_id: PaneId) -> String {
    app.tabs
        .iter()
        .find(|t| t.root.contains(pane_id))
        .and_then(|t| {
            t.custom_title.clone().or_else(|| {
                app.snapshots
                    .get(&pane_id)
                    .map(|s| s.title.clone())
                    .filter(|s| !s.is_empty())
            })
        })
        .unwrap_or_else(|| format!("Pane #{}", pane_id.0))
}

pub(crate) fn protection_dialog_max_width(viewport_width: f32) -> f32 {
    (viewport_width - 24.0).clamp(280.0, 464.0)
}

pub(crate) fn protection_dialog_max_height(viewport_height: f32) -> f32 {
    (viewport_height - 24.0).clamp(220.0, 680.0)
}
