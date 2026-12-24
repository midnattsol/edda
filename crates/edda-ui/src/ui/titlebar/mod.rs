//! Custom frameless window titlebar combining the tab strip, status pills, and window controls.

mod actions;
mod activity;
pub(crate) mod icons;
mod labels;
mod progress;
mod tab_strip;

use std::collections::HashMap;
use std::time::{Duration, Instant};

use gpui::{
    Context, EntityId, Hsla, IntoElement, ParentElement, Render, SharedString, Styled, WeakEntity,
    Window, div, px,
};

use crate::app::{BroadcastMode, EddaApp, RenameTarget, TabDrop, TabGroupId, TabSlot};
use crate::config::SessionPersistence;
use crate::i18n::Language;
use crate::pane::PaneId;
use crate::pty::{ProgressStatus, TitleActivity};
use crate::theme::{THEMES, Theme};
use crate::ui::ds::TITLEBAR_HEIGHT;
use crate::ui::text_input::TextInput;

use actions::render_status_pills;
#[cfg(not(target_os = "macos"))]
use actions::titlebar_window_controls;
#[cfg(not(target_os = "macos"))]
pub(crate) use actions::window_controls;
pub(crate) use tab_strip::drag_space;
use tab_strip::{GroupWidthKey, RenderedStripSlot, render_tab_strip_and_spacer};

#[derive(Clone, PartialEq)]
pub(crate) struct TitlebarGroupSnapshot {
    pub id: TabGroupId,
    pub name: String,
    pub color: Hsla,
    pub collapsed: bool,
    pub profile: Option<String>,
    pub protection_summary: edda::protection::GroupProtectionSummary,
    pub group_coverage: edda::execution::ExecutionCoverage,
    pub protection_tooltip: Option<SharedString>,
}

#[derive(Clone, PartialEq)]
pub(crate) struct TitlebarTabSnapshot {
    pub id: u64,
    pub group_id: Option<TabGroupId>,
    label: labels::TabLabel,
    pub pane_count: usize,
    pub keep_alive: bool,
    pub activity: TitleActivity,
    pub progress: Option<ProgressStatus>,
    pub is_collapsed: bool,
    pub protection: edda::protection::EffectiveProtection,
    pub coverage: edda::execution::ExecutionCoverage,
    pub protection_tooltip: Option<SharedString>,
}

#[derive(Debug, Clone)]
pub(crate) struct PaneCoverageSummary {
    pub headline: edda::execution::ExecutionCoverage,
    pub breakdown: edda::execution::CoveragePostureBreakdown,
    pub snapshot: edda::execution::SessionCoverageSnapshot,
    pub active_adapter: Option<String>,
    pub supervision_backend: &'static str,
}

fn supervision_backend_label(
    sup: Option<&std::sync::Arc<edda::process_supervision::ProcessSupervisor>>,
) -> &'static str {
    match sup.map(|s| s.backend_kind()) {
        Some(edda::process_supervision::SupervisionBackendKind::LinuxPidfd) => "Linux (pidfd)",
        Some(edda::process_supervision::SupervisionBackendKind::LinuxWaitFallback) => {
            "Linux (waitpid)"
        }
        Some(edda::process_supervision::SupervisionBackendKind::MacosKqueue) => "macOS (kqueue)",
        Some(edda::process_supervision::SupervisionBackendKind::WindowsJobObject) => {
            "Windows (Job Object)"
        }
        Some(edda::process_supervision::SupervisionBackendKind::PortableFallback) => "Portable",
        None => "—",
    }
}

pub(crate) fn summarize_coverage_snapshot(
    snapshot: edda::execution::SessionCoverageSnapshot,
    active_adapter: Option<String>,
    supervision_backend: &'static str,
) -> PaneCoverageSummary {
    let breakdown = edda::execution::aggregate_coverage_headline(&snapshot);
    PaneCoverageSummary {
        headline: breakdown.headline,
        breakdown,
        snapshot,
        active_adapter,
        supervision_backend,
    }
}

pub(crate) fn pane_coverage_summary(app: &EddaApp, pane_id: Option<PaneId>) -> PaneCoverageSummary {
    use edda::execution::{CoverageDomain, ExecutionCoverage};

    let target_pane = pane_id.or_else(|| app.active_pane_id());
    let session_id = app.pane_execution_session_id(target_pane);
    let mut snapshot = app.session_coverage_snapshot(target_pane);
    let reg_snap = app
        .execution_coordinator
        .coverage_registry()
        .snapshot(&session_id);
    for domain in CoverageDomain::ALL {
        let reg_cov = reg_snap.get(domain);
        if reg_cov != ExecutionCoverage::Unknown {
            let _ = snapshot.update(domain, reg_cov, "coverage registry");
        }
    }

    let active_adapter = edda::plugin_host::global_plugin_host()
        .adapters()
        .get_session(&session_id)
        .map(|s| s.adapter_id);

    summarize_coverage_snapshot(
        snapshot,
        active_adapter,
        supervision_backend_label(app.process_supervisor.as_ref()),
    )
}

pub(crate) fn coverage_tier_label(
    cov: edda::execution::ExecutionCoverage,
    lang: Language,
) -> &'static str {
    let s = crate::i18n::strings(lang);
    match cov {
        edda::execution::ExecutionCoverage::Enforced => s.cov_enforced,
        edda::execution::ExecutionCoverage::Cooperative => s.cov_cooperative,
        edda::execution::ExecutionCoverage::Observed => s.cov_observed,
        edda::execution::ExecutionCoverage::Degraded => s.cov_degraded,
        edda::execution::ExecutionCoverage::Unavailable => s.cov_unavailable,
        edda::execution::ExecutionCoverage::Unsupported => s.cov_unsupported,
        edda::execution::ExecutionCoverage::Unknown => s.cov_unknown,
    }
}

pub(crate) fn execution_coverage_tooltip(
    eff: edda::protection::EffectiveProtection,
    group_name: Option<&str>,
    cov: &PaneCoverageSummary,
    lang: Language,
) -> String {
    use edda::execution::ExecutionCoverage;

    let s = crate::i18n::strings(lang);
    let header = if eff.protected {
        protection_tooltip(eff, group_name, lang)
    } else {
        s.cov_off.to_owned()
    };
    let hint = if cov.breakdown.has_adapter_masking_risk {
        s.cov_tip_adapter_limited
    } else {
        match cov.headline {
            ExecutionCoverage::Degraded => s.cov_tip_degraded,
            ExecutionCoverage::Unavailable | ExecutionCoverage::Unknown => s.cov_tip_unknown,
            ExecutionCoverage::Unsupported | ExecutionCoverage::Observed => s.cov_tip_no_preexec,
            ExecutionCoverage::Cooperative => s.cov_tip_cooperative,
            ExecutionCoverage::Enforced => s.cov_tip_enforced,
        }
    };
    match cov.active_adapter.as_deref().filter(|id| !id.is_empty()) {
        Some(id) => format!("{header} · {id}\n{hint}"),
        None => format!("{header}\n{hint}"),
    }
}

pub(crate) fn protection_tooltip(
    eff: edda::protection::EffectiveProtection,
    group_name: Option<&str>,
    lang: Language,
) -> String {
    let s = crate::i18n::strings(lang);
    match eff.origin {
        edda::protection::ProtectionOrigin::GroupDefault => {
            let name = group_name
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .unwrap_or(s.mc_group_default);
            format!("{} '{name}'", s.prot_tip_group_prefix)
        }
        edda::protection::ProtectionOrigin::WorkspaceRule => s.prot_tip_workspace.to_owned(),
        edda::protection::ProtectionOrigin::MigratedProfile => s.prot_tip_migrated.to_owned(),
        edda::protection::ProtectionOrigin::TabOverride
        | edda::protection::ProtectionOrigin::None => s.prot_tip_tab.to_owned(),
    }
}

pub(crate) fn group_protection_tooltip(
    summary: edda::protection::GroupProtectionSummary,
    lang: Language,
) -> Option<String> {
    let s = crate::i18n::strings(lang);
    match summary {
        edda::protection::GroupProtectionSummary::None => None,
        edda::protection::GroupProtectionSummary::Full { total_tabs } => Some(format!(
            "{} {total_tabs} {}",
            s.prot_tip_group_full_prefix, s.prot_tip_group_full_suffix
        )),
        edda::protection::GroupProtectionSummary::Partial {
            protected_tabs,
            total_tabs,
        } => Some(format!(
            "{} {protected_tabs}/{total_tabs} {}",
            s.prot_tip_group_partial_prefix, s.prot_tip_group_partial_suffix
        )),
    }
}

impl TabSlot for TitlebarTabSnapshot {
    fn group_id(&self) -> Option<TabGroupId> {
        self.group_id
    }
}

#[derive(Clone)]
pub(crate) struct TitlebarSnapshot {
    pub app_entity_id: EntityId,
    pub theme: Theme,
    pub opacity_bits: u32,
    pub language: Language,
    settings_open: bool,
    pub new_tab_shortcut: String,
    pub persist_sessions: SessionPersistence,
    pub window_active: bool,
    pub active_tab: usize,
    pub tabs: Vec<TitlebarTabSnapshot>,
    pub groups: Vec<TitlebarGroupSnapshot>,
    pub renaming: Option<(RenameTarget, TextInput)>,
    pub broadcast: BroadcastMode,
    pub broadcast_group_color: Option<Hsla>,
    pub is_zoomed: bool,
    pub failed_exit: Option<(PaneId, i32)>,
    pub reduced_motion: bool,
}

impl PartialEq for TitlebarSnapshot {
    fn eq(&self, other: &Self) -> bool {
        self.app_entity_id == other.app_entity_id
            && self.theme.id == other.theme.id
            && self.theme.bg == other.theme.bg
            && self.theme.accent == other.theme.accent
            && self.opacity_bits == other.opacity_bits
            && self.language == other.language
            && self.settings_open == other.settings_open
            && self.new_tab_shortcut == other.new_tab_shortcut
            && self.persist_sessions == other.persist_sessions
            && self.window_active == other.window_active
            && self.active_tab == other.active_tab
            && self.tabs == other.tabs
            && self.groups == other.groups
            && self
                .renaming
                .as_ref()
                .map(|(t, i)| (*t, i.text.as_str(), i.cursor, i.anchor))
                == other
                    .renaming
                    .as_ref()
                    .map(|(t, i)| (*t, i.text.as_str(), i.cursor, i.anchor))
            && self.broadcast == other.broadcast
            && self.broadcast_group_color == other.broadcast_group_color
            && self.is_zoomed == other.is_zoomed
            && self.failed_exit == other.failed_exit
            && self.reduced_motion == other.reduced_motion
    }
}

impl TitlebarSnapshot {
    pub(crate) fn empty(app_entity_id: EntityId) -> Self {
        Self {
            app_entity_id,
            theme: THEMES[0],
            opacity_bits: 1.0f32.to_bits(),
            language: Language::default(),
            settings_open: false,
            new_tab_shortcut: String::new(),
            persist_sessions: SessionPersistence::Never,
            window_active: true,
            active_tab: 0,
            tabs: Vec::new(),
            groups: Vec::new(),
            renaming: None,
            broadcast: BroadcastMode::Off,
            broadcast_group_color: None,
            is_zoomed: false,
            failed_exit: None,
            reduced_motion: false,
        }
    }

    pub(crate) fn from_app(app: &EddaApp, cx: &Context<EddaApp>) -> Self {
        let t = app.theme();
        let lang = app.language();
        let groups = app
            .tab_groups
            .iter()
            .map(|g| {
                let summary = app.group_protection_summary(g.id);
                let protection_tooltip =
                    group_protection_tooltip(summary, lang).map(SharedString::from);
                let group_coverage = app
                    .tabs
                    .iter()
                    .filter(|tb| tb.group_id == Some(g.id))
                    .map(|tb| pane_coverage_summary(app, Some(tb.focused_pane)).headline)
                    .min_by_key(|c| c.strength_rank())
                    .unwrap_or(edda::execution::ExecutionCoverage::Unknown);
                TitlebarGroupSnapshot {
                    id: g.id,
                    name: g.name.clone(),
                    color: app.group_color(g, t),
                    collapsed: g.collapsed,
                    profile: g.profile.clone(),
                    protection_summary: summary,
                    protection_tooltip,
                    group_coverage,
                }
            })
            .collect();

        let labels = labels::tab_labels(app.tabs.iter().map(|tab| {
            let group_profile = tab
                .group_id
                .and_then(|id| app.tab_group(id))
                .and_then(|g| g.profile.as_deref());
            let profile = match app.profile_of(tab.focused_pane) {
                Some(id) if group_profile != Some(id) => Some(app.profile_label(id)),
                None if group_profile.is_some() => {
                    Some(crate::i18n::strings(lang).ctx_no_profile.to_owned())
                }
                _ => None,
            };
            let snap = app.snapshots.get(&tab.focused_pane);
            let program = tab
                .active_process
                .as_deref()
                .or_else(|| snap.map(|s| s.title.as_str()))
                .filter(|s| !s.is_empty())
                .unwrap_or("shell");
            labels::LabelSource {
                id: tab.id,
                profile,
                custom: tab.custom_title.as_deref(),
                cwd: snap.and_then(|s| s.cwd.as_ref()),
                program,
            }
        }));
        let tabs = app
            .tabs
            .iter()
            .zip(labels)
            .map(|(tab, label)| {
                let group_info = tab.group_id.and_then(|gid| app.tab_group(gid));
                let protection = app.tab_protection_for(tab);
                let cov = pane_coverage_summary(app, Some(tab.focused_pane));
                let protection_tooltip = protection.protected.then(|| {
                    SharedString::from(execution_coverage_tooltip(
                        protection,
                        group_info.map(|g| g.name.as_str()),
                        &cov,
                        lang,
                    ))
                });
                TitlebarTabSnapshot {
                    id: tab.id,
                    group_id: tab.group_id,
                    label,
                    pane_count: tab.root.leaf_count(),
                    keep_alive: tab.keep_alive,
                    activity: activity::status(tab),
                    progress: tab.progress,
                    is_collapsed: group_info.is_some_and(|g| g.collapsed),
                    protection,
                    coverage: cov.headline,
                    protection_tooltip,
                }
            })
            .collect();

        let broadcast_group_color = match app.broadcast {
            BroadcastMode::Group(g) => Some(crate::app::group_color(g, t)),
            _ => None,
        };
        let is_zoomed = app.tabs.get(app.active_tab).is_some_and(|tb| tb.zoomed);
        let failed_exit = app
            .settings_overlay
            .is_none()
            .then(|| app.active_pane_id())
            .flatten()
            .and_then(|pid| {
                let snap = app.snapshots.get(&pid)?;
                let code = snap.last_exit_code?;
                (code != 0 && !snap.exited).then_some((pid, code))
            });

        Self {
            app_entity_id: cx.entity_id(),
            theme: t,
            opacity_bits: app.window_opacity().to_bits(),
            language: app.language(),
            settings_open: app.settings_overlay.is_some(),
            new_tab_shortcut: crate::ui::format_shortcut(&app.config.keybindings.new_tab),
            persist_sessions: app.config.window.persist_sessions,
            window_active: app.is_window_active(),
            active_tab: app.active_tab,
            tabs,
            groups,
            renaming: app.renaming.clone(),
            broadcast: app.broadcast,
            broadcast_group_color,
            is_zoomed,
            failed_exit,
            reduced_motion: app.config.security.reduced_motion.is_reduced(),
        }
    }
}

pub struct TitlebarView {
    pub(super) app: WeakEntity<EddaApp>,
    pub(super) snapshot: TitlebarSnapshot,
    pub(super) tab_scroll: gpui::ScrollHandle,
    pub(super) sweep_start: Instant,
    pub(super) sweep_pending: bool,
    pub(super) hovered_tab: Option<u64>,
    pub(super) tab_drop_hint: Option<(u64, TabDrop)>,
    pub(super) last_visible_tab: Option<(u64, usize, u32)>,
    pub(in crate::ui::titlebar) group_slot_widths: HashMap<TabGroupId, (GroupWidthKey, f32)>,
    pub(in crate::ui::titlebar) rendered_slots: Vec<RenderedStripSlot>,
}

impl TitlebarView {
    pub(crate) fn new(app: WeakEntity<EddaApp>, app_entity_id: EntityId) -> Self {
        Self {
            app,
            snapshot: TitlebarSnapshot::empty(app_entity_id),
            tab_scroll: gpui::ScrollHandle::new(),
            sweep_start: Instant::now(),
            sweep_pending: false,
            hovered_tab: None,
            tab_drop_hint: None,
            last_visible_tab: None,
            group_slot_widths: HashMap::new(),
            rendered_slots: Vec::new(),
        }
    }

    pub(crate) fn apply_snapshot(&mut self, next: TitlebarSnapshot, cx: &mut Context<Self>) {
        if self.snapshot != next {
            self.snapshot = next;
            cx.notify();
        }
    }

    pub(super) fn schedule_tab_sweep(&mut self, delay: Duration, cx: &mut Context<Self>) {
        if self.sweep_pending || !self.snapshot.window_active {
            return;
        }
        self.sweep_pending = true;
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(delay).await;
            let _ = this.update(cx, |view, cx| {
                view.sweep_pending = false;
                if view.snapshot.window_active {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(super) fn tab_group(&self, id: TabGroupId) -> Option<&TitlebarGroupSnapshot> {
        self.snapshot.groups.iter().find(|g| g.id == id)
    }
}

impl Render for TitlebarView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let width: f32 = window.viewport_size().width.into();
        let t = self.snapshot.theme;
        let op = f32::from_bits(self.snapshot.opacity_bits);
        let mut bar = div()
            .h(px(TITLEBAR_HEIGHT))
            .w_full()
            .bg(t.bar_hsla().blend(t.bg_hsla().opacity(0.3)).opacity(op))
            .flex_shrink_0()
            .flex()
            .items_center();

        #[cfg(target_os = "macos")]
        {
            bar = bar.child(div().w(px(78.0)).h_full().flex_shrink_0());
        }

        if self.snapshot.settings_open {
            bar = bar.child(tab_strip::drag_space_for_titlebar(self.app.clone(), cx));
        } else {
            let (tabs_row, drag_spacer) = render_tab_strip_and_spacer(self, width, cx);
            let status_pills = render_status_pills(&self.snapshot, width, self.app.clone(), cx);

            bar = bar.child(tabs_row).child(drag_spacer).child(status_pills);
        }

        #[cfg(not(target_os = "macos"))]
        {
            bar = bar.child(titlebar_window_controls(width, t, self.app.clone()));
        }

        bar
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use edda::execution::{CoverageDomain, ExecutionCoverage, SessionCoverageSnapshot};

    #[test]
    fn active_adapter_never_masks_unavailable_or_degraded_os_domains() {
        let mut snap = SessionCoverageSnapshot::default();
        let _ = snap.update(
            CoverageDomain::CommandExec,
            ExecutionCoverage::Cooperative,
            "adapter",
        );
        let _ = snap.update(
            CoverageDomain::ToolCall,
            ExecutionCoverage::Cooperative,
            "adapter",
        );
        let _ = snap.update(
            CoverageDomain::FileSystem,
            ExecutionCoverage::Unavailable,
            "no landlock",
        );
        let _ = snap.update(
            CoverageDomain::Network,
            ExecutionCoverage::Unavailable,
            "no net sandbox",
        );
        let _ = snap.update(
            CoverageDomain::ProcessTree,
            ExecutionCoverage::Degraded,
            "waitpid",
        );
        let _ = snap.update(
            CoverageDomain::CredentialAccess,
            ExecutionCoverage::Observed,
            "env redact",
        );

        let cov = summarize_coverage_snapshot(snap, Some("claude-code".into()), "linux_waitpid");

        assert_ne!(cov.headline, ExecutionCoverage::Cooperative);
        assert_ne!(cov.headline, ExecutionCoverage::Enforced);
        assert!(matches!(
            cov.headline,
            ExecutionCoverage::Unavailable | ExecutionCoverage::Degraded
        ));
        assert!(cov.breakdown.has_adapter_masking_risk);
        assert!(
            cov.breakdown
                .unavailable_domains
                .contains(&CoverageDomain::FileSystem)
        );
        assert!(
            cov.breakdown
                .degraded_domains
                .contains(&CoverageDomain::ProcessTree)
        );

        let eff = edda::protection::EffectiveProtection {
            protected: true,
            origin: edda::protection::ProtectionOrigin::TabOverride,
            override_mode: edda::protection::ProtectionOverride::Inherit,
        };
        let tip_en = execution_coverage_tooltip(eff, None, &cov, Language::En);
        assert!(tip_en.contains("claude-code"));
        assert_eq!(tip_en.lines().count(), 2);
        assert!(!tip_en.contains("linux_waitpid"));
        assert!(tip_en.contains(crate::i18n::strings(Language::En).cov_tip_adapter_limited));

        let tip_es = execution_coverage_tooltip(eff, None, &cov, Language::Es);
        assert!(tip_es.contains(crate::i18n::strings(Language::Es).cov_tip_adapter_limited));
    }
}
