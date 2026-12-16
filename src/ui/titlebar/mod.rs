//! Custom frameless window titlebar combining the tab strip, status pills, and window controls.

mod actions;
mod activity;
pub(crate) mod icons;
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
}

#[derive(Clone, PartialEq)]
pub(crate) struct TitlebarTabSnapshot {
    pub id: u64,
    pub group_id: Option<TabGroupId>,
    pub title: SharedString,
    pub pane_count: usize,
    pub keep_alive: bool,
    pub activity: TitleActivity,
    pub progress: Option<ProgressStatus>,
    pub is_collapsed: bool,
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
}

impl PartialEq for TitlebarSnapshot {
    fn eq(&self, other: &Self) -> bool {
        self.app_entity_id == other.app_entity_id
            && self.theme.id == other.theme.id
            && self.theme.bg == other.theme.bg
            && self.theme.accent == other.theme.accent
            && self.opacity_bits == other.opacity_bits
            && self.language == other.language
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
    }
}

impl TitlebarSnapshot {
    pub(crate) fn empty(app_entity_id: EntityId) -> Self {
        Self {
            app_entity_id,
            theme: THEMES[0],
            opacity_bits: 1.0f32.to_bits(),
            language: Language::default(),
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
        }
    }

    pub(crate) fn from_app(app: &EddaApp, cx: &Context<EddaApp>) -> Self {
        let t = app.theme();
        let groups = app
            .tab_groups
            .iter()
            .map(|g| TitlebarGroupSnapshot {
                id: g.id,
                name: g.name.clone(),
                color: app.group_color(g, t),
                collapsed: g.collapsed,
                profile: g.profile.clone(),
            })
            .collect();

        let tabs = app
            .tabs
            .iter()
            .map(|tab| {
                let group_info = tab.group_id.and_then(|gid| app.tab_group(gid));
                let base_title = tab
                    .custom_title
                    .as_deref()
                    .or(tab.active_process.as_deref())
                    .or_else(|| {
                        app.snapshots
                            .get(&tab.focused_pane)
                            .map(|s| s.title.as_str())
                    })
                    .unwrap_or("shell");
                let title = match app.profile_of(tab.focused_pane) {
                    Some(id)
                        if group_info.and_then(|g| g.profile.as_deref()) == Some(id)
                            && app.config.profiles.get(id).is_some_and(|p| p.production) =>
                    {
                        SharedString::from(format!("PROD · {base_title}"))
                    }
                    Some(id) if group_info.and_then(|g| g.profile.as_deref()) != Some(id) => {
                        SharedString::from(format!("{} · {base_title}", app.profile_label(id)))
                    }
                    None if group_info.is_some_and(|g| g.profile.is_some()) => {
                        SharedString::from(format!(
                            "{} · {base_title}",
                            crate::i18n::strings(app.language()).ctx_no_profile
                        ))
                    }
                    _ => SharedString::from(base_title.to_owned()),
                };
                TitlebarTabSnapshot {
                    id: tab.id,
                    group_id: tab.group_id,
                    title,
                    pane_count: tab.root.leaf_count(),
                    keep_alive: tab.keep_alive,
                    activity: activity::status(tab),
                    progress: tab.progress,
                    is_collapsed: group_info.is_some_and(|g| g.collapsed),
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
        let (tabs_row, drag_spacer) = render_tab_strip_and_spacer(self, width, cx);
        let status_pills = render_status_pills(&self.snapshot, width, self.app.clone(), cx);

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

        bar = bar.child(tabs_row).child(drag_spacer).child(status_pills);

        #[cfg(not(target_os = "macos"))]
        {
            bar = bar.child(titlebar_window_controls(width, t, self.app.clone()));
        }

        bar
    }
}
