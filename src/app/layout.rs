//! Pane layout geometry, cell measurement, HiDPI hit-testing, and snapshot publishing.

use std::collections::HashMap;
use std::time::Instant;

use gpui::{App, ClipboardItem, Context, Pixels, Point, SharedString, Window, font, px};

use crate::pane::{PaneId, PaneNode, SplitAxis, SplitId};
use crate::pty::{PaneActivity, ProgressStatus, PtySession};

use super::{EddaApp, TITLEBAR_HEIGHT, Tab, TabGroup, TmuxPendingCmd};

pub(super) const PT_TO_PX: f32 = 96.0 / 72.0;
const MAX_IDLE_TITLE_SCANS: usize = 8;

pub(super) fn terminal_font(requested: &str, cx: &App) -> SharedString {
    choose_font(requested, &cx.text_system().all_font_names()).into()
}

fn choose_font(requested: &str, installed: &[String]) -> String {
    [
        requested,
        "Menlo",
        "Cascadia Mono",
        "Consolas",
        "DejaVu Sans Mono",
        "Liberation Mono",
        "Noto Sans Mono",
        "Ubuntu Mono",
        "Courier New",
    ]
    .into_iter()
    .find_map(|name| installed.iter().find(|f| f.eq_ignore_ascii_case(name)))
    .or_else(|| {
        installed
            .iter()
            .find(|f| f.to_ascii_lowercase().contains("mono"))
    })
    .cloned()
    .unwrap_or_else(|| "monospace".to_owned())
}

pub(super) fn measure_cell_width(family: &str, size_px: f32, cx: &App) -> f32 {
    let font_id = cx
        .text_system()
        .resolve_font(&font(SharedString::from(family.to_owned())));
    let width = f32::from(cx.text_system().layout_width(font_id, px(size_px), '0'));
    if width > 3.0 && width < 60.0 {
        width
    } else {
        size_px * 0.6
    }
}

/// Each window owns its throttle. A job can finish during a slow OS scan.
#[derive(Default)]
pub(super) struct ProcessScan {
    last: Option<Instant>,
    running: bool,
    pending: bool,
    cursor: usize,
}

pub(super) fn make_sync_key(
    layout_version: u64,
    vp_w: f32,
    vp_h: f32,
    is_max: bool,
    scale_factor: f32,
) -> (u64, u32, u32, bool, u32) {
    (
        layout_version,
        vp_w.to_bits(),
        vp_h.to_bits(),
        is_max,
        scale_factor.to_bits(),
    )
}

pub(super) fn select_process_scan_indices(
    tabs: &[Tab],
    active_tab: usize,
    tab_groups: &[TabGroup],
    mission_control_open: bool,
    cursor: &mut usize,
) -> Vec<usize> {
    let len = tabs.len();
    if len == 0 {
        *cursor = 0;
        return Vec::new();
    }
    let is_collapsed = |tab: &Tab| -> bool {
        tab.group_id
            .and_then(|gid| tab_groups.iter().find(|g| g.id == gid))
            .is_some_and(|g| g.collapsed)
    };
    let mut selected = Vec::new();
    let mut seen = vec![false; len];

    for (idx, tab) in tabs.iter().enumerate() {
        if tab.custom_title.is_some() {
            continue;
        }
        let is_priority = idx == active_tab
            || tab.is_working
            || tab.title_activity != crate::pty::TitleActivity::Idle
            || tab.progress.is_some()
            || tab.needs_attention
            || tab.active_process.is_some()
            || mission_control_open;
        if is_priority {
            selected.push(idx);
            seen[idx] = true;
        }
    }

    if !mission_control_open {
        let start = *cursor % len;
        let mut scanned_idle = 0usize;
        let mut offset = 0usize;
        while offset < len && scanned_idle < MAX_IDLE_TITLE_SCANS {
            let idx = (start + offset) % len;
            offset += 1;
            if seen[idx] {
                continue;
            }
            let tab = &tabs[idx];
            if tab.custom_title.is_some() || is_collapsed(tab) {
                continue;
            }
            selected.push(idx);
            seen[idx] = true;
            scanned_idle += 1;
        }
        *cursor = (start + offset) % len;
    }

    selected
}

impl ProcessScan {
    fn start(&mut self, now: Instant, working_changed: bool) -> bool {
        self.pending |= working_changed;
        if self.running
            || (!self.pending
                && self.last.is_some_and(|last| {
                    now.duration_since(last) < std::time::Duration::from_millis(1500)
                }))
        {
            return false;
        }
        self.pending = false;
        self.running = true;
        self.last = Some(now);
        true
    }

    fn finish(&mut self) -> bool {
        self.running = false;
        self.pending
    }
}

impl EddaApp {
    pub(super) fn refresh_visible_snapshots(&mut self) {
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        let panes = &self.panes;
        let snapshots = &mut self.snapshots;
        let mut refresh_one = |id: PaneId| {
            if let Some(session) = panes.get(&id)
                && let Some(snap) = session.take_ready_snapshot()
            {
                snapshots.insert(id, std::sync::Arc::new(snap));
            }
        };
        if tab.zoomed {
            refresh_one(tab.focused_pane);
        } else {
            tab.root.for_each_leaf(&mut refresh_one);
        }
    }

    fn scan_process_titles(&mut self, cx: &mut Context<Self>) {
        let indices = select_process_scan_indices(
            &self.tabs,
            self.active_tab,
            &self.tab_groups,
            self.mission_control.is_some(),
            &mut self.proc_scan.cursor,
        );
        #[cfg(target_os = "linux")]
        let targets: Vec<(usize, PaneId, Option<u32>)> = indices
            .into_iter()
            .filter_map(|idx| {
                let tab = self.tabs.get(idx)?;
                (tab.custom_title.is_none()).then(|| {
                    let pid = self
                        .panes
                        .get(&tab.focused_pane)
                        .and_then(|s| s.shell_pid());
                    (idx, tab.focused_pane, pid)
                })
            })
            .collect();
        #[cfg(not(target_os = "linux"))]
        let selected_indices = indices;
        cx.spawn(async move |this, cx| {
            let results = cx
                .background_executor()
                .spawn(async move {
                    #[cfg(target_os = "linux")]
                    {
                        targets
                            .into_iter()
                            .map(|(idx, pane_id, pid_opt)| {
                                let next = pid_opt.and_then(|pid| {
                                    let (comm, cmdline) = crate::pty::linux_foreground_child(pid)?;
                                    Some(
                                        crate::app::agent_tools::looks_like_agent_label(&cmdline)
                                            .map(str::to_owned)
                                            .unwrap_or(comm),
                                    )
                                });
                                (idx, pane_id, next)
                            })
                            .collect::<Vec<_>>()
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        crate::platform::ProcessTreeSnapshot::capture()
                    }
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                if app.proc_scan.finish() {
                    // Ignore a stale result and refresh once for all intervening changes.
                    let _ = app.wake_tx.try_send(());
                    return;
                }
                let mut changed = false;
                #[cfg(target_os = "linux")]
                for (idx, pane_id, next) in results {
                    if let Some(tab) = app.tabs.get_mut(idx)
                        && tab.custom_title.is_none()
                        && tab.focused_pane == pane_id
                        && tab.active_process != next
                    {
                        tab.active_process = next;
                        changed = true;
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let tree = results;
                    let updates: Vec<(usize, PaneId, Option<String>)> = selected_indices
                        .into_iter()
                        .filter_map(|idx| {
                            let tab = app.tabs.get(idx)?;
                            let next = tab
                                .custom_title
                                .is_none()
                                .then(|| {
                                    app.detect_pane_process(tab.focused_pane, None, &tree)
                                        .filter(|(name, agent)| {
                                            *agent || !crate::pty::is_shell_helper(name)
                                        })
                                        .map(|(name, _)| name)
                                })
                                .flatten();
                            Some((idx, tab.focused_pane, next))
                        })
                        .collect();
                    for (idx, pane_id, next) in updates {
                        if let Some(tab) = app.tabs.get_mut(idx)
                            && tab.focused_pane == pane_id
                            && tab.active_process != next
                        {
                            tab.active_process = next;
                            changed = true;
                        }
                    }
                }
                if changed {
                    app.sync_titlebar(cx);
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Publish only the visible terminal panes or Mission Control cards.
    pub(super) fn publish_ready_snapshots(&mut self, cx: &mut Context<Self>) -> (bool, bool, bool) {
        let mut published = false;
        let mut titlebar_dirty = false;
        let mut still_pending = false;
        let mut any_working = false;

        if self.process_tmux_events(cx) {
            published = true;
            titlebar_dirty = true;
        }

        if let Some((_, expires)) = &self.toast
            && Instant::now() >= *expires
        {
            self.toast = None;
            published = true;
        }

        let notify_threshold = self.config.terminal.notify_long_command_secs;
        let mut pending_notifications: Vec<(String, u64)> = Vec::new();
        let mut osc52_payload: Option<String> = None;

        let active_id = self.active_pane_id();
        let prev_cursor = active_id.and_then(|id| self.snapshots.get(&id)).map(|s| {
            (
                s.cursor_visible,
                s.cursor_shape,
                s.cursor_blinking,
                s.cursor_row,
                s.cursor_col,
            )
        });

        let mut input_failed = false;
        let mut working_changed = false;
        let active_tab = self.active_tab;
        for (tab_idx, tab) in self.tabs.iter_mut().enumerate() {
            let mut tab_working = false;
            let mut title_activity = crate::pty::TitleActivity::Idle;
            let was_attention = tab.needs_attention;
            let mut tab_attention = tab.needs_attention;
            let mut tab_progress: Option<ProgressStatus> = None;
            let mut max_work_secs = 0u64;
            let panes = &self.panes;
            tab.root.for_each_leaf(&mut |pane_id| {
                if let Some(session) = panes.get(&pane_id) {
                    input_failed |= session.take_input_failure();
                    let progress = session.progress();
                    tab_progress = merge_progress(tab_progress, progress);
                    let activity = session.activity_state();
                    title_activity = title_activity.max(session.title_activity(
                        tab_idx == active_tab,
                        activity,
                        progress,
                        self.snapshots.get(&pane_id).map(|s| s.as_ref()),
                    ));
                    if let Some(clip) = session.take_osc52_clipboard() {
                        osc52_payload = Some(clip);
                    }
                    if session.take_bell() && tab_idx != active_tab {
                        tab_attention = true;
                    }
                    match activity {
                        PaneActivity::Working => {
                            tab_working = true;
                            any_working = true;
                        }
                        PaneActivity::NeedsAttention => {
                            if tab_idx != active_tab {
                                tab_attention = true;
                                max_work_secs =
                                    max_work_secs.max(session.last_work_duration_secs());
                            } else {
                                session.acknowledge_attention();
                            }
                        }
                        PaneActivity::Idle => {}
                    }
                }
            });
            if tab_idx == active_tab {
                tab_attention = false;
            }
            if !was_attention
                && tab_attention
                && notify_threshold > 0
                && max_work_secs >= notify_threshold
            {
                let label = tab
                    .custom_title
                    .clone()
                    .or_else(|| {
                        self.snapshots
                            .get(&tab.focused_pane)
                            .map(|s| s.title.clone())
                    })
                    .unwrap_or_else(|| "Edda".to_owned());
                pending_notifications.push((label, max_work_secs));
            }
            any_working |=
                tab_idx != active_tab && title_activity == crate::pty::TitleActivity::Working;
            if tab.title_activity != title_activity
                || tab.is_working != tab_working
                || tab.needs_attention != tab_attention
                || tab.progress != tab_progress
            {
                if tab.is_working != tab_working {
                    working_changed = true;
                }
                tab.title_activity = title_activity;
                tab.is_working = tab_working;
                tab.needs_attention = tab_attention;
                tab.progress = tab_progress;
                published = true;
                titlebar_dirty = true;
            }
        }

        if (published || working_changed || self.proc_scan.pending)
            && self.tabs.iter().any(|tab| tab.custom_title.is_none())
            && self.proc_scan.start(Instant::now(), working_changed)
        {
            self.scan_process_titles(cx);
        }

        if input_failed {
            let message = crate::i18n::strings(self.language()).pty_input_failed;
            self.show_toast(message.to_owned(), cx);
        }
        if let Some(clip) = osc52_payload {
            cx.write_to_clipboard(ClipboardItem::new_string(clip));
        }
        if !pending_notifications.is_empty() {
            let s = crate::i18n::strings(self.language());
            for (label, secs) in pending_notifications {
                crate::platform::send_desktop_notification(
                    "Edda",
                    &format!(
                        "{} «{label}» {} ({secs}s)",
                        s.notify_tab_prefix, s.notify_tab_finished
                    ),
                );
            }
        }

        let filter_pane_id = self
            .live_filter
            .as_ref()
            .filter(|f| !f.input.text.trim().is_empty())
            .map(|f| f.pane_id);
        let mut filter_pane_updated = false;
        let active_pane = self.active_pane_id();
        if let Some(mc) = &self.mission_control {
            for &id in &mc.preview_panes {
                let Some(session) = self.panes.get(&id) else {
                    continue;
                };
                if let Some(snap) = session.take_ready_snapshot() {
                    if active_pane == Some(id) {
                        titlebar_dirty |= self.snapshots.get(&id).is_none_or(|old| {
                            old.title != snap.title
                                || old.last_exit_code != snap.last_exit_code
                                || old.exited != snap.exited
                        });
                    }
                    self.snapshots.insert(id, std::sync::Arc::new(snap));
                    published = true;
                } else if session.is_dirty() {
                    still_pending = true;
                }
            }
        } else if let Some(tab) = self.tabs.get(self.active_tab) {
            let focused_pane = tab.focused_pane;
            let panes = &self.panes;
            let snapshots = &mut self.snapshots;
            let mut publish_one = |id: PaneId| {
                if let Some(session) = panes.get(&id) {
                    if let Some(snap) = session.take_ready_snapshot() {
                        if id == focused_pane {
                            titlebar_dirty |= snapshots.get(&id).is_none_or(|old| {
                                old.title != snap.title
                                    || old.last_exit_code != snap.last_exit_code
                                    || old.exited != snap.exited
                            });
                        }
                        // The live filter replaces the terminal canvas. Repaint only
                        // when its results or visible metadata actually change.
                        if filter_pane_id == Some(id) {
                            filter_pane_updated = true;
                            published |= snapshots.get(&id).is_none_or(|old| {
                                old.title != snap.title
                                    || old.exited != snap.exited
                                    || old.lines.len() != snap.lines.len()
                            });
                        } else {
                            published = true;
                        }
                        snapshots.insert(id, std::sync::Arc::new(snap));
                    } else if session.is_dirty() {
                        still_pending = true;
                    }
                }
            };
            if tab.zoomed {
                publish_one(tab.focused_pane);
            } else {
                tab.root.for_each_leaf(&mut publish_one);
            }
        }

        if filter_pane_updated
            && let Some(filter) = self.live_filter.as_ref()
            && !filter.regex_error
            && !filter.input.text.trim().is_empty()
        {
            let now = std::time::Instant::now();
            let elapsed_ms = self
                .last_live_filter_at
                .map_or(u128::MAX, |prev| now.duration_since(prev).as_millis());
            if elapsed_ms >= 80 {
                self.live_filter_trailing_task = None;
                self.run_live_filter_async(false, cx);
            } else if self.live_filter_trailing_task.is_none() {
                let remaining = std::time::Duration::from_millis((80 - elapsed_ms) as u64);
                self.live_filter_trailing_task = Some(cx.spawn(async move |this, cx| {
                    cx.background_executor().timer(remaining).await;
                    let _ = this.update(cx, |app, cx| {
                        app.live_filter_trailing_task = None;
                        if app
                            .live_filter
                            .as_ref()
                            .is_some_and(|f| !f.regex_error && !f.input.text.trim().is_empty())
                        {
                            app.run_live_filter_async(false, cx);
                        }
                    });
                }));
            }
        }

        if published {
            let next_cursor = active_id.and_then(|id| self.snapshots.get(&id)).map(|s| {
                (
                    s.cursor_visible,
                    s.cursor_shape,
                    s.cursor_blinking,
                    s.cursor_row,
                    s.cursor_col,
                )
            });
            if prev_cursor != next_cursor {
                self.reset_cursor_blink(cx);
            }
        }

        if titlebar_dirty {
            self.sync_titlebar(cx);
        }
        self.pump_plugin_telemetry_and_bridge(cx);

        if (published || filter_pane_updated)
            && let Some(srv) = &self.control_server
        {
            srv.notify_state_changed();
            self.publish_pane_status_events();
        }
        (
            published,
            still_pending,
            any_working || self.toast.is_some(),
        )
    }

    pub(super) fn publish_pane_status_events(&mut self) {
        let Some(srv) = &self.control_server else {
            return;
        };
        if srv.subscriber_count() == 0 {
            return;
        }
        let mut updates: Vec<(PaneId, &'static str, String)> = Vec::new();
        for tab in &self.tabs {
            let mut leaf_ids = Vec::new();
            tab.root.for_each_leaf(&mut |id| leaf_ids.push(id));
            for pane_id in leaf_ids {
                if !self.can_read_pane(pane_id) {
                    continue;
                }
                let snap = self.snapshots.get(&pane_id).map(|s| s.as_ref());
                let status_str = self.panes.get(&pane_id).map_or("idle", |s| {
                    match s.live_status(snap, tab.needs_attention) {
                        crate::pty::PaneLiveStatus::Working { .. } => "working",
                        crate::pty::PaneLiveStatus::NeedsInput { .. } => "needs_input",
                        crate::pty::PaneLiveStatus::Failed { .. } => "failed",
                        crate::pty::PaneLiveStatus::Done => "done",
                        crate::pty::PaneLiveStatus::Idle => "idle",
                    }
                });
                if self.last_published_status.get(&pane_id).copied() != Some(status_str) {
                    let title = tab
                        .custom_title
                        .clone()
                        .or_else(|| snap.map(|s| s.title.clone()).filter(|s| !s.is_empty()))
                        .unwrap_or_else(|| "shell".to_owned());
                    updates.push((pane_id, status_str, title));
                }
            }
        }
        if updates.is_empty() {
            return;
        }
        for (pane_id, status_str, title) in updates {
            self.last_published_status.insert(pane_id, status_str);
            if let Some(srv) = &self.control_server {
                let topic = format!("pane.{status_str}");
                srv.publish_event(
                    &topic,
                    serde_json::json!({
                        "pane_id": pane_id.0,
                        "status": status_str,
                        "title": title,
                    }),
                );
            }
        }
    }

    pub(super) fn sync_pane_sizes(&mut self, window: &Window) -> bool {
        let vp = window.viewport_size();
        let vp_w = f32::from(vp.width);
        let vp_h = f32::from(vp.height);
        let is_max = window.is_maximized();
        let sync_key = make_sync_key(
            self.layout_version,
            vp_w,
            vp_h,
            is_max,
            window.scale_factor(),
        );
        if self.last_synced_layout == Some(sync_key) {
            return false;
        }
        self.last_synced_layout = Some(sync_key);

        let border = if is_max { 0.0 } else { 1.0 };
        let avail_w = (vp_w - border * 2.0).max(200.0);
        let avail_h = (vp_h - TITLEBAR_HEIGHT - border * 2.0).max(100.0);
        let pad_x = self.config.window.padding_x;
        let pad_y = self.config.window.padding_y;
        let cell_w = self.cell_width_px();
        let cell_h = self.line_height_px();

        if !self.tmux_gateways.is_empty() {
            let client_cols = ((avail_w - pad_x * 2.0) / cell_w).floor().max(20.0) as u16;
            let client_rows = ((avail_h - pad_y * 2.0) / cell_h).floor().max(6.0) as u16;
            if self.last_tmux_client_size != (client_cols, client_rows) {
                self.last_tmux_client_size = (client_cols, client_rows);
                let gws: Vec<PaneId> = self.tmux_gateways.keys().copied().collect();
                for gw_id in gws {
                    self.send_tmux_cmd(
                        gw_id,
                        &format!("refresh-client -C {client_cols}x{client_rows}\n"),
                        TmuxPendingCmd::Ignore,
                    );
                }
            }
        }

        let Some(tab) = self.tabs.get(self.active_tab) else {
            return false;
        };

        self.pane_rects.clear();
        self.split_rects.clear();
        if tab.zoomed {
            resize_leaf_into(
                tab.focused_pane,
                PaneBounds {
                    x: border,
                    y: TITLEBAR_HEIGHT + border,
                    w: avail_w,
                    h: avail_h,
                },
                &mut self.pane_rects,
                &mut self.panes,
                GridMetrics {
                    pad_x,
                    pad_y,
                    cell_w,
                    cell_h,
                },
            )
        } else {
            resize_node_into(
                &tab.root,
                PaneBounds {
                    x: border,
                    y: TITLEBAR_HEIGHT + border,
                    w: avail_w,
                    h: avail_h,
                },
                &mut self.pane_rects,
                &mut self.split_rects,
                &mut self.panes,
                GridMetrics {
                    pad_x,
                    pad_y,
                    cell_w,
                    cell_h,
                },
            )
        }
    }

    pub fn point_to_cell(&self, pane_id: PaneId, pos: Point<Pixels>) -> Option<(usize, usize)> {
        self.point_to_cell_mode(pane_id, pos, true)
    }

    /// Maps a click point to the exact cell under the cursor (flooring `col` so double-clicking
    /// the right half of a word's last character still hits that character).
    pub fn point_to_cell_click(
        &self,
        pane_id: PaneId,
        pos: Point<Pixels>,
    ) -> Option<(usize, usize)> {
        self.point_to_cell_mode(pane_id, pos, false)
    }

    pub(super) fn point_to_cell_mode(
        &self,
        pane_id: PaneId,
        pos: Point<Pixels>,
        round_col: bool,
    ) -> Option<(usize, usize)> {
        let max_row = self
            .snapshots
            .get(&pane_id)
            .map(|s| s.lines.len().saturating_sub(1))
            .unwrap_or(0);

        let painted = self.painted_layouts.borrow();
        if let Some(layout) = painted.get(&pane_id)
            && let Some(row) = layout.row_at_y(f32::from(pos.y))
        {
            let cell_w = layout
                .cell_w
                .unwrap_or_else(|| self.cell_width_px())
                .max(4.0);
            let rel_x = (f32::from(pos.x) - layout.origin_x).max(0.0);
            let col = if round_col {
                (rel_x / cell_w).round() as usize
            } else {
                (rel_x / cell_w).floor() as usize
            };
            return Some((row.min(max_row), col));
        }
        drop(painted);

        let &(px_x, px_y, _, _) = self.pane_rects.get(&pane_id)?;
        let cell_w = self.cell_width_px();
        let cell_h = self.line_height_px();
        let rel_x = (f32::from(pos.x) - px_x - self.config.window.padding_x).max(0.0);
        let rel_y = (f32::from(pos.y) - px_y - self.config.window.padding_y).max(0.0);
        let col = if round_col {
            (rel_x / cell_w).round() as usize
        } else {
            (rel_x / cell_w).floor() as usize
        };
        let row = ((rel_y / cell_h).floor() as usize).min(max_row);
        Some((row, col))
    }
}

pub(super) struct PaneBounds {
    pub(super) x: f32,
    pub(super) y: f32,
    pub(super) w: f32,
    pub(super) h: f32,
}

pub(super) struct GridMetrics {
    pub(super) pad_x: f32,
    pub(super) pad_y: f32,
    pub(super) cell_w: f32,
    pub(super) cell_h: f32,
}

pub(super) fn resize_leaf_into(
    id: PaneId,
    PaneBounds { x, y, w, h }: PaneBounds,
    pane_rects: &mut HashMap<PaneId, (f32, f32, f32, f32)>,
    panes: &mut HashMap<PaneId, PtySession>,
    GridMetrics {
        pad_x,
        pad_y,
        cell_w,
        cell_h,
    }: GridMetrics,
) -> bool {
    pane_rects.insert(id, (x, y, w, h));
    let inner_w = (w - pad_x * 2.0).max(40.0);
    let inner_h = (h - pad_y * 2.0).max(40.0);
    let cols = (inner_w / cell_w).floor().clamp(10.0, 500.0) as u16;
    let rows = (inner_h / cell_h).floor().clamp(4.0, 200.0) as u16;
    if let Some(session) = panes.get_mut(&id) {
        session.resize(cols, rows, cell_w.round() as u16, cell_h.round() as u16)
    } else {
        false
    }
}

pub(super) fn resize_node_into(
    node: &PaneNode,
    PaneBounds { x, y, w, h }: PaneBounds,
    pane_rects: &mut HashMap<PaneId, (f32, f32, f32, f32)>,
    split_rects: &mut HashMap<SplitId, (f32, f32, f32, f32)>,
    panes: &mut HashMap<PaneId, PtySession>,
    GridMetrics {
        pad_x,
        pad_y,
        cell_w,
        cell_h,
    }: GridMetrics,
) -> bool {
    match node {
        PaneNode::Leaf(id) => resize_leaf_into(
            *id,
            PaneBounds { x, y, w, h },
            pane_rects,
            panes,
            GridMetrics {
                pad_x,
                pad_y,
                cell_w,
                cell_h,
            },
        ),
        PaneNode::Split {
            id,
            axis,
            ratio,
            first,
            second,
        } => {
            split_rects.insert(*id, (x, y, w, h));
            let r = (*ratio).clamp(0.15, 0.85);
            match axis {
                SplitAxis::Horizontal => {
                    let usable = (w - 5.0).max(160.0);
                    let w1 = usable * r;
                    let w2 = usable - w1;
                    let a = resize_node_into(
                        first,
                        PaneBounds { x, y, w: w1, h },
                        pane_rects,
                        split_rects,
                        panes,
                        GridMetrics {
                            pad_x,
                            pad_y,
                            cell_w,
                            cell_h,
                        },
                    );
                    let b = resize_node_into(
                        second,
                        PaneBounds {
                            x: x + w1 + 5.0,
                            y,
                            w: w2,
                            h,
                        },
                        pane_rects,
                        split_rects,
                        panes,
                        GridMetrics {
                            pad_x,
                            pad_y,
                            cell_w,
                            cell_h,
                        },
                    );
                    a || b
                }
                SplitAxis::Vertical => {
                    let usable = (h - 5.0).max(120.0);
                    let h1 = usable * r;
                    let h2 = usable - h1;
                    let a = resize_node_into(
                        first,
                        PaneBounds { x, y, w, h: h1 },
                        pane_rects,
                        split_rects,
                        panes,
                        GridMetrics {
                            pad_x,
                            pad_y,
                            cell_w,
                            cell_h,
                        },
                    );
                    let b = resize_node_into(
                        second,
                        PaneBounds {
                            x,
                            y: y + h1 + 5.0,
                            w,
                            h: h2,
                        },
                        pane_rects,
                        split_rects,
                        panes,
                        GridMetrics {
                            pad_x,
                            pad_y,
                            cell_w,
                            cell_h,
                        },
                    );
                    a || b
                }
            }
        }
    }
}

fn progress_rank(p: ProgressStatus) -> u8 {
    match p {
        ProgressStatus::Error(_) => 4,
        ProgressStatus::Set(_) => 3,
        ProgressStatus::Pause(_) => 2,
        ProgressStatus::Indeterminate => 1,
    }
}

pub(super) fn merge_progress(
    acc: Option<ProgressStatus>,
    next: Option<ProgressStatus>,
) -> Option<ProgressStatus> {
    match (acc, next) {
        (None, n) => n,
        (a, None) => a,
        (Some(a), Some(n)) => {
            if progress_rank(n) > progress_rank(a) {
                Some(n)
            } else {
                Some(a)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Instant, ProcessScan, choose_font, make_sync_key, select_process_scan_indices};
    use crate::app::{Tab, TabGroup};
    use crate::pane::{PaneId, PaneNode};

    fn test_tab(id: u64, group_id: Option<u64>) -> Tab {
        Tab {
            keep_alive: false,
            id,
            root: PaneNode::Leaf(PaneId(id)),
            focused_pane: PaneId(id),
            zoomed: false,
            is_working: false,
            title_activity: Default::default(),
            needs_attention: false,
            progress: None,
            custom_title: None,
            active_process: None,
            group_id,
            protection_override: Default::default(),
            protection_origin_hint: Default::default(),
        }
    }

    #[test]
    fn title_scans_coalesce_job_changes_without_throttling_other_windows() {
        let now = Instant::now();
        let mut first = ProcessScan::default();
        let mut second = ProcessScan::default();
        assert!(first.start(now, false));
        assert!(second.start(now, false));
        assert!(!first.start(now, true));
        assert!(!first.start(now, true));
        assert!(first.finish());
        assert!(first.start(now, false));
        assert!(!first.finish());
        assert!(!first.start(now, false));
        assert!(first.start(now + std::time::Duration::from_secs(2), false));
    }

    #[test]
    fn missing_font_uses_an_installed_monospace_family() {
        let installed = ["Arial".into(), "DejaVu Sans Mono".into(), "Iosevka".into()];
        assert_eq!(choose_font("MesloLGS NF", &installed), "DejaVu Sans Mono");
        assert_eq!(choose_font("iosevka", &installed), "Iosevka");
    }

    #[test]
    fn sync_key_invalidates_when_scale_factor_changes() {
        let k1 = make_sync_key(1, 1200.0, 800.0, false, 1.0);
        let k2 = make_sync_key(1, 1200.0, 800.0, false, 1.25);
        let k3 = make_sync_key(1, 1200.0, 800.0, false, 1.5);
        assert_ne!(k1, k2);
        assert_ne!(k2, k3);
        assert_eq!(k2, make_sync_key(1, 1200.0, 800.0, false, 1.25));
    }

    #[test]
    fn scan_process_titles_prioritizes_active_and_working_over_100_idle_tabs() {
        let mut tabs: Vec<Tab> = (0..100).map(|i| test_tab(i as u64 + 1, None)).collect();
        let groups = vec![TabGroup {
            profile: None,
            id: 99,
            name: "Collapsed".to_owned(),
            color_idx: 0,
            collapsed: true,
            default_protected: false,
        }];
        tabs[50].is_working = true;
        tabs[75].active_process = Some("nvim".to_owned());
        tabs[90].group_id = Some(99);
        let mut cursor = 0;

        let batch = select_process_scan_indices(&tabs, 0, &groups, false, &mut cursor);
        assert!(batch.contains(&0));
        assert!(batch.contains(&50));
        assert!(batch.contains(&75));
        assert!(!batch.contains(&90));
        assert!(
            batch.len() <= 11,
            "expected bounded scan, got {}",
            batch.len()
        );
    }
}
