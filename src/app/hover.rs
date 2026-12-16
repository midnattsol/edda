//! Link hover tracking, `Ctrl+Click` URL/editor launch, and cursor blink lifecycle.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use gpui::{Context, Pixels, Point, Window};

use crate::config::{CursorBlinkConfig, effective_cursor_blinking};
use crate::pane::{PaneId, SplitAxis};
use crate::pty::{DetectedLink, PtySession, TermCursorShape, TermSnapshot};

use super::{EddaApp, HoveredLink};

/// Returns `true` when the platform's primary action modifier is held (`Cmd` on macOS, `Ctrl` on Linux/Windows).
#[inline]
pub(crate) fn is_primary_cmd_modifier(m: &gpui::Modifiers) -> bool {
    if cfg!(target_os = "macos") {
        m.platform && !m.control && !m.alt
    } else {
        m.control && !m.alt && !m.platform
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BlinkTickAction {
    Wait(Duration),
    Toggle {
        next_on: bool,
        next_deadline: Instant,
    },
}

pub(super) fn eval_blink_tick(
    now: Instant,
    deadline: Instant,
    current_on: bool,
    interval: Duration,
) -> BlinkTickAction {
    if now < deadline {
        BlinkTickAction::Wait(deadline.saturating_duration_since(now))
    } else {
        BlinkTickAction::Toggle {
            next_on: !current_on,
            next_deadline: now + interval,
        }
    }
}

pub(super) fn reset_blink_state(
    blink_on: &mut bool,
    deadline: &mut Instant,
    task_gen: &mut u64,
    task_active: bool,
    now: Instant,
    interval: Duration,
) -> bool {
    let was_off = !*blink_on;
    *blink_on = true;
    *deadline = now + interval;
    if !task_active {
        *task_gen = task_gen.wrapping_add(1);
    }
    was_off
}

pub(super) fn should_blink_cursor(snap: Option<&TermSnapshot>, cfg: CursorBlinkConfig) -> bool {
    snap.is_some_and(|s| {
        s.cursor_visible
            && s.cursor_shape != TermCursorShape::Hidden
            && effective_cursor_blinking(cfg, s.cursor_blinking)
    })
}

pub(super) fn resolve_link_path(raw: &str, base_cwd: &Path) -> PathBuf {
    if raw == "~" {
        return crate::platform::home_dir().unwrap_or_else(|| base_cwd.to_path_buf());
    }
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        return crate::platform::home_dir()
            .map_or_else(|| base_cwd.join(rest), |home| home.join(rest));
    }
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        path
    } else {
        base_cwd.join(path)
    }
}

impl EddaApp {
    pub(crate) fn clear_hovered_link(&mut self, cx: &mut Context<Self>) {
        self.last_hover_cell = None;
        if self.hovered_link.take().is_some() {
            cx.notify();
        }
    }

    pub(crate) fn update_hovered_link(
        &mut self,
        pos: Point<Pixels>,
        ctrl: bool,
        cx: &mut Context<Self>,
    ) {
        let Some(tab) = (ctrl && !self.has_active_overlay())
            .then(|| self.tabs.get(self.active_tab))
            .flatten()
        else {
            self.clear_hovered_link(cx);
            return;
        };
        let (px_x, px_y) = (f32::from(pos.x), f32::from(pos.y));
        let Some((pane_id, x, y)) = self
            .pane_rects
            .iter()
            .find(|&(&id, &(x, y, w, h))| {
                let vis = if tab.zoomed {
                    id == tab.focused_pane
                } else {
                    tab.root.contains(id)
                };
                vis && px_x >= x && px_x < x + w && px_y >= y && px_y < y + h
            })
            .map(|(&id, &(x, y, _, _))| (id, x, y))
        else {
            self.clear_hovered_link(cx);
            return;
        };
        if self
            .live_filter
            .as_ref()
            .is_some_and(|f| f.pane_id == pane_id && !f.input.text.trim().is_empty())
        {
            self.clear_hovered_link(cx);
            return;
        }
        let in_text = {
            let painted = self.painted_layouts.borrow();
            if let Some(layout) = painted.get(&pane_id) {
                px_x >= layout.origin_x && layout.contains_y(px_y)
            } else {
                px_x >= x + self.config.window.padding_x && px_y >= y + self.config.window.padding_y
            }
        };
        if !in_text {
            self.clear_hovered_link(cx);
            return;
        }
        let Some((row, col)) = self.point_to_cell_click(pane_id, pos) else {
            self.clear_hovered_link(cx);
            return;
        };
        let snap_gen = self.snapshots.get(&pane_id).map_or(0, |s| s.generation);
        if self.last_hover_cell == Some((pane_id, row, col, snap_gen)) {
            return;
        }
        self.last_hover_cell = Some((pane_id, row, col, snap_gen));
        let next = self
            .panes
            .get(&pane_id)
            .and_then(|s| s.link_at(row, col))
            .map(|link| {
                let (start_col, end_col) = match &link {
                    DetectedLink::Url {
                        start_col, end_col, ..
                    }
                    | DetectedLink::FileLine {
                        start_col, end_col, ..
                    } => (*start_col, *end_col),
                };
                HoveredLink {
                    pane_id,
                    row,
                    start_col,
                    end_col,
                    link,
                }
            });
        if self.hovered_link != next {
            self.hovered_link = next;
            cx.notify();
        }
    }

    pub(crate) fn open_detected_link(
        &mut self,
        pane_id: PaneId,
        link: DetectedLink,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        match link {
            DetectedLink::Url { url, .. } => cx.open_url(&url),
            DetectedLink::FileLine {
                path, line, col, ..
            } => {
                let session = self.panes.get(&pane_id);
                let base_cwd = session
                    .and_then(PtySession::current_cwd)
                    .filter(|p| p.is_dir())
                    .unwrap_or_else(|| self.active_cwd());
                let file_path = if let Some(distro) = session.and_then(PtySession::wsl_distro) {
                    let linux_path = if path.starts_with('/') {
                        path
                    } else if let Some(wsl_cwd) = session.and_then(PtySession::wsl_linux_cwd) {
                        format!("{}/{path}", wsl_cwd.trim_end_matches('/'))
                    } else {
                        path
                    };
                    crate::wsl::wsl_linux_to_windows_unc(distro, &linux_path)
                } else {
                    resolve_link_path(&path, &base_cwd)
                };
                let (ed, vis) = (std::env::var("EDITOR").ok(), std::env::var("VISUAL").ok());
                let (prog, args) = crate::platform::build_editor_command(
                    ed.as_deref(),
                    vis.as_deref(),
                    &file_path,
                    line,
                    col,
                );
                if crate::platform::is_gui_editor(&prog) {
                    if let Err(err) = crate::platform::spawn_command(&prog, &args, &base_cwd) {
                        self.show_toast(err, cx);
                    }
                } else if self.tmux_pane_map.contains_key(&pane_id)
                    || self.tmux_gateways.contains_key(&pane_id)
                {
                    self.spawn_tab_with_command(&base_cwd, Some((&prog, &args)), cx);
                    self.commit_layout_change(window, cx);
                } else {
                    self.split_active_with_command(
                        SplitAxis::Horizontal,
                        &base_cwd,
                        Some((&prog, &args)),
                        &Default::default(),
                        window,
                        cx,
                    );
                }
            }
        }
    }

    pub(crate) fn cursor_blink_visible(&self) -> bool {
        self.cursor_blink_on
    }

    pub(crate) fn active_cursor_blinking(&self) -> bool {
        if !self.window_active {
            return false;
        }
        if let Some(mc) = &self.mission_control
            && (mc.filter_focused || mc.broadcast_mode || mc.replying_pane.is_some())
        {
            return true;
        }
        !self.has_active_overlay()
            && should_blink_cursor(
                self.active_pane_id()
                    .and_then(|id| self.snapshots.get(&id))
                    .map(|s| s.as_ref()),
                self.config.terminal.cursor_blink,
            )
    }

    fn stop_cursor_blink(&mut self, cx: &mut Context<Self>) {
        self.cursor_blink_task_active = false;
        self.cursor_blink_task = None;
        if !self.cursor_blink_on {
            self.cursor_blink_on = true;
            cx.notify();
        }
    }

    pub(crate) fn ensure_cursor_blink_task(&mut self, cx: &mut Context<Self>) {
        if !self.active_cursor_blinking() {
            if self.cursor_blink_task_active || !self.cursor_blink_on {
                self.cursor_blink_gen = self.cursor_blink_gen.wrapping_add(1);
                self.stop_cursor_blink(cx);
            }
            return;
        }
        if self.cursor_blink_task_active {
            return;
        }
        self.cursor_blink_gen = self.cursor_blink_gen.wrapping_add(1);
        let blink_gen = self.cursor_blink_gen;
        self.cursor_blink_task_active = true;
        let interval = Duration::from_millis(self.config.terminal.cursor_blink_interval_ms);
        let now = Instant::now();
        if self.cursor_blink_deadline <= now {
            self.cursor_blink_deadline = now + interval;
        }
        let mut wait = self.cursor_blink_deadline.saturating_duration_since(now);
        self.cursor_blink_task = Some(cx.spawn(async move |this, cx| {
            loop {
                if !wait.is_zero() {
                    cx.background_executor().timer(wait).await;
                }
                let next = this.update(cx, |app, cx| {
                    if app.cursor_blink_gen != blink_gen {
                        return None;
                    }
                    if !app.active_cursor_blinking() {
                        app.stop_cursor_blink(cx);
                        return None;
                    }
                    let interval =
                        Duration::from_millis(app.config.terminal.cursor_blink_interval_ms);
                    match eval_blink_tick(
                        Instant::now(),
                        app.cursor_blink_deadline,
                        app.cursor_blink_on,
                        interval,
                    ) {
                        BlinkTickAction::Wait(remaining) => Some(remaining),
                        BlinkTickAction::Toggle {
                            next_on,
                            next_deadline,
                        } => {
                            app.cursor_blink_on = next_on;
                            app.cursor_blink_deadline = next_deadline;
                            cx.notify();
                            Some(interval)
                        }
                    }
                });
                match next {
                    Ok(Some(d)) => wait = d,
                    _ => return,
                }
            }
        }));
    }

    pub(crate) fn reset_cursor_blink(&mut self, cx: &mut Context<Self>) {
        let interval = Duration::from_millis(self.config.terminal.cursor_blink_interval_ms);
        let was_off = reset_blink_state(
            &mut self.cursor_blink_on,
            &mut self.cursor_blink_deadline,
            &mut self.cursor_blink_gen,
            self.cursor_blink_task_active,
            Instant::now(),
            interval,
        );
        if was_off {
            cx.notify();
        }
        self.ensure_cursor_blink_task(cx);
    }

    pub(crate) fn pane_rect(&self, pane_id: PaneId) -> Option<(f32, f32, f32, f32)> {
        self.pane_rects.get(&pane_id).copied()
    }

    /// Single source of truth for scrollbar thumb geometry `(thumb_top_px, thumb_h_px, travel_px)`
    /// relative to the scrollbar track (`track_h`).
    pub(crate) fn scrollbar_metrics(
        visible_rows: usize,
        history_size: usize,
        display_offset: usize,
        track_h: f32,
    ) -> (f32, f32, f32) {
        let vis = visible_rows.max(1) as f32;
        let hist = history_size.max(1) as f32;
        let total = vis + hist;
        let thumb_h = ((vis / total) * track_h).clamp(24.0_f32.min(track_h), track_h);
        let travel = (track_h - thumb_h).max(0.0);
        let scroll_frac = 1.0 - (display_offset as f32 / hist).clamp(0.0, 1.0);
        let thumb_top = scroll_frac * travel;
        (thumb_top, thumb_h, travel)
    }

    pub fn begin_scrollbar_drag(&mut self, pane_id: PaneId, y: f32, cx: &mut Context<Self>) {
        let Some(&(_, py, _, ph)) = self.pane_rects.get(&pane_id) else {
            return;
        };
        let Some(snap) = self.snapshots.get(&pane_id) else {
            return;
        };
        if snap.history_size == 0 || ph <= 12.0 {
            return;
        }
        let track_top = py + 6.0;
        let track_h = (ph - 12.0).max(1.0);
        let (thumb_top, thumb_h, _) = Self::scrollbar_metrics(
            snap.lines.len(),
            snap.history_size,
            snap.display_offset,
            track_h,
        );
        let local_y = y - track_top;
        if local_y >= thumb_top && local_y <= thumb_top + thumb_h {
            self.scrollbar_drag = Some(super::ScrollbarDragState {
                pane_id,
                grab_offset_px: local_y - thumb_top,
                current_top_px: thumb_top,
            });
            cx.notify();
        } else {
            let grab = thumb_h * 0.5;
            self.scrollbar_drag = Some(super::ScrollbarDragState {
                pane_id,
                grab_offset_px: grab,
                current_top_px: thumb_top,
            });
            self.drag_scrollbar_to(pane_id, y, grab, cx);
        }
    }

    pub fn drag_scrollbar_to(
        &mut self,
        pane_id: PaneId,
        y: f32,
        grab_offset_px: f32,
        cx: &mut Context<Self>,
    ) {
        let Some(&(_, py, _, ph)) = self.pane_rects.get(&pane_id) else {
            return;
        };
        let Some(snap) = self.snapshots.get(&pane_id) else {
            return;
        };
        let hist = snap.history_size;
        if hist == 0 || ph <= 12.0 {
            return;
        }
        let track_top = py + 6.0;
        let track_h = (ph - 12.0).max(1.0);
        let (_, _, travel) =
            Self::scrollbar_metrics(snap.lines.len(), hist, snap.display_offset, track_h);
        if travel <= f32::EPSILON {
            return;
        }
        let desired_top = (y - track_top - grab_offset_px).clamp(0.0, travel);
        let mut changed = false;
        if let Some(sb) = self.scrollbar_drag.as_mut()
            && sb.pane_id == pane_id
            && (sb.current_top_px - desired_top).abs() > 0.25
        {
            sb.current_top_px = desired_top;
            changed = true;
        }
        let scroll_frac = (desired_top / travel).clamp(0.0, 1.0);
        let desired_offset = ((1.0 - scroll_frac) * hist as f32).round() as usize;
        let delta = desired_offset as i32 - snap.display_offset as i32;
        if delta != 0 {
            self.scroll_pane_lines(pane_id, delta, cx);
        } else if changed {
            cx.notify();
        }
    }
}
