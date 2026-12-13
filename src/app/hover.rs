//! Link hover tracking, `Ctrl+Click` URL/editor launch, and cursor blink lifecycle.

use std::path::{Path, PathBuf};
use std::time::Duration;

use gpui::{Context, Pixels, Point, Window};

use crate::config::{CursorBlinkConfig, effective_cursor_blinking};
use crate::pane::{PaneId, SplitAxis};
use crate::pty::{DetectedLink, PtySession, TermCursorShape, TermSnapshot};

use super::{EddaApp, HoveredLink};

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
    if path.is_absolute() { path } else { base_cwd.join(path) }
}

impl EddaApp {
    pub(crate) fn clear_hovered_link(&mut self, cx: &mut Context<Self>) {
        if self.hovered_link.take().is_some() {
            cx.notify();
        }
    }

    pub(crate) fn update_hovered_link(&mut self, pos: Point<Pixels>, ctrl: bool, cx: &mut Context<Self>) {
        let Some(tab) = (ctrl && !self.has_active_overlay()).then(|| self.tabs.get(self.active_tab)).flatten() else {
            self.clear_hovered_link(cx);
            return;
        };
        let (px_x, px_y) = (f32::from(pos.x), f32::from(pos.y));
        let Some((pane_id, x, y)) = self
            .pane_rects
            .iter()
            .find(|&(&id, &(x, y, w, h))| {
                let vis = if tab.zoomed { id == tab.focused_pane } else { tab.root.contains(id) };
                vis && px_x >= x && px_x < x + w && px_y >= y && px_y < y + h
            })
            .map(|(&id, &(x, y, _, _))| (id, x, y))
        else {
            self.clear_hovered_link(cx);
            return;
        };
        if self.live_filter.as_ref().is_some_and(|f| f.pane_id == pane_id && !f.input.text.trim().is_empty()) {
            self.clear_hovered_link(cx);
            return;
        }
        let in_text = {
            let painted = self.painted_layouts.borrow();
            if let Some(layout) = painted.get(&pane_id) {
                px_x >= layout.origin_x
                    && layout.row_bounds.first().is_some_and(|&(t, _)| px_y >= t)
                    && layout.row_bounds.last().is_some_and(|&(_, b)| px_y < b)
            } else {
                px_x >= x + self.config.window.padding_x && px_y >= y + self.config.window.padding_y
            }
        };
        if !in_text {
            self.clear_hovered_link(cx);
            return;
        }
        let next = self.point_to_cell_click(pane_id, pos).and_then(|(row, col)| {
            self.panes.get(&pane_id).and_then(|s| s.link_at(row, col)).map(|link| {
                let (start_col, end_col) = match &link {
                    DetectedLink::Url { start_col, end_col, .. }
                    | DetectedLink::FileLine { start_col, end_col, .. } => (*start_col, *end_col),
                };
                HoveredLink { pane_id, row, start_col, end_col, link }
            })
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
            DetectedLink::Url { url, .. } => crate::platform::open_url(&url),
            DetectedLink::FileLine { path, line, col, .. } => {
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
                let (prog, args) = crate::platform::build_editor_command(ed.as_deref(), vis.as_deref(), &file_path, line, col);
                if crate::platform::is_gui_editor(&prog) {
                    if let Err(err) = crate::platform::spawn_command(&prog, &args, &base_cwd) {
                        self.show_toast(err, cx);
                    }
                } else if self.tmux_pane_map.contains_key(&pane_id) || self.tmux_gateways.contains_key(&pane_id) {
                    self.spawn_tab_with_command(&base_cwd, Some((&prog, &args)));
                    self.commit_layout_change(window, cx);
                } else {
                    self.split_active_with_command(SplitAxis::Horizontal, &base_cwd, Some((&prog, &args)), window, cx);
                }
            }
        }
    }

    pub(crate) fn cursor_blink_visible(&self) -> bool {
        self.cursor_blink_on
    }

    pub(crate) fn active_cursor_blinking(&self) -> bool {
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
        let mut interval = Duration::from_millis(self.config.terminal.cursor_blink_interval_ms);
        cx.spawn(async move |this, cx| loop {
            cx.background_executor().timer(interval).await;
            let next = this.update(cx, |app, cx| {
                if app.cursor_blink_gen != blink_gen {
                    return None;
                }
                if !app.active_cursor_blinking() {
                    app.stop_cursor_blink(cx);
                    return None;
                }
                app.cursor_blink_on = !app.cursor_blink_on;
                cx.notify();
                Some(Duration::from_millis(app.config.terminal.cursor_blink_interval_ms))
            });
            match next {
                Ok(Some(d)) => interval = d,
                _ => return,
            }
        })
        .detach();
    }

    pub(crate) fn reset_cursor_blink(&mut self, cx: &mut Context<Self>) {
        let was_off = !self.cursor_blink_on;
        self.cursor_blink_on = true;
        self.cursor_blink_gen = self.cursor_blink_gen.wrapping_add(1);
        self.cursor_blink_task_active = false;
        if was_off {
            cx.notify();
        }
        self.ensure_cursor_blink_task(cx);
    }
}
