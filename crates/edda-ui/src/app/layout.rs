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

mod snapshots;
impl EddaApp {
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
