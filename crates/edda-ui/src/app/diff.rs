//! Line-level LCS diffing and pane/split diff modal actions.

use gpui::Context;

use crate::pane::PaneId;

use super::{DiffModalState, DiffRow, EddaApp};

impl EddaApp {
    pub fn toggle_pane_diff_baseline(&mut self, pane_id: PaneId, cx: &mut Context<Self>) {
        let Some(session) = self.panes.get(&pane_id) else {
            return;
        };
        let current: Vec<String> = session
            .capture_last_command_block()
            .lines()
            .map(str::to_owned)
            .collect();

        let s = crate::i18n::strings(self.language());
        if let Some(before) = self.pane_diff_baselines.remove(&pane_id) {
            let rows = compute_line_diff(&before, &current);
            let added = rows
                .iter()
                .filter(|r| matches!(r, DiffRow::Added(_)))
                .count();
            let removed = rows
                .iter()
                .filter(|r| matches!(r, DiffRow::Removed(_)))
                .count();
            self.close_overlays(cx);
            self.diff_modal = Some(DiffModalState {
                title: s.diff_before_after.to_owned(),
                rows,
                added,
                removed,
                scroll_offset: 0,
                visible_rows: super::DIFF_MODAL_VISIBLE_ROWS,
            });
            cx.notify();
            return;
        }

        if current.is_empty() {
            self.show_toast(s.diff_run_cmd_first.to_owned(), cx);
            return;
        }
        self.pane_diff_baselines.insert(pane_id, current);
        self.show_toast(s.diff_baseline_saved.to_owned(), cx);
    }

    pub fn clear_pane_diff_baseline(&mut self, pane_id: PaneId, cx: &mut Context<Self>) {
        if self.pane_diff_baselines.remove(&pane_id).is_some() {
            cx.notify();
        }
    }

    /// Compares the last command block of two splits in the active tab using the standard `-`/`+` diff modal.
    pub fn toggle_split_diff(&mut self, cx: &mut Context<Self>) {
        let s = crate::i18n::strings(self.language());
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        if tab.root.leaf_count() < 2 {
            self.show_toast(s.diff_split_needed.to_owned(), cx);
            return;
        }
        if tab.zoomed {
            self.show_toast(s.diff_unzoom_needed.to_owned(), cx);
            return;
        }
        let left_id = tab.root.first_leaf();
        let mut right_id = if tab.focused_pane != left_id {
            Some(tab.focused_pane)
        } else {
            None
        };
        if right_id.is_none() {
            tab.root.for_each_leaf(&mut |id| {
                if right_id.is_none() && id != left_id {
                    right_id = Some(id);
                }
            });
        }
        let Some(right_id) = right_id else {
            return;
        };

        let left_lines: Vec<String> = self
            .panes
            .get(&left_id)
            .map(|s| {
                s.capture_last_command_block()
                    .lines()
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let right_lines: Vec<String> = self
            .panes
            .get(&right_id)
            .map(|s| {
                s.capture_last_command_block()
                    .lines()
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        if left_lines.is_empty() && right_lines.is_empty() {
            self.show_toast(s.diff_run_cmd_compare.to_owned(), cx);
            return;
        }

        let left_title = self
            .snapshots
            .get(&left_id)
            .map(|s| s.title.clone())
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| s.diff_pane_1.to_owned());
        let right_title = self
            .snapshots
            .get(&right_id)
            .map(|s| s.title.clone())
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| s.diff_pane_2.to_owned());

        let rows = compute_line_diff(&left_lines, &right_lines);
        let added = rows
            .iter()
            .filter(|r| matches!(r, DiffRow::Added(_)))
            .count();
        let removed = rows
            .iter()
            .filter(|r| matches!(r, DiffRow::Removed(_)))
            .count();
        self.close_overlays(cx);
        self.diff_modal = Some(DiffModalState {
            title: format!("Split Diff  ({left_title} ↔ {right_title})"),
            rows,
            added,
            removed,
            scroll_offset: 0,
            visible_rows: super::DIFF_MODAL_VISIBLE_ROWS,
        });
        cx.notify();
    }

    /// Smart Diff shortcut (`Ctrl+Shift+D`): toggles Live Split Diff when 2+ unzoomed splits exist,
    /// or Before/After Diff on the active pane otherwise.
    pub fn toggle_diff_smart(&mut self, cx: &mut Context<Self>) {
        if self
            .tabs
            .get(self.active_tab)
            .is_some_and(|t| t.root.leaf_count() >= 2 && !t.zoomed)
        {
            self.toggle_split_diff(cx);
        } else if let Some(id) = self.active_pane_id() {
            self.toggle_pane_diff_baseline(id, cx);
        }
    }
}

pub(super) fn compute_line_diff(before: &[String], after: &[String]) -> Vec<DiffRow> {
    let n = before.len().min(200);
    let m = after.len().min(200);
    let a = &before[before.len() - n..];
    let b = &after[after.len() - m..];

    let mut dp = vec![vec![0u16; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if a[i] == b[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    let mut out = Vec::with_capacity(n + m);
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if a[i] == b[j] {
            out.push(DiffRow::Same(a[i].clone()));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            out.push(DiffRow::Removed(a[i].clone()));
            i += 1;
        } else {
            out.push(DiffRow::Added(b[j].clone()));
            j += 1;
        }
    }
    while i < n {
        out.push(DiffRow::Removed(a[i].clone()));
        i += 1;
    }
    while j < m {
        out.push(DiffRow::Added(b[j].clone()));
        j += 1;
    }
    out
}
