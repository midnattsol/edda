//! Native GPUI fuzzy history search overlay (`Ctrl+R`), styled with the active Edda theme.

use std::ops::Range;
use std::time::{SystemTime, UNIX_EPOCH};

use gpui::{
    BoxShadow, Context, FontWeight, HighlightStyle, InteractiveElement, IntoElement, MouseButton,
    ParentElement, ScrollDelta, ScrollEvent, SharedString, Styled, StyledText, div, hsla, point, px,
};

use crate::app::EddaApp;
use crate::history::{HistoryEntry, HistoryMatch, filter_history, load_shell_history};
use crate::theme::Theme;

const MAX_VISIBLE_ROWS: usize = 12;
const MAX_DISPLAY_CHARS: usize = 96;

pub struct HistoryOverlayState {
    pub query: String,
    pub selected: usize,
    pub entries: Vec<HistoryEntry>,
    pub matches: Vec<HistoryMatch>,
}

impl HistoryOverlayState {
    pub fn open() -> Self {
        let entries = load_shell_history();
        let matches = filter_history(&entries, "");
        Self {
            query: String::new(),
            selected: 0,
            entries,
            matches,
        }
    }

    pub fn push_query(&mut self, text: &str) {
        self.query.push_str(text);
        self.refilter();
    }

    pub fn pop_query(&mut self) {
        if self.query.pop().is_some() {
            self.refilter();
        }
    }

    pub fn clear_query(&mut self) {
        if !self.query.is_empty() {
            self.query.clear();
            self.refilter();
        }
    }

    fn refilter(&mut self) {
        self.matches = filter_history(&self.entries, &self.query);
        self.selected = 0;
    }

    pub fn move_selection(&mut self, delta: isize, wrap: bool) -> bool {
        let count = self.matches.len();
        if count == 0 || delta == 0 {
            return false;
        }
        let next = if wrap {
            (self.selected as isize + delta).rem_euclid(count as isize) as usize
        } else {
            (self.selected as isize + delta).clamp(0, (count - 1) as isize) as usize
        };
        if next != self.selected {
            self.selected = next;
            true
        } else {
            false
        }
    }

    pub fn selected_command(&self) -> Option<&str> {
        let m = self
            .matches
            .get(self.selected.min(self.matches.len().saturating_sub(1)))?;
        self.entries.get(m.entry_idx).map(|e| e.command.as_str())
    }
}

/// Formats a command into a single-line display string with GPUI highlight ranges for matched chars.
fn build_highlighted_command(
    command: &str,
    matched_chars: &[usize],
    t: Theme,
) -> StyledText {
    let mut display = String::with_capacity(command.len().min(MAX_DISPLAY_CHARS * 2));
    let mut highlights: Vec<(Range<usize>, HighlightStyle)> = Vec::new();
    let accent_style = HighlightStyle {
        color: Some(t.accent_hsla()),
        font_weight: Some(FontWeight::BOLD),
        ..Default::default()
    };

    let mut match_pos = 0usize;
    let mut visible_chars = 0usize;
    let mut truncated = false;

    for (char_idx, ch) in command.chars().enumerate() {
        while match_pos < matched_chars.len() && matched_chars[match_pos] < char_idx {
            match_pos += 1;
        }
        let is_match = match_pos < matched_chars.len() && matched_chars[match_pos] == char_idx;

        if visible_chars >= MAX_DISPLAY_CHARS {
            truncated = true;
            break;
        }

        let start = display.len();
        if ch == '\n' {
            display.push_str(" ↵ ");
            visible_chars += 3;
        } else if ch == '\t' {
            display.push(' ');
            visible_chars += 1;
        } else {
            display.push(ch);
            visible_chars += 1;
        }
        let end = display.len();

        if is_match {
            if let Some((prev_range, _)) = highlights.last_mut()
                && prev_range.end == start
            {
                prev_range.end = end;
            } else {
                highlights.push((start..end, accent_style));
            }
        }
    }

    if truncated {
        let start = display.len();
        display.push('…');
        highlights.push((
            start..display.len(),
            HighlightStyle {
                color: Some(t.muted_hsla()),
                ..Default::default()
            },
        ));
    }

    StyledText::new(SharedString::from(display)).with_highlights(highlights)
}

fn format_relative_age(ts: u64, now_secs: u64) -> String {
    let diff = now_secs.saturating_sub(ts);
    if diff < 60 {
        format!("{diff}s")
    } else if diff < 3600 {
        format!("{}m", diff / 60)
    } else if diff < 86_400 {
        format!("{}h", diff / 3600)
    } else if diff < 86_400 * 30 {
        format!("{}d", diff / 86_400)
    } else {
        format!("{}M", diff / (86_400 * 30))
    }
}

pub fn render(
    app: &EddaApp,
    state: &HistoryOverlayState,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let total_entries = state.entries.len();
    let matched_count = state.matches.len();
    let selected = state.selected.min(matched_count.saturating_sub(1));
    let mono_font: SharedString = app.config.font.family.clone().into();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let window_start = if selected >= MAX_VISIBLE_ROWS {
        selected + 1 - MAX_VISIBLE_ROWS
    } else {
        0
    };
    let window_end = (window_start + MAX_VISIBLE_ROWS).min(matched_count);

    let query_display = if state.query.is_empty() {
        "Buscar en historial...".to_owned()
    } else {
        format!("{}│", state.query)
    };

    let count_badge = format!("{matched_count}/{total_entries}");

    let mut list = div().flex().flex_col().gap(px(2.0)).overflow_hidden();

    for (vis_idx, m) in state.matches[window_start..window_end].iter().enumerate() {
        let idx = window_start + vis_idx;
        let entry = &state.entries[m.entry_idx];
        let is_sel = idx == selected;
        let cmd_for_click = entry.command.clone();

        let mut row = div()
            .id(("edda-hist-item", idx))
            .h(px(30.0))
            .px(px(10.0))
            .rounded(px(6.0))
            .flex()
            .items_center()
            .justify_between()
            .gap(px(10.0))
            .overflow_hidden()
            .cursor_pointer()
            .bg(if is_sel {
                t.border_hsla()
            } else {
                hsla(0.0, 0.0, 0.0, 0.0)
            })
            .border_l_2()
            .border_color(if is_sel {
                t.accent_hsla()
            } else {
                hsla(0.0, 0.0, 0.0, 0.0)
            })
            .hover(move |s| s.bg(t.border_hsla()))
            .font_family(mono_font.clone())
            .text_size(px(12.5))
            .text_color(if is_sel {
                t.fg_hsla()
            } else {
                t.fg_hsla().opacity(0.82)
            })
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    cx.stop_propagation();
                    this.apply_history_command(&cmd_for_click, false, window, cx);
                }),
            )
            .child(
                div()
                    .min_w_0()
                    .overflow_hidden()
                    .child(build_highlighted_command(&entry.command, &m.matched_chars, t)),
            );

        if let Some(ts) = entry.timestamp
            && now_secs > 0
        {
            row = row.child(
                div()
                    .flex_shrink_0()
                    .text_size(px(11.0))
                    .text_color(t.muted_hsla())
                    .child(SharedString::from(format_relative_age(ts, now_secs))),
            );
        }

        list = list.child(row);
    }

    if matched_count == 0 {
        list = list.child(
            div()
                .h(px(40.0))
                .px(px(10.0))
                .flex()
                .items_center()
                .text_size(px(12.5))
                .text_color(t.muted_hsla())
                .child(if total_entries == 0 {
                    "No se encontró historial de shell"
                } else {
                    "Sin coincidencias"
                }),
        );
    }

    let footer_text = if matched_count == 0 {
        "Esc cerrar".to_owned()
    } else {
        format!(
            "{}/{matched_count} · Enter insertar · Ctrl+Enter ejecutar · ↑↓ navegar · Esc cerrar",
            selected + 1
        )
    };

    let modal = div()
        .id("edda-history-overlay")
        .w(px(680.0))
        .p(px(10.0))
        .rounded(px(12.0))
        .bg(t.tab_active_hsla())
        .border_1()
        .border_color(t.border_hsla())
        .shadow(vec![
            BoxShadow {
                color: hsla(0.0, 0.0, 0.0, 0.55),
                offset: point(px(0.0), px(14.0)),
                blur_radius: px(32.0),
                spread_radius: px(0.0),
                inset: false,
            },
            BoxShadow {
                color: hsla(0.0, 0.0, 0.0, 0.28),
                offset: point(px(0.0), px(2.0)),
                blur_radius: px(6.0),
                spread_radius: px(0.0),
                inset: false,
            },
        ])
        .flex()
        .flex_col()
        .gap(px(8.0))
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_scroll(cx.listener(|this, event: &ScrollEvent, _, cx| {
            cx.stop_propagation();
            let delta = match event.delta {
                ScrollDelta::Lines(pt) => -pt.y.round() as isize,
                ScrollDelta::Pixels(pt) => -(f32::from(pt.y) / 24.0).round() as isize,
            };
            if delta != 0
                && let Some(st) = this.history.as_mut()
                && st.move_selection(delta, false)
            {
                cx.notify();
            }
        }))
        .child(
            div()
                .h(px(36.0))
                .px(px(10.0))
                .rounded(px(7.0))
                .bg(t.bar_hsla())
                .border_1()
                .border_color(t.accent_hsla().opacity(0.65))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(
                    div()
                        .min_w_0()
                        .overflow_hidden()
                        .font_family(mono_font.clone())
                        .text_size(px(13.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(if state.query.is_empty() {
                            t.muted_hsla()
                        } else {
                            t.fg_hsla()
                        })
                        .child(SharedString::from(query_display)),
                )
                .child(
                    div()
                        .px(px(6.0))
                        .py(px(2.0))
                        .rounded(px(4.0))
                        .bg(t.tab_active_hsla())
                        .font_family(mono_font)
                        .text_size(px(11.0))
                        .text_color(t.muted_hsla())
                        .child(SharedString::from(count_badge)),
                ),
        )
        .child(list)
        .child(
            div()
                .pt(px(6.0))
                .px(px(4.0))
                .border_t_1()
                .border_color(t.border_hsla())
                .text_size(px(11.0))
                .text_color(t.muted_hsla())
                .child(SharedString::from(footer_text)),
        );

    div()
        .id("edda-history-backdrop")
        .absolute()
        .inset_0()
        .bg(hsla(0.0, 0.0, 0.0, 0.35))
        .flex()
        .items_start()
        .justify_center()
        .pt(px(64.0))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                this.history = None;
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        )
        .child(modal)
}
