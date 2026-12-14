//! Native GPUI fuzzy history search overlay (`Ctrl+R`), styled with the active Edda theme.

use std::ops::Range;
use std::time::{SystemTime, UNIX_EPOCH};

use gpui::{
    Context, FontWeight, HighlightStyle, InteractiveElement, IntoElement, MouseButton,
    ParentElement, ScrollEvent, SharedString, Styled, StyledText, div, px,
};

use crate::app::EddaApp;
use crate::history::{HistoryEntry, HistoryMatch, filter_history};
use crate::i18n::{Language, strings};
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::{backdrop, modal_backdrop, modal_shell, radius, shadow, space, text};
use crate::ui::scroll_delta_steps;
use crate::ui::text_input::TextInput;

const MAX_VISIBLE_ROWS: usize = 12;
const MAX_DISPLAY_CHARS: usize = 96;

pub struct HistoryOverlayState {
    pub input: TextInput,
    pub selected: usize,
    pub entries: Vec<HistoryEntry>,
    pub matches: Vec<HistoryMatch>,
    pub loading: bool,
}

impl HistoryOverlayState {
    pub fn loading() -> Self {
        Self {
            input: TextInput::default(),
            selected: 0,
            entries: Vec::new(),
            matches: Vec::new(),
            loading: true,
        }
    }

    pub fn set_entries(&mut self, entries: Vec<HistoryEntry>) {
        self.loading = false;
        self.entries = entries;
        self.matches = filter_history(&self.entries, &self.input.text);
        self.selected = 0;
    }

    pub fn refilter(&mut self) {
        self.matches = filter_history(&self.entries, &self.input.text);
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
fn build_highlighted_command(command: &str, matched_chars: &[usize], t: Theme) -> StyledText {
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
    height: f32,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let s = strings(app.language());
    let total_entries = state.entries.len();
    let matched_count = state.matches.len();
    let selected = state.selected.min(matched_count.saturating_sub(1));
    let mono_font = app.font_family.clone();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let limit = ds::surface::visible_rows(height, 192., 32., MAX_VISIBLE_ROWS);
    let window_start = (selected + 1).saturating_sub(limit);
    let window_end = (window_start + limit).min(matched_count);

    let count_badge = format!("{matched_count}/{total_entries}");

    let mut list = div().flex().flex_col().gap(space::xxs()).overflow_hidden();

    for (vis_idx, m) in state.matches[window_start..window_end].iter().enumerate() {
        let idx = window_start + vis_idx;
        let entry = &state.entries[m.entry_idx];
        let is_sel = idx == selected;
        let cmd_for_click = entry.command.clone();

        let mut row = div()
            .id(("edda-hist-item", idx))
            .h(px(30.0))
            .px(space::md())
            .rounded(radius::md())
            .flex()
            .items_center()
            .justify_between()
            .gap(space::md())
            .overflow_hidden()
            .cursor_pointer()
            .bg(if is_sel {
                t.border_hsla()
            } else {
                backdrop::transparent()
            })
            .border_l_2()
            .border_color(if is_sel {
                t.accent_hsla()
            } else {
                backdrop::transparent()
            })
            .hover(move |s| s.bg(t.border_hsla()))
            .font_family(mono_font.clone())
            .text_size(text::md())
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
                    .child(build_highlighted_command(
                        &entry.command,
                        &m.matched_chars,
                        t,
                    )),
            );

        if let Some(ts) = entry.timestamp
            && now_secs > 0
        {
            row = row.child(
                div()
                    .flex_shrink_0()
                    .text_size(text::xs())
                    .text_color(t.muted_hsla())
                    .child(SharedString::from(format_relative_age(ts, now_secs))),
            );
        }

        list = list.child(row);
    }

    if matched_count == 0 {
        let empty_msg = if state.loading {
            match app.language() {
                Language::En => "Loading shell history…",
                Language::Es => "Cargando historial…",
            }
        } else if total_entries == 0 {
            s.hist_none_found
        } else {
            s.hist_no_matches
        };
        list = list.child(
            div()
                .h(px(40.0))
                .px(space::md())
                .flex()
                .items_center()
                .text_size(text::md())
                .text_color(t.muted_hsla())
                .child(empty_msg),
        );
    }

    let footer_text = if matched_count == 0 {
        s.hint_esc_close.to_owned()
    } else {
        format!("{}/{matched_count} · {}", selected + 1, s.hist_footer_hint)
    };

    let modal = modal_shell("edda-history-overlay", px(680.0), t)
        .p(space::md())
        .shadow(shadow::modal_lg())
        .gap(space::md())
        .on_scroll(cx.listener(|this, event: &ScrollEvent, _, cx| {
            cx.stop_propagation();
            let delta = scroll_delta_steps(event.delta);
            if delta != 0
                && let Some(st) = this.history.as_mut()
                && st.move_selection(delta, false)
            {
                cx.notify();
            }
        }))
        .child(
            ds::controls::text_field(t)
                .justify_between()
                .gap(space::md())
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .overflow_hidden()
                        .font_family(mono_font.clone())
                        .text_size(text::lg())
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(t.fg_hsla())
                        .child(
                            state
                                .input
                                .render_styled(Some(s.hist_placeholder), false, t),
                        ),
                )
                .child(
                    div()
                        .px(space::sm())
                        .py(space::xxs())
                        .rounded(radius::sm())
                        .bg(t.tab_active_hsla())
                        .font_family(mono_font)
                        .text_size(text::xs())
                        .text_color(t.muted_hsla())
                        .child(SharedString::from(count_badge)),
                ),
        )
        .child(list)
        .child(
            div()
                .pt(space::sm())
                .px(space::xs())
                .border_t_1()
                .border_color(t.border_hsla())
                .text_size(text::xs())
                .text_color(t.muted_hsla())
                .child(SharedString::from(footer_text)),
        );

    modal_backdrop("edda-history-backdrop", false)
        .items_start()
        .justify_center()
        .pt(space::picker_top())
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                this.history = None;
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        )
        .on_mouse_down(
            MouseButton::Right,
            cx.listener(|this, _, window, cx| {
                this.history = None;
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        )
        .child(modal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loading_state_starts_loading_and_set_entries_clears_loading_and_populates_matches() {
        let mut st = HistoryOverlayState::loading();
        assert!(st.loading);
        assert!(st.entries.is_empty());
        assert!(st.matches.is_empty());

        let entries = vec![
            HistoryEntry::from_command("cargo test --workspace", Some(1_700_000_000)),
            HistoryEntry::from_command("git status", None),
        ];
        st.set_entries(entries);
        assert!(!st.loading);
        assert_eq!(st.entries.len(), 2);
        assert_eq!(st.matches.len(), 2);
        assert_eq!(st.selected_command(), Some("cargo test --workspace"));
    }
}
