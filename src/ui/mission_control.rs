//! Live Mission Control (full-viewport GPU Exposé overview) for all tabs & panes in real time.
//!
//! Renders an adaptive grid of live mini-terminals across the window with real-time status
//! (`Working`, `NeedsInput`, `Failed`, `Done`, `Idle`), colored terminal previews, quick filter,
//! keyboard navigation (`↑↓←→`, `1`–`9`), and contextual quick-reply actions.

use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement, ScrollEvent,
    SharedString, Styled, div, px,
};

use crate::app::{EddaApp, TITLEBAR_HEIGHT, tab_group_color};
use crate::pane::PaneId;
use crate::pty::{PaneLiveStatus, TermLine};
use crate::theme::Theme;
use crate::ui::scroll_delta_steps;
use crate::ui::text_input::TextInput;

const PREVIEW_LINES: usize = 16;
const VISIBLE_GRID_ROWS: usize = 2;

/// Chooses an adaptive column count so 1–2 panes get wide, readable previews instead of empty holes.
pub fn adaptive_grid_cols(total: usize) -> usize {
    match total {
        0..=1 => 1,
        2 | 4 => 2,
        _ => 3,
    }
}

#[derive(Default)]
pub struct MissionControlState {
    pub filter: TextInput,
    pub reply_input: TextInput,
    pub replying_pane: Option<PaneId>,
    pub selected: usize,
    pub scroll_row: usize,
}

impl MissionControlState {
    pub fn clamp_selection(&mut self, total: usize) {
        if total == 0 {
            self.selected = 0;
            self.scroll_row = 0;
            return;
        }
        let cols = adaptive_grid_cols(total);
        if self.selected >= total {
            self.selected = total - 1;
        }
        let sel_row = self.selected / cols;
        if sel_row < self.scroll_row {
            self.scroll_row = sel_row;
        } else if sel_row >= self.scroll_row + VISIBLE_GRID_ROWS {
            self.scroll_row = sel_row + 1 - VISIBLE_GRID_ROWS;
        }
    }

    pub fn move_selection(&mut self, delta: isize, total: usize) -> bool {
        if total == 0 {
            return false;
        }
        let next = if delta < 0 {
            self.selected.saturating_sub(delta.unsigned_abs())
        } else {
            (self.selected + delta as usize).min(total - 1)
        };
        let changed = next != self.selected;
        self.selected = next;
        self.clamp_selection(total);
        changed
    }

    pub fn scroll_rows(&mut self, delta: isize, total: usize) -> bool {
        let cols = adaptive_grid_cols(total);
        let total_rows = total.div_ceil(cols);
        let max_scroll = total_rows.saturating_sub(VISIBLE_GRID_ROWS);
        let next = if delta < 0 {
            self.scroll_row.saturating_sub(delta.unsigned_abs())
        } else {
            self.scroll_row.saturating_add(delta as usize).min(max_scroll)
        };
        if next != self.scroll_row {
            self.scroll_row = next;
            true
        } else {
            false
        }
    }
}

pub struct MissionCard {
    pub tab_idx: usize,
    pub pane_id: PaneId,
    pub title: String,
    pub group_name: Option<String>,
    pub group_color: Option<gpui::Hsla>,
    pub is_tmux: bool,
    pub is_active: bool,
    pub status: PaneLiveStatus,
    pub preview: Vec<TermLine>,
}

/// Collects all panes matching the Mission Control filter query.
pub fn collect_mission_cards(app: &EddaApp, query: &str, t: Theme) -> Vec<MissionCard> {
    let q = query.trim().to_ascii_lowercase();
    let mut cards = Vec::new();

    for (tab_idx, tab) in app.tabs.iter().enumerate() {
        let group = tab
            .group_id
            .and_then(|gid| app.tab_groups.iter().find(|g| g.id == gid));
        let group_name = group.map(|g| {
            if g.name.is_empty() {
                "Grupo".to_owned()
            } else {
                g.name.clone()
            }
        });
        let group_color = group.map(|g| tab_group_color(g.color_idx, t));

        let mut leaf_ids = Vec::new();
        tab.root.for_each_leaf(&mut |id| leaf_ids.push(id));

        let leaf_count = leaf_ids.len();
        for (split_idx, pane_id) in leaf_ids.into_iter().enumerate() {
            let snap = app.snapshots.get(&pane_id);
            let session = app.panes.get(&pane_id);
            let base_title = tab
                .custom_title
                .clone()
                .or_else(|| snap.map(|s| s.title.clone()).filter(|s| !s.is_empty()))
                .unwrap_or_else(|| "shell".to_owned());
            let title = if leaf_count > 1 {
                format!("{base_title} · panel {}", split_idx + 1)
            } else {
                base_title
            };

            let status = session.map_or(PaneLiveStatus::Idle, |s| {
                s.live_status(snap, tab.needs_attention)
            });
            let is_tmux = session.is_some_and(|s| s.is_virtual());
            let preview = extract_preview_lines(snap.map(|s| s.lines.as_slice()).unwrap_or(&[]));

            if !q.is_empty() {
                let title_match = title.to_ascii_lowercase().contains(&q);
                let group_match = group_name
                    .as_deref()
                    .is_some_and(|g| g.to_ascii_lowercase().contains(&q));
                let preview_match = preview
                    .iter()
                    .any(|l| l.plain_text().to_ascii_lowercase().contains(&q));
                if !title_match && !group_match && !preview_match {
                    continue;
                }
            }

            cards.push(MissionCard {
                tab_idx,
                pane_id,
                title,
                group_name: group_name.clone(),
                group_color,
                is_tmux,
                is_active: tab_idx == app.active_tab && pane_id == tab.focused_pane,
                status,
                preview,
            });
        }
    }

    cards
}

fn extract_preview_lines(lines: &[TermLine]) -> Vec<TermLine> {
    let last_non_empty = lines
        .iter()
        .rposition(|l| !l.spans.is_empty() && !l.plain_text().trim().is_empty());
    let Some(end_idx) = last_non_empty else {
        return Vec::new();
    };
    let end = end_idx + 1;
    let start = end.saturating_sub(PREVIEW_LINES);
    lines[start..end].to_vec()
}

pub fn render_mission_control(
    app: &EddaApp,
    state: &MissionControlState,
    mono_font: SharedString,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let cards = collect_mission_cards(app, &state.filter.text, t);
    let total = cards.len();
    let cols = adaptive_grid_cols(total);
    let selected = if total == 0 {
        0
    } else {
        state.selected.min(total - 1)
    };

    let mut working_cnt = 0usize;
    let mut needs_input_cnt = 0usize;
    let mut failed_cnt = 0usize;
    for card in &cards {
        match card.status {
            PaneLiveStatus::Working { .. } => working_cnt += 1,
            PaneLiveStatus::NeedsInput { .. } => needs_input_cnt += 1,
            PaneLiveStatus::Failed { .. } => failed_cnt += 1,
            _ => {}
        }
    }

    let green: gpui::Hsla = gpui::rgb(t.ansi[2]).into();
    let amber: gpui::Hsla = gpui::rgb(t.ansi[3]).into();
    let red: gpui::Hsla = gpui::rgb(t.ansi[1]).into();

    let mut summary_pills = div().flex().items_center().gap(px(6.0));
    summary_pills = summary_pills.child(
        div()
            .text_size(px(12.0))
            .text_color(t.muted_hsla())
            .child(SharedString::from(format!(
                "{total} {}",
                if total == 1 { "panel" } else { "paneles" }
            ))),
    );
    if working_cnt > 0 {
        summary_pills = summary_pills.child(status_badge(
            format!("● {working_cnt} trabajando"),
            green,
        ));
    }
    if needs_input_cnt > 0 {
        summary_pills = summary_pills.child(status_badge(
            format!("! {needs_input_cnt} esperando input"),
            amber,
        ));
    }
    if failed_cnt > 0 {
        summary_pills = summary_pills.child(status_badge(format!("✕ {failed_cnt} error"), red));
    }

    let filter_box = div()
        .w(px(280.0))
        .h(px(32.0))
        .px(px(10.0))
        .rounded(px(7.0))
        .bg(t.bg_hsla())
        .border_1()
        .border_color(if state.replying_pane.is_none() {
            t.accent_hsla().opacity(0.65)
        } else {
            t.border_hsla()
        })
        .flex()
        .items_center()
        .text_size(px(12.0))
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .child(
            state
                .filter
                .render_styled(Some("Filtrar paneles o salida..."), false, t),
        );

    let header = div()
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_between()
        .gap(px(12.0))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(12.0))
                .child(
                    div()
                        .text_size(px(16.0))
                        .font_weight(FontWeight::BOLD)
                        .text_color(t.fg_hsla())
                        .child("Mission Control"),
                )
                .child(summary_pills),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(filter_box)
                .child(
                    div()
                        .id("mc-close")
                        .px(px(10.0))
                        .py(px(5.0))
                        .rounded(px(6.0))
                        .bg(t.tab_active_hsla())
                        .border_1()
                        .border_color(t.border_hsla())
                        .cursor_pointer()
                        .text_size(px(11.5))
                        .text_color(t.fg_hsla())
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, window, cx| {
                                cx.stop_propagation();
                                this.mission_control = None;
                                window.focus(&this.focus, cx);
                                cx.notify();
                            }),
                        )
                        .child("Esc cerrar"),
                ),
        );

    let mut grid = div()
        .flex()
        .flex_col()
        .gap(px(14.0))
        .flex_1()
        .min_h(px(0.0))
        .overflow_hidden();

    if cards.is_empty() {
        grid = grid.child(
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(13.5))
                .text_color(t.muted_hsla())
                .child("No hay paneles que coincidan con el filtro."),
        );
    } else {
        let start_idx = state.scroll_row * cols;
        let visible_slice = &cards[start_idx.min(cards.len())..];
        let total_rows = total.div_ceil(cols);
        let rows_to_show = total_rows.min(VISIBLE_GRID_ROWS);

        for (row_offset, chunk) in visible_slice.chunks(cols).take(rows_to_show).enumerate() {
            let mut row_el = div()
                .flex()
                .flex_row()
                .gap(px(14.0))
                .w_full()
                .flex_1()
                .min_h(px(0.0));
            for (col_idx, card) in chunk.iter().enumerate() {
                let global_idx = start_idx + row_offset * cols + col_idx;
                let is_selected = global_idx == selected;
                let is_replying = state.replying_pane == Some(card.pane_id);
                row_el = row_el.child(render_pane_card(
                    card,
                    global_idx + 1,
                    is_selected,
                    is_replying,
                    &state.reply_input,
                    mono_font.clone(),
                    t,
                    cx,
                ));
            }
            for _ in chunk.len()..cols {
                row_el = row_el.child(div().flex_1());
            }
            grid = grid.child(row_el);
        }
    }

    let total_rows = total.div_ceil(cols);
    let footer_hint = if state.replying_pane.is_some() {
        "Escribiendo respuesta directa · Enter enviar · Esc cancelar"
    } else if total_rows > VISIBLE_GRID_ROWS {
        "1–9 acceso directo · ↑↓←→ navegar · Enter abrir · Ctrl+R enviar comando · Rueda para ver más"
    } else {
        "1–9 acceso directo · ↑↓←→ navegar · Enter abrir · Ctrl+R enviar comando directo"
    };

    div()
        .id("edda-mission-control-backdrop")
        .occlude()
        .absolute()
        .top(px(TITLEBAR_HEIGHT))
        .left_0()
        .right_0()
        .bottom_0()
        .bg(t.bar_hsla().opacity(0.95))
        .px(px(28.0))
        .py(px(20.0))
        .flex()
        .flex_col()
        .gap(px(16.0))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                cx.stop_propagation();
                this.mission_control = None;
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        )
        .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
        .on_scroll(cx.listener(move |this, event: &ScrollEvent, _, cx| {
            cx.stop_propagation();
            let delta = scroll_delta_steps(event.delta);
            if delta != 0
                && let Some(mc) = this.mission_control.as_mut()
                && mc.scroll_rows(delta, total)
            {
                cx.notify();
            }
        }))
        .child(header)
        .child(grid)
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_between()
                .text_size(px(11.5))
                .text_color(t.muted_hsla())
                .child(footer_hint),
        )
}

fn status_badge(label: String, color: gpui::Hsla) -> impl IntoElement {
    div()
        .px(px(8.0))
        .py(px(2.0))
        .rounded(px(999.0))
        .bg(color.opacity(0.16))
        .border_1()
        .border_color(color.opacity(0.5))
        .text_size(px(10.5))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(color)
        .child(SharedString::from(label))
}

#[allow(clippy::too_many_arguments)]
fn render_pane_card(
    card: &MissionCard,
    card_num: usize,
    is_selected: bool,
    is_replying: bool,
    reply_input: &TextInput,
    mono_font: SharedString,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let green: gpui::Hsla = gpui::rgb(t.ansi[2]).into();
    let amber: gpui::Hsla = gpui::rgb(t.ansi[3]).into();
    let red: gpui::Hsla = gpui::rgb(t.ansi[1]).into();

    let status_pill: Option<(String, gpui::Hsla)> = match &card.status {
        PaneLiveStatus::Working { elapsed_secs } => {
            let lbl = if *elapsed_secs > 0 {
                format!("● {elapsed_secs}s")
            } else {
                "● Trabajando".to_owned()
            };
            Some((lbl, green))
        }
        PaneLiveStatus::NeedsInput { hint } => Some((format!("! {hint}"), amber)),
        PaneLiveStatus::Failed { exit_code } => Some((format!("✕ Exit {exit_code}"), red)),
        PaneLiveStatus::Done => Some(("✓ Listo".to_owned(), t.accent_hsla())),
        PaneLiveStatus::Idle => None,
    };

    let border_col = if is_selected {
        t.accent_hsla()
    } else if matches!(card.status, PaneLiveStatus::NeedsInput { .. }) {
        amber.opacity(0.85)
    } else if matches!(card.status, PaneLiveStatus::Failed { .. }) {
        red.opacity(0.65)
    } else {
        t.border_hsla()
    };

    let mut title_row = div().flex().items_center().gap(px(6.0)).overflow_hidden();
    title_row = title_row.child(
        div()
            .flex_shrink_0()
            .w(px(18.0))
            .h(px(18.0))
            .rounded(px(4.0))
            .bg(if is_selected {
                t.accent_hsla().opacity(0.25)
            } else {
                t.border_hsla().opacity(0.65)
            })
            .flex()
            .items_center()
            .justify_center()
            .text_size(px(10.5))
            .font_weight(FontWeight::BOLD)
            .text_color(if is_selected {
                t.accent_hsla()
            } else {
                t.muted_hsla()
            })
            .child(SharedString::from(card_num.to_string())),
    );
    if let (Some(gname), Some(gcol)) = (&card.group_name, card.group_color) {
        title_row = title_row.child(
            div()
                .flex_shrink_0()
                .px(px(6.0))
                .py(px(1.0))
                .rounded(px(4.0))
                .bg(gcol.opacity(0.22))
                .text_size(px(10.5))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(gcol)
                .child(SharedString::from(gname.clone())),
        );
    }
    if card.is_tmux {
        title_row = title_row.child(
            div()
                .flex_shrink_0()
                .px(px(5.0))
                .py(px(1.0))
                .rounded(px(4.0))
                .bg(green.opacity(0.20))
                .text_size(px(10.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(green)
                .child("tmux"),
        );
    }
    title_row = title_row.child(
        div()
            .text_size(px(12.5))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(t.fg_hsla())
            .whitespace_nowrap()
            .overflow_hidden()
            .child(SharedString::from(card.title.clone())),
    );

    let mut right_header = div().flex_shrink_0().flex().items_center().gap(px(6.0));
    if card.is_active {
        right_header = right_header.child(
            div()
                .px(px(6.0))
                .py(px(1.5))
                .rounded(px(4.0))
                .bg(t.accent_hsla().opacity(0.16))
                .text_size(px(10.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.accent_hsla())
                .child("Actual"),
        );
    }
    if let Some((lbl, col)) = status_pill {
        right_header = right_header.child(status_badge(lbl, col));
    }

    let card_header = div()
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_between()
        .gap(px(8.0))
        .child(title_row)
        .child(right_header);

    let mut preview_box = div()
        .flex_1()
        .min_h(px(160.0))
        .p(px(10.0))
        .rounded(px(8.0))
        .bg(t.bg_hsla())
        .border_1()
        .border_color(t.border_hsla().opacity(0.55))
        .overflow_hidden()
        .flex()
        .flex_col()
        .justify_start()
        .gap(px(1.5))
        .font_family(mono_font)
        .text_size(px(11.5))
        .line_height(px(16.0));

    if card.preview.is_empty() {
        preview_box = preview_box.child(
            div()
                .text_color(t.muted_hsla().opacity(0.65))
                .child("(panel vacío)"),
        );
    } else {
        for line in &card.preview {
            let mut row_el = div()
                .flex()
                .flex_row()
                .whitespace_nowrap()
                .overflow_x_hidden()
                .flex_shrink_0();
            if line.spans.is_empty() {
                row_el = row_el.h(px(16.0));
            } else {
                for span in &line.spans {
                    let (fg, _) = t.resolve_span_colors(span.fg, span.bg);
                    row_el = row_el.child(
                        div()
                            .text_color(fg)
                            .child(SharedString::from(span.text.clone())),
                    );
                }
            }
            preview_box = preview_box.child(row_el);
        }
    }

    let pane_id = card.pane_id;
    let tab_idx = card.tab_idx;

    let quick_btn = |id_tag: &'static str, label: &'static str, bytes: &'static [u8], color: gpui::Hsla| {
        div()
            .id((id_tag, pane_id.0))
            .px(px(7.0))
            .py(px(2.5))
            .rounded(px(5.0))
            .bg(color.opacity(0.16))
            .border_1()
            .border_color(color.opacity(0.45))
            .cursor_pointer()
            .text_size(px(11.0))
            .font_weight(FontWeight::MEDIUM)
            .text_color(color)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    if let Some(session) = this.panes.get(&pane_id) {
                        session.write_input(bytes);
                    }
                    cx.notify();
                }),
            )
            .child(label)
    };

    let footer = if is_replying {
        Some(
            div()
                .flex_shrink_0()
                .h(px(28.0))
                .px(px(8.0))
                .rounded(px(6.0))
                .bg(t.bg_hsla())
                .border_1()
                .border_color(t.accent_hsla())
                .flex()
                .items_center()
                .text_size(px(11.5))
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .child(reply_input.render_styled(Some("Escribe comando o respuesta y Enter..."), false, t)),
        )
    } else if matches!(card.status, PaneLiveStatus::NeedsInput { .. }) {
        Some(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(px(6.0))
                .child(quick_btn("mc-yes", "y ↵", b"y\r", green))
                .child(quick_btn("mc-no", "n ↵", b"n\r", amber))
                .child(quick_btn("mc-enter", "Enter ↵", b"\r", t.fg_hsla()))
                .child(quick_btn("mc-ctrlc", "^C", b"\x03", red))
                .child(
                    div()
                        .id(("mc-reply", pane_id.0))
                        .px(px(8.0))
                        .py(px(2.5))
                        .rounded(px(5.0))
                        .bg(t.border_hsla())
                        .cursor_pointer()
                        .text_size(px(11.0))
                        .text_color(t.fg_hsla())
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                if let Some(mc) = this.mission_control.as_mut() {
                                    mc.replying_pane = Some(pane_id);
                                    mc.reply_input.clear();
                                    cx.notify();
                                }
                            }),
                        )
                        .child("Responder…"),
                ),
        )
    } else if matches!(card.status, PaneLiveStatus::Working { .. }) {
        Some(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(px(6.0))
                .child(quick_btn("mc-ctrlc", "^C Detener", b"\x03", red)),
        )
    } else {
        None
    };

    let mut card_el = div()
        .id(("mc-card", pane_id.0))
        .flex_1()
        .min_w(px(0.0))
        .min_h(px(0.0))
        .p(px(12.0))
        .rounded(px(12.0))
        .bg(t.tab_active_hsla())
        .border_1()
        .border_color(border_col)
        .hover(move |s| {
            s.border_color(if is_selected {
                t.accent_hsla()
            } else {
                t.fg_hsla().opacity(0.35)
            })
        })
        .cursor_pointer()
        .flex()
        .flex_col()
        .gap(px(10.0))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, _, window, cx| {
                cx.stop_propagation();
                this.mission_control = None;
                this.focus_tab_and_pane(tab_idx, pane_id, window, cx);
                cx.notify();
            }),
        )
        .child(card_header)
        .child(preview_box);

    if let Some(footer_el) = footer {
        card_el = card_el.child(footer_el);
    }

    card_el
}
