//! Main GPUI application view for Edda: integrated titlebar, tabs, splits, themes, and PTY viewports.

use std::collections::HashMap;
use std::ops::Range;
use std::path::PathBuf;
use std::time::Duration;

use gpui::{
    AnyElement, App, ClipboardItem, Context, CursorStyle, Div, FocusHandle, FontStyle, FontWeight,
    HighlightStyle, InteractiveElement, IntoElement, KeyDownEvent, MouseButton, MouseDownEvent,
    MouseMoveEvent, ParentElement, Pixels, Point, Render, ScrollDelta, ScrollEvent, SharedString,
    StatefulInteractiveElement, Styled, StyledText, UnderlineStyle, Window, WindowControlArea, div,
    font, px,
};
use unicode_width::UnicodeWidthChar;

use crate::config::{EddaConfig, matches_shortcut};
use crate::keys::key_event_to_bytes;
use crate::pane::{Direction, PaneId, PaneNode, SplitAxis};
use crate::pty::{PtySession, TermSnapshot};
use crate::theme::{THEMES, Theme};

const TITLEBAR_HEIGHT: f32 = 36.0;
const TITLEBAR_DRAG_SLOP: f32 = 4.0;
const POLL_INTERVAL_MS: u64 = 16;

struct Tab {
    id: u64,
    root: PaneNode,
    focused_pane: PaneId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TextSelection {
    pane_id: PaneId,
    anchor: (usize, usize),
    head: (usize, usize),
    dragging: bool,
}

impl TextSelection {
    fn ordered(self) -> ((usize, usize), (usize, usize)) {
        if self.anchor <= self.head {
            (self.anchor, self.head)
        } else {
            (self.head, self.anchor)
        }
    }

    fn is_non_empty(self) -> bool {
        self.anchor != self.head
    }

    /// Returns the half-open column range `[start_col, end_col)` selected on `row`.
    fn row_range(self, row: usize) -> Option<(usize, usize)> {
        if !self.is_non_empty() {
            return None;
        }
        let ((sr, sc), (er, ec)) = self.ordered();
        if row < sr || row > er {
            return None;
        }
        let start_col = if row == sr { sc } else { 0 };
        let end_col = if row == er { ec } else { usize::MAX };
        (start_col < end_col).then_some((start_col, end_col))
    }
}

#[derive(Debug, Clone, Copy)]
struct ContextMenuState {
    pane_id: PaneId,
    position: Point<Pixels>,
}

pub struct EddaApp {
    config: EddaConfig,
    theme_idx: usize,
    font_size: f32,
    cell_width: f32,
    tabs: Vec<Tab>,
    active_tab: usize,
    panes: HashMap<PaneId, PtySession>,
    snapshots: HashMap<PaneId, TermSnapshot>,
    pane_rects: HashMap<PaneId, (f32, f32, f32, f32)>,
    selection: Option<TextSelection>,
    context_menu: Option<ContextMenuState>,
    last_primary: Option<String>,
    next_id: u64,
    focus: FocusHandle,
    titlebar_drag_origin: Option<Point<Pixels>>,
}

fn measure_cell_width(family: &str, size_px: f32, cx: &App) -> f32 {
    let font_id = cx
        .text_system()
        .resolve_font(&font(SharedString::from(family.to_owned())));
    cx.text_system()
        .advance(font_id, px(size_px), 'M')
        .ok()
        .map(|sz| f32::from(sz.width))
        .filter(|&w| w > 3.0 && w < 40.0)
        .unwrap_or(size_px * 0.6)
}

impl EddaApp {
    pub fn new(config: EddaConfig, cx: &mut Context<Self>) -> Self {
        let theme_idx = Theme::index_by_name(&config.theme);
        let font_size = config.font.size;
        let cell_width = measure_cell_width(&config.font.family, font_size, cx);
        let focus = cx.focus_handle();

        let mut app = Self {
            config,
            theme_idx,
            font_size,
            cell_width,
            tabs: Vec::new(),
            active_tab: 0,
            panes: HashMap::new(),
            snapshots: HashMap::new(),
            pane_rects: HashMap::new(),
            selection: None,
            context_menu: None,
            last_primary: None,
            next_id: 1,
            focus,
            titlebar_drag_origin: None,
        };

        let start_dir = std::env::current_dir()
            .ok()
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("/"));
        app.spawn_tab_at(&start_dir);

        // Background 60Hz dirty-check loop (only repaints when PTY output arrives).
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(POLL_INTERVAL_MS))
                    .await;
                let keep_going = this
                    .update(cx, |app, cx| {
                        if app.refresh_dirty_panes() {
                            cx.notify();
                        }
                    })
                    .is_ok();
                if !keep_going {
                    break;
                }
            }
        })
        .detach();

        app
    }

    pub fn focus_handle(&self) -> FocusHandle {
        self.focus.clone()
    }

    fn theme(&self) -> Theme {
        THEMES[self.theme_idx]
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn active_cwd(&self) -> PathBuf {
        self.active_pane_id()
            .and_then(|id| self.panes.get(&id))
            .and_then(PtySession::current_cwd)
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("/"))
    }

    fn active_pane_id(&self) -> Option<PaneId> {
        self.tabs.get(self.active_tab).map(|t| t.focused_pane)
    }

    fn spawn_pane(&mut self, cwd: &PathBuf) -> Option<PaneId> {
        let pane_id = PaneId(self.alloc_id());
        match PtySession::spawn(
            cwd,
            100,
            30,
            self.config.terminal.scrollback_lines,
            self.config.terminal.shell.as_deref(),
        ) {
            Ok(session) => {
                let snap = session.snapshot();
                self.panes.insert(pane_id, session);
                self.snapshots.insert(pane_id, snap);
                Some(pane_id)
            }
            Err(err) => {
                eprintln!("edda: failed to spawn PTY: {err}");
                None
            }
        }
    }

    fn spawn_tab_at(&mut self, cwd: &PathBuf) {
        let Some(pane_id) = self.spawn_pane(cwd) else {
            return;
        };
        let tab_id = self.alloc_id();
        self.tabs.push(Tab {
            id: tab_id,
            root: PaneNode::Leaf(pane_id),
            focused_pane: pane_id,
        });
        self.active_tab = self.tabs.len() - 1;
    }

    fn new_tab(&mut self) {
        let cwd = self.active_cwd();
        self.spawn_tab_at(&cwd);
    }

    fn split_active(&mut self, axis: SplitAxis) {
        let Some(target) = self.active_pane_id() else {
            return;
        };
        let cwd = self.active_cwd();
        let Some(new_pane) = self.spawn_pane(&cwd) else {
            return;
        };
        if let Some(tab) = self.tabs.get_mut(self.active_tab)
            && tab.root.split(target, axis, new_pane)
        {
            tab.focused_pane = new_pane;
        }
    }

    fn close_pane(&mut self, pane_id: PaneId, window: &mut Window) {
        self.panes.remove(&pane_id);
        self.snapshots.remove(&pane_id);

        let Some(tab_idx) = self
            .tabs
            .iter()
            .position(|t| t.root.leaves().contains(&pane_id))
        else {
            return;
        };

        let old_tab = self.tabs.remove(tab_idx);
        if let Some(new_root) = old_tab.root.remove(pane_id) {
            let next_focus = if old_tab.focused_pane == pane_id {
                new_root.leaves().into_iter().next().unwrap_or(pane_id)
            } else {
                old_tab.focused_pane
            };
            self.tabs.insert(
                tab_idx,
                Tab {
                    id: old_tab.id,
                    root: new_root,
                    focused_pane: next_focus,
                },
            );
        } else if self.tabs.is_empty() {
            window.remove_window();
            return;
        } else if self.active_tab >= self.tabs.len() {
            self.active_tab = self.tabs.len() - 1;
        }
    }

    fn close_tab(&mut self, tab_idx: usize, window: &mut Window) {
        if tab_idx >= self.tabs.len() {
            return;
        }
        let removed = self.tabs.remove(tab_idx);
        for pane_id in removed.root.leaves() {
            self.panes.remove(&pane_id);
            self.snapshots.remove(&pane_id);
        }
        if self.tabs.is_empty() {
            window.remove_window();
            return;
        }
        if self.active_tab >= self.tabs.len() {
            self.active_tab = self.tabs.len() - 1;
        }
    }

    fn cycle_theme(&mut self) {
        self.theme_idx = (self.theme_idx + 1) % THEMES.len();
    }

    fn line_height_px(&self) -> f32 {
        (self.font_size * self.config.font.line_height)
            .round()
            .max(10.0)
    }

    fn update_cell_width(&mut self, cx: &App) {
        self.cell_width = measure_cell_width(&self.config.font.family, self.font_size, cx);
    }

    fn reload_config(&mut self, cx: &App) {
        let cfg = EddaConfig::load_or_create();
        self.theme_idx = Theme::index_by_name(&cfg.theme);
        self.font_size = cfg.font.size;
        self.config = cfg;
        self.update_cell_width(cx);
    }

    fn focus_direction(&mut self, dir: Direction) {
        if let Some(tab) = self.tabs.get_mut(self.active_tab)
            && let Some(next) = tab.root.navigate(tab.focused_pane, dir)
        {
            tab.focused_pane = next;
        }
    }

    fn refresh_dirty_panes(&mut self) -> bool {
        let mut any_dirty = false;
        let ids: Vec<PaneId> = self.panes.keys().copied().collect();
        for id in ids {
            if let Some(session) = self.panes.get(&id)
                && session.take_dirty()
            {
                let snap = session.snapshot();
                self.snapshots.insert(id, snap);
                any_dirty = true;
            }
        }
        any_dirty
    }

    fn sync_pane_sizes(&mut self, window: &Window) {
        let vp = window.viewport_size();
        let avail_w = f32::from(vp.width).max(200.0);
        let avail_h = (f32::from(vp.height) - TITLEBAR_HEIGHT).max(100.0);
        let Some(root) = self.tabs.get(self.active_tab).map(|t| t.root.clone()) else {
            return;
        };
        self.pane_rects.clear();
        self.resize_node(&root, 0.0, TITLEBAR_HEIGHT, avail_w, avail_h);
    }

    fn resize_node(&mut self, node: &PaneNode, x: f32, y: f32, w: f32, h: f32) {
        match node {
            PaneNode::Leaf(id) => {
                self.pane_rects.insert(*id, (x, y, w, h));
                let inner_w = (w - self.config.window.padding_x * 2.0).max(40.0);
                let inner_h = (h - self.config.window.padding_y * 2.0).max(40.0);
                let cell_w = self.cell_width.max(4.0);
                let cell_h = self.line_height_px();
                let cols = (inner_w / cell_w).floor().clamp(10.0, 500.0) as u16;
                let rows = (inner_h / cell_h).floor().clamp(4.0, 200.0) as u16;
                if let Some(session) = self.panes.get_mut(id) {
                    session.resize(cols, rows);
                }
            }
            PaneNode::Split {
                axis,
                first,
                second,
            } => match axis {
                SplitAxis::Horizontal => {
                    let half = ((w - 1.0) * 0.5).max(80.0);
                    self.resize_node(first, x, y, half, h);
                    self.resize_node(second, x + half + 1.0, y, half, h);
                }
                SplitAxis::Vertical => {
                    let half = ((h - 1.0) * 0.5).max(60.0);
                    self.resize_node(first, x, y, w, half);
                    self.resize_node(second, x, y + half + 1.0, w, half);
                }
            },
        }
    }

    /// Maps a window pixel position to a character boundary `(row, col)` using the exact measured cell width.
    fn point_to_cell(&self, pane_id: PaneId, pos: Point<Pixels>) -> Option<(usize, usize)> {
        let &(px_x, px_y, _, _) = self.pane_rects.get(&pane_id)?;
        let multiple = self
            .tabs
            .get(self.active_tab)
            .is_some_and(|t| t.root.leaves().len() > 1);
        let top_border = if multiple { 2.0 } else { 0.0 };
        let cell_w = self.cell_width.max(4.0);
        let cell_h = self.line_height_px();
        let rel_x = (f32::from(pos.x) - px_x - self.config.window.padding_x).max(0.0);
        let rel_y =
            (f32::from(pos.y) - px_y - top_border - self.config.window.padding_y).max(0.0);
        let col = (rel_x / cell_w).round() as usize;
        let max_row = self
            .snapshots
            .get(&pane_id)
            .map(|s| s.lines.len().saturating_sub(1))
            .unwrap_or(0);
        let row = ((rel_y / cell_h).floor() as usize).min(max_row);
        Some((row, col))
    }

    fn selected_text(&self) -> Option<String> {
        let sel = self.selection?;
        if !sel.is_non_empty() {
            return None;
        }
        let snap = self.snapshots.get(&sel.pane_id)?;
        let ((sr, sc), (er, ec)) = sel.ordered();
        let mut out = Vec::new();
        for row in sr..=er.min(snap.lines.len().saturating_sub(1)) {
            let line_str = line_plain_text(&snap.lines[row]);
            let mut row_out = String::new();
            let mut col = 0usize;
            for ch in line_str.chars() {
                let w = ch.width().unwrap_or(1);
                let in_start = row > sr || col >= sc;
                let in_end = row < er || col < ec;
                if in_start && in_end {
                    row_out.push(ch);
                }
                col += w;
            }
            out.push(row_out.trim_end().to_owned());
        }
        let joined = out.join("\n");
        (!joined.is_empty()).then_some(joined)
    }

    fn commit_primary_selection(&mut self, cx: &mut Context<Self>) {
        if let Some(text) = self.selected_text() {
            self.last_primary = Some(text.clone());
            cx.write_to_primary(ClipboardItem::new_string(text));
        }
    }

    fn paste_primary(&self, pane_id: PaneId, cx: &mut Context<Self>) {
        let text = cx
            .read_from_primary()
            .and_then(|item| item.text())
            .filter(|s| !s.is_empty())
            .or_else(|| self.last_primary.clone())
            .or_else(|| cx.read_from_clipboard().and_then(|item| item.text()));
        if let Some(text) = text
            && let Some(session) = self.panes.get(&pane_id)
        {
            session.write_input(text.as_bytes());
        }
    }

    fn paste_clipboard(&self, pane_id: PaneId, cx: &mut Context<Self>) {
        if let Some(item) = cx.read_from_clipboard()
            && let Some(text) = item.text()
            && let Some(session) = self.panes.get(&pane_id)
        {
            session.write_input(text.as_bytes());
        }
    }

    fn handle_key_down(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.context_menu.is_some() {
            self.context_menu = None;
            if event.keystroke.key == "escape" {
                cx.notify();
                return;
            }
            cx.notify();
        }
        let kb = self.config.keybindings.clone();

        if matches_shortcut(event, &kb.new_window) {
            cx.defer(|cx| crate::open_window(cx));
            return;
        }
        if matches_shortcut(event, &kb.new_tab) {
            self.new_tab();
            cx.notify();
            return;
        }
        if matches_shortcut(event, &kb.close_pane) {
            if let Some(id) = self.active_pane_id() {
                self.close_pane(id, window);
                cx.notify();
            }
            return;
        }
        if matches_shortcut(event, &kb.split_right) {
            self.split_active(SplitAxis::Horizontal);
            cx.notify();
            return;
        }
        if matches_shortcut(event, &kb.split_down) {
            self.split_active(SplitAxis::Vertical);
            cx.notify();
            return;
        }
        if matches_shortcut(event, &kb.focus_left) {
            self.focus_direction(Direction::Left);
            cx.notify();
            return;
        }
        if matches_shortcut(event, &kb.focus_right) {
            self.focus_direction(Direction::Right);
            cx.notify();
            return;
        }
        if matches_shortcut(event, &kb.focus_up) {
            self.focus_direction(Direction::Up);
            cx.notify();
            return;
        }
        if matches_shortcut(event, &kb.focus_down) {
            self.focus_direction(Direction::Down);
            cx.notify();
            return;
        }
        if matches_shortcut(event, &kb.next_tab) {
            if !self.tabs.is_empty() {
                self.active_tab = (self.active_tab + 1) % self.tabs.len();
                cx.notify();
            }
            return;
        }
        if matches_shortcut(event, &kb.prev_tab) {
            if !self.tabs.is_empty() {
                self.active_tab = (self.active_tab + self.tabs.len() - 1) % self.tabs.len();
                cx.notify();
            }
            return;
        }
        if matches_shortcut(event, &kb.copy) {
            if let Some(text) = self.selected_text() {
                cx.write_to_clipboard(ClipboardItem::new_string(text));
                self.selection = None;
                cx.notify();
            } else if let Some(id) = self.active_pane_id()
                && let Some(session) = self.panes.get(&id)
            {
                let text = session.visible_plain_text();
                if !text.is_empty() {
                    cx.write_to_clipboard(ClipboardItem::new_string(text));
                }
            }
            return;
        }
        if matches_shortcut(event, &kb.paste) {
            if let Some(id) = self.active_pane_id() {
                self.paste_clipboard(id, cx);
            }
            return;
        }
        if matches_shortcut(event, &kb.reload_config) {
            self.reload_config(cx);
            cx.notify();
            return;
        }
        if matches_shortcut(event, &kb.cycle_theme) {
            self.cycle_theme();
            cx.notify();
            return;
        }

        let ks = &event.keystroke;
        let ctrl = ks.modifiers.control;
        let shift = ks.modifiers.shift;
        let alt = ks.modifiers.alt;

        // Font zoom & Ctrl+PageUp/PageDown tab switching (Ghostty defaults)
        if ctrl && !shift && !alt {
            match ks.key.as_str() {
                "pageup" => {
                    if !self.tabs.is_empty() {
                        self.active_tab = (self.active_tab + self.tabs.len() - 1) % self.tabs.len();
                        cx.notify();
                    }
                    return;
                }
                "pagedown" => {
                    if !self.tabs.is_empty() {
                        self.active_tab = (self.active_tab + 1) % self.tabs.len();
                        cx.notify();
                    }
                    return;
                }
                "=" | "+" => {
                    self.font_size = (self.font_size + 1.0).min(36.0);
                    self.update_cell_width(cx);
                    cx.notify();
                    return;
                }
                "-" => {
                    self.font_size = (self.font_size - 1.0).max(8.0);
                    self.update_cell_width(cx);
                    cx.notify();
                    return;
                }
                "0" => {
                    self.font_size = self.config.font.size;
                    self.update_cell_width(cx);
                    cx.notify();
                    return;
                }
                _ => {}
            }
        }

        // Alt+1..9 jump directly to tab
        if alt && !ctrl && !shift && ks.key.len() == 1 {
            let b = ks.key.as_bytes()[0];
            if (b'1'..=b'9').contains(&b) {
                let target = usize::from(b - b'1');
                if target < self.tabs.len() {
                    self.active_tab = target;
                    cx.notify();
                }
                return;
            }
        }

        // Shift+Insert (paste primary), Shift+PageUp / Shift+PageDown (scrollback)
        if shift && !ctrl && !alt {
            match ks.key.as_str() {
                "insert" => {
                    if let Some(id) = self.active_pane_id() {
                        self.paste_primary(id, cx);
                    }
                    return;
                }
                "pageup" => {
                    if let Some(id) = self.active_pane_id()
                        && let Some(session) = self.panes.get(&id)
                    {
                        session.scroll_page(true);
                        cx.notify();
                    }
                    return;
                }
                "pagedown" => {
                    if let Some(id) = self.active_pane_id()
                        && let Some(session) = self.panes.get(&id)
                    {
                        session.scroll_page(false);
                        cx.notify();
                    }
                    return;
                }
                _ => {}
            }
        }

        // Forward to active PTY
        if let Some(bytes) = key_event_to_bytes(event)
            && let Some(id) = self.active_pane_id()
            && let Some(session) = self.panes.get(&id)
        {
            if self.selection.take().is_some() {
                cx.notify();
            }
            if session.is_exited() {
                self.close_pane(id, window);
                cx.notify();
            } else {
                session.write_input(&bytes);
            }
        }
    }

    fn render_titlebar(&self, t: Theme, cx: &mut Context<Self>) -> Div {
        let mut tab_strip = div()
            .id("edda-tab-strip")
            .min_w_0()
            .h_full()
            .flex()
            .items_end()
            .overflow_x_scroll();

        for (idx, tab) in self.tabs.iter().enumerate() {
            let active = idx == self.active_tab;
            let next_is_active = idx + 1 == self.active_tab;
            let pane_count = tab.root.leaves().len();
            let base_title = self
                .snapshots
                .get(&tab.focused_pane)
                .map(|s| s.title.as_str())
                .unwrap_or("shell");
            let label = if pane_count > 1 {
                format!("{base_title} · {pane_count}")
            } else {
                base_title.to_owned()
            };

            let mut tab_el = div()
                .id(("edda-tab", tab.id))
                .h_full()
                .min_w(px(120.0))
                .max_w(px(220.0))
                .px(px(12.0))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(10.0))
                .cursor_pointer()
                .text_size(px(12.0))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, window, cx| {
                        this.active_tab = idx;
                        window.focus(&this.focus, cx);
                        cx.notify();
                    }),
                )
                .on_mouse_down(
                    MouseButton::Middle,
                    cx.listener(move |this, _, window, cx| {
                        cx.stop_propagation();
                        this.close_tab(idx, window);
                        cx.notify();
                    }),
                );

            if active {
                tab_el = tab_el
                    .bg(t.bg_hsla())
                    .text_color(t.fg_hsla())
                    .font_weight(FontWeight::MEDIUM)
                    .border_r_1()
                    .border_color(t.border_hsla())
                    .child(
                        div()
                            .absolute()
                            .top_0()
                            .left_0()
                            .right_0()
                            .h(px(2.0))
                            .bg(t.accent_hsla()),
                    );
                if idx > 0 {
                    tab_el = tab_el.border_l_1();
                }
            } else {
                tab_el = tab_el
                    .bg(t.bar_hsla())
                    .text_color(t.muted_hsla())
                    .border_b_1()
                    .border_color(t.border_hsla())
                    .hover(move |s| s.bg(t.tab_hover_hsla()).text_color(t.fg_hsla()));
                if !next_is_active {
                    tab_el = tab_el.border_r_1();
                }
            }

            let tab_el = tab_el
                .relative()
                .child(div().w(px(18.0)).flex_shrink_0())
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .text_center()
                        .child(SharedString::from(label)),
                )
                .child(
                    div()
                        .id(("edda-tab-close", tab.id))
                        .w(px(18.0))
                        .h(px(18.0))
                        .rounded(px(4.0))
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(px(12.0))
                        .text_color(t.muted_hsla())
                        .hover(move |s| s.bg(t.tab_hover_hsla()).text_color(t.danger_hsla()))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, window, cx| {
                                cx.stop_propagation();
                                this.close_tab(idx, window);
                                cx.notify();
                            }),
                        )
                        .child("×"),
                );
            tab_strip = tab_strip.child(tab_el);
        }

        // New tab "+" button sitting flush in the bar
        let new_tab_btn = div()
            .h_full()
            .px(px(6.0))
            .border_b_1()
            .border_color(t.border_hsla())
            .flex()
            .items_center()
            .child(
                div()
                    .id("edda-new-tab")
                    .w(px(26.0))
                    .h(px(26.0))
                    .rounded(px(5.0))
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .text_size(px(15.0))
                    .text_color(t.muted_hsla())
                    .hover(move |s| s.bg(t.tab_hover_hsla()).text_color(t.fg_hsla()))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.new_tab();
                        window.focus(&this.focus, cx);
                        cx.notify();
                    }))
                    .child("+"),
            );

        // Draggable empty space filling the rest of the titlebar
        let drag_space = div()
            .flex_1()
            .min_w(px(32.0))
            .h_full()
            .border_b_1()
            .border_color(t.border_hsla())
            .window_control_area(WindowControlArea::Drag)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, event: &MouseDownEvent, window, _| {
                    if event.click_count == 2 {
                        this.titlebar_drag_origin = None;
                        window.zoom_window();
                    } else {
                        this.titlebar_drag_origin = Some(event.position);
                    }
                }),
            );

        // Quick split controls (theme is changed via config.toml or Ctrl+Shift+L)
        let actions = div()
            .flex_shrink_0()
            .h_full()
            .border_b_1()
            .border_color(t.border_hsla())
            .flex()
            .items_center()
            .gap(px(4.0))
            .child(self.toolbar_pill(
                "edda-split-h",
                "◫",
                t,
                cx.listener(|this, _, window, cx| {
                    this.split_active(SplitAxis::Horizontal);
                    window.focus(&this.focus, cx);
                    cx.notify();
                }),
            ))
            .child(self.toolbar_pill(
                "edda-split-v",
                "⬓",
                t,
                cx.listener(|this, _, window, cx| {
                    this.split_active(SplitAxis::Vertical);
                    window.focus(&this.focus, cx);
                    cx.notify();
                }),
            ));

        // Window controls (min / max / close)
        let win_controls = div()
            .flex_shrink_0()
            .h_full()
            .pr(px(8.0))
            .pl(px(6.0))
            .border_b_1()
            .border_color(t.border_hsla())
            .flex()
            .items_center()
            .gap(px(2.0))
            .child(
                div()
                    .id("edda-win-min")
                    .w(px(28.0))
                    .h(px(26.0))
                    .rounded(px(6.0))
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .text_size(px(12.0))
                    .text_color(t.muted_hsla())
                    .hover(move |s| s.bg(t.tab_hover_hsla()).text_color(t.fg_hsla()))
                    .window_control_area(WindowControlArea::Min)
                    .on_click(cx.listener(|_, _, window, _| window.minimize_window()))
                    .child("─"),
            )
            .child(
                div()
                    .id("edda-win-max")
                    .w(px(28.0))
                    .h(px(26.0))
                    .rounded(px(6.0))
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .text_size(px(11.0))
                    .text_color(t.muted_hsla())
                    .hover(move |s| s.bg(t.tab_hover_hsla()).text_color(t.fg_hsla()))
                    .window_control_area(WindowControlArea::Max)
                    .on_click(cx.listener(|_, _, window, _| window.zoom_window()))
                    .child("□"),
            )
            .child(
                div()
                    .id("edda-win-close")
                    .w(px(28.0))
                    .h(px(26.0))
                    .rounded(px(6.0))
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .text_size(px(14.0))
                    .text_color(t.muted_hsla())
                    .hover(move |s| s.bg(t.danger_hsla()).text_color(t.bar_hsla()))
                    .window_control_area(WindowControlArea::Close)
                    .on_click(cx.listener(|_, _, window, cx| {
                        window.remove_window();
                        cx.quit();
                    }))
                    .child("×"),
            );

        div()
            .h(px(TITLEBAR_HEIGHT))
            .w_full()
            .bg(t.bar_hsla())
            .flex()
            .items_center()
            .child(tab_strip)
            .child(new_tab_btn)
            .child(drag_space)
            .child(actions)
            .child(win_controls)
    }

    fn toolbar_pill(
        &self,
        id: &'static str,
        label: &'static str,
        t: Theme,
        on_click: impl Fn(&gpui::ClickEvent, &mut Window, &mut gpui::App) + 'static,
    ) -> impl IntoElement {
        div()
            .id(id)
            .h(px(24.0))
            .px(px(8.0))
            .rounded(px(6.0))
            .flex()
            .items_center()
            .justify_center()
            .cursor_pointer()
            .text_size(px(11.0))
            .text_color(t.muted_hsla())
            .hover(move |s| s.bg(t.tab_hover_hsla()).text_color(t.fg_hsla()))
            .on_click(on_click)
            .child(label)
    }

    fn render_pane_node(
        &self,
        node: &PaneNode,
        focused_pane: PaneId,
        multiple_panes: bool,
        t: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        match node {
            PaneNode::Leaf(pane_id) => self
                .render_terminal_pane(*pane_id, *pane_id == focused_pane, multiple_panes, t, cx)
                .into_any_element(),
            PaneNode::Split {
                axis,
                first,
                second,
            } => {
                let is_horiz = *axis == SplitAxis::Horizontal;
                let container = if is_horiz {
                    div().flex_1().w_full().h_full().min_w_0().min_h_0().flex().flex_row()
                } else {
                    div().flex_1().w_full().h_full().min_w_0().min_h_0().flex().flex_col()
                };
                let divider = if is_horiz {
                    div().w(px(1.0)).h_full().bg(t.border_hsla())
                } else {
                    div().h(px(1.0)).w_full().bg(t.border_hsla())
                };
                container
                    .child(self.render_pane_node(first, focused_pane, multiple_panes, t, cx))
                    .child(divider)
                    .child(self.render_pane_node(second, focused_pane, multiple_panes, t, cx))
                    .into_any_element()
            }
        }
    }

    fn render_terminal_pane(
        &self,
        pane_id: PaneId,
        is_focused: bool,
        multiple_panes: bool,
        t: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let line_h = self.line_height_px();
        let font_family: SharedString = self.config.font.family.clone().into();
        let snap = self.snapshots.get(&pane_id);

        let mut lines_col = div()
            .flex_1()
            .w_full()
            .min_w_0()
            .min_h_0()
            .overflow_hidden()
            .flex()
            .flex_col()
            .font_family(font_family)
            .text_size(px(self.font_size))
            .line_height(px(line_h));

        let active_sel = self.selection.filter(|s| s.pane_id == pane_id);

        if let Some(snap) = snap {
            for (row_idx, line) in snap.lines.iter().enumerate() {
                let cursor_col = if snap.cursor_visible && is_focused && row_idx == snap.cursor_row
                {
                    Some(snap.cursor_col)
                } else {
                    None
                };
                let sel_range = active_sel.and_then(|s| s.row_range(row_idx));
                lines_col =
                    lines_col.child(render_term_line(line, cursor_col, sel_range, line_h, t));
            }
        }

        let mut pane = div()
            .id(("edda-pane", pane_id.0))
            .relative()
            .flex_1()
            .w_full()
            .h_full()
            .min_w_0()
            .min_h_0()
            .overflow_hidden()
            .cursor(CursorStyle::IBeam)
            .bg(t.bg_hsla())
            .px(px(self.config.window.padding_x))
            .py(px(self.config.window.padding_y))
            .flex()
            .flex_col()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, event: &MouseDownEvent, window, cx| {
                    this.context_menu = None;
                    if let Some(tab) = this.tabs.get_mut(this.active_tab) {
                        tab.focused_pane = pane_id;
                    }
                    window.focus(&this.focus, cx);
                    if let Some((row, col)) = this.point_to_cell(pane_id, event.position) {
                        if event.click_count == 2 {
                            if let Some(snap) = this.snapshots.get(&pane_id)
                                && let Some(line) = snap.lines.get(row)
                                && let Some((sc, ec)) = word_bounds_at(&line_plain_text(line), col)
                            {
                                this.selection = Some(TextSelection {
                                    pane_id,
                                    anchor: (row, sc),
                                    head: (row, ec),
                                    dragging: false,
                                });
                                this.commit_primary_selection(cx);
                            }
                        } else if event.click_count >= 3 {
                            this.selection = Some(TextSelection {
                                pane_id,
                                anchor: (row, 0),
                                head: (row, usize::MAX),
                                dragging: false,
                            });
                            this.commit_primary_selection(cx);
                        } else {
                            this.selection = Some(TextSelection {
                                pane_id,
                                anchor: (row, col),
                                head: (row, col),
                                dragging: true,
                            });
                        }
                    }
                    cx.notify();
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |this, event: &MouseDownEvent, window, cx| {
                    if let Some(tab) = this.tabs.get_mut(this.active_tab) {
                        tab.focused_pane = pane_id;
                    }
                    window.focus(&this.focus, cx);
                    this.context_menu = Some(ContextMenuState {
                        pane_id,
                        position: event.position,
                    });
                    cx.notify();
                }),
            )
            .on_mouse_down(
                MouseButton::Middle,
                cx.listener(move |this, _, window, cx| {
                    if let Some(tab) = this.tabs.get_mut(this.active_tab) {
                        tab.focused_pane = pane_id;
                    }
                    window.focus(&this.focus, cx);
                    this.paste_primary(pane_id, cx);
                }),
            )
            .on_scroll(cx.listener(move |this, event: &ScrollEvent, _, cx| {
                let delta_lines = match event.delta {
                    ScrollDelta::Lines(pt) => (pt.y * 3.0).round() as i32,
                    ScrollDelta::Pixels(pt) => (f32::from(pt.y) / 16.0).round() as i32,
                };
                if delta_lines != 0
                    && let Some(session) = this.panes.get(&pane_id)
                {
                    session.scroll_lines(delta_lines);
                    cx.notify();
                }
            }))
            .child(lines_col);

        if multiple_panes && is_focused {
            pane = pane.border_t_2().border_color(t.border_active_hsla());
        } else if multiple_panes {
            pane = pane.border_t_2().border_color(t.bg_hsla());
        }

        if let Some(snap) = snap {
            if snap.display_offset > 0 {
                pane = pane.child(
                    div()
                        .absolute()
                        .top(px(8.0))
                        .right(px(12.0))
                        .px(px(8.0))
                        .py(px(2.0))
                        .rounded(px(999.0))
                        .bg(t.tab_active_hsla())
                        .border_1()
                        .border_color(t.accent_hsla())
                        .text_size(px(11.0))
                        .text_color(t.accent_hsla())
                        .child(format!(
                            "↑ {}/{}",
                            snap.display_offset, snap.history_size
                        )),
                );
            } else if snap.exited {
                pane = pane.child(
                    div()
                        .absolute()
                        .bottom(px(10.0))
                        .right(px(12.0))
                        .px(px(10.0))
                        .py(px(4.0))
                        .rounded(px(6.0))
                        .bg(t.tab_active_hsla())
                        .border_1()
                        .border_color(t.danger_hsla())
                        .text_size(px(11.0))
                        .text_color(t.danger_hsla())
                        .child("Proceso terminado — pulsa cualquier tecla para cerrar"),
                );
            }
        }

        pane
    }
    fn render_context_menu(
        &self,
        menu: ContextMenuState,
        t: Theme,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let vp = window.viewport_size();
        let menu_w = 230.0f32;
        let menu_h = 268.0f32;
        let max_x = (f32::from(vp.width) - menu_w - 8.0).max(8.0);
        let max_y = (f32::from(vp.height) - menu_h - 8.0).max(TITLEBAR_HEIGHT + 4.0);
        let x = f32::from(menu.position.x).clamp(8.0, max_x);
        let y = f32::from(menu.position.y).clamp(TITLEBAR_HEIGHT + 4.0, max_y);

        let has_sel = self.selected_text().is_some();
        let pane_id = menu.pane_id;

        let divider = || div().my(px(4.0)).h(px(1.0)).w_full().bg(t.border_hsla());

        let item = |id: &'static str,
                    label: &'static str,
                    shortcut: &'static str,
                    enabled: bool,
                    danger: bool,
                    on_click: Box<dyn Fn(&mut Self, &mut Window, &mut Context<Self>)>| {
            let fg = if !enabled {
                t.muted_hsla()
            } else if danger {
                t.danger_hsla()
            } else {
                t.fg_hsla()
            };
            let mut row = div()
                .id(id)
                .h(px(28.0))
                .px(px(10.0))
                .rounded(px(5.0))
                .flex()
                .items_center()
                .justify_between()
                .text_size(px(12.0))
                .text_color(fg)
                .child(label)
                .child(
                    div()
                        .text_size(px(11.0))
                        .text_color(t.muted_hsla())
                        .child(shortcut),
                );
            if enabled {
                row = row
                    .cursor_pointer()
                    .hover(move |s| {
                        if danger {
                            s.bg(t.danger_hsla()).text_color(t.bar_hsla())
                        } else {
                            s.bg(t.tab_hover_hsla())
                        }
                    })
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.context_menu = None;
                            on_click(this, window, cx);
                            window.focus(&this.focus, cx);
                            cx.notify();
                        }),
                    );
            }
            row
        };

        let popup = div()
            .id("edda-context-menu")
            .absolute()
            .left(px(x))
            .top(px(y))
            .w(px(menu_w))
            .p(px(5.0))
            .rounded(px(8.0))
            .bg(t.bar_hsla())
            .border_1()
            .border_color(t.border_hsla())
            .flex()
            .flex_col()
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
            .child(item(
                "ctx-copy",
                "Copiar",
                "Ctrl+Shift+C",
                has_sel,
                false,
                Box::new(|this, _, cx| {
                    if let Some(text) = this.selected_text() {
                        cx.write_to_clipboard(ClipboardItem::new_string(text.clone()));
                        this.last_primary = Some(text.clone());
                        cx.write_to_primary(ClipboardItem::new_string(text));
                        this.selection = None;
                    }
                }),
            ))
            .child(item(
                "ctx-paste",
                "Pegar",
                "Ctrl+Shift+V",
                true,
                false,
                Box::new(move |this, _, cx| {
                    this.paste_clipboard(pane_id, cx);
                }),
            ))
            .child(divider())
            .child(item(
                "ctx-split-h",
                "Dividir a la derecha",
                "Ctrl+Shift+O",
                true,
                false,
                Box::new(|this, _, _| {
                    this.split_active(SplitAxis::Horizontal);
                }),
            ))
            .child(item(
                "ctx-split-v",
                "Dividir abajo",
                "Ctrl+Shift+E",
                true,
                false,
                Box::new(|this, _, _| {
                    this.split_active(SplitAxis::Vertical);
                }),
            ))
            .child(item(
                "ctx-new-tab",
                "Nueva pestaña",
                "Ctrl+Shift+T",
                true,
                false,
                Box::new(|this, _, _| {
                    this.new_tab();
                }),
            ))
            .child(item(
                "ctx-new-win",
                "Nueva ventana",
                "Ctrl+Shift+N",
                true,
                false,
                Box::new(|_, _, cx| {
                    cx.defer(|cx| crate::open_window(cx));
                }),
            ))
            .child(divider())
            .child(item(
                "ctx-clear",
                "Limpiar terminal",
                "",
                true,
                false,
                Box::new(move |this, _, _| {
                    if let Some(session) = this.panes.get(&pane_id) {
                        session.clear_screen();
                    }
                }),
            ))
            .child(item(
                "ctx-close",
                "Cerrar panel",
                "Ctrl+Shift+W",
                true,
                true,
                Box::new(move |this, window, _| {
                    this.close_pane(pane_id, window);
                }),
            ));

        // Transparent backdrop to dismiss menu when clicking outside
        div()
            .id("edda-context-backdrop")
            .absolute()
            .inset_0()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.context_menu = None;
                    cx.notify();
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, _, _, cx| {
                    this.context_menu = None;
                    cx.notify();
                }),
            )
            .child(popup)
    }
}

fn line_plain_text(line: &crate::pty::TermLine) -> String {
    let mut out = String::new();
    for span in &line.spans {
        out.push_str(&span.text);
    }
    out
}

fn word_bounds_at(line: &str, target_col: usize) -> Option<(usize, usize)> {
    let chars: Vec<(usize, char)> = {
        let mut v = Vec::new();
        let mut col = 0usize;
        for ch in line.chars() {
            v.push((col, ch));
            col += ch.width().unwrap_or(1);
        }
        v
    };
    if chars.is_empty() {
        return None;
    }
    let idx = chars
        .iter()
        .position(|(c, _)| *c >= target_col)
        .unwrap_or(chars.len() - 1);
    let is_word = |ch: char| !ch.is_whitespace();
    if !is_word(chars[idx].1) {
        return None;
    }
    let mut start = idx;
    while start > 0 && is_word(chars[start - 1].1) {
        start -= 1;
    }
    let mut end = idx;
    while end + 1 < chars.len() && is_word(chars[end + 1].1) {
        end += 1;
    }
    let end_width = chars[end].1.width().unwrap_or(1);
    Some((chars[start].0, chars[end].0 + end_width))
}

fn push_merged_highlight(
    highlights: &mut Vec<(Range<usize>, HighlightStyle)>,
    range: Range<usize>,
    style: HighlightStyle,
) {
    if range.start >= range.end || style == HighlightStyle::default() {
        return;
    }
    if let Some((last_range, last_style)) = highlights.last_mut()
        && last_range.end == range.start
        && *last_style == style
    {
        last_range.end = range.end;
        return;
    }
    highlights.push((range, style));
}

fn render_term_line(
    line: &crate::pty::TermLine,
    cursor_col: Option<usize>,
    sel_range: Option<(usize, usize)>,
    line_h: f32,
    t: Theme,
) -> Div {
    let mut text = String::new();
    let mut highlights: Vec<(Range<usize>, HighlightStyle)> = Vec::new();
    let mut current_col = 0usize;
    let needs_per_char = cursor_col.is_some() || sel_range.is_some();

    for span in &line.spans {
        let (fg, bg) = t.resolve_span_colors(span.fg, span.bg);
        let base_style = HighlightStyle {
            color: Some(fg),
            background_color: bg,
            font_weight: span.bold.then_some(FontWeight::BOLD),
            font_style: span.italic.then_some(FontStyle::Italic),
            underline: span.underline.then(|| UnderlineStyle {
                thickness: px(1.0),
                color: Some(fg),
                wavy: false,
            }),
            ..Default::default()
        };

        if needs_per_char {
            for ch in span.text.chars() {
                let w = ch.width().unwrap_or(1);
                let start = text.len();
                text.push(ch);
                let end = text.len();
                let is_cursor = cursor_col == Some(current_col);
                let is_selected =
                    sel_range.is_some_and(|(sc, ec)| current_col >= sc && current_col < ec);
                let style = if is_cursor {
                    HighlightStyle {
                        color: Some(t.bg_hsla()),
                        background_color: Some(t.cursor_hsla()),
                        ..base_style
                    }
                } else if is_selected {
                    HighlightStyle {
                        color: Some(t.fg_hsla()),
                        background_color: Some(t.selection_bg_hsla()),
                        ..base_style
                    }
                } else {
                    base_style
                };
                push_merged_highlight(&mut highlights, start..end, style);
                current_col += w;
            }
        } else {
            let start = text.len();
            text.push_str(&span.text);
            let end = text.len();
            push_merged_highlight(&mut highlights, start..end, base_style);
            for ch in span.text.chars() {
                current_col += ch.width().unwrap_or(1);
            }
        }
    }

    if let Some(c_col) = cursor_col
        && c_col >= current_col
    {
        let pad = c_col - current_col;
        for _ in 0..pad {
            text.push(' ');
        }
        let start = text.len();
        text.push(' ');
        let end = text.len();
        highlights.push((
            start..end,
            HighlightStyle {
                color: Some(t.bg_hsla()),
                background_color: Some(t.cursor_hsla()),
                ..Default::default()
            },
        ));
    }

    if text.is_empty() {
        return div().h(px(line_h)).w_full().flex_shrink_0();
    }

    div()
        .h(px(line_h))
        .w_full()
        .flex_shrink_0()
        .whitespace_nowrap()
        .overflow_hidden()
        .text_color(t.fg_hsla())
        .child(StyledText::new(text).with_highlights(highlights))
}

impl Render for EddaApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.sync_pane_sizes(window);
        let t = self.theme();

        let body = if let Some(tab) = self.tabs.get(self.active_tab) {
            let multiple = tab.root.leaves().len() > 1;
            self.render_pane_node(&tab.root, tab.focused_pane, multiple, t, cx)
        } else {
            div().flex_1().bg(t.bg_hsla()).into_any_element()
        };

        let mut root = div()
            .id("edda-root")
            .relative()
            .track_focus(&self.focus)
            .size_full()
            .bg(t.bg_hsla())
            .text_color(t.fg_hsla())
            .flex()
            .flex_col()
            .overflow_hidden()
            .on_key_down(cx.listener(Self::handle_key_down))
            .on_mouse_move(cx.listener(|this, event: &MouseMoveEvent, window, cx| {
                if let Some(origin) = this.titlebar_drag_origin {
                    if event.pressed_button != Some(MouseButton::Left) {
                        this.titlebar_drag_origin = None;
                    } else if (f32::from(event.position.x - origin.x)).abs() >= TITLEBAR_DRAG_SLOP
                        || (f32::from(event.position.y - origin.y)).abs() >= TITLEBAR_DRAG_SLOP
                    {
                        this.titlebar_drag_origin = None;
                        window.start_window_move();
                    }
                }
                if let Some(sel) = this.selection
                    && sel.dragging
                {
                    if event.pressed_button != Some(MouseButton::Left) {
                        if let Some(s) = this.selection.as_mut() {
                            s.dragging = false;
                        }
                        this.commit_primary_selection(cx);
                    } else if let Some(cell) = this.point_to_cell(sel.pane_id, event.position)
                        && cell != sel.head
                    {
                        if let Some(s) = this.selection.as_mut() {
                            s.head = cell;
                        }
                        cx.notify();
                    }
                }
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.titlebar_drag_origin = None;
                    if let Some(sel) = this.selection.as_mut()
                        && sel.dragging
                    {
                        sel.dragging = false;
                        if sel.is_non_empty() {
                            this.commit_primary_selection(cx);
                        } else {
                            this.selection = None;
                        }
                        cx.notify();
                    }
                }),
            )
            .child(self.render_titlebar(t, cx))
            .child(
                div()
                    .flex_1()
                    .w_full()
                    .min_h_0()
                    .flex()
                    .overflow_hidden()
                    .child(body),
            );

        if let Some(menu) = self.context_menu {
            root = root.child(self.render_context_menu(menu, t, window, cx));
        }

        root
    }
}
