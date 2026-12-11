//! Live PTY-backed terminal session built on `alacritty_terminal` and `portable-pty`.
//!
//! Centralizes PTY I/O, bounded scrollback, resize (`SIGWINCH`), and frame coalescing so
//! resize/clear/TUI redraw bursts never expose half-drawn intermediate frames to the UI.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use alacritty_terminal::event::VoidListener;
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Line, Point};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::{Config as TermConfig, Term, TermMode, test::TermSize};
use alacritty_terminal::vte::ansi::{ClearMode, Color, Handler, NamedColor, Processor};
use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};

use crate::theme::TermColor;

/// Quiet window after a PTY write burst before publishing a snapshot (coalesces split ANSI frames).
const BURST_SETTLE_MS: u64 = 4;
/// Maximum time to hold a snapshot during a continuous stream (keeps 60fps smooth).
const MAX_COALESCE_MS: u64 = 16;
/// Grace window after `SIGWINCH` / `Ctrl+L` so the shell finishes redrawing before we repaint.
const REDRAW_GRACE_MS: u64 = 35;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TermSpan {
    pub text: String,
    pub fg: TermColor,
    pub bg: Option<TermColor>,
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TermLine {
    pub spans: Vec<TermSpan>,
}

impl TermLine {
    pub fn plain_text(&self) -> String {
        let mut out = String::new();
        for span in &self.spans {
            out.push_str(&span.text);
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct TermSnapshot {
    pub title: String,
    pub cursor_col: usize,
    pub cursor_row: usize,
    pub cursor_visible: bool,
    pub display_offset: usize,
    pub history_size: usize,
    pub exited: bool,
    pub lines: Vec<TermLine>,
}

#[derive(Default)]
struct SyncTiming {
    first_dirty_at: Option<Instant>,
    last_write_at: Option<Instant>,
    hold_until: Option<Instant>,
}

pub struct PtySession {
    title: String,
    term: Arc<Mutex<Term<VoidListener>>>,
    dirty: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
    timing: Arc<Mutex<SyncTiming>>,
    writer: Mutex<Box<dyn Write + Send>>,
    master: Mutex<Box<dyn MasterPty + Send>>,
    child: Arc<Mutex<Box<dyn Child + Send + Sync>>>,
    last_size: (u16, u16),
    shell_pid: Option<u32>,
}

impl Drop for PtySession {
    fn drop(&mut self) {
        if let Ok(mut child) = self.child.lock() {
            let _ = child.kill();
            let _ = child.try_wait();
        }
    }
}

impl PtySession {
    pub fn spawn(
        cwd: &Path,
        cols: u16,
        rows: u16,
        scrollback_lines: usize,
        shell_override: Option<&str>,
    ) -> Result<Self, String> {
        let cols = cols.clamp(10, 500);
        let rows = rows.clamp(4, 200);

        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| format!("openpty failed: {e}"))?;

        let shell = shell_override
            .map(str::to_owned)
            .or_else(|| std::env::var("SHELL").ok().filter(|s| !s.is_empty()))
            .unwrap_or_else(|| "/bin/sh".to_owned());

        let title = Path::new(&shell)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("shell")
            .to_owned();

        let mut cmd = CommandBuilder::new(&shell);
        cmd.cwd(cwd);
        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");
        cmd.env("TERM_PROGRAM", "edda");

        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| format!("spawn {shell} failed: {e}"))?;
        let shell_pid = child.process_id();
        drop(pair.slave);

        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| format!("clone pty reader failed: {e}"))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|e| format!("take pty writer failed: {e}"))?;

        let mut term_cfg = TermConfig::default();
        term_cfg.scrolling_history = scrollback_lines;

        let term_size = TermSize::new(usize::from(cols), usize::from(rows));
        let term = Arc::new(Mutex::new(Term::new(term_cfg, &term_size, VoidListener)));
        let dirty = Arc::new(AtomicBool::new(true));
        let exited = Arc::new(AtomicBool::new(false));
        let timing = Arc::new(Mutex::new(SyncTiming::default()));
        let child = Arc::new(Mutex::new(child));

        let term_bg = Arc::clone(&term);
        let dirty_bg = Arc::clone(&dirty);
        let exited_bg = Arc::clone(&exited);
        let timing_bg = Arc::clone(&timing);

        thread::Builder::new()
            .name("edda-pty-reader".to_owned())
            .spawn(move || {
                let mut parser: Processor = Processor::new();
                let mut buf = [0u8; 32 * 1024];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            {
                                let mut guard = term_bg
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                parser.advance(&mut *guard, &buf[..n]);
                            }
                            let now = Instant::now();
                            if let Ok(mut t) = timing_bg.lock() {
                                t.first_dirty_at.get_or_insert(now);
                                t.last_write_at = Some(now);
                            }
                            dirty_bg.store(true, Ordering::Release);
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                exited_bg.store(true, Ordering::Release);
                dirty_bg.store(true, Ordering::Release);
            })
            .map_err(|e| format!("spawn reader thread failed: {e}"))?;

        Ok(Self {
            title,
            term,
            dirty,
            exited,
            timing,
            writer: Mutex::new(writer),
            master: Mutex::new(pair.master),
            child,
            last_size: (cols, rows),
            shell_pid,
        })
    }

    /// Arms a short grace window so asynchronous shell redraws (`SIGWINCH`, `Ctrl+L`)
    /// finish before the UI publishes an intermediate half-drawn frame.
    fn arm_redraw_grace(&self) {
        let now = Instant::now();
        if let Ok(mut t) = self.timing.lock() {
            t.first_dirty_at.get_or_insert(now);
            t.hold_until = Some(now + Duration::from_millis(REDRAW_GRACE_MS));
        }
        self.dirty.store(true, Ordering::Release);
    }

    pub fn write_input(&self, bytes: &[u8]) {
        if bytes.is_empty() || self.exited.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut guard) = self.term.lock()
            && guard.grid().display_offset() > 0
        {
            guard.scroll_display(Scroll::Bottom);
            self.dirty.store(true, Ordering::Release);
        }
        if let Ok(mut w) = self.writer.lock() {
            let _ = w.write_all(bytes);
            let _ = w.flush();
        }
    }

    /// Resizes both the OS PTY (`SIGWINCH`) and `alacritty_terminal` grid, arming the
    /// centralized redraw grace window so the UI waits briefly for the shell to repaint.
    pub fn resize(&mut self, cols: u16, rows: u16) -> bool {
        let cols = cols.clamp(10, 500);
        let rows = rows.clamp(4, 200);
        if self.last_size == (cols, rows) {
            return false;
        }
        self.last_size = (cols, rows);
        if let Ok(master) = self.master.lock() {
            let _ = master.resize(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            });
        }
        {
            let mut guard = self
                .term
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.resize(TermSize::new(usize::from(cols), usize::from(rows)));
        }
        self.arm_redraw_grace();
        true
    }

    pub fn scroll_lines(&self, delta: i32) {
        let mut guard = self
            .term
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.scroll_display(Scroll::Delta(delta));
        self.dirty.store(true, Ordering::Release);
    }

    pub fn scroll_page(&self, up: bool) {
        let mut guard = self
            .term
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.scroll_display(if up { Scroll::PageUp } else { Scroll::PageDown });
        self.dirty.store(true, Ordering::Release);
    }

    pub fn clear_screen(&self) {
        {
            let mut guard = self
                .term
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.clear_screen(ClearMode::Saved);
        }
        self.arm_redraw_grace();
        self.write_input(b"\x0c");
    }

    /// Centralized frame gate: returns `true` only when new output is ready AND any
    /// in-flight burst or `SIGWINCH`/clear redraw has settled (or exceeded the cap).
    pub fn take_ready_snapshot(&self) -> Option<TermSnapshot> {
        if !self.dirty.load(Ordering::Acquire) {
            return None;
        }

        let exited = self.exited.load(Ordering::Acquire);
        if !exited && let Ok(mut t) = self.timing.lock() {
            let now = Instant::now();
            if let Some(until) = t.hold_until {
                // Once the shell actually writes AND settles for BURST_SETTLE_MS, or `until` elapses, publish.
                let settled = t
                    .last_write_at
                    .is_some_and(|w| now.duration_since(w) >= Duration::from_millis(BURST_SETTLE_MS));
                if now < until && !settled {
                    return None;
                }
                t.hold_until = None;
            } else if let (Some(first), Some(last)) = (t.first_dirty_at, t.last_write_at) {
                let quiet = now.duration_since(last) >= Duration::from_millis(BURST_SETTLE_MS);
                let capped = now.duration_since(first) >= Duration::from_millis(MAX_COALESCE_MS);
                if !quiet && !capped {
                    return None;
                }
            }
            t.first_dirty_at = None;
            t.last_write_at = None;
        }

        self.dirty.store(false, Ordering::Release);
        Some(self.snapshot())
    }

    pub fn is_exited(&self) -> bool {
        self.exited.load(Ordering::Acquire)
    }

    /// Best-effort current working directory of the shell process on Linux.
    pub fn current_cwd(&self) -> Option<PathBuf> {
        #[cfg(target_os = "linux")]
        if let Some(pid) = self.shell_pid {
            return std::fs::read_link(format!("/proc/{pid}/cwd")).ok();
        }
        None
    }

    /// Captures the visible viewport text as plain text.
    pub fn visible_plain_text(&self) -> String {
        let guard = self
            .term
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rows = guard.screen_lines();
        let cols = guard.columns();
        let grid = guard.grid();
        let offset = grid.display_offset() as i32;
        let mut lines = Vec::with_capacity(rows);
        for row in 0..rows {
            let line_idx = Line(row as i32 - offset);
            let mut s = String::with_capacity(cols);
            for col in 0..cols {
                let cell = &grid[Point::new(line_idx, Column(col))];
                if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                    continue;
                }
                s.push(if cell.c == '\0' { ' ' } else { cell.c });
                if let Some(zw) = cell.zerowidth() {
                    s.extend(zw);
                }
            }
            lines.push(s.trim_end().to_owned());
        }
        while lines.last().is_some_and(String::is_empty) {
            lines.pop();
        }
        lines.join("\n")
    }

    pub fn snapshot(&self) -> TermSnapshot {
        let exited = self.exited.load(Ordering::Acquire);
        let guard = self
            .term
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let cols = guard.columns();
        let rows = guard.screen_lines();
        let grid = guard.grid();
        let display_offset = grid.display_offset();
        let history_size = grid.history_size();
        let cursor = grid.cursor.point;
        let cursor_visible =
            display_offset == 0 && !exited && guard.mode().contains(TermMode::SHOW_CURSOR);

        let mut lines = Vec::with_capacity(rows);
        let offset_i32 = display_offset as i32;
        for row in 0..rows {
            let line_idx = Line(row as i32 - offset_i32);
            lines.push(extract_line(grid, line_idx, cols));
        }

        let title = self
            .current_cwd()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.title.clone());

        TermSnapshot {
            title,
            cursor_col: cursor.column.0,
            cursor_row: cursor.line.0.max(0) as usize,
            cursor_visible,
            display_offset,
            history_size,
            exited,
            lines,
        }
    }
}

fn extract_line(
    grid: &alacritty_terminal::grid::Grid<alacritty_terminal::term::cell::Cell>,
    line_idx: Line,
    cols: usize,
) -> TermLine {
    let mut spans: Vec<TermSpan> = Vec::new();
    for col in 0..cols {
        let cell = &grid[Point::new(line_idx, Column(col))];
        if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
            continue;
        }
        let inverse = cell.flags.contains(Flags::INVERSE);
        let raw_fg = map_color(cell.fg);
        let raw_bg = map_color(cell.bg);
        let (fg, bg) = if inverse {
            (raw_bg, Some(raw_fg))
        } else {
            (raw_fg, (raw_bg != TermColor::DefaultBg).then_some(raw_bg))
        };
        let bold = cell.flags.contains(Flags::BOLD);
        let italic = cell.flags.contains(Flags::ITALIC);
        let underline = cell.flags.contains(Flags::UNDERLINE);

        if let Some(last) = spans.last_mut()
            && last.fg == fg
            && last.bg == bg
            && last.bold == bold
            && last.italic == italic
            && last.underline == underline
        {
            push_cell_chars(&mut last.text, cell);
            continue;
        }
        let mut text = String::new();
        push_cell_chars(&mut text, cell);
        spans.push(TermSpan {
            text,
            fg,
            bg,
            bold,
            italic,
            underline,
        });
    }

    trim_trailing_spaces(&mut spans);
    TermLine { spans }
}

fn push_cell_chars(out: &mut String, cell: &alacritty_terminal::term::cell::Cell) {
    out.push(if cell.c == '\0' { ' ' } else { cell.c });
    if let Some(zw) = cell.zerowidth() {
        out.extend(zw);
    }
}

fn trim_trailing_spaces(spans: &mut Vec<TermSpan>) {
    while let Some(last) = spans.last_mut() {
        if last.bg.is_some() {
            break;
        }
        let trimmed = last.text.trim_end_matches(' ');
        if trimmed.is_empty() {
            spans.pop();
        } else {
            last.text.truncate(trimmed.len());
            break;
        }
    }
}

fn map_color(color: Color) -> TermColor {
    match color {
        Color::Named(NamedColor::Foreground | NamedColor::BrightForeground) => TermColor::DefaultFg,
        Color::Named(NamedColor::Background) => TermColor::DefaultBg,
        Color::Named(named) => TermColor::Ansi(named as u8),
        Color::Indexed(idx) => TermColor::Ansi(idx),
        Color::Spec(rgb) => TermColor::Rgb(rgb.r, rgb.g, rgb.b),
    }
}
