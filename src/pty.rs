//! Live PTY-backed terminal session built on `rio-vt` (`Crosswords`) and `portable-pty`.
//!
//! Provides standard Kitty Graphics Protocol, Sixel, and iTerm2 image support, DEC Mode 2026
//! synchronized output, bounded scrollback, and centralized frame coalescing.

use std::collections::{HashMap, VecDeque};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use gpui::RenderImage;
use image::{Frame, RgbaImage};
use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};
use rio_graphics::{ColorType, GraphicData, atlas_image_key, kitty_image_key};
use rio_vt::ansi::CursorShape;
use rio_vt::config::colors::{AnsiColor, NamedColor};
use rio_vt::crosswords::grid::Scroll;
use rio_vt::crosswords::pos::{Column, Line};
use rio_vt::crosswords::square::{ContentTag, Square};
use rio_vt::crosswords::style::StyleFlags;
use rio_vt::crosswords::{Crosswords, CrosswordsSize, Mode};
use rio_vt::event::{EventListener, RioEvent, WindowId};
use rio_vt::performer::handler::Processor;
use smallvec::smallvec;
use unicode_width::UnicodeWidthChar;

use crate::theme::TermColor;
use crate::tmux::{TmuxControlParser, TmuxEvent};

/// Quiet window after a PTY write burst before publishing a snapshot (coalesces split ANSI frames).
const BURST_SETTLE_MS: u64 = 4;
/// Maximum time to hold a snapshot during a continuous stream (keeps 60fps smooth).
const MAX_COALESCE_MS: u64 = 16;
/// Grace window after `SIGWINCH` / `Ctrl+L` so the shell finishes redrawing before we repaint.
const REDRAW_GRACE_MS: u64 = 35;
/// Output within this window counts as actively streaming/working.
const WORKING_WINDOW_MS: u64 = 600;
/// Minimum continuous output duration to treat a burst without a foreground child as "working"
/// (ignores brief shell prompt redraws on tab creation / resize).
const MIN_WORKING_BURST_MS: u64 = 300;
/// Minimum sustained activity before going quiet triggers "needs attention" on background tabs.
const SUBSTANTIAL_WORK_MS: u64 = 1_200;
/// Short TTL for `/proc/.../children` checks inside `activity_state()` to avoid per-keystroke syscalls.
const CHILD_CHECK_CACHE_MS: u64 = 150;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaneActivity {
    Idle,
    Working,
    NeedsAttention,
}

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
        let cap: usize = self.spans.iter().map(|s| s.text.len()).sum();
        let mut out = String::with_capacity(cap);
        for span in &self.spans {
            out.push_str(&span.text);
        }
        out
    }
}

/// A visible Kitty / Sixel / iTerm2 image placement ready for GPUI rendering.
#[derive(Clone)]
pub struct TermImagePlacement {
    pub image: Arc<RenderImage>,
    pub col: usize,
    pub vis_row: f32,
    pub cols: f32,
    pub rows: f32,
    pub z_index: i32,
}

/// A search match in stable absolute row space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchMatch {
    pub abs_row: i64,
    pub start_col: usize,
    pub end_col: usize,
}

#[derive(Clone)]
pub struct TermSnapshot {
    pub title: String,
    pub cursor_col: usize,
    pub cursor_row: usize,
    pub cursor_visible: bool,
    pub display_offset: usize,
    pub history_size: usize,
    pub viewport_top_abs: i64,
    pub exited: bool,
    pub lines: Vec<TermLine>,
    pub images: Vec<TermImagePlacement>,
}

/// High-level live status for Mission Control and status indicators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaneLiveStatus {
    Working { elapsed_secs: u64 },
    NeedsInput { hint: &'static str },
    Failed { exit_code: i32 },
    Done,
    Idle,
}

#[derive(Default)]
struct Osc133State {
    command_running: bool,
    command_started_at: Option<Instant>,
    last_exit_code: Option<i32>,
}

/// Lightweight streaming scanner for standard OSC 133 shell integration markers
/// (`\x1b]133;A`, `B`, `C`, `D;<code>`). Works with Starship, zsh, bash, fish, p10k, etc.
#[derive(Default)]
struct Osc133Scanner {
    state: Osc133ScanState,
    buf: Vec<u8>,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Osc133ScanState {
    #[default]
    Ground,
    Esc,
    Osc,
    OscEsc,
}

impl Osc133Scanner {
    fn feed(&mut self, bytes: &[u8], out: &mut Osc133State, now: Instant) {
        for &b in bytes {
            match self.state {
                Osc133ScanState::Ground => {
                    if b == 0x1b {
                        self.state = Osc133ScanState::Esc;
                    }
                }
                Osc133ScanState::Esc => {
                    if b == b']' {
                        self.buf.clear();
                        self.state = Osc133ScanState::Osc;
                    } else if b != 0x1b {
                        self.state = Osc133ScanState::Ground;
                    }
                }
                Osc133ScanState::Osc => {
                    if b == 0x07 {
                        self.commit(out, now);
                        self.state = Osc133ScanState::Ground;
                    } else if b == 0x1b {
                        self.state = Osc133ScanState::OscEsc;
                    } else if self.buf.len() < 64 {
                        self.buf.push(b);
                    }
                }
                Osc133ScanState::OscEsc => {
                    if b == b'\\' {
                        self.commit(out, now);
                    }
                    self.state = Osc133ScanState::Ground;
                }
            }
        }
    }

    fn commit(&mut self, out: &mut Osc133State, now: Instant) {
        let Some(rest) = self.buf.strip_prefix(b"133;") else {
            return;
        };
        let Ok(s) = std::str::from_utf8(rest) else {
            return;
        };
        let mut parts = s.split(';');
        match parts.next() {
            Some("A") | Some("B") => {
                out.command_running = false;
            }
            Some("C") => {
                out.command_running = true;
                out.command_started_at = Some(now);
            }
            Some("D") => {
                out.command_running = false;
                out.last_exit_code = parts.next().and_then(|c| c.parse::<i32>().ok());
            }
            _ => {}
        }
    }
}

/// Detects whether the last non-empty lines of a terminal pane look like an interactive
/// confirmation, approval, or password prompt waiting for user input.
pub fn detect_needs_input(lines: &[TermLine]) -> Option<&'static str> {
    let mut checked = 0usize;
    for line in lines.iter().rev() {
        let plain = line.plain_text();
        let trimmed = plain.trim();
        if trimmed.is_empty() {
            continue;
        }
        checked += 1;
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("password:")
            || lower.contains("passphrase")
            || lower.contains("enter pin")
            || lower.contains("otp:")
            || lower.contains("[sudo]")
        {
            return Some("Esperando contraseña");
        }
        if lower.contains("[y/n]")
            || lower.contains("(y/n)")
            || lower.contains("[yes/no]")
            || lower.contains("(yes/no)")
            || lower.contains("y/n?")
            || lower.contains("allow once")
            || lower.contains("allow always")
            || lower.contains("approve")
            || lower.contains("do you want to")
            || lower.contains("proceed?")
            || lower.contains("continue?")
            || lower.contains("press enter")
            || lower.contains("waiting for input")
            || lower.contains("waiting for approval")
        {
            return Some("Esperando confirmación");
        }
        if checked >= 4 {
            break;
        }
    }
    None
}

#[derive(Default)]
struct SyncTiming {
    first_dirty_at: Option<Instant>,
    last_write_at: Option<Instant>,
    hold_until: Option<Instant>,
    bytes_since_publish: usize,
    work_started_at: Option<Instant>,
    last_activity_at: Option<Instant>,
    substantial_work: bool,
    cached_has_child: Option<(Instant, bool)>,
}

impl SyncTiming {
    fn record_output(&mut self, now: Instant, bytes: usize) {
        self.first_dirty_at.get_or_insert(now);
        self.last_write_at = Some(now);
        self.bytes_since_publish = self.bytes_since_publish.saturating_add(bytes);
        let restart_burst = self.work_started_at.is_none()
            || self.last_activity_at.is_none_or(|prev| {
                now.saturating_duration_since(prev) > Duration::from_millis(WORKING_WINDOW_MS)
            });
        if restart_burst {
            self.work_started_at = Some(now);
            self.substantial_work = false;
        } else if self.work_started_at.is_some_and(|start| {
            now.saturating_duration_since(start) >= Duration::from_millis(SUBSTANTIAL_WORK_MS)
        }) {
            self.substantial_work = true;
        }
        self.last_activity_at = Some(now);
    }

    fn last_work_duration_secs(&self) -> u64 {
        match (self.work_started_at, self.last_activity_at) {
            (Some(start), Some(end)) => end.saturating_duration_since(start).as_secs(),
            _ => 0,
        }
    }

    fn acknowledge(&mut self) {
        self.substantial_work = false;
        self.work_started_at = None;
    }
}

/// Bridges `rio-vt` protocol events (`PtyWrite`, `UpdateGraphics`, `Bell`, `ClipboardStore`) to Edda.
#[derive(Clone)]
struct EddaEventListener {
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    textures: Arc<Mutex<HashMap<u64, Arc<RenderImage>>>>,
    dirty: Arc<AtomicBool>,
    bell: Arc<AtomicBool>,
    osc52_clipboard: Arc<Mutex<Option<String>>>,
    wake_tx: async_channel::Sender<()>,
}

impl EventListener for EddaEventListener {
    fn send_event(&self, event: RioEvent, _window: WindowId) {
        match event {
            RioEvent::PtyWrite(_route, text) => {
                if let Ok(mut w) = self.writer.lock() {
                    let _ = w.write_all(text.as_bytes());
                    let _ = w.flush();
                }
            }
            RioEvent::Bell(_) => {
                self.bell.store(true, Ordering::Release);
                let _ = self.wake_tx.try_send(());
            }
            RioEvent::ClipboardStore(_cb_type, text) => {
                // OSC 52: allow remote SSH / tmux / nvim to write local clipboard (capped at 1 MiB).
                if !text.is_empty() && text.len() <= 1_048_576 {
                    if let Ok(mut slot) = self.osc52_clipboard.lock() {
                        *slot = Some(text);
                    }
                    let _ = self.wake_tx.try_send(());
                }
            }
            RioEvent::UpdateGraphics { queues, .. } => {
                // Convert pixel buffers before locking `textures` so we don't block UI snapshots.
                let mut updates =
                    Vec::with_capacity(queues.pending_images.len() + queues.pending.len());
                for (image_id, data) in &queues.pending_images {
                    if let Some(img) = graphic_to_render_image(data) {
                        updates.push((kitty_image_key(*image_id), img));
                    }
                }
                for data in &queues.pending {
                    if let Some(img) = graphic_to_render_image(data) {
                        updates.push((atlas_image_key(data.id.0), img));
                    }
                }
                if let Ok(mut map) = self.textures.lock() {
                    for key in &queues.remove_queue {
                        map.remove(key);
                    }
                    for (key, img) in updates {
                        map.insert(key, img);
                    }
                }
                self.dirty.store(true, Ordering::Release);
                let _ = self.wake_tx.try_send(());
            }
            _ => {}
        }
    }
}

fn graphic_to_render_image(data: &GraphicData) -> Option<Arc<RenderImage>> {
    let w = u32::try_from(data.width).ok()?;
    let h = u32::try_from(data.height).ok()?;
    if w == 0 || h == 0 {
        return None;
    }
    // GPUI's RenderImage expects BGRA8 pixel order.
    let mut bgra = Vec::with_capacity((w as usize).checked_mul(h as usize)?.checked_mul(4)?);
    match data.color_type {
        ColorType::Rgba => {
            for px in data.pixels.as_chunks::<4>().0 {
                bgra.extend_from_slice(&[px[2], px[1], px[0], px[3]]);
            }
        }
        ColorType::Rgb => {
            for px in data.pixels.as_chunks::<3>().0 {
                bgra.extend_from_slice(&[px[2], px[1], px[0], 255]);
            }
        }
    }
    let rgba_img = RgbaImage::from_raw(w, h, bgra)?;
    Some(Arc::new(RenderImage::new(smallvec![Frame::new(rgba_img)])))
}

pub struct PtySession {
    title: String,
    term: Arc<Mutex<Crosswords<EddaEventListener>>>,
    textures: Arc<Mutex<HashMap<u64, Arc<RenderImage>>>>,
    dirty: Arc<AtomicBool>,
    bell: Arc<AtomicBool>,
    osc52_clipboard: Arc<Mutex<Option<String>>>,
    exited: Arc<AtomicBool>,
    timing: Arc<Mutex<SyncTiming>>,
    osc133: Arc<Mutex<Osc133State>>,
    tmux_events: Arc<Mutex<Vec<TmuxEvent>>>,
    virtual_parser: Option<Mutex<(Processor, Osc133Scanner)>>,
    wake_tx: async_channel::Sender<()>,
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    master: Option<Mutex<Box<dyn MasterPty + Send>>>,
    child: Option<Arc<Mutex<Box<dyn Child + Send + Sync>>>>,
    last_size: (u16, u16, u16, u16),
    #[cfg(target_os = "linux")]
    proc_cwd_path: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    proc_children_path: Option<PathBuf>,
}

impl Drop for PtySession {
    fn drop(&mut self) {
        if let Some(child_arc) = &self.child
            && let Ok(mut child) = child_arc.lock()
        {
            let _ = child.kill();
            let _ = child.try_wait();
        }
    }
}

impl PtySession {
    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        cwd: &Path,
        cols: u16,
        rows: u16,
        cell_w: u16,
        cell_h: u16,
        scrollback_lines: usize,
        shell_override: Option<&str>,
        command: Option<(&str, &[String])>,
        extra_env: &[(&str, &str)],
        wake_tx: async_channel::Sender<()>,
    ) -> Result<Self, String> {
        let (cols, rows, cell_w, cell_h, width_px, height_px) =
            normalize_size(cols, rows, cell_w, cell_h);

        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows,
                cols,
                pixel_width: width_px,
                pixel_height: height_px,
            })
            .map_err(|e| format!("openpty failed: {e}"))?;

        let (program, cmd_args): (String, &[String]) = match command {
            Some((prog, args)) => (prog.to_owned(), args),
            None => {
                let shell = shell_override
                    .map(str::to_owned)
                    .or_else(|| std::env::var("SHELL").ok().filter(|s| !s.is_empty()))
                    .unwrap_or_else(|| "/bin/sh".to_owned());
                (shell, &[])
            }
        };

        let title = Path::new(&program)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("shell")
            .to_owned();

        let mut cmd = CommandBuilder::new(&program);
        for arg in cmd_args {
            cmd.arg(arg);
        }
        cmd.cwd(cwd);
        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");
        cmd.env("TERM_PROGRAM", "edda");
        for &(k, v) in extra_env {
            cmd.env(k, v);
        }

        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| format!("spawn {program} failed: {e}"))?;
        let shell_pid = child.process_id();
        drop(pair.slave);

        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| format!("clone pty reader failed: {e}"))?;
        let writer = Arc::new(Mutex::new(
            pair.master
                .take_writer()
                .map_err(|e| format!("take pty writer failed: {e}"))?,
        ));

        let dirty = Arc::new(AtomicBool::new(true));
        let bell = Arc::new(AtomicBool::new(false));
        let osc52_clipboard = Arc::new(Mutex::new(None));
        let exited = Arc::new(AtomicBool::new(false));
        let timing = Arc::new(Mutex::new(SyncTiming::default()));
        let osc133 = Arc::new(Mutex::new(Osc133State::default()));
        let tmux_events = Arc::new(Mutex::new(Vec::new()));
        let textures = Arc::new(Mutex::new(HashMap::new()));
        let child = Arc::new(Mutex::new(child));

        let listener = EddaEventListener {
            writer: Arc::clone(&writer),
            textures: Arc::clone(&textures),
            dirty: Arc::clone(&dirty),
            bell: Arc::clone(&bell),
            osc52_clipboard: Arc::clone(&osc52_clipboard),
            wake_tx: wake_tx.clone(),
        };

        let cw_size = make_crosswords_size(cols, rows, width_px, height_px, cell_w, cell_h);
        let term = Arc::new(Mutex::new(Crosswords::new(
            cw_size,
            CursorShape::Block,
            listener,
            WindowId::from(0),
            0,
            scrollback_lines,
        )));

        let term_bg = Arc::clone(&term);
        let dirty_bg = Arc::clone(&dirty);
        let exited_bg = Arc::clone(&exited);
        let timing_bg = Arc::clone(&timing);
        let osc133_bg = Arc::clone(&osc133);
        let tmux_bg = Arc::clone(&tmux_events);
        let wake_bg = wake_tx.clone();

        thread::Builder::new()
            .name("edda-pty-reader".to_owned())
            .spawn(move || {
                let mut parser = Processor::default();
                let mut osc_scanner = Osc133Scanner::default();
                let mut tmux_parser = TmuxControlParser::default();
                let mut passthrough = Vec::with_capacity(4096);
                let mut parsed_tmux = Vec::new();
                let mut buf = [0u8; 32 * 1024];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            passthrough.clear();
                            parsed_tmux.clear();
                            tmux_parser.feed(&buf[..n], &mut passthrough, &mut parsed_tmux);

                            if !parsed_tmux.is_empty() {
                                if let Ok(mut q) = tmux_bg.lock() {
                                    q.append(&mut parsed_tmux);
                                }
                                let _ = wake_bg.try_send(());
                            }

                            if !passthrough.is_empty() {
                                let now = Instant::now();
                                if let Ok(mut st) = osc133_bg.lock() {
                                    osc_scanner.feed(&passthrough, &mut st, now);
                                }
                                {
                                    let mut guard = term_bg
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    parser.advance(&mut *guard, &passthrough);
                                    guard.send_graphics_updates();
                                }
                                if let Ok(mut t) = timing_bg.lock() {
                                    t.record_output(now, passthrough.len());
                                }
                                dirty_bg.store(true, Ordering::Release);
                                let _ = wake_bg.try_send(());
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                exited_bg.store(true, Ordering::Release);
                dirty_bg.store(true, Ordering::Release);
                let _ = wake_bg.try_send(());
            })
            .map_err(|e| format!("spawn reader thread failed: {e}"))?;

        #[cfg(target_os = "linux")]
        let (proc_cwd_path, proc_children_path) = match shell_pid {
            Some(pid) => (
                Some(PathBuf::from(format!("/proc/{pid}/cwd"))),
                Some(PathBuf::from(format!("/proc/{pid}/task/{pid}/children"))),
            ),
            None => (None, None),
        };
        #[cfg(not(target_os = "linux"))]
        let _ = shell_pid;

        Ok(Self {
            title,
            term,
            textures,
            dirty,
            bell,
            osc52_clipboard,
            exited,
            timing,
            osc133,
            tmux_events,
            virtual_parser: None,
            wake_tx,
            writer,
            master: Some(Mutex::new(pair.master)),
            child: Some(child),
            last_size: (cols, rows, cell_w, cell_h),
            #[cfg(target_os = "linux")]
            proc_cwd_path,
            #[cfg(target_os = "linux")]
            proc_children_path,
        })
    }

    /// Creates a virtual `PtySession` backed by an external byte stream (e.g. `tmux -CC` pane)
    /// instead of a local OS PTY, giving remote panes 100% native Edda rendering, scrollback,
    /// Search, Live Filter, Diff, Secret Shield, and Mission Control support.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_virtual(
        title: String,
        cols: u16,
        rows: u16,
        cell_w: u16,
        cell_h: u16,
        scrollback_lines: usize,
        writer: Box<dyn Write + Send>,
        wake_tx: async_channel::Sender<()>,
    ) -> Self {
        let (cols, rows, cell_w, cell_h, width_px, height_px) =
            normalize_size(cols, rows, cell_w, cell_h);

        let writer: Arc<Mutex<Box<dyn Write + Send>>> = Arc::new(Mutex::new(writer));
        let dirty = Arc::new(AtomicBool::new(true));
        let bell = Arc::new(AtomicBool::new(false));
        let osc52_clipboard = Arc::new(Mutex::new(None));
        let exited = Arc::new(AtomicBool::new(false));
        let timing = Arc::new(Mutex::new(SyncTiming::default()));
        let osc133 = Arc::new(Mutex::new(Osc133State::default()));
        let tmux_events = Arc::new(Mutex::new(Vec::new()));
        let textures = Arc::new(Mutex::new(HashMap::new()));

        let listener = EddaEventListener {
            writer: Arc::clone(&writer),
            textures: Arc::clone(&textures),
            dirty: Arc::clone(&dirty),
            bell: Arc::clone(&bell),
            osc52_clipboard: Arc::clone(&osc52_clipboard),
            wake_tx: wake_tx.clone(),
        };

        let cw_size = make_crosswords_size(cols, rows, width_px, height_px, cell_w, cell_h);
        let term = Arc::new(Mutex::new(Crosswords::new(
            cw_size,
            CursorShape::Block,
            listener,
            WindowId::from(0),
            0,
            scrollback_lines,
        )));

        Self {
            title,
            term,
            textures,
            dirty,
            bell,
            osc52_clipboard,
            exited,
            timing,
            osc133,
            tmux_events,
            virtual_parser: Some(Mutex::new((Processor::default(), Osc133Scanner::default()))),
            wake_tx,
            writer,
            master: None,
            child: None,
            last_size: (cols, rows, cell_w, cell_h),
            #[cfg(target_os = "linux")]
            proc_cwd_path: None,
            #[cfg(target_os = "linux")]
            proc_children_path: None,
        }
    }

    pub fn is_virtual(&self) -> bool {
        self.virtual_parser.is_some()
    }

    pub fn writer_handle(&self) -> Arc<Mutex<Box<dyn Write + Send>>> {
        Arc::clone(&self.writer)
    }

    pub fn drain_tmux_events(&self) -> Vec<TmuxEvent> {
        let Ok(mut q) = self.tmux_events.lock() else {
            return Vec::new();
        };
        if q.is_empty() {
            Vec::new()
        } else {
            std::mem::take(&mut *q)
        }
    }

    /// Feeds raw VT output bytes into a virtual `PtySession` (e.g. from `%output` in `tmux -CC`).
    pub fn feed_output(&self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let now = Instant::now();
        if let Some(vp) = &self.virtual_parser
            && let Ok(mut vp_guard) = vp.lock()
        {
            let (ref mut parser, ref mut osc_scanner) = *vp_guard;
            if let Ok(mut st) = self.osc133.lock() {
                osc_scanner.feed(bytes, &mut st, now);
            }
            {
                let mut guard = self.lock_term();
                parser.advance(&mut *guard, bytes);
                guard.send_graphics_updates();
            }
        }
        if let Ok(mut t) = self.timing.lock() {
            t.record_output(now, bytes.len());
        }
        self.dirty.store(true, Ordering::Release);
        let _ = self.wake_tx.try_send(());
    }

    fn lock_term(&self) -> MutexGuard<'_, Crosswords<EddaEventListener>> {
        self.term
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn arm_redraw_grace(&self) {
        let now = Instant::now();
        if let Ok(mut t) = self.timing.lock() {
            t.first_dirty_at.get_or_insert(now);
            t.last_write_at = None;
            t.hold_until = Some(now + Duration::from_millis(REDRAW_GRACE_MS));
        }
        self.dirty.store(true, Ordering::Release);
        let _ = self.wake_tx.try_send(());
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty.load(Ordering::Acquire)
    }

    pub fn take_bell(&self) -> bool {
        self.bell.swap(false, Ordering::AcqRel)
    }

    /// Takes any pending clipboard payload written via OSC 52 (e.g. from remote SSH/tmux/nvim).
    pub fn take_osc52_clipboard(&self) -> Option<String> {
        self.osc52_clipboard.lock().ok()?.take()
    }

    /// Returns the duration in seconds of the most recent sustained output burst.
    pub fn last_work_duration_secs(&self) -> u64 {
        self.timing
            .lock()
            .map_or(0, |t| t.last_work_duration_secs())
    }

    /// Live-filters scrollback + visible rows case-insensitively (literal or compiled regex)
    /// without mutating the PTY, preserving ANSI styles on matching lines.
    pub fn filter_lines(
        &self,
        query: &str,
        regex: Option<&regex::Regex>,
        max_lines: usize,
    ) -> (Vec<TermLine>, usize) {
        let guard = self.lock_term();
        filter_lines_locked(&guard, query, regex, max_lines)
    }

    /// Evaluates the live Agent Radar activity state for this PTY session.
    pub fn activity_state(&self) -> PaneActivity {
        if self.exited.load(Ordering::Acquire) {
            return PaneActivity::Idle;
        }
        let now = Instant::now();
        let (elapsed, burst_dur, substantial, cached_child) = {
            let Ok(t) = self.timing.lock() else {
                return PaneActivity::Idle;
            };
            let Some(last) = t.last_activity_at else {
                return PaneActivity::Idle;
            };
            let burst_dur = t
                .work_started_at
                .map(|start| last.saturating_duration_since(start))
                .unwrap_or_default();
            let cached_child = t
                .cached_has_child
                .filter(|(at, _)| {
                    now.saturating_duration_since(*at)
                        < Duration::from_millis(CHILD_CHECK_CACHE_MS)
                })
                .map(|(_, val)| val);
            (
                now.saturating_duration_since(last),
                burst_dur,
                t.substantial_work,
                cached_child,
            )
        };
        if elapsed < Duration::from_millis(WORKING_WINDOW_MS) {
            if burst_dur >= Duration::from_millis(MIN_WORKING_BURST_MS) {
                return PaneActivity::Working;
            }
            let has_child = match cached_child {
                Some(val) => val,
                None => {
                    let val = self.has_running_child();
                    if let Ok(mut t) = self.timing.lock() {
                        t.cached_has_child = Some((now, val));
                    }
                    val
                }
            };
            if has_child {
                PaneActivity::Working
            } else {
                PaneActivity::Idle
            }
        } else if substantial {
            PaneActivity::NeedsAttention
        } else {
            PaneActivity::Idle
        }
    }

    /// Returns the rich live status for Mission Control (working, waiting for input, failed, done, idle).
    pub fn live_status(&self, snap: Option<&TermSnapshot>, needs_attention: bool) -> PaneLiveStatus {
        let now = Instant::now();
        let (osc_running, osc_started, last_exit) = self
            .osc133
            .lock()
            .map(|s| (s.command_running, s.command_started_at, s.last_exit_code))
            .unwrap_or((false, None, None));

        let activity = self.activity_state();
        if activity == PaneActivity::Working {
            let elapsed_secs = osc_started
                .or_else(|| self.timing.lock().ok().and_then(|t| t.work_started_at))
                .map_or(0, |start| now.saturating_duration_since(start).as_secs());
            return PaneLiveStatus::Working { elapsed_secs };
        }

        // Check for interactive approval / password prompt when idle with an active child, OSC 133 C, or TUI.
        if let Some(snap) = snap
            && (osc_running || self.has_running_child() || self.alt_screen_active() || self.is_virtual())
            && let Some(hint) = detect_needs_input(&snap.lines)
        {
            return PaneLiveStatus::NeedsInput { hint };
        }

        if osc_running {
            let elapsed_secs = osc_started
                .map_or(0, |start| now.saturating_duration_since(start).as_secs());
            return PaneLiveStatus::Working { elapsed_secs };
        }

        if let Some(code) = last_exit
            && code != 0
        {
            return PaneLiveStatus::Failed { exit_code: code };
        }

        if needs_attention || activity == PaneActivity::NeedsAttention {
            return PaneLiveStatus::Done;
        }

        PaneLiveStatus::Idle
    }

    /// Resets the "needs attention" latch once the user focuses this pane/tab.
    pub fn acknowledge_attention(&self) {
        if let Ok(mut t) = self.timing.lock() {
            t.acknowledge();
        }
        self.bell.store(false, Ordering::Release);
    }

    /// Returns up to `max_lines` of recent scrollback + visible terminal text (trimmed).
    pub fn recent_plain_text(&self, max_lines: usize) -> String {
        let guard = self.lock_term();
        recent_plain_text_locked(&guard, max_lines)
    }

    /// Captures the last command + its output (up to 200 lines) cleanly for LLM pasting and Diff.
    pub fn capture_last_command_block(&self) -> String {
        let (history, screen) = {
            let guard = self.lock_term();
            let cols = guard.columns();
            let rows = guard.screen_lines();
            let hist = guard.history_size().min(200);
            let mut history = Vec::with_capacity(hist);
            let mut screen = Vec::with_capacity(rows);
            let mut buf = String::with_capacity(cols);

            for line_i32 in -(hist as i32)..0 {
                extract_plain_line(&guard, Line(line_i32), cols, &mut buf);
                history.push(buf.clone());
            }
            for line_i32 in 0..(rows as i32) {
                extract_plain_line(&guard, Line(line_i32), cols, &mut buf);
                screen.push(buf.clone());
            }
            (history, screen)
        };

        extract_last_command_block_from_lines(history, screen)
    }

    pub fn mouse_reporting_active(&self) -> bool {
        self.term
            .try_lock()
            .is_ok_and(|g| g.mode().intersects(Mode::MOUSE_MODE))
    }

    pub fn mouse_drag_active(&self) -> bool {
        self.term
            .try_lock()
            .is_ok_and(|g| g.mode().intersects(Mode::MOUSE_DRAG | Mode::MOUSE_MOTION))
    }

    pub fn alt_screen_active(&self) -> bool {
        self.term
            .try_lock()
            .is_ok_and(|g| g.mode().contains(Mode::ALT_SCREEN))
    }

    /// Writes pasted text to the PTY, wrapping in Bracketed Paste (`\x1b[200~...\x1b[201~`)
    /// whenever the running shell/TUI has enabled DEC Mode 2004.
    pub fn write_paste(&self, text: &str) {
        if text.is_empty() || self.exited.load(Ordering::Acquire) {
            return;
        }
        let bracketed = self.lock_term().mode().contains(Mode::BRACKETED_PASTE);
        if bracketed {
            let safe: std::borrow::Cow<'_, str> = if text.contains("\x1b[201~") {
                std::borrow::Cow::Owned(text.replace("\x1b[201~", ""))
            } else {
                std::borrow::Cow::Borrowed(text)
            };
            let mut buf = Vec::with_capacity(safe.len() + 12);
            buf.extend_from_slice(b"\x1b[200~");
            buf.extend_from_slice(safe.as_bytes());
            buf.extend_from_slice(b"\x1b[201~");
            self.write_input(&buf);
        } else {
            self.write_input(text.as_bytes());
        }
    }

    /// Encodes and forwards a mouse press/release/motion/wheel event to the PTY (SGR 1006 or X10).
    #[allow(clippy::too_many_arguments)]
    pub fn send_mouse_event(
        &self,
        button: u8,
        col: usize,
        row: usize,
        pressed: bool,
        motion: bool,
        shift: bool,
        alt: bool,
        ctrl: bool,
    ) {
        if self.exited.load(Ordering::Acquire) {
            return;
        }
        let mode = match self.term.try_lock() {
            Ok(g) => g.mode(),
            Err(_) => return,
        };
        if !mode.intersects(Mode::MOUSE_MODE) {
            return;
        }
        let mut cb = button;
        if motion {
            cb |= 32;
        }
        if shift {
            cb |= 4;
        }
        if alt {
            cb |= 8;
        }
        if ctrl {
            cb |= 16;
        }
        let cx = col + 1;
        let cy = row + 1;
        if mode.contains(Mode::SGR_MOUSE) {
            let suffix = if pressed { 'M' } else { 'm' };
            let mut buf = [0u8; 32];
            let mut cursor = Cursor::new(&mut buf[..]);
            if write!(cursor, "\x1b[<{cb};{cx};{cy}{suffix}").is_ok() {
                let len = cursor.position() as usize;
                self.write_input(&buf[..len]);
            }
        } else if cx <= 223 && cy <= 223 {
            let b = if pressed { cb } else { 3 };
            let bytes = [0x1b, b'[', b'M', b.saturating_add(32), (cx as u8) + 32, (cy as u8) + 32];
            self.write_input(&bytes);
        }
    }

    /// Jumps to the previous (`forward = false`) or next (`forward = true`) OSC 133 shell prompt.
    pub fn scroll_to_prompt(&self, forward: bool) -> TermSnapshot {
        let snap = {
            let mut guard = self.lock_term();
            guard.scroll_to_prompt(forward);
            self.dirty.store(false, Ordering::Release);
            self.snapshot_locked(&guard)
        };
        self.finish_snapshot(snap)
    }

    pub fn write_input(&self, bytes: &[u8]) {
        if bytes.is_empty() || self.exited.load(Ordering::Acquire) {
            return;
        }
        {
            let mut guard = self.lock_term();
            if guard.display_offset() > 0 {
                guard.scroll_display(Scroll::Bottom);
                self.dirty.store(true, Ordering::Release);
            }
        }
        if let Ok(mut w) = self.writer.lock() {
            let _ = w.write_all(bytes);
            let _ = w.flush();
        }
    }

    pub fn resize(&mut self, cols: u16, rows: u16, cell_w: u16, cell_h: u16) -> bool {
        let (cols, rows, cell_w, cell_h, width_px, height_px) =
            normalize_size(cols, rows, cell_w, cell_h);
        if self.last_size == (cols, rows, cell_w, cell_h) {
            return false;
        }
        let old_cols = self.last_size.0;
        self.last_size = (cols, rows, cell_w, cell_h);

        let shrinking_at_prompt = cols < old_cols && !self.has_running_child();
        {
            let mut guard = self.lock_term();
            // Prevent multi-line shell prompts with right-prompts (e.g. Starship / Powerlevel10k)
            // from reflowing into an extra wrapped row right before zsh redraws on SIGWINCH,
            // which otherwise leaves a duplicated prompt header line (e.g. `/tmp` twice).
            if shrinking_at_prompt && !guard.mode().contains(Mode::ALT_SCREEN) {
                let cursor_row = guard.grid.cursor.pos.row.0;
                let new_cols = usize::from(cols);
                let blank = Square::default();
                let start_row = (cursor_row - 1).max(0);
                for r in start_row..=cursor_row {
                    let row = &mut guard.grid[Line(r)];
                    let len = row.len();
                    for c in new_cols..len {
                        row[Column(c)] = blank;
                    }
                }
            }
            guard.resize(make_crosswords_size(
                cols, rows, width_px, height_px, cell_w, cell_h,
            ));
        }
        if let Some(master_lock) = &self.master
            && let Ok(master) = master_lock.lock()
        {
            let _ = master.resize(PtySize {
                rows,
                cols,
                pixel_width: width_px,
                pixel_height: height_px,
            });
        }
        self.arm_redraw_grace();
        true
    }

    pub fn scroll_lines(&self, delta: i32) -> TermSnapshot {
        let snap = {
            let mut guard = self.lock_term();
            guard.scroll_display(Scroll::Delta(delta));
            self.dirty.store(false, Ordering::Release);
            self.snapshot_locked(&guard)
        };
        self.finish_snapshot(snap)
    }

    pub fn scroll_page(&self, up: bool) -> TermSnapshot {
        let snap = {
            let mut guard = self.lock_term();
            guard.scroll_display(if up { Scroll::PageUp } else { Scroll::PageDown });
            self.dirty.store(false, Ordering::Release);
            self.snapshot_locked(&guard)
        };
        self.finish_snapshot(snap)
    }

    pub fn clear_screen(&self) {
        {
            let mut guard = self.lock_term();
            guard.clear_saved_history();
            guard.graphics.clear_all_kitty_state();
        }
        self.arm_redraw_grace();
        self.write_input(b"\x0c");
    }

    /// Centralized frame gate: honors DEC Mode 2026 (`synchronized_output`) and burst/redraw coalescing.
    pub fn take_ready_snapshot(&self) -> Option<TermSnapshot> {
        if !self.dirty.load(Ordering::Acquire) {
            return None;
        }

        let exited = self.exited.load(Ordering::Acquire);
        if !exited {
            if let Ok(guard) = self.term.try_lock()
                && guard.synchronized_output()
                && !guard.sync_update_expired(Instant::now())
            {
                return None;
            }

            if let Ok(mut t) = self.timing.lock() {
                let now = Instant::now();
                if let Some(until) = t.hold_until {
                    let settled = t.last_write_at.is_some_and(|w| {
                        now.saturating_duration_since(w) >= Duration::from_millis(BURST_SETTLE_MS)
                    });
                    if now < until && !settled {
                        return None;
                    }
                    t.hold_until = None;
                } else if t.bytes_since_publish >= 512
                    && let (Some(first), Some(last)) = (t.first_dirty_at, t.last_write_at)
                {
                    let quiet = now.saturating_duration_since(last)
                        >= Duration::from_millis(BURST_SETTLE_MS);
                    let capped = now.saturating_duration_since(first)
                        >= Duration::from_millis(MAX_COALESCE_MS);
                    if !quiet && !capped {
                        return None;
                    }
                }
                t.first_dirty_at = None;
                t.last_write_at = None;
                t.bytes_since_publish = 0;
            }
        }

        self.dirty.store(false, Ordering::Release);
        Some(self.snapshot())
    }

    pub fn is_exited(&self) -> bool {
        self.exited.load(Ordering::Acquire)
    }

    /// Returns `true` if the shell currently has an active child process (e.g. ssh, nvim, cargo).
    pub fn has_running_child(&self) -> bool {
        if self.is_exited() {
            return false;
        }
        #[cfg(target_os = "linux")]
        if let Some(ref path) = self.proc_children_path
            && let Ok(children) = std::fs::read_to_string(path)
        {
            return !children.trim().is_empty();
        }
        false
    }

    pub fn current_cwd(&self) -> Option<PathBuf> {
        #[cfg(target_os = "linux")]
        if let Some(ref path) = self.proc_cwd_path {
            return std::fs::read_link(path).ok();
        }
        None
    }

    pub fn visible_plain_text(&self) -> String {
        let mut lines = {
            let guard = self.lock_term();
            let cols = guard.columns();
            let rows = guard.screen_lines();
            let offset_i32 = guard.display_offset() as i32;
            let mut lines = Vec::with_capacity(rows);
            let mut buf = String::with_capacity(cols);
            for row in 0..rows {
                extract_plain_line(&guard, Line(row as i32 - offset_i32), cols, &mut buf);
                lines.push(buf.clone());
            }
            lines
        };
        while lines.last().is_some_and(String::is_empty) {
            lines.pop();
        }
        lines.join("\n")
    }

    /// Searches case-insensitively across the entire scrollback + visible grid without building styles.
    /// Returned matches are guaranteed sorted by `(abs_row, start_col)`.
    pub fn search_all(&self, query: &str) -> Vec<SearchMatch> {
        let q = query.trim().to_lowercase();
        if q.is_empty() {
            return Vec::new();
        }
        let q_width = display_width(&q);
        let guard = self.lock_term();
        let cols = guard.columns();
        let rows = guard.screen_lines();
        let hist = guard.history_size();
        let base_abs = guard.lines_evicted() as i64 + hist as i64;
        let mut matches = Vec::new();
        let mut buf = String::with_capacity(cols);
        let mut lower_buf = String::with_capacity(cols);

        for line_i32 in -(hist as i32)..(rows as i32) {
            extract_plain_line(&guard, Line(line_i32), cols, &mut buf);
            if buf.is_empty() {
                continue;
            }
            let (haystack, is_ascii) = lowercase_into(&mut buf, &mut lower_buf);
            let abs_row = base_abs + i64::from(line_i32);
            let mut search_from = 0usize;
            let mut cell_col = 0usize;
            while let Some(rel) = haystack[search_from..].find(&q) {
                let byte_start = search_from + rel;
                let byte_end = byte_start + q.len();
                let start_col = if is_ascii {
                    byte_start
                } else {
                    cell_col += display_width(&haystack[search_from..byte_start]);
                    cell_col
                };
                let end_col = start_col + q_width;
                matches.push(SearchMatch {
                    abs_row,
                    start_col,
                    end_col,
                });
                cell_col = end_col;
                search_from = byte_end;
            }
        }
        matches
    }

    /// Scrolls the viewport so `abs_row` is visible near the center and returns the fresh snapshot.
    pub fn scroll_to_abs_row(&self, abs_row: i64) -> Option<TermSnapshot> {
        let snap = {
            let mut guard = self.lock_term();
            let hist = guard.history_size() as i64;
            let rows = guard.screen_lines() as i64;
            let base_abs = guard.lines_evicted() as i64 + hist;
            let desired_offset = (base_abs - (abs_row - rows / 2)).clamp(0, hist) as usize;
            let current_offset = guard.display_offset();
            let delta = desired_offset as i32 - current_offset as i32;
            if delta != 0 {
                guard.scroll_display(Scroll::Delta(delta));
                self.dirty.store(false, Ordering::Release);
                Some(self.snapshot_locked(&guard))
            } else {
                None
            }
        };
        snap.map(|s| self.finish_snapshot(s))
    }

    fn live_title(&self) -> String {
        self.current_cwd()
            .and_then(|p| {
                p.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .or_else(|| (p == Path::new("/")).then(|| "/".to_owned()))
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.title.clone())
    }

    /// Resolves a URL at visible `(row, col)` from either native OSC 8 hyperlinks or `http(s)://` text.
    pub fn url_at(&self, vis_row: usize, col: usize) -> Option<String> {
        let mut buf = String::new();
        {
            let guard = self.lock_term();
            let cols = guard.columns();
            if vis_row >= guard.screen_lines() || col >= cols {
                return None;
            }
            let offset = guard.display_offset() as i32;
            let line_idx = Line(vis_row as i32 - offset);
            if let Some(hl) = guard.cell_hyperlink(line_idx, Column(col)) {
                let uri = hl.uri();
                if !uri.is_empty() {
                    return Some(uri.to_owned());
                }
            }
            extract_plain_line(&guard, line_idx, cols, &mut buf);
        }
        find_url_at_col(&buf, col)
    }

    pub fn snapshot(&self) -> TermSnapshot {
        let snap = {
            let guard = self.lock_term();
            self.snapshot_locked(&guard)
        };
        self.finish_snapshot(snap)
    }

    fn finish_snapshot(&self, mut snap: TermSnapshot) -> TermSnapshot {
        snap.title = self.live_title();
        snap
    }

    fn snapshot_locked(&self, guard: &Crosswords<EddaEventListener>) -> TermSnapshot {
        let exited = self.exited.load(Ordering::Acquire);
        let cols = guard.columns();
        let rows = guard.screen_lines();
        let display_offset = guard.display_offset();
        let history_size = guard.history_size();
        let cursor = guard.grid.cursor.pos;
        let cursor_visible =
            display_offset == 0 && !exited && guard.mode().contains(Mode::SHOW_CURSOR);

        let mut lines = Vec::with_capacity(rows);
        let offset_i32 = display_offset as i32;
        for row in 0..rows {
            let line_idx = Line(row as i32 - offset_i32);
            lines.push(extract_line(guard, line_idx, cols));
        }

        // Collect visible Kitty & Sixel/iTerm2 image placements in stable absolute row space.
        let viewport_top_abs =
            guard.lines_evicted() as i64 + history_size as i64 - display_offset as i64;
        let mut images = Vec::new();
        if let Ok(tex_map) = self.textures.lock() {
            for p in guard.graphics.kitty_placements.values() {
                let key = kitty_image_key(p.image_id);
                let Some(img) = tex_map.get(&key) else {
                    continue;
                };
                let vis_row = (p.dest_row - viewport_top_abs) as f32;
                let span_rows = p.rows.max(1) as f32;
                if vis_row + span_rows <= 0.0 || vis_row >= rows as f32 {
                    continue;
                }
                images.push(TermImagePlacement {
                    image: Arc::clone(img),
                    col: p.dest_col,
                    vis_row,
                    cols: p.columns.max(1) as f32,
                    rows: span_rows,
                    z_index: p.z_index,
                });
            }
            for p in &guard.graphics.atlas_placements {
                let Some(img) = tex_map.get(&p.image_key) else {
                    continue;
                };
                let vis_row = (p.abs_row - viewport_top_abs) as f32;
                let span_rows = p.rows.max(1) as f32;
                if vis_row + span_rows <= 0.0 || vis_row >= rows as f32 {
                    continue;
                }
                images.push(TermImagePlacement {
                    image: Arc::clone(img),
                    col: p.col,
                    vis_row,
                    cols: p.columns.max(1) as f32,
                    rows: span_rows,
                    z_index: 0,
                });
            }
        }
        images.sort_by_key(|p| p.z_index);

        TermSnapshot {
            title: String::new(),
            cursor_col: cursor.col.0,
            cursor_row: cursor.row.0.max(0) as usize,
            cursor_visible,
            display_offset,
            history_size,
            viewport_top_abs,
            exited,
            lines,
            images,
        }
    }
}

fn normalize_size(cols: u16, rows: u16, cell_w: u16, cell_h: u16) -> (u16, u16, u16, u16, u16, u16) {
    let cols = cols.clamp(10, 500);
    let rows = rows.clamp(4, 200);
    let cell_w = cell_w.max(4);
    let cell_h = cell_h.max(8);
    let width_px = cols.saturating_mul(cell_w);
    let height_px = rows.saturating_mul(cell_h);
    (cols, rows, cell_w, cell_h, width_px, height_px)
}

fn make_crosswords_size(
    cols: u16,
    rows: u16,
    width_px: u16,
    height_px: u16,
    cell_w: u16,
    cell_h: u16,
) -> CrosswordsSize {
    CrosswordsSize::new_with_dimensions(
        usize::from(cols),
        usize::from(rows),
        u32::from(width_px),
        u32::from(height_px),
        u32::from(cell_w),
        u32::from(cell_h),
    )
}

fn lowercase_into<'a>(buf: &'a mut str, lower_buf: &'a mut String) -> (&'a str, bool) {
    if buf.is_ascii() {
        buf.make_ascii_lowercase();
        (buf, true)
    } else {
        lower_buf.clear();
        for ch in buf.chars() {
            for lc in ch.to_lowercase() {
                lower_buf.push(lc);
            }
        }
        (lower_buf.as_str(), false)
    }
}

fn plain_line_effective_cols<T: EventListener>(
    term: &Crosswords<T>,
    line_idx: Line,
    cols: usize,
) -> usize {
    let row = &term.grid[line_idx];
    let mut effective = cols.min(row.len());
    while effective > 0 {
        let sq = row[Column(effective - 1)];
        if sq.is_spacer() || sq.is_leading_spacer() {
            effective -= 1;
            continue;
        }
        if !matches!(sq.content_tag(), ContentTag::Codepoint)
            || (matches!(sq.c(), ' ' | '\0') && sq.extras_id_checked().is_none())
        {
            effective -= 1;
            continue;
        }
        break;
    }
    effective
}

fn filter_lines_locked<T: EventListener>(
    term: &Crosswords<T>,
    query: &str,
    regex: Option<&regex::Regex>,
    max_lines: usize,
) -> (Vec<TermLine>, usize) {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return (Vec::new(), 0);
    }
    let q = if regex.is_none() {
        trimmed.to_lowercase()
    } else {
        String::new()
    };
    let q_ascii = q.is_ascii();
    let cap = max_lines.max(1);
    let cols = term.columns();
    let rows = term.screen_lines();
    let hist = term.history_size();
    let mut buf = String::with_capacity(cols);
    let mut lower_buf = String::with_capacity(cols);
    let mut matched_indices: VecDeque<i32> = VecDeque::with_capacity(cap);
    let mut total_non_empty = 0usize;

    for line_i32 in -(hist as i32)..(rows as i32) {
        extract_plain_line(term, Line(line_i32), cols, &mut buf);
        if buf.is_empty() {
            continue;
        }
        total_non_empty += 1;
        let is_match = if let Some(re) = regex {
            re.is_match(&buf)
        } else if q_ascii && buf.is_ascii() && buf.len() < q.len() {
            false
        } else {
            let (hay, _) = lowercase_into(&mut buf, &mut lower_buf);
            hay.contains(&q)
        };
        if is_match {
            if matched_indices.len() == cap {
                matched_indices.pop_front();
            }
            matched_indices.push_back(line_i32);
        }
    }

    let lines = matched_indices
        .into_iter()
        .map(|idx| extract_line(term, Line(idx), cols))
        .collect();
    (lines, total_non_empty)
}

fn recent_plain_text_locked<T: EventListener>(term: &Crosswords<T>, max_lines: usize) -> String {
    let cap = max_lines.clamp(1, 500);
    let cols = term.columns();
    let rows = term.screen_lines();
    let hist = term.history_size();
    let first_line = -(hist as i32);

    // Find the last non-blank row so blank bottom viewport rows do not crowd out real output.
    let mut end_idx = None;
    for line_i32 in (first_line..(rows as i32)).rev() {
        if plain_line_effective_cols(term, Line(line_i32), cols) > 0 {
            end_idx = Some(line_i32);
            break;
        }
    }
    let Some(end_line) = end_idx else {
        return String::new();
    };

    let start_line = (end_line - (cap as i32) + 1).max(first_line);
    let line_count = (end_line - start_line + 1) as usize;
    let mut out = String::with_capacity(line_count * 32);
    let mut buf = String::with_capacity(cols);
    for (idx, line_i32) in (start_line..=end_line).enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        extract_plain_line(term, Line(line_i32), cols, &mut buf);
        out.push_str(&buf);
    }
    out
}

fn extract_plain_line<T: EventListener>(
    term: &Crosswords<T>,
    line_idx: Line,
    cols: usize,
    out: &mut String,
) {
    out.clear();
    let limit = plain_line_effective_cols(term, line_idx, cols);
    if limit == 0 {
        return;
    }
    let grid = &term.grid;
    let row = &grid[line_idx];
    for col in 0..limit {
        let sq: Square = row[Column(col)];
        if sq.is_spacer() || sq.is_leading_spacer() {
            continue;
        }
        if matches!(sq.content_tag(), ContentTag::Codepoint) {
            let c = sq.c();
            out.push(if c == '\0' { ' ' } else { c });
            if let Some(eid) = sq.extras_id_checked()
                && let Some(ex) = grid.extras_table.get(eid)
            {
                out.extend(ex.zerowidth.iter().copied());
            }
        } else {
            out.push(' ');
        }
    }
}

fn extract_line<T: EventListener>(term: &Crosswords<T>, line_idx: Line, cols: usize) -> TermLine {
    let grid = &term.grid;
    let row = &grid[line_idx];
    let styles = grid.styles();

    // Trim trailing default-bg blank cells up front so empty lines do zero allocations.
    let mut effective_cols = cols.min(row.len());
    while effective_cols > 0 {
        let sq = row[Column(effective_cols - 1)];
        if sq.is_spacer() || sq.is_leading_spacer() {
            effective_cols -= 1;
            continue;
        }
        if matches!(sq.content_tag(), ContentTag::Codepoint)
            && matches!(sq.c(), ' ' | '\0')
            && sq.extras_id_checked().is_none()
        {
            let has_bg = styles
                .get(usize::from(sq.style_id()))
                .is_some_and(|s| {
                    s.flags.contains(StyleFlags::INVERSE)
                        || map_color(s.bg) != TermColor::DefaultBg
                });
            if !has_bg {
                effective_cols -= 1;
                continue;
            }
        }
        break;
    }
    if effective_cols == 0 {
        return TermLine { spans: Vec::new() };
    }

    let mut spans: Vec<TermSpan> = Vec::new();
    let mut cached_style: Option<(u16, TermColor, Option<TermColor>, bool, bool, bool)> = None;

    for col in 0..effective_cols {
        let sq: Square = row[Column(col)];
        if sq.is_spacer() || sq.is_leading_spacer() {
            continue;
        }

        let (fg, bg, bold, italic, underline, ch) = match sq.content_tag() {
            ContentTag::BgPalette => (
                TermColor::DefaultFg,
                Some(TermColor::Ansi(sq.bg_palette_index())),
                false,
                false,
                false,
                ' ',
            ),
            ContentTag::BgRgb => {
                let (r, g, b) = sq.bg_rgb();
                (
                    TermColor::DefaultFg,
                    Some(TermColor::Rgb(r, g, b)),
                    false,
                    false,
                    false,
                    ' ',
                )
            }
            ContentTag::Codepoint => {
                let sid = sq.style_id();
                let (fg, bg, bold, italic, underline) = match cached_style {
                    Some((prev_sid, fg, bg, bold, italic, underline)) if prev_sid == sid => {
                        (fg, bg, bold, italic, underline)
                    }
                    _ => {
                        let style = styles.get(usize::from(sid)).copied().unwrap_or_default();
                        let inverse = style.flags.contains(StyleFlags::INVERSE);
                        let raw_fg = map_color(style.fg);
                        let raw_bg = map_color(style.bg);
                        let (fg, bg) = if inverse {
                            (raw_bg, Some(raw_fg))
                        } else {
                            (raw_fg, (raw_bg != TermColor::DefaultBg).then_some(raw_bg))
                        };
                        let bold = style.flags.contains(StyleFlags::BOLD);
                        let italic = style.flags.contains(StyleFlags::ITALIC);
                        let underline = style.flags.intersects(StyleFlags::ALL_UNDERLINES);
                        cached_style = Some((sid, fg, bg, bold, italic, underline));
                        (fg, bg, bold, italic, underline)
                    }
                };
                let c = sq.c();
                (fg, bg, bold, italic, underline, if c == '\0' { ' ' } else { c })
            }
        };

        let zerowidth = sq
            .extras_id_checked()
            .and_then(|eid| grid.extras_table.get(eid))
            .map(|ex| ex.zerowidth.as_slice());

        if let Some(last) = spans.last_mut()
            && last.fg == fg
            && last.bg == bg
            && last.bold == bold
            && last.italic == italic
            && last.underline == underline
        {
            last.text.push(ch);
            if let Some(zw) = zerowidth {
                last.text.extend(zw.iter().copied());
            }
            continue;
        }

        let mut text = String::new();
        text.push(ch);
        if let Some(zw) = zerowidth {
            text.extend(zw.iter().copied());
        }
        spans.push(TermSpan {
            text,
            fg,
            bg,
            bold,
            italic,
            underline,
        });
    }

    TermLine { spans }
}

fn is_empty_prompt_line(line: &str) -> bool {
    let t = line.trim();
    matches!(t, "❯" | ">" | "$" | "%" | "#" | "λ")
}

fn is_prompt_header_or_clock_line(line: &str) -> bool {
    let t = line.trim();
    if t == "~"
        || t.starts_with("~/")
        || t.starts_with("~ ")
        || t.starts_with('/')
        || t.contains(" on ")
    {
        return true;
    }
    // Wrapped right-prompt clock fragments (e.g. `12:45:19`, ` 12:4`, `5:19`).
    t.len() <= 20
        && t.contains(':')
        && t.chars()
            .all(|c| c.is_ascii_digit() || c == ':' || c.is_whitespace() || !c.is_ascii())
}

fn strip_trailing_prompts(lines: &mut Vec<String>) {
    loop {
        while lines.last().is_some_and(String::is_empty) {
            lines.pop();
        }
        let Some(last) = lines.last() else {
            break;
        };
        if !is_empty_prompt_line(last) {
            break;
        }
        lines.pop();
        for _ in 0..3 {
            while lines.last().is_some_and(String::is_empty) {
                lines.pop();
            }
            let Some(prev) = lines.last() else {
                break;
            };
            if is_prompt_header_or_clock_line(prev) {
                lines.pop();
            } else {
                break;
            }
        }
    }
}

fn extract_last_command_block_from_lines(mut history: Vec<String>, mut screen: Vec<String>) -> String {
    strip_trailing_prompts(&mut screen);
    if screen.is_empty() {
        return String::new();
    }
    history.append(&mut screen);
    let lines = history;

    let max_back = lines.len().saturating_sub(100);
    let mut start = max_back;
    for idx in (max_back..lines.len()).rev() {
        if is_command_prompt_line(&lines[idx]) {
            start = idx;
            break;
        }
    }

    lines[start..].join("\n")
}

fn is_command_prompt_line(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("❯ ")
        || t.starts_with("> ")
        || t.starts_with("$ ")
        || t.starts_with("% ")
        || t.starts_with("# ")
        || t.starts_with("λ ")
}

fn map_color(color: AnsiColor) -> TermColor {
    match color {
        AnsiColor::Named(NamedColor::Foreground | NamedColor::LightForeground) => {
            TermColor::DefaultFg
        }
        AnsiColor::Named(NamedColor::Background) => TermColor::DefaultBg,
        AnsiColor::Named(named) => TermColor::Ansi(named as u8),
        AnsiColor::Indexed(idx) => TermColor::Ansi(idx),
        AnsiColor::Spec(rgb) => TermColor::Rgb(rgb.r, rgb.g, rgb.b),
    }
}

#[inline]
fn display_width(s: &str) -> usize {
    if s.is_ascii() {
        s.len()
    } else {
        s.chars().map(|c| c.width().unwrap_or(1)).sum()
    }
}

/// Finds an `http://` or `https://` URL spanning display cell column `target_col` in `line`.
pub fn find_url_at_col(line: &str, target_col: usize) -> Option<String> {
    let mut scan = 0usize;
    while scan < line.len() {
        let rest = &line[scan..];
        let rel = match (rest.find("https://"), rest.find("http://")) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => break,
        };
        let byte_start = scan + rel;
        let tail = &line[byte_start..];
        let mut byte_len = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`'))
            .unwrap_or(tail.len());
        let mut candidate = &tail[..byte_len];
        // Strip common trailing punctuation not part of URLs.
        while candidate.ends_with(['.', ',', ';', ':', ')', ']', '}']) {
            byte_len -= 1;
            candidate = &tail[..byte_len];
        }
        let col_start = display_width(&line[..byte_start]);
        let col_end = col_start + display_width(candidate);
        let min_len = if candidate.starts_with("https://") { 8 } else { 7 };
        if target_col >= col_start && target_col < col_end && candidate.len() > min_len {
            return Some(candidate.to_owned());
        }
        scan = byte_start + byte_len.max(1);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyListener;
    impl EventListener for DummyListener {
        fn send_event(&self, _event: RioEvent, _window: WindowId) {}
    }

    #[test]
    fn extracts_url_at_column() {
        let line = "see https://github.com/raphamorim/rio, thanks!";
        assert_eq!(
            find_url_at_col(line, 10).as_deref(),
            Some("https://github.com/raphamorim/rio")
        );
        assert_eq!(find_url_at_col(line, 1), None);

        // Wide CJK chars occupy 2 display columns each: "中文 " = 5 cols, URL starts at col 5.
        let wide_line = "中文 https://example.com/a";
        assert_eq!(find_url_at_col(wide_line, 4), None);
        assert_eq!(
            find_url_at_col(wide_line, 5).as_deref(),
            Some("https://example.com/a")
        );
    }

    #[test]
    fn agent_radar_rearms_substantial_work_after_acknowledge_mid_stream() {
        let mut t = SyncTiming::default();
        let t0 = Instant::now();
        t.record_output(t0, 64);
        t.record_output(t0 + Duration::from_millis(400), 64);
        // User focuses tab mid-stream: acknowledge resets work_started_at.
        t.acknowledge();
        assert!(!t.substantial_work);
        // Output continues within WORKING_WINDOW_MS; burst must re-arm and reach substantial_work.
        t.record_output(t0 + Duration::from_millis(500), 64);
        t.record_output(t0 + Duration::from_millis(1_000), 64);
        t.record_output(t0 + Duration::from_millis(1_500), 64);
        t.record_output(t0 + Duration::from_millis(1_800), 64);
        assert!(
            t.substantial_work,
            "continuous stream after acknowledge must re-arm substantial_work"
        );
    }

    #[test]
    fn extract_line_trims_blank_lines_and_coalesces_styles() {
        let cw_size = make_crosswords_size(40, 4, 320, 64, 8, 16);
        let mut term = Crosswords::new(
            cw_size,
            CursorShape::Block,
            DummyListener,
            WindowId::from(0),
            0,
            100,
        );
        let mut parser = Processor::default();
        parser.advance(&mut term, b"hello \x1b[1;31mred\x1b[0m   \r\n\x1b[42m  \x1b[0m");

        // Row 0: "hello " (default) + "red" (bold red), trailing default spaces trimmed.
        let row0 = extract_line(&term, Line(0), 40);
        assert_eq!(row0.plain_text(), "hello red");
        assert_eq!(row0.spans.len(), 2);
        assert!(!row0.spans[0].bold);
        assert!(row0.spans[1].bold);
        assert_eq!(row0.spans[1].text, "red");

        // Row 1: trailing spaces WITH green background must be preserved.
        let row1 = extract_line(&term, Line(1), 40);
        assert_eq!(row1.spans.len(), 1);
        assert_eq!(row1.spans[0].text, "  ");
        assert!(row1.spans[0].bg.is_some());

        // Row 2: completely blank row produces zero spans.
        let row2 = extract_line(&term, Line(2), 40);
        assert!(row2.spans.is_empty());

        let mut plain = String::new();
        extract_plain_line(&term, Line(0), 40, &mut plain);
        assert_eq!(plain, "hello red");
    }

    #[test]
    fn normalize_size_clamps_bounds() {
        let (cols, rows, cw, ch, wpx, hpx) = normalize_size(2, 1, 1, 2);
        assert_eq!((cols, rows, cw, ch, wpx, hpx), (10, 4, 4, 8, 40, 32));
    }

    #[test]
    fn last_work_duration_resets_cleanly_after_acknowledge() {
        let mut t = SyncTiming::default();
        assert_eq!(t.last_work_duration_secs(), 0);
        let t0 = Instant::now();
        t.record_output(t0, 64);
        for step in 1..=6 {
            t.record_output(t0 + Duration::from_millis(step * 400), 64);
        }
        assert_eq!(t.last_work_duration_secs(), 2);
        t.acknowledge();
        assert_eq!(t.last_work_duration_secs(), 0);
        assert!(!t.substantial_work);
    }

    #[test]
    fn filter_lines_and_recent_plain_text_handle_blank_viewport_and_bounds() {
        let cw_size = make_crosswords_size(40, 20, 320, 320, 8, 16);
        let mut term = Crosswords::new(
            cw_size,
            CursorShape::Block,
            DummyListener,
            WindowId::from(0),
            0,
            100,
        );
        let mut parser = Processor::default();
        parser.advance(
            &mut term,
            b"ERROR one\r\ninfo line\r\n\x1b[31merror two\x1b[0m\r\nError THREE",
        );

        // Even though rows 4..20 are blank, recent_plain_text(3) must return the last 3 non-blank lines.
        let recent = recent_plain_text_locked(&term, 3);
        assert_eq!(recent, "info line\nerror two\nError THREE");

        // Bounded filter_lines keeps the most recent `max_lines` matches and preserves ANSI styles.
        let (matched, total_non_empty) = filter_lines_locked(&term, "  ERROR ", None, 2);
        assert_eq!(total_non_empty, 4);
        assert_eq!(matched.len(), 2);
        assert_eq!(matched[0].plain_text(), "error two");
        assert_eq!(matched[0].spans[0].fg, TermColor::Ansi(1));
        assert_eq!(matched[1].plain_text(), "Error THREE");

        // Regex mode supports patterns like alternation.
        let re = regex::RegexBuilder::new("error (one|three)")
            .case_insensitive(true)
            .build()
            .unwrap();
        let (re_matched, _) = filter_lines_locked(&term, "error (one|three)", Some(&re), 10);
        assert_eq!(re_matched.len(), 2);
        assert_eq!(re_matched[0].plain_text(), "ERROR one");
        assert_eq!(re_matched[1].plain_text(), "Error THREE");
    }

    #[test]
    fn extract_last_command_block_ignores_cleared_history_and_wrapped_clocks() {
        // Cleared screen with only an empty prompt must NOT resurrect old scrollback commands.
        let history = vec![
            "> ll".to_owned(),
            "total 100K".to_owned(),
            "~".to_owned(),
            "                     12:4".to_owned(),
            "5:19".to_owned(),
            ">".to_owned(),
        ];
        let cleared_screen = vec![
            "~                     12:45:29".to_owned(),
            ">".to_owned(),
            String::new(),
        ];
        assert_eq!(
            extract_last_command_block_from_lines(history, cleared_screen),
            ""
        );

        // Normal screen with wrapped clock above trailing prompt strips all prompt noise.
        let screen = vec![
            "~                     12:45:29".to_owned(),
            "> free".to_owned(),
            "Mem: 100 50".to_owned(),
            String::new(),
            "~".to_owned(),
            "                     12:4".to_owned(),
            "5:36".to_owned(),
            ">".to_owned(),
        ];
        assert_eq!(
            extract_last_command_block_from_lines(Vec::new(), screen),
            "> free\nMem: 100 50"
        );
    }

    #[test]
    fn osc133_scanner_tracks_command_lifecycle_and_exit_code() {
        let mut scanner = Osc133Scanner::default();
        let mut st = Osc133State::default();
        let t0 = Instant::now();

        scanner.feed(b"\x1b]133;A\x07prompt\x1b]133;B\x07cmd\x1b]133;C\x07", &mut st, t0);
        assert!(st.command_running);
        assert_eq!(st.last_exit_code, None);

        scanner.feed(b"output\r\n\x1b]133;D;127\x1b\\", &mut st, t0 + Duration::from_secs(2));
        assert!(!st.command_running);
        assert_eq!(st.last_exit_code, Some(127));
    }

    #[test]
    fn detects_interactive_approval_and_password_prompts() {
        let make_line = |text: &str| TermLine {
            spans: vec![TermSpan {
                text: text.to_owned(),
                fg: TermColor::DefaultFg,
                bg: None,
                bold: false,
                italic: false,
                underline: false,
            }],
        };

        assert_eq!(
            detect_needs_input(&[make_line("Do you want to continue? [Y/n]")]),
            Some("Esperando confirmación")
        );
        assert_eq!(
            detect_needs_input(&[make_line("[sudo] password for user:")]),
            Some("Esperando contraseña")
        );
        assert_eq!(
            detect_needs_input(&[make_line("total 100K"), make_line("drwxr-xr-x 2 user")]),
            None
        );
    }
}
