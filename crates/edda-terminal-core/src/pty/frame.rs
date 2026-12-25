//! Per-pane publication policy shared by local, persistent and virtual terminals.
//! Bytes hint at a burst. Only the parsed viewport tells us what was erased.

use std::sync::atomic::Ordering;
use std::sync::{OnceLock, mpsc};
use std::time::{Duration, Instant};

use super::{PtySession, TermSnapshot};

// Group neighboring writes, but keep long streams moving at the frame rate.
pub(super) const BURST_SETTLE_MS: u64 = 4;
pub(super) const MAX_COALESCE_MS: u64 = 16;
pub(super) const REDRAW_GRACE_MS: u64 = 35;
// These bounds apply only to destructive changes. A full multi-row clear
// may precede a substantially larger repaint than a status area update.
pub(super) const ERASE_GRACE_MS: u64 = 70;
pub(super) const FULL_ERASE_MS: u64 = 120;

/// Correlate PTY decisions and GPUI draws by generation without logging terminal
/// contents. Drop samples rather than blocking the UI on a slow diagnostic sink.
pub fn trace_frame(message: impl FnOnce() -> String) {
    static TRACE: OnceLock<Option<(Instant, mpsc::SyncSender<String>)>> = OnceLock::new();
    if let Some((start, tx)) = TRACE.get_or_init(|| {
        if std::env::var("EDDA_TRACE_FRAMES").as_deref() != Ok("1") {
            return None;
        }
        let (tx, rx) = mpsc::sync_channel::<String>(256);
        std::thread::Builder::new()
            .name("frame-trace".into())
            .spawn(move || {
                use std::io::Write;
                for line in rx {
                    if writeln!(std::io::stderr(), "{line}").is_err() {
                        break;
                    }
                }
            })
            .ok()?;
        Some((Instant::now(), tx))
    }) {
        let _ = tx.try_send(format!(
            "edda-frame {}us {}",
            start.elapsed().as_micros(),
            message()
        ));
    }
}

#[derive(Default)]
struct Content {
    viewport_top: i64,
    row_glyphs: smallvec::SmallVec<[u16; 64]>,
    rows: usize,
    glyphs: usize,
    painted: usize,
}

impl Content {
    fn measure(snap: &TermSnapshot, counts: &[u16]) -> Self {
        Self {
            viewport_top: snap.viewport_top_abs,
            row_glyphs: smallvec::SmallVec::from_slice(counts),
            glyphs: counts.iter().map(|&n| usize::from(n)).sum(),
            rows: counts.iter().filter(|&&n| n != 0).count(),
            painted: snap
                .lines
                .iter()
                .filter(|line| !line.spans.is_empty())
                .count(),
        }
    }

    // A small prompt or menu can vanish without affecting the viewport totals
    // much. Compare adjacent rows only while their positions are stable.
    fn local_erase(&self, next: &Self, holding: bool) -> bool {
        if self.viewport_top != next.viewport_top
            || self.row_glyphs.len() != next.row_glyphs.len()
            || self.glyphs <= next.glyphs
        {
            return false;
        }
        let mut previous_erased = false;
        for (&old, &new) in self.row_glyphs.iter().zip(&next.row_glyphs) {
            let erased = old > 0 && new <= old / 4;
            // Once a redraw is underway, keep the last missing line covered too.
            if erased && (holding || previous_erased) {
                return true;
            }
            previous_erased = erased;
        }
        false
    }

    fn erase_grace(&self, next: &Self, holding: bool) -> Option<Duration> {
        // CSI 2J can push the whole viewport into history. A history change
        // alone cannot distinguish that erase from ordinary scrolling.
        // A colored erase leaves styled spaces on every row. Use background
        // occupancy only for a previous frame made entirely of decorated cells.
        let (old, new) = if self.rows == 0 {
            (self.painted, next.painted)
        } else {
            (self.rows, next.rows)
        };
        let lost = old.saturating_sub(new);
        let blank = old > 0 && new == 0;
        // Ignore ordinary single-line edits. A fixed-size panel can disappear
        // inside a tall viewport without changing much of the overall ratio.
        let region = lost >= 3 && (lost * 3 >= old || lost >= 8);
        // A TUI may leave a gutter or border on every otherwise erased line.
        let sparse = self.rows >= 4 && next.glyphs * 2 <= self.glyphs;
        if !blank && !region && !sparse && !self.local_erase(next, holding) {
            return None;
        }
        Some(Duration::from_millis(if blank && old >= 4 {
            FULL_ERASE_MS
        } else {
            ERASE_GRACE_MS
        }))
    }
}

#[derive(Default)]
pub(super) struct FrameGate {
    pub(super) first_dirty_at: Option<Instant>,
    pub(super) last_write_at: Option<Instant>,
    /// First input followed by PTY output, retained across synchronized redraws.
    pub(super) keyboard_at: Option<Instant>,
    pub(super) last_publish_at: Option<Instant>,
    resize_until: Option<Instant>,
    bytes: usize,
    burst: bool,
    published: Option<Content>,
    erase_until: Option<Instant>,
    checked: bool,
}

impl FrameGate {
    pub(super) fn write(&mut self, now: Instant, bytes: &[u8]) {
        self.first_dirty_at.get_or_insert(now);
        self.last_write_at = Some(now);
        self.bytes = self.bytes.saturating_add(bytes.len());
        self.burst |= bytes.contains(&0x1b) || bytes.contains(&b'\r');
        self.checked = false;
    }

    pub(super) fn arm_redraw(&mut self, now: Instant) {
        self.first_dirty_at.get_or_insert(now);
        self.last_write_at = None;
        self.resize_until = Some(now + Duration::from_millis(REDRAW_GRACE_MS));
        self.checked = false;
    }

    fn waiting(&self, now: Instant) -> bool {
        if let Some(deadline) = self.erase_until {
            // Avoid re-extracting an unchanged grid on every UI tick. New bytes
            // still go through normal burst coalescing, up to the fixed deadline.
            if now >= deadline {
                return false;
            }
            if self.checked {
                return true;
            }
        }
        let Some(first) = self.first_dirty_at else {
            return false;
        };
        let age = now.saturating_duration_since(first);
        let settled = self.last_write_at.is_some_and(|last| {
            now.saturating_duration_since(last) >= Duration::from_millis(BURST_SETTLE_MS)
        });
        if let Some(until) = self.resize_until {
            return now < until && !settled && age < Duration::from_millis(REDRAW_GRACE_MS * 2);
        }
        // Small literal echoes don't need the timer used to gather a TUI redraw.
        // The erase guard and synchronized-output barrier still apply.
        if self.keyboard_at.is_some() && !self.burst && self.bytes <= 32 {
            return false;
        }
        let cap = Duration::from_millis(MAX_COALESCE_MS);
        let recent = self
            .last_publish_at
            .is_some_and(|last| now.saturating_duration_since(last) < cap);
        (self.burst || self.bytes >= 512 || recent) && !settled && age < cap
    }

    fn accept(&mut self, content: Option<Content>, now: Instant, force: bool) -> bool {
        if !force
            && let (Some(previous), Some(next), Some(write)) =
                (&self.published, &content, self.last_write_at)
            && let Some(grace) = previous.erase_grace(next, self.erase_until.is_some())
        {
            // The first destructive candidate owns the deadline. Earlier unrelated
            // writes cannot consume it and later status updates cannot renew it.
            let deadline = *self.erase_until.get_or_insert(write + grace);
            if now < deadline {
                self.checked = true;
                return false;
            }
        }
        *self = Self {
            published: content,
            last_publish_at: Some(now),
            ..Self::default()
        };
        true
    }
}

impl PtySession {
    /// Consume the same batch the reader marked dirty, under the terminal lock.
    pub fn take_ready_snapshot(&self) -> Option<TermSnapshot> {
        self.take_ready_snapshot_at(Instant::now())
    }

    /// Time left on the renderer's explicit hold. A write before then wakes
    /// the UI via record_frame_chunk. A busy grid has no explicit deadline.
    pub fn pending_frame_delay(&self) -> Option<Duration> {
        self.timing
            .try_lock()
            .ok()?
            .retry_at
            .map(|until| until.saturating_duration_since(Instant::now()))
    }

    pub(super) fn take_ready_snapshot_at(&self, now: Instant) -> Option<TermSnapshot> {
        if !self.is_dirty() {
            return None;
        }
        let exited = self.is_exited();
        let mut guard = if exited {
            self.lock_term()
        } else {
            self.term.try_lock().ok()?
        };
        let mut force = exited;
        if !exited && guard.synchronized_output() {
            if !guard.sync_update_expired(now) {
                if let Ok(mut t) = self.timing.lock() {
                    t.retry_at = guard.sync_update_deadline();
                }
                return None;
            }
            guard.end_sync_update();
            self.cached_mode
                .store(guard.mode().bits(), Ordering::Release);
            // Respect the VT watchdog even if the application never sends ESU.
            force = true;
        }
        let mut timing = self
            .timing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let super::radar::SyncTiming {
            frame,
            viewport,
            retry_at,
            ..
        } = &mut *timing;
        *retry_at = None;
        let key = frame.keyboard_at;
        let scrolling = guard.display_offset() != 0;
        if !force && !scrolling && frame.waiting(now) {
            if frame.checked {
                *retry_at = frame.erase_until;
            }
            return None;
        }
        if self.listener.device.take_indexed_damage() {
            // OSC 4/104 and a scroll can arrive in the same parser batch.
            viewport.invalidate();
        }
        let lines = viewport.snapshot(&mut guard);
        let snap = self.snapshot_locked(&guard, lines);
        let bytes = frame.bytes;
        let content = Content::measure(&snap, &viewport.glyphs);
        let (rows, glyphs) = (content.rows, content.glyphs);
        let guard_content = !scrolling && snap.images.is_empty();
        let accepted = frame.accept(guard_content.then_some(content), now, force);
        if accepted {
            self.dirty.store(false, Ordering::Release);
        } else {
            *retry_at = frame.erase_until;
        }
        drop(timing);
        drop(guard);
        let snap = if accepted {
            self.finish_snapshot(snap)
        } else {
            snap
        };
        trace_frame(|| {
            let action = if accepted { "publish" } else { "hold" };
            let latency = key.filter(|_| accepted).map_or_else(String::new, |start| {
                format!(" key_us={}", start.elapsed().as_micros())
            });
            format!(
                "{action} gen={} bytes={bytes} rows={rows} glyphs={glyphs} forced={force}{latency}",
                snap.generation,
            )
        });
        accepted.then_some(snap)
    }
}
