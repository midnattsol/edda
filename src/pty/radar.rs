//! Agent Radar activity heuristics, interactive prompt detection, and `rio-vt` event listener.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gpui::RenderImage;
use image::{Frame, RgbaImage};
use rio_graphics::{ColorType, GraphicData, atlas_image_key, kitty_image_key};
use rio_vt::ansi::graphics::UpdateQueues;
use rio_vt::event::{EventListener, RioEvent, WindowId};
use smallvec::smallvec;

use super::{SUBSTANTIAL_WORK_MS, TermLine, WORKING_WINDOW_MS};

pub fn detect_needs_input(lines: &[TermLine]) -> Option<&'static str> {
    let mut checked = 0usize;
    let mut scratch = String::new();
    for line in lines.iter().rev() {
        if !line.spans.iter().any(|s| !s.text.trim().is_empty()) {
            continue;
        }
        scratch.clear();
        for span in &line.spans {
            scratch.push_str(&span.text);
        }
        scratch.make_ascii_lowercase();
        let lower = scratch.trim();
        if lower.is_empty() {
            continue;
        }
        checked += 1;
        if let Some(hint) = prompt_hint(lower) {
            return Some(hint);
        }
        if checked >= 4 {
            break;
        }
    }
    None
}

fn prompt_hint(lower: &str) -> Option<&'static str> {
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
    None
}

#[derive(Default)]
pub(super) struct SyncTiming {
    pub(super) first_dirty_at: Option<Instant>,
    pub(super) last_write_at: Option<Instant>,
    pub(super) last_publish_at: Option<Instant>,
    pub(super) hold_until: Option<Instant>,
    pub(super) bytes_since_publish: usize,
    pub(super) redraw_pending: bool,
    pub(super) published_rows: usize,
    pub(super) work_started_at: Option<Instant>,
    pub(super) last_activity_at: Option<Instant>,
    pub(super) substantial_work: bool,
    pub(super) prompt_pending: Option<bool>,
    pub(super) cached_has_child: Option<(Instant, bool)>,
    pub(super) cached_cwd: Option<(Instant, Option<std::path::PathBuf>)>,
}

impl SyncTiming {
    /// Small cursor moves and clears can arrive separately from the replacement text.
    pub(super) fn record_frame_chunk(&mut self, bytes: &[u8]) -> bool {
        self.redraw_pending |= bytes.contains(&0x1b) || bytes.contains(&b'\r');
        self.record_output(Instant::now(), bytes.len())
    }

    /// Records incoming PTY bytes and returns `true` when this output starts a new activity burst
    /// (used to ensure background tabs always wake the UI on new bursts without causing a wakeup storm).
    pub(super) fn record_output(&mut self, now: Instant, bytes: usize) -> bool {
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
        self.prompt_pending = None;
        restart_burst
    }

    pub(super) fn last_work_duration_secs(&self) -> u64 {
        match (self.work_started_at, self.last_activity_at) {
            (Some(start), Some(end)) => end.saturating_duration_since(start).as_secs(),
            _ => 0,
        }
    }

    pub(super) fn acknowledge(&mut self) {
        self.substantial_work = false;
        self.work_started_at = None;
    }
}

pub(super) type TextureMap = Arc<Mutex<HashMap<u64, (Arc<RenderImage>, bool)>>>;

/// Bridges `rio-vt` protocol events (`PtyWrite`, `UpdateGraphics`, `Bell`, `ClipboardStore`) to Edda.
/// Heavy graphics pixel conversion and blocking `PtyWrite` I/O are staged during `parser.advance()`
/// and executed via `flush_deferred()` immediately after releasing the `term` mutex.
#[derive(Clone)]
pub(super) struct EddaEventListener {
    pub(super) writer: super::writer::PtyWriter,
    /// Maps graphic key -> `(image, exposed_to_ui)`. Unexposed replaced images are dropped
    /// immediately on the reader thread instead of accumulating in `retired_textures`.
    pub(super) textures: TextureMap,
    pub(super) retired_textures: Arc<Mutex<Vec<Arc<RenderImage>>>>,
    pub(super) has_retired_textures: Arc<AtomicBool>,
    pub(super) dirty: Arc<AtomicBool>,
    pub(super) bell: Arc<AtomicBool>,
    pub(super) replaying: Arc<AtomicBool>,
    pub(super) osc52_clipboard: Arc<Mutex<Option<String>>>,
    pub(super) wake_tx: async_channel::Sender<()>,
    pub(super) pending_pty_writes: Arc<Mutex<Vec<String>>>,
    pub(super) pending_graphics: Arc<Mutex<Vec<UpdateQueues>>>,
}

fn is_device_reply(text: &str) -> bool {
    (text.ends_with('c') && (text.starts_with("\x1b[?") || text.starts_with("\x1b[>")))
        || (text.starts_with("\x1b[") && text.ends_with("$y"))
        || (text.starts_with("\x1b[?") && text.ends_with('u'))
        || text.starts_with("\x1bP>|")
        || text.starts_with("\x1b]10;")
        || text.starts_with("\x1b]11;")
}

impl EddaEventListener {
    /// Executes staged `PtyWrite` responses and `UpdateGraphics` pixel conversions outside the
    /// `term` mutex so UI snapshots/resizes are never blocked by RGBA->BGRA swizzling or PTY writes.
    pub(super) fn flush_deferred(&self) {
        let writes = self
            .pending_pty_writes
            .lock()
            .map(|mut q| {
                if q.is_empty() {
                    Vec::new()
                } else {
                    std::mem::take(&mut *q)
                }
            })
            .unwrap_or_default();
        for text in writes {
            // Keep device query replies distinct from keyboard/paste data until PTY delivery
            // so stale replies are suppressed if a TUI exited and restored shell ECHO.
            if is_device_reply(&text) {
                let _ = self.writer.device_reply(text.as_bytes().into());
            } else {
                let _ = self.writer.input(text.as_bytes().into());
            }
        }

        let graphics = self
            .pending_graphics
            .lock()
            .map(|mut q| {
                if q.is_empty() {
                    Vec::new()
                } else {
                    std::mem::take(&mut *q)
                }
            })
            .unwrap_or_default();
        if graphics.is_empty() {
            return;
        }
        let mut any_applied = false;
        for queues in graphics {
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
            let mut retired = Vec::new();
            if let Ok(mut map) = self.textures.lock() {
                for key in &queues.remove_queue {
                    if let Some((old, exposed)) = map.remove(key)
                        && exposed
                    {
                        retired.push(old);
                    }
                }
                for (key, img) in updates {
                    if let Some((old, exposed)) = map.insert(key, (img, false))
                        && exposed
                    {
                        retired.push(old);
                    }
                }
            }
            if !retired.is_empty() {
                if let Ok(mut slot) = self.retired_textures.lock() {
                    slot.extend(retired);
                }
                self.has_retired_textures.store(true, Ordering::Release);
            }
            any_applied = true;
        }
        if any_applied && !self.dirty.swap(true, Ordering::AcqRel) {
            let _ = self.wake_tx.try_send(());
        }
    }
}

impl EventListener for EddaEventListener {
    fn send_event(&self, event: RioEvent, _window: WindowId) {
        match event {
            RioEvent::PtyWrite(_route, text) => {
                if self.replaying.load(Ordering::Acquire) {
                    return;
                }
                if let Ok(mut q) = self.pending_pty_writes.lock() {
                    q.push(text);
                }
            }
            RioEvent::Bell(_) => {
                if self.replaying.load(Ordering::Acquire) {
                    return;
                }
                self.bell.store(true, Ordering::Release);
                let _ = self.wake_tx.try_send(());
            }
            RioEvent::ClipboardStore(_cb_type, text) => {
                if self.replaying.load(Ordering::Acquire) {
                    return;
                }
                // OSC 52: allow remote SSH / tmux / nvim to write local clipboard (capped at 1 MiB).
                if !text.is_empty() && text.len() <= 1_048_576 {
                    if let Ok(mut slot) = self.osc52_clipboard.lock() {
                        *slot = Some(text);
                    }
                    let _ = self.wake_tx.try_send(());
                }
            }
            RioEvent::UpdateGraphics { queues, .. } => {
                if let Ok(mut q) = self.pending_graphics.lock() {
                    q.push(queues);
                }
            }
            _ => {}
        }
    }
}

pub(super) fn graphic_to_render_image(data: &GraphicData) -> Option<Arc<RenderImage>> {
    let w = u32::try_from(data.width).ok()?;
    let h = u32::try_from(data.height).ok()?;
    if w == 0 || h == 0 {
        return None;
    }
    let pixels = (w as usize).checked_mul(h as usize)?;
    let bpp = match data.color_type {
        ColorType::Rgba => 4,
        ColorType::Rgb => 3,
    };
    let expected_len = pixels.checked_mul(bpp)?;
    if data.pixels.len() != expected_len {
        return None;
    }
    let bgra_len = pixels.checked_mul(4)?;
    // GPUI's RenderImage expects BGRA8 pixel order.
    let mut bgra = Vec::with_capacity(bgra_len);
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

impl super::session::PtySession {
    /// Returns `true` if the shell has a running child process, cached for `CHILD_CHECK_CACHE_MS`.
    pub(super) fn has_running_child_cached(&self) -> bool {
        if self.is_exited() {
            return false;
        }
        let now = Instant::now();
        if let Ok(t) = self.timing.lock()
            && let Some((at, val)) = t.cached_has_child
            && now.saturating_duration_since(at)
                < Duration::from_millis(super::CHILD_CHECK_CACHE_MS)
        {
            return val;
        }
        let val = self.has_running_child();
        if let Ok(mut t) = self.timing.lock() {
            t.cached_has_child = Some((now, val));
        }
        val
    }

    /// Evaluates the live Agent Radar activity state for this PTY session.
    pub fn activity_state(&self) -> super::PaneActivity {
        if self.exited.load(Ordering::Acquire) {
            return super::PaneActivity::Idle;
        }
        let now = Instant::now();
        let (elapsed, burst_dur, substantial) = {
            let Ok(t) = self.timing.lock() else {
                return super::PaneActivity::Idle;
            };
            let Some(last) = t.last_activity_at else {
                return super::PaneActivity::Idle;
            };
            let burst_dur = t
                .work_started_at
                .map(|start| last.saturating_duration_since(start))
                .unwrap_or_default();
            (
                now.saturating_duration_since(last),
                burst_dur,
                t.substantial_work,
            )
        };
        if elapsed < Duration::from_millis(super::WORKING_WINDOW_MS) {
            if burst_dur >= Duration::from_millis(super::MIN_WORKING_BURST_MS)
                || self.has_running_child_cached()
            {
                super::PaneActivity::Working
            } else {
                super::PaneActivity::Idle
            }
        } else if substantial {
            super::PaneActivity::NeedsAttention
        } else {
            super::PaneActivity::Idle
        }
    }

    /// Returns the rich live status for Mission Control (working, waiting for input, failed, done, idle).
    pub fn live_status(
        &self,
        snap: Option<&super::TermSnapshot>,
        needs_attention: bool,
    ) -> super::PaneLiveStatus {
        self.live_status_after_edit(snap, needs_attention, None)
    }

    pub(crate) fn live_status_after_edit(
        &self,
        snap: Option<&super::TermSnapshot>,
        needs_attention: bool,
        last_edit: Option<Instant>,
    ) -> super::PaneLiveStatus {
        let now = Instant::now();
        let (osc_running, osc_started, last_exit) = self
            .osc133
            .lock()
            .map(|s| (s.command_running, s.command_started_at, s.last_exit_code))
            .unwrap_or((false, None, None));

        // Shell line editing echoes PTY bytes just like a burst of command output.
        // Keep confirmed jobs visible and resume normal detection on submit.
        let editing = last_edit.is_some_and(|at| {
            now.saturating_duration_since(at) < Duration::from_millis(WORKING_WINDOW_MS + 150)
        });
        let activity = if editing
            && !osc_running
            && !self.direct_command
            && !self.has_running_child_cached()
        {
            super::PaneActivity::Idle
        } else {
            self.activity_state()
        };
        if activity == super::PaneActivity::Working {
            let elapsed_secs = osc_started
                .or_else(|| self.timing.lock().ok().and_then(|t| t.work_started_at))
                .map_or(0, |start| now.saturating_duration_since(start).as_secs());
            return super::PaneLiveStatus::Working { elapsed_secs };
        }

        // Check for interactive approval / password prompt when idle with an active child, OSC 133 C, or TUI.
        if let Some(snap) = snap
            && (osc_running
                || self.has_running_child_cached()
                || self.alt_screen_active()
                || self.is_virtual())
            && let Some(hint) = match self.dirty_screen_tail(16) {
                super::DirtyTail::Dirty(lines) => lines
                    .iter()
                    .filter(|s| !s.trim().is_empty())
                    .take(4)
                    .find_map(|line| prompt_hint(&line.to_ascii_lowercase())),
                super::DirtyTail::Clean | super::DirtyTail::Contended => {
                    detect_needs_input(&snap.lines)
                }
            }
        {
            return super::PaneLiveStatus::NeedsInput { hint };
        }

        if osc_running {
            let elapsed_secs =
                osc_started.map_or(0, |start| now.saturating_duration_since(start).as_secs());
            return super::PaneLiveStatus::Working { elapsed_secs };
        }

        if let Some(code) = last_exit
            && code != 0
        {
            return super::PaneLiveStatus::Failed { exit_code: code };
        }

        if needs_attention || activity == super::PaneActivity::NeedsAttention {
            return super::PaneLiveStatus::Done;
        }

        super::PaneLiveStatus::Idle
    }

    /// Returns the last non-running OSC 133 command exit code, if known.
    pub fn last_exit_code(&self) -> Option<i32> {
        self.osc133
            .lock()
            .ok()
            .and_then(|s| (!s.command_running).then_some(s.last_exit_code).flatten())
    }

    /// Sample on radar updates only. Never inspect a PTY on an animation frame.
    pub(crate) fn title_activity(
        &self,
        active: bool,
        activity: super::PaneActivity,
        progress: Option<super::ProgressStatus>,
        snap: Option<&super::TermSnapshot>,
    ) -> super::TitleActivity {
        use super::{PaneActivity, ProgressStatus, TitleActivity::*};
        let Ok(mut osc) = self.osc133.lock() else {
            return Idle;
        };
        if active {
            osc.pending_exit = None;
        }
        let running = osc.command_running;
        let integrated = osc.command_started_at.is_some();
        let exit = osc.pending_exit;
        drop(osc);
        match progress {
            Some(ProgressStatus::Error(_)) => return Failed,
            Some(ProgressStatus::Pause(_)) => return Waiting,
            Some(_) => return Working,
            None => {}
        }
        if !running && integrated {
            return match exit {
                Some(0) => Done,
                Some(_) => Failed,
                None => Idle,
            };
        }
        if activity == PaneActivity::Working {
            return Working;
        }
        if !active && running {
            // Inspect the tail once per quiet period. New bytes invalidate the result.
            let (cached, last) = self
                .timing
                .lock()
                .map(|t| (t.prompt_pending, t.last_activity_at))
                .unwrap_or_default();
            if last
                .is_some_and(|at| at.elapsed() >= Duration::from_millis(super::WORKING_WINDOW_MS))
                && cached.unwrap_or_else(|| {
                    let (waiting, cacheable) = match self.dirty_screen_tail(16) {
                        super::DirtyTail::Dirty(lines) => (
                            lines
                                .iter()
                                .filter(|s| !s.trim().is_empty())
                                .take(4)
                                .any(|line| prompt_hint(&line.to_ascii_lowercase()).is_some()),
                            true,
                        ),
                        super::DirtyTail::Clean => (
                            snap.is_some_and(|s| detect_needs_input(&s.lines).is_some()),
                            true,
                        ),
                        super::DirtyTail::Contended => (
                            snap.is_some_and(|s| detect_needs_input(&s.lines).is_some()),
                            false,
                        ),
                    };
                    if cacheable
                        && let Ok(mut t) = self.timing.lock()
                        && t.last_activity_at == last
                    {
                        t.prompt_pending = Some(waiting);
                    }
                    waiting
                })
            {
                return Waiting;
            }
        }
        if running { Working } else { Idle }
    }

    /// Resets the "needs attention" latch once the user focuses this pane/tab.
    pub fn acknowledge_attention(&self) {
        if let Ok(mut osc) = self.osc133.lock() {
            osc.pending_exit = None;
        }
        if let Ok(mut t) = self.timing.lock() {
            t.acknowledge();
        }
        self.bell.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::is_device_reply;

    #[test]
    fn device_reply_classifier_covers_all_query_responses_and_skips_cpr() {
        assert!(is_device_reply("\x1b[?62;4c"));
        assert!(is_device_reply("\x1b[>0;100;1c"));
        assert!(is_device_reply("\x1b[?2026;2$y"));
        assert!(is_device_reply("\x1b[20;2$y"));
        assert!(is_device_reply("\x1b[?3u"));
        assert!(is_device_reply("\x1bP>|Rio 0.5.32\x1b\\"));
        assert!(is_device_reply("\x1b]10;rgb:ffff/ffff/ffff\x07"));
        assert!(is_device_reply("\x1b]11;rgb:0000/0000/0000\x1b\\"));
        assert!(!is_device_reply("\x1b[12;34R"));
    }
}
