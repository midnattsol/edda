//! Agent Radar activity heuristics, interactive prompt detection, and `rio-vt` event listener.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use edda::plugin_host::AgentTurnState;
use gpui::RenderImage;
use image::{Frame, RgbaImage};
use rio_graphics::{ColorType, GraphicData, atlas_image_key, kitty_image_key};
use rio_vt::ansi::graphics::UpdateQueues;
use rio_vt::event::{EventListener, RioEvent, WindowId};
use smallvec::smallvec;

use super::{SUBSTANTIAL_WORK_MS, TermLine, WORKING_WINDOW_MS};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ScreenSignal {
    Busy,
    Ready(&'static str),
    QuietPrompt(&'static str),
    Unknown,
}

impl ScreenSignal {
    fn hint(self, streaming: bool) -> Option<&'static str> {
        match self {
            Self::Ready(hint) => Some(hint),
            Self::QuietPrompt(hint) if !streaming => Some(hint),
            _ => None,
        }
    }
}

#[cfg(test)]
pub fn detect_needs_input(lines: &[TermLine]) -> Option<&'static str> {
    detect_prompt(lines.iter().rev().map(TermLine::plain_text)).hint(false)
}

// Both the hidden terminal and the published snapshot are scanned bottom first.
// Agents keep the composer on screen during generation, alongside an interrupt hint.
fn detect_prompt(lines: impl Iterator<Item = String>) -> ScreenSignal {
    let mut shortcuts = false;
    let mut menu = false;
    let mut prompt = None;
    let mut composer = false;
    let mut busy = false;
    let mut cancel = false;
    for (index, mut line) in lines
        .take(16)
        .filter(|line| !line.trim().is_empty())
        .enumerate()
    {
        line.make_ascii_lowercase();
        let lower = line.trim();
        if index < 4 {
            // Password text above newer output is no longer the active prompt.
            prompt = prompt.or_else(|| prompt_hint(lower, index == 0));
            // A persistent footer can redraw even when the agent is waiting.
            shortcuts |=
                lower.starts_with("? for shortcuts") || lower.contains("shift+tab to cycle");
            menu |= lower.contains("navigate") && lower.contains("enter confirm")
                || lower.contains("enter to select") && lower.contains("esc to cancel");
            composer |= lower == "›"
                || lower.starts_with("› ")
                || lower.contains("? for shortcuts")
                || lower.starts_with("type your message")
                || lower.starts_with("ask anything");
        }
        cancel |= lower.contains("esc to cancel");
        busy |= lower.contains("esc to interrupt")
            || lower.contains("esc to stop")
            || lower.contains("press esc again to interrupt");
    }
    if busy {
        ScreenSignal::Busy
    } else if menu {
        ScreenSignal::Ready("Esperando confirmación")
    } else if cancel && prompt.is_none() {
        ScreenSignal::Busy
    } else if shortcuts && !cancel {
        ScreenSignal::Ready(prompt.unwrap_or("Esperando entrada"))
    } else if let Some(hint) = prompt.or_else(|| composer.then_some("Esperando entrada")) {
        ScreenSignal::QuietPrompt(hint)
    } else {
        ScreenSignal::Unknown
    }
}

fn prompt_hint(lower: &str, last: bool) -> Option<&'static str> {
    if last
        && (lower.contains("password:")
            || lower.contains("passphrase")
            || lower.contains("enter pin")
            || lower.contains("otp:")
            || lower.contains("[sudo]"))
    {
        return Some("Esperando contraseña");
    }
    if lower.contains("[y/n]")
        || lower.contains("(y/n)")
        || lower.contains("[yes/no]")
        || lower.contains("(yes/no)")
        || lower.contains("y/n?")
        || lower.contains("enter to select")
        || lower.contains("enter to confirm")
        || lower.contains("enter to submit")
        || lower.contains("yes, proceed")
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
    pub(super) frame: super::frame::FrameGate,
    pub(super) work_started_at: Option<Instant>,
    pub(super) last_activity_at: Option<Instant>,
    pub(super) substantial_work: bool,
    pub(super) screen_signal: Option<ScreenSignal>,
    pub(super) cached_has_child: Option<(Instant, bool)>,
    pub(super) cached_cwd: Option<(Instant, Option<std::path::PathBuf>)>,
}

impl SyncTiming {
    /// Small cursor moves and clears can arrive separately from the replacement text.
    pub(super) fn record_frame_chunk(&mut self, bytes: &[u8]) -> bool {
        let now = Instant::now();
        self.frame.write(now, bytes);
        self.record_output(now)
    }

    /// Records incoming PTY bytes and returns `true` when this output starts a new activity burst
    /// (used to ensure background tabs always wake the UI on new bursts without causing a wakeup storm).
    pub(super) fn record_output(&mut self, now: Instant) -> bool {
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
        self.screen_signal = None;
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
    #[cfg(test)]
    pub fn live_status(&self, snap: Option<&super::TermSnapshot>) -> super::PaneLiveStatus {
        self.live_status_after_edit(snap, None)
    }

    pub(crate) fn live_status_after_edit(
        &self,
        snap: Option<&super::TermSnapshot>,
        last_edit: Option<Instant>,
    ) -> super::PaneLiveStatus {
        self.status_for_turn(snap, last_edit, self.agent_turn())
    }

    fn agent_turn(&self) -> Option<AgentTurnState> {
        if self.is_exited() {
            return None;
        }
        self.turn_monitor.as_ref()?.current()
    }

    pub(crate) fn control_status(
        &self,
        snap: Option<&super::TermSnapshot>,
    ) -> (&'static str, Option<AgentTurnState>, u64) {
        let observation = self
            .turn_monitor
            .as_ref()
            .filter(|_| !self.is_exited())
            .and_then(|m| m.observation());
        let turn = observation.map(|o| o.0);
        (
            self.status_for_turn(snap, None, turn).as_str(),
            turn,
            observation.map_or(0, |o| o.1),
        )
    }

    fn status_for_turn(
        &self,
        snap: Option<&super::TermSnapshot>,
        last_edit: Option<Instant>,
        turn: Option<AgentTurnState>,
    ) -> super::PaneLiveStatus {
        if let Some(state) = turn {
            return match state {
                AgentTurnState::Working => super::PaneLiveStatus::Working {
                    elapsed_secs: self
                        .turn_monitor
                        .as_ref()
                        .map_or(0, |monitor| monitor.elapsed_secs()),
                },
                AgentTurnState::Completed => super::PaneLiveStatus::Done,
                AgentTurnState::Closed => super::PaneLiveStatus::Idle,
                AgentTurnState::Blocked => super::PaneLiveStatus::NeedsInput {
                    hint: "Esperando confirmación",
                },
                AgentTurnState::Ready | AgentTurnState::Waiting => {
                    super::PaneLiveStatus::NeedsInput {
                        hint: "Esperando entrada",
                    }
                }
            };
        }
        let now = Instant::now();
        let (osc_running, osc_started, last_exit, pending_exit, resumed) = self
            .osc133
            .lock()
            .map(|s| {
                (
                    s.command_running,
                    s.command_started_at,
                    s.last_exit_code,
                    s.pending_exit,
                    s.resumed_progress,
                )
            })
            .unwrap_or_default();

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
        let progress = self.progress();
        if matches!(progress, Some(super::ProgressStatus::Pause(_))) {
            return super::PaneLiveStatus::NeedsInput {
                hint: "Esperando entrada",
            };
        }
        let streaming = activity == super::PaneActivity::Working;
        let signal = if !osc_running && osc_started.is_some() && progress.is_none() {
            ScreenSignal::Unknown
        } else {
            self.interactive_signal(osc_running || progress.is_some(), snap)
        };
        if !resumed && let Some(hint) = signal.hint(streaming) {
            return super::PaneLiveStatus::NeedsInput { hint };
        }
        if streaming
            || osc_running
            || signal == ScreenSignal::Busy
            || matches!(
                progress,
                Some(super::ProgressStatus::Indeterminate | super::ProgressStatus::Set(_))
            )
        {
            let elapsed_secs = osc_started
                .or_else(|| self.timing.lock().ok().and_then(|t| t.work_started_at))
                .map_or(0, |start| now.saturating_duration_since(start).as_secs());
            return super::PaneLiveStatus::Working { elapsed_secs };
        }

        if let Some(code) = last_exit
            && code != 0
        {
            return super::PaneLiveStatus::Failed { exit_code: code };
        }

        if pending_exit == Some(0) || activity == super::PaneActivity::NeedsAttention {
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

    // Share one scan per output revision across tabs, Mission Control and control clients.
    fn interactive_signal(
        &self,
        running: bool,
        snap: Option<&super::TermSnapshot>,
    ) -> ScreenSignal {
        if self.exited.load(Ordering::Acquire)
            || !(running
                || self.direct_command
                || self.is_virtual()
                || self.alt_screen_active()
                || self.has_running_child_cached())
        {
            return ScreenSignal::Unknown;
        }
        let (cached, last) = self
            .timing
            .lock()
            .map(|t| (t.screen_signal, t.last_activity_at))
            .unwrap_or_default();
        if let Some(signal) = cached {
            return signal;
        }
        let (signal, cacheable) = match self.dirty_screen_tail(16) {
            super::DirtyTail::Dirty(lines) => (detect_prompt(lines.into_iter()), true),
            state => {
                let Some(snap) = snap else {
                    return ScreenSignal::Unknown;
                };
                (
                    detect_prompt(snap.lines.iter().rev().map(TermLine::plain_text)),
                    state == super::DirtyTail::Clean,
                )
            }
        };
        // A snapshot read during parser contention is only a provisional answer.
        if cacheable
            && let Ok(mut t) = self.timing.lock()
            && t.last_activity_at == last
        {
            t.screen_signal = Some(signal);
        }
        signal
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
        if let Some(turn) = self.agent_turn() {
            return match turn {
                AgentTurnState::Working => Working,
                AgentTurnState::Completed => Done,
                AgentTurnState::Closed => Idle,
                AgentTurnState::Ready | AgentTurnState::Waiting | AgentTurnState::Blocked => {
                    Waiting
                }
            };
        }
        let Ok(mut osc) = self.osc133.lock() else {
            return Idle;
        };
        if active {
            osc.pending_exit = None;
        }
        let resumed = osc.resumed_progress;
        let running = osc.command_running;
        let integrated = osc.command_started_at.is_some();
        let exit = osc.pending_exit;
        drop(osc);
        match progress {
            Some(ProgressStatus::Error(_)) => return Failed,
            Some(ProgressStatus::Pause(_)) => return Waiting,
            _ => {}
        }
        if !running && integrated && progress.is_none() {
            return match exit {
                Some(0) => Done,
                Some(_) => Failed,
                None => Idle,
            };
        }
        let signal = self.interactive_signal(running || progress.is_some(), snap);
        let streaming = activity == PaneActivity::Working;
        if !resumed && signal.hint(streaming).is_some() {
            return Waiting;
        }
        if streaming || signal == ScreenSignal::Busy {
            return Working;
        }
        if running || progress.is_some() {
            Working
        } else {
            Idle
        }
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
