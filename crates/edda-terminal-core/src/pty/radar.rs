//! Terminal activity heuristics and interactive prompt detection.
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use edda_plugin_host::adapters::bridge::AgentTurnState;

use super::{InputHint, SUBSTANTIAL_WORK_MS, TermLine, WORKING_WINDOW_MS};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ScreenSignal {
    Busy,
    Ready(InputHint),
    QuietPrompt(InputHint),
    Unknown,
}

impl ScreenSignal {
    fn hint(self, streaming: bool) -> Option<InputHint> {
        match self {
            Self::Ready(hint) => Some(hint),
            Self::QuietPrompt(hint) if !streaming => Some(hint),
            _ => None,
        }
    }
}

#[cfg(test)]
pub fn detect_needs_input(lines: &[TermLine]) -> Option<InputHint> {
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
        ScreenSignal::Ready(InputHint::Confirmation)
    } else if cancel && prompt.is_none() {
        ScreenSignal::Busy
    } else if shortcuts && !cancel {
        ScreenSignal::Ready(prompt.unwrap_or(InputHint::Input))
    } else if let Some(hint) = prompt.or_else(|| composer.then_some(InputHint::Input)) {
        ScreenSignal::QuietPrompt(hint)
    } else {
        ScreenSignal::Unknown
    }
}

fn prompt_hint(lower: &str, last: bool) -> Option<InputHint> {
    if last
        && (lower.contains("password:")
            || lower.contains("passphrase")
            || lower.contains("enter pin")
            || lower.contains("otp:")
            || lower.contains("[sudo]"))
    {
        return Some(InputHint::Password);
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
        return Some(InputHint::Confirmation);
    }
    None
}

#[derive(Default)]
pub(super) struct SyncTiming {
    pub(super) frame: super::frame::FrameGate,
    pub(super) viewport: super::viewport::Viewport,
    pub(super) pending_key: Option<Instant>,
    pub(super) retry_at: Option<Instant>,
    pub(super) work_started_at: Option<Instant>,
    pub(super) last_activity_at: Option<Instant>,
    pub(super) substantial_work: bool,
    pub(super) screen_signal: Option<ScreenSignal>,
    pub(super) cached_has_child: Option<(Instant, bool)>,
    pub(super) cached_cwd: Option<(Instant, Option<std::path::PathBuf>)>,
}

impl SyncTiming {
    /// Small cursor moves and clears can arrive separately from the replacement text.
    pub(super) fn record_frame_chunk(&mut self, bytes: &[u8], synchronized: bool) -> bool {
        let now = Instant::now();
        self.frame.write(now, bytes);
        // Limit attribution to nearby output. Once the first byte arrived, a
        // long synchronized redraw still contributes its full delay to the trace.
        if let Some(at) = self.pending_key.take()
            && now.saturating_duration_since(at) < Duration::from_millis(250)
        {
            self.frame.keyboard_at = Some(at);
        }
        // While synchronized, the watchdog or ESU will wake the UI. Waking
        // for every chunk in a large redraw wastes a round trip per read.
        let parked = !synchronized && self.retry_at.take().is_some();
        self.record_output(now) || parked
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
    pub fn live_status(&self, snap: Option<&super::TermSnapshot>) -> super::PaneLiveStatus {
        self.live_status_after_edit(snap, None)
    }

    pub fn live_status_after_edit(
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

    pub fn control_status(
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
                    hint: InputHint::Confirmation,
                },
                AgentTurnState::Ready | AgentTurnState::Waiting => {
                    super::PaneLiveStatus::NeedsInput {
                        hint: InputHint::Input,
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
                hint: InputHint::Input,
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
    pub fn title_activity(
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
