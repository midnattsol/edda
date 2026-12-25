//! Stream processing shared by local PTYs and daemon attachments.
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::Instant;

use rio_vt::crosswords::Crosswords;
use rio_vt::performer::handler::Processor;

use super::listener::EddaEventListener;
use super::osc133::{Osc133State, OscCommitCtx, OscStreamScanner};
use super::radar::SyncTiming;
use super::{CwdLocation, ProgressStatus};
use crate::tmux::{TmuxControlParser, TmuxEvent};

/// Parse, update metadata and record the batch under one lock for every transport.
pub(super) fn advance_terminal(
    term: &Mutex<Crosswords<EddaEventListener>>,
    parser: &mut Processor,
    bytes: &[u8],
    history_epoch: &AtomicU64,
    cached_mode: &AtomicU32,
    timing: &Mutex<SyncTiming>,
) -> bool {
    let mut guard = term
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let prev_history = guard.history_size();
    parser.advance(&mut *guard, bytes);
    if prev_history > 0 && guard.history_size() == 0 {
        history_epoch.fetch_add(1, Ordering::AcqRel);
        super::input::compact_cleared_scrollback(&mut guard, prev_history);
    }
    cached_mode.store(guard.mode().bits(), Ordering::Release);
    guard.send_graphics_updates();
    timing
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .record_frame_chunk(bytes, guard.synchronized_output())
}

#[derive(Default)]
pub(super) struct TmuxFilter {
    parser: TmuxControlParser,
    output: Vec<u8>,
    events: Vec<TmuxEvent>,
}

impl TmuxFilter {
    pub(super) fn filter<'a>(
        &'a mut self,
        bytes: &'a [u8],
        queue: &Mutex<Vec<TmuxEvent>>,
        pending: &AtomicBool,
        wake: &async_channel::Sender<()>,
    ) -> &'a [u8] {
        if self.parser.is_passthrough_fast(bytes) {
            return bytes;
        }
        self.output.clear();
        self.events.clear();
        self.parser.feed(bytes, &mut self.output, &mut self.events);
        if !self.events.is_empty() {
            if let Ok(mut q) = queue.lock() {
                q.append(&mut self.events);
            }
            pending.store(true, Ordering::Release);
            let _ = wake.try_send(());
        }
        &self.output
    }
}

pub(super) fn feed_osc(
    osc_scanner: &mut OscStreamScanner,
    bytes: &[u8],
    osc133: &Mutex<Osc133State>,
    progress: &Mutex<Option<ProgressStatus>>,
    osc7: &Mutex<Option<CwdLocation>>,
    local_host: Option<&str>,
) -> bool {
    if !osc_scanner.needs_feed(bytes) {
        return false;
    }
    let now = Instant::now();
    let (Ok(mut st), Ok(mut prog), Ok(mut o7)) = (osc133.lock(), progress.lock(), osc7.lock())
    else {
        return false;
    };
    let bus = edda_plugin_host::global_plugin_host().event_bus();
    let want_telemetry = bus
        .has_subscribers(edda_plugin_host::PluginEventKind::TerminalCommandLifecycle)
        || bus.has_subscribers(edda_plugin_host::PluginEventKind::TerminalCwdChanged);
    if want_telemetry {
        let mut telem = std::mem::take(&mut st.telemetry_events);
        osc_scanner.feed_ctx(
            bytes,
            OscCommitCtx {
                osc133: &mut st,
                progress: &mut prog,
                osc7: &mut o7,
                local_host,
                now,
                telemetry_out: Some(&mut telem),
                bus: Some(bus),
            },
        );
        st.telemetry_events = telem;
    } else {
        osc_scanner.feed(bytes, &mut st, &mut prog, &mut o7, local_host, now);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_tmux_introducer_preserves_terminal_output_and_wakes_reader_once() {
        let mut filter = TmuxFilter::default();
        let queue = Mutex::default();
        let pending = AtomicBool::new(false);
        let (wake, rx) = async_channel::bounded(2);

        assert_eq!(
            filter.filter(b"prompt\x1b", &queue, &pending, &wake),
            b"prompt"
        );
        assert!(!pending.load(Ordering::Acquire));
        assert!(rx.is_empty());

        assert!(
            filter
                .filter(b"P1000p%output %1 hi\n", &queue, &pending, &wake)
                .is_empty()
        );
        assert!(pending.load(Ordering::Acquire));
        assert_eq!(rx.len(), 1);
        assert_eq!(
            *queue.lock().unwrap(),
            vec![
                TmuxEvent::Entered,
                TmuxEvent::Output {
                    tmux_pane_id: 1,
                    data: b"hi".to_vec(),
                }
            ]
        );
    }
}
