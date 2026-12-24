//! Unified streaming OSC scanner for `OSC 133` (prompts), `OSC 7` (CWD), and `OSC 9;4` (progress).

use std::time::Instant;

use edda_plugin_host::{CommandLifecyclePhase, PluginEventBus, PluginEventKind};

use super::osc7::parse_osc7_payload;
use super::{CwdLocation, ProgressStatus};

const OSC_BUF_CAP: usize = 4096;
const TELEMETRY_QUEUE_CAP: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtyTelemetryEvent {
    CommandLifecycle {
        phase: CommandLifecyclePhase,
        exit_code: Option<i32>,
        duration_ms: Option<u64>,
    },
    CwdChanged(CwdLocation),
}

pub(super) fn push_telemetry_bounded(queue: &mut Vec<PtyTelemetryEvent>, ev: PtyTelemetryEvent) {
    if queue.len() >= TELEMETRY_QUEUE_CAP {
        queue.remove(0);
    }
    queue.push(ev);
}

#[derive(Default)]
pub(super) struct Osc133State {
    pub(super) command_running: bool,
    pub(super) resumed_progress: bool,
    pub(super) pending_exit: Option<i32>,
    pub(super) command_started_at: Option<Instant>,
    pub(super) last_exit_code: Option<i32>,
    pub(super) shell_capability: super::shell_integration::ShellCapabilityMatrix,
    pub(super) telemetry_events: Vec<PtyTelemetryEvent>,
    #[cfg(unix)]
    pub(super) daemon_protection: Option<(
        edda_security_core::protection::ProtectionOverride,
        edda_security_core::protection::ProtectionOrigin,
        bool,
    )>,
    #[cfg(unix)]
    pub(super) daemon_coverage: Option<edda_security_core::execution::SessionCoverageSnapshot>,
}

impl Osc133State {
    pub(super) fn with_capability(
        shell_capability: super::shell_integration::ShellCapabilityMatrix,
    ) -> Self {
        Self {
            shell_capability,
            ..Self::default()
        }
    }
}

/// Unified streaming scanner for OSC sequences (`OSC 133`, `OSC 7`, `OSC 9;4`) processed in exact
/// byte arrival order with a 4 KiB payload cap.
#[derive(Default)]
pub(super) struct OscStreamScanner {
    state: OscScanState,
    pub(super) buf: Vec<u8>,
    overflowed: bool,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum OscScanState {
    #[default]
    Ground,
    Esc,
    Osc,
    OscEsc,
}

pub(super) struct OscCommitCtx<'a> {
    pub(super) osc133: &'a mut Osc133State,
    pub(super) progress: &'a mut Option<ProgressStatus>,
    pub(super) osc7: &'a mut Option<CwdLocation>,
    pub(super) local_host: Option<&'a str>,
    pub(super) now: Instant,
    pub(super) telemetry_out: Option<&'a mut Vec<PtyTelemetryEvent>>,
    pub(super) bus: Option<&'a PluginEventBus>,
}

impl OscStreamScanner {
    /// Fast check so callers can skip locking `osc133`/`progress`/`osc7` on plain-text or
    /// pure-CSI (SGR color) chunks that contain no OSC introducer (`\x1b]`).
    #[inline]
    pub(super) fn needs_feed(&self, bytes: &[u8]) -> bool {
        if self.state != OscScanState::Ground {
            return true;
        }
        let mut idx = 0;
        while let Some(rel) = bytes[idx..].iter().position(|&b| b == 0x1b) {
            let esc = idx + rel;
            match bytes.get(esc + 1) {
                Some(&b']') | None => return true,
                Some(&0x1b) => idx = esc + 1,
                _ => idx = esc + 2,
            }
        }
        false
    }

    pub(super) fn feed(
        &mut self,
        bytes: &[u8],
        osc133: &mut Osc133State,
        progress: &mut Option<ProgressStatus>,
        osc7: &mut Option<CwdLocation>,
        local_host: Option<&str>,
        now: Instant,
    ) {
        self.feed_ctx(
            bytes,
            OscCommitCtx {
                osc133,
                progress,
                osc7,
                local_host,
                now,
                telemetry_out: None,
                bus: None,
            },
        );
    }

    pub(super) fn feed_ctx(&mut self, bytes: &[u8], mut ctx: OscCommitCtx<'_>) {
        let mut idx = 0;
        while idx < bytes.len() {
            match self.state {
                OscScanState::Ground => {
                    if let Some(rel) = bytes[idx..].iter().position(|&b| b == 0x1b) {
                        idx += rel + 1;
                        self.state = OscScanState::Esc;
                    } else {
                        break;
                    }
                }
                OscScanState::Esc => {
                    let b = bytes[idx];
                    idx += 1;
                    if b == b']' {
                        self.buf.clear();
                        self.overflowed = false;
                        self.state = OscScanState::Osc;
                    } else if b != 0x1b {
                        self.state = OscScanState::Ground;
                    }
                }
                OscScanState::Osc => {
                    let b = bytes[idx];
                    idx += 1;
                    if b == 0x07 {
                        if !self.overflowed {
                            self.commit(&mut ctx);
                        }
                        self.state = OscScanState::Ground;
                    } else if b == 0x1b {
                        self.state = OscScanState::OscEsc;
                    } else if self.buf.len() < OSC_BUF_CAP {
                        self.buf.push(b);
                    } else {
                        self.overflowed = true;
                    }
                }
                OscScanState::OscEsc => {
                    let b = bytes[idx];
                    idx += 1;
                    if b == b'\\' {
                        if !self.overflowed {
                            self.commit(&mut ctx);
                        }
                        self.state = OscScanState::Ground;
                    } else if b == b']' {
                        self.buf.clear();
                        self.overflowed = false;
                        self.state = OscScanState::Osc;
                    } else if b != 0x1b {
                        self.state = OscScanState::Ground;
                    }
                }
            }
        }
    }

    fn commit(&mut self, ctx: &mut OscCommitCtx<'_>) {
        if let Some(rest) = self.buf.strip_prefix(b"133;") {
            let Ok(s) = std::str::from_utf8(rest) else {
                return;
            };
            let mut parts = s.split(';');
            let want_cmd_events = ctx
                .bus
                .is_none_or(|b| b.has_subscribers(PluginEventKind::TerminalCommandLifecycle));
            let phase = parts.next();
            if matches!(phase, Some("A" | "B" | "C" | "D")) {
                ctx.osc133.resumed_progress = false;
            }
            match phase {
                Some("A") => {
                    ctx.osc133.command_running = false;
                    if want_cmd_events && let Some(out) = ctx.telemetry_out.as_deref_mut() {
                        push_telemetry_bounded(
                            out,
                            PtyTelemetryEvent::CommandLifecycle {
                                phase: CommandLifecyclePhase::Prompt,
                                exit_code: None,
                                duration_ms: None,
                            },
                        );
                    }
                }
                Some("B") => {
                    ctx.osc133.command_running = false;
                    if want_cmd_events && let Some(out) = ctx.telemetry_out.as_deref_mut() {
                        push_telemetry_bounded(
                            out,
                            PtyTelemetryEvent::CommandLifecycle {
                                phase: CommandLifecyclePhase::CommandStart,
                                exit_code: None,
                                duration_ms: None,
                            },
                        );
                    }
                }
                Some("C") => {
                    ctx.osc133.command_running = true;
                    ctx.osc133.pending_exit = None;
                    ctx.osc133.command_started_at = Some(ctx.now);
                    if want_cmd_events && let Some(out) = ctx.telemetry_out.as_deref_mut() {
                        push_telemetry_bounded(
                            out,
                            PtyTelemetryEvent::CommandLifecycle {
                                phase: CommandLifecyclePhase::PreExec,
                                exit_code: None,
                                duration_ms: None,
                            },
                        );
                    }
                }
                Some("D") => {
                    let was_running = ctx.osc133.command_running;
                    let duration_ms = ctx.osc133.command_started_at.map(|started| {
                        ctx.now.saturating_duration_since(started).as_millis() as u64
                    });
                    ctx.osc133.command_running = false;
                    ctx.osc133.last_exit_code = parts.next().and_then(|c| c.parse::<i32>().ok());
                    if was_running {
                        ctx.osc133.pending_exit = ctx.osc133.last_exit_code;
                        *ctx.progress = None;
                    }
                    if want_cmd_events && let Some(out) = ctx.telemetry_out.as_deref_mut() {
                        push_telemetry_bounded(
                            out,
                            PtyTelemetryEvent::CommandLifecycle {
                                phase: CommandLifecyclePhase::Finished,
                                exit_code: ctx.osc133.last_exit_code,
                                duration_ms,
                            },
                        );
                    }
                }
                _ => {}
            }
        } else if let Some(rest) = self.buf.strip_prefix(b"7;") {
            if let Ok(payload) = std::str::from_utf8(rest)
                && let Some(loc_opt) = parse_osc7_payload(payload, ctx.local_host)
            {
                let changed = *ctx.osc7 != loc_opt;
                *ctx.osc7 = loc_opt.clone();
                if changed
                    && ctx
                        .bus
                        .is_none_or(|b| b.has_subscribers(PluginEventKind::TerminalCwdChanged))
                    && let Some(loc) = loc_opt
                    && let Some(out) = ctx.telemetry_out.as_deref_mut()
                {
                    push_telemetry_bounded(out, PtyTelemetryEvent::CwdChanged(loc));
                }
            }
        } else if let Some(rest) = self.buf.strip_prefix(b"9;4;") {
            let Ok(s) = std::str::from_utf8(rest) else {
                return;
            };
            let mut parts = s.split(';');
            let state = parts.next();
            let pct = parts
                .next()
                .filter(|p| !p.is_empty())
                .and_then(|p| p.parse::<u16>().ok())
                .map(|v| v.min(100) as u8);
            match state {
                Some("1" | "3") if matches!(ctx.progress, Some(ProgressStatus::Pause(_))) => {
                    ctx.osc133.resumed_progress = true;
                }
                Some("0" | "2" | "4") => ctx.osc133.resumed_progress = false,
                _ => {}
            }
            match state {
                Some("0") => *ctx.progress = None,
                Some("1") => *ctx.progress = Some(ProgressStatus::Set(pct.unwrap_or(0))),
                Some("2") => *ctx.progress = Some(ProgressStatus::Error(pct.unwrap_or(100))),
                Some("3") => *ctx.progress = Some(ProgressStatus::Indeterminate),
                Some("4") => *ctx.progress = Some(ProgressStatus::Pause(pct.unwrap_or(0))),
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn needs_feed_skips_csi_sgr_and_catches_osc_and_split_esc_boundaries() {
        let mut scanner = OscStreamScanner::default();
        let mut osc133 = Osc133State::default();
        let mut progress = None;
        let mut osc7 = None;
        let now = Instant::now();

        // Plain text and pure CSI/SGR chunks (including double ESC before `[`) are skipped.
        assert!(!scanner.needs_feed(b"plain output\r\n"));
        assert!(!scanner.needs_feed(b"\x1b[38;2;120;200;80mgreen\x1b[0m\x1b[2J\x1b\x1b[1m"));

        // Direct OSC introducer `\x1b]` is caught (even after `\x1b`).
        assert!(scanner.needs_feed(b"ok\x1b]133;C\x07"));
        assert!(scanner.needs_feed(b"\x1b\x1b]7;file://host/tmp\x1b\\"));

        // Split `\x1b` at end of chunk must return true and hold state across boundary.
        let chunk1 = b"prompt \x1b";
        assert!(scanner.needs_feed(chunk1));
        scanner.feed(chunk1, &mut osc133, &mut progress, &mut osc7, None, now);

        // Next chunk starts with `]` (completing `\x1b]`), plus partial OSC 133;D payload.
        let chunk2 = b"]133;D;";
        assert!(scanner.needs_feed(chunk2));
        scanner.feed(chunk2, &mut osc133, &mut progress, &mut osc7, None, now);

        // Mid-OSC payload still needs feed until BEL/ST terminates it.
        let chunk3 = b"42\x07";
        assert!(scanner.needs_feed(chunk3));
        scanner.feed(chunk3, &mut osc133, &mut progress, &mut osc7, None, now);
        assert_eq!(osc133.last_exit_code, Some(42));

        // Back in Ground state: pure CSI chunk is skipped again.
        assert!(!scanner.needs_feed(b"\x1b[32mdone\x1b[0m"));

        // False-positive split trailing `\x1b` followed by CSI returns cleanly to Ground.
        assert!(scanner.needs_feed(b"x\x1b"));
        scanner.feed(b"x\x1b", &mut osc133, &mut progress, &mut osc7, None, now);
        assert!(scanner.needs_feed(b"[0m"));
        scanner.feed(b"[0m", &mut osc133, &mut progress, &mut osc7, None, now);
        assert!(!scanner.needs_feed(b"\x1b[0m"));
    }

    #[test]
    fn telemetry_queue_skips_when_event_bus_has_zero_subscribers() {
        let mut scanner = OscStreamScanner::default();
        let mut osc133 = Osc133State::default();
        let mut progress = None;
        let mut osc7 = None;
        let now = Instant::now();
        let bus = PluginEventBus::new();
        let mut telem = Vec::new();

        scanner.feed_ctx(
            b"\x1b]133;C\x07\x1b]7;file://localhost/tmp\x07\x1b]133;D;0\x07",
            OscCommitCtx {
                osc133: &mut osc133,
                progress: &mut progress,
                osc7: &mut osc7,
                local_host: Some("localhost"),
                now,
                telemetry_out: Some(&mut telem),
                bus: Some(&bus),
            },
        );
        assert!(
            telem.is_empty(),
            "zero-subscriber EventBus must not buffer PTY telemetry events"
        );
        assert_eq!(osc133.last_exit_code, Some(0));
        assert_eq!(osc7.as_ref().map(|l| l.path.as_str()), Some("/tmp"));

        struct DummySink;
        impl edda_plugin_host::EventSubscriberSink for DummySink {
            fn try_send_event(&self, _event: edda_plugin_host::DispatchedEvent) -> bool {
                true
            }
        }
        bus.subscribe(
            "test-plugin",
            &[
                PluginEventKind::TerminalCommandLifecycle,
                PluginEventKind::TerminalCwdChanged,
            ],
            std::sync::Arc::new(DummySink),
        );
        scanner.feed_ctx(
            b"\x1b]133;A\x07\x1b]133;C\x07\x1b]7;file://localhost/var/log\x07\x1b]133;D;7\x07",
            OscCommitCtx {
                osc133: &mut osc133,
                progress: &mut progress,
                osc7: &mut osc7,
                local_host: Some("localhost"),
                now,
                telemetry_out: Some(&mut telem),
                bus: Some(&bus),
            },
        );
        assert_eq!(telem.len(), 4);
        assert!(matches!(
            telem[0],
            PtyTelemetryEvent::CommandLifecycle {
                phase: CommandLifecyclePhase::Prompt,
                ..
            }
        ));
        assert!(matches!(
            telem[1],
            PtyTelemetryEvent::CommandLifecycle {
                phase: CommandLifecyclePhase::PreExec,
                ..
            }
        ));
        assert!(matches!(
            telem[2],
            PtyTelemetryEvent::CwdChanged(ref loc) if loc.path == "/var/log"
        ));
        assert!(matches!(
            telem[3],
            PtyTelemetryEvent::CommandLifecycle {
                phase: CommandLifecyclePhase::Finished,
                exit_code: Some(7),
                ..
            }
        ));
    }
}
