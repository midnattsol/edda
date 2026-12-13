//! Unified streaming OSC scanner for `OSC 133` (prompts), `OSC 7` (CWD), and `OSC 9;4` (progress).

use std::time::Instant;

use super::osc7::parse_osc7_payload;
use super::{Osc7Location, ProgressStatus};

const OSC_BUF_CAP: usize = 4096;

#[derive(Default)]
pub(super) struct Osc133State {
    pub(super) command_running: bool,
    pub(super) command_started_at: Option<Instant>,
    pub(super) last_exit_code: Option<i32>,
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

impl OscStreamScanner {
    /// Fast check so callers can skip locking `osc133`/`progress`/`osc7` on plain-text chunks.
    #[inline]
    pub(super) fn needs_feed(&self, bytes: &[u8]) -> bool {
        self.state != OscScanState::Ground || bytes.contains(&0x1b)
    }

    pub(super) fn feed(
        &mut self,
        bytes: &[u8],
        osc133: &mut Osc133State,
        progress: &mut Option<ProgressStatus>,
        osc7: &mut Option<Osc7Location>,
        local_host: Option<&str>,
        now: Instant,
    ) {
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
                            self.commit(osc133, progress, osc7, local_host, now);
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
                            self.commit(osc133, progress, osc7, local_host, now);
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

    fn commit(
        &mut self,
        osc133: &mut Osc133State,
        progress: &mut Option<ProgressStatus>,
        osc7: &mut Option<Osc7Location>,
        local_host: Option<&str>,
        now: Instant,
    ) {
        if let Some(rest) = self.buf.strip_prefix(b"133;") {
            let Ok(s) = std::str::from_utf8(rest) else {
                return;
            };
            let mut parts = s.split(';');
            match parts.next() {
                Some("A") | Some("B") => {
                    osc133.command_running = false;
                }
                Some("C") => {
                    osc133.command_running = true;
                    osc133.command_started_at = Some(now);
                }
                Some("D") => {
                    let was_running = osc133.command_running;
                    osc133.command_running = false;
                    osc133.last_exit_code = parts.next().and_then(|c| c.parse::<i32>().ok());
                    if was_running {
                        *progress = None;
                    }
                }
                _ => {}
            }
        } else if let Some(rest) = self.buf.strip_prefix(b"7;") {
            if let Ok(payload) = std::str::from_utf8(rest)
                && let Some(loc_opt) = parse_osc7_payload(payload, local_host)
            {
                *osc7 = loc_opt;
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
                Some("0") => *progress = None,
                Some("1") => *progress = Some(ProgressStatus::Set(pct.unwrap_or(0))),
                Some("2") => *progress = Some(ProgressStatus::Error(pct.unwrap_or(100))),
                Some("3") => *progress = Some(ProgressStatus::Indeterminate),
                Some("4") => *progress = Some(ProgressStatus::Pause(pct.unwrap_or(0))),
                _ => {}
            }
        }
    }
}
