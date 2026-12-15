//! Unified streaming OSC scanner for `OSC 133` (prompts), `OSC 7` (CWD), and `OSC 9;4` (progress).

use std::time::Instant;

use super::osc7::parse_osc7_payload;
use super::{Osc7Location, ProgressStatus};

const OSC_BUF_CAP: usize = 4096;

#[derive(Default)]
pub(super) struct Osc133State {
    pub(super) command_running: bool,
    pub(super) pending_exit: Option<i32>,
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
                    osc133.pending_exit = None;
                    osc133.command_started_at = Some(now);
                }
                Some("D") => {
                    let was_running = osc133.command_running;
                    osc133.command_running = false;
                    osc133.last_exit_code = parts.next().and_then(|c| c.parse::<i32>().ok());
                    if was_running {
                        osc133.pending_exit = osc133.last_exit_code;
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
}
