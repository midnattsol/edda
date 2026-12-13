//! OSC 133 semantic shell-prompt scanner (FinalTerm / iTerm2 / VS Code standard).

use std::time::Instant;

#[derive(Default)]
pub(super) struct Osc133State {
    pub(super) command_running: bool,
    pub(super) command_started_at: Option<Instant>,
    pub(super) last_exit_code: Option<i32>,
}

/// Lightweight streaming scanner for standard OSC 133 shell integration markers
/// (`\x1b]133;A`, `B`, `C`, `D;<code>`). Works with Starship, zsh, bash, fish, p10k, etc.
#[derive(Default)]
pub(super) struct Osc133Scanner {
    state: Osc133ScanState,
    pub(super) buf: Vec<u8>,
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
    pub(super) fn feed(&mut self, bytes: &[u8], out: &mut Osc133State, now: Instant) {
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
