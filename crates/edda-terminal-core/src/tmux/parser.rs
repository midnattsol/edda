//! Streaming `tmux -CC` control-mode parser and octal output decoder.

use super::TmuxEvent;

const DCS_ENTER: &[u8] = b"\x1bP1000p";

/// Events emitted by a `tmux -CC` control-mode gateway stream.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TmuxControlParser {
    in_control_mode: bool,
    /// Swallows the trailing ST (`\x1b\\`) that tmux emits immediately after `%exit\r\n`.
    consume_trailing_st: u8,
    /// Partial prefix match buffer when scanning for `\x1bP1000p` in normal mode.
    dcs_prefix: Vec<u8>,
    /// Line accumulation buffer while inside control mode.
    line_buf: Vec<u8>,
    /// Active `%begin ... %end` response block: `(cmd_num, lines)`.
    in_block: Option<(u64, Vec<String>)>,
}

impl TmuxControlParser {
    #[cfg(test)]
    pub fn is_active(&self) -> bool {
        self.in_control_mode
    }

    /// Zero-copy fast-path check: returns `true` when the parser is not in control mode, has no
    /// buffered DCS/ST prefix, and `input` contains no `\x1bP` (or trailing `0x1b`), so callers can
    /// pass `input` straight through without copying into `passthrough`.
    #[inline]
    pub fn is_passthrough_fast(&self, input: &[u8]) -> bool {
        if self.in_control_mode || !self.dcs_prefix.is_empty() || self.consume_trailing_st != 0 {
            return false;
        }
        let mut idx = 0;
        while let Some(rel) = input[idx..].iter().position(|&b| b == 0x1b) {
            let esc = idx + rel;
            match input.get(esc + 1) {
                Some(&b'P') | None => return false,
                Some(&0x1b) => idx = esc + 1,
                _ => idx = esc + 2,
            }
        }
        true
    }

    /// Feeds raw bytes from the PTY reader thread.
    ///
    /// - Any bytes meant for normal terminal rendering are appended to `passthrough`.
    /// - Any parsed `tmux -CC` control events are appended to `events`.
    pub fn feed(&mut self, input: &[u8], passthrough: &mut Vec<u8>, events: &mut Vec<TmuxEvent>) {
        let mut idx = 0;
        while idx < input.len() {
            if self.consume_trailing_st > 0 {
                let b = input[idx];
                if self.consume_trailing_st == 1 && b == 0x1b {
                    self.consume_trailing_st = 2;
                    idx += 1;
                    continue;
                }
                if self.consume_trailing_st == 2 && b == b'\\' {
                    self.consume_trailing_st = 0;
                    idx += 1;
                    continue;
                }
                if self.consume_trailing_st == 2 {
                    passthrough.push(0x1b);
                }
                self.consume_trailing_st = 0;
            }
            if !self.in_control_mode {
                // Fast path: when no partial DCS prefix is buffered, scan straight to next ESC.
                if self.dcs_prefix.is_empty() {
                    if let Some(rel_esc) = input[idx..].iter().position(|&b| b == 0x1b) {
                        if rel_esc > 0 {
                            passthrough.extend_from_slice(&input[idx..idx + rel_esc]);
                        }
                        idx += rel_esc;
                    } else {
                        passthrough.extend_from_slice(&input[idx..]);
                        break;
                    }
                }

                // Match byte-by-byte against `DCS_ENTER` (`\x1bP1000p`).
                let b = input[idx];
                idx += 1;
                self.dcs_prefix.push(b);
                if DCS_ENTER.starts_with(&self.dcs_prefix) {
                    if self.dcs_prefix.len() == DCS_ENTER.len() {
                        self.dcs_prefix.clear();
                        self.in_control_mode = true;
                        self.line_buf.clear();
                        self.in_block = None;
                        events.push(TmuxEvent::Entered);
                    }
                } else {
                    // Mismatch: flush buffered bytes except re-check if current byte starts a new ESC.
                    if b == 0x1b && self.dcs_prefix.len() > 1 {
                        let flush_len = self.dcs_prefix.len() - 1;
                        passthrough.extend_from_slice(&self.dcs_prefix[..flush_len]);
                        self.dcs_prefix.clear();
                        self.dcs_prefix.push(0x1b);
                    } else {
                        passthrough.extend_from_slice(&self.dcs_prefix);
                        self.dcs_prefix.clear();
                    }
                }
            } else {
                // Inside control mode: look for `\n` or ST (`\x1b\\`).
                let b = input[idx];
                idx += 1;

                if b == b'\n' {
                    if self.line_buf.last() == Some(&b'\r') {
                        self.line_buf.pop();
                    }
                    let mut line = std::mem::take(&mut self.line_buf);
                    self.process_control_line(&line, events);
                    line.clear();
                    self.line_buf = line;
                    continue;
                }

                // Check for ST (`\x1b\\`) ending DCS control mode (only outside `%begin ... %end` blocks;
                // inside blocks `\x1b\\` is literal payload such as OSC 8 hyperlink terminators).
                if b == b'\\' && self.line_buf.last() == Some(&0x1b) && self.in_block.is_none() {
                    self.line_buf.pop();
                    if !self.line_buf.is_empty() {
                        let mut line = std::mem::take(&mut self.line_buf);
                        self.process_control_line(&line, events);
                        line.clear();
                        self.line_buf = line;
                    }
                    if self.in_control_mode {
                        self.in_control_mode = false;
                        self.in_block = None;
                        events.push(TmuxEvent::Exit { reason: None });
                    }
                    continue;
                }

                // Guard against unbounded line growth (cap at 1 MiB).
                if self.line_buf.len() < 1_048_576 {
                    self.line_buf.push(b);
                }
            }
        }
    }

    fn process_control_line(&mut self, raw: &[u8], events: &mut Vec<TmuxEvent>) {
        // Strip leading ESC\ if tmux glued ST to a line.
        let raw = raw.strip_prefix(b"\x1b\\").unwrap_or(raw);

        // Inside `%begin ... %end` / `%error`, only close on a matching `cmd_num`;
        // all other lines (including nested `%begin`, mismatched `%end`/`%error`, or `%exit`)
        // are payload belonging to the active response block.
        if let Some((active_num, lines)) = &mut self.in_block {
            if let Some(rest) = raw.strip_prefix(b"%end ")
                && parse_block_cmd_num(rest) == Some(*active_num)
            {
                let (cmd_num, lines) = self.in_block.take().expect("checked Some");
                events.push(TmuxEvent::Response {
                    cmd_num,
                    ok: true,
                    lines,
                });
                return;
            }
            if let Some(rest) = raw.strip_prefix(b"%error ")
                && parse_block_cmd_num(rest) == Some(*active_num)
            {
                let (cmd_num, lines) = self.in_block.take().expect("checked Some");
                events.push(TmuxEvent::Response {
                    cmd_num,
                    ok: false,
                    lines,
                });
                return;
            }
            if lines.len() < 65_536 {
                lines.push(String::from_utf8_lossy(raw).into_owned());
            }
            return;
        }

        if raw.is_empty() {
            return;
        }

        if let Some(rest) = raw.strip_prefix(b"%begin ") {
            let cmd_num = parse_block_cmd_num(rest).unwrap_or(0);
            self.in_block = Some((cmd_num, Vec::new()));
            return;
        }
        // Ignore stray `%end` / `%error` outside an active block.
        if raw.starts_with(b"%end ") || raw.starts_with(b"%error ") {
            return;
        }

        // Asynchronous notifications (coalesce consecutive `%output` chunks for the same pane):
        if let Some(rest) = raw.strip_prefix(b"%output ") {
            if let Some((pane_id, payload)) = parse_output_line(rest) {
                let decoded = decode_tmux_octal(payload);
                if let Some(TmuxEvent::Output { tmux_pane_id, data }) = events.last_mut()
                    && *tmux_pane_id == pane_id
                {
                    data.extend_from_slice(&decoded);
                } else {
                    events.push(TmuxEvent::Output {
                        tmux_pane_id: pane_id,
                        data: decoded,
                    });
                }
            }
            return;
        }
        if let Some(rest) = raw.strip_prefix(b"%extended-output ") {
            if let Some((pane_id, payload)) = parse_extended_output_line(rest) {
                let decoded = decode_tmux_octal(payload);
                if let Some(TmuxEvent::Output { tmux_pane_id, data }) = events.last_mut()
                    && *tmux_pane_id == pane_id
                {
                    data.extend_from_slice(&decoded);
                } else {
                    events.push(TmuxEvent::Output {
                        tmux_pane_id: pane_id,
                        data: decoded,
                    });
                }
            }
            return;
        }
        if let Some(rest) = raw.strip_prefix(b"%window-add ") {
            if let Some(window_id) = parse_prefixed_id(rest, b'@') {
                events.push(TmuxEvent::WindowAdd { window_id });
            }
            return;
        }
        if let Some(rest) = raw
            .strip_prefix(b"%window-close ")
            .or_else(|| raw.strip_prefix(b"%unlinked-window-close "))
        {
            if let Some(window_id) = parse_prefixed_id(rest, b'@') {
                events.push(TmuxEvent::WindowClose { window_id });
            }
            return;
        }
        if let Some(rest) = raw
            .strip_prefix(b"%window-renamed ")
            .or_else(|| raw.strip_prefix(b"%unlinked-window-renamed "))
        {
            let s = String::from_utf8_lossy(rest);
            if let Some((id_str, name)) = s.split_once(' ')
                && let Some(window_id) = parse_prefixed_id(id_str.as_bytes(), b'@')
            {
                events.push(TmuxEvent::WindowRenamed {
                    window_id,
                    name: name.to_owned(),
                });
            }
            return;
        }
        if let Some(rest) = raw.strip_prefix(b"%layout-change ") {
            let s = String::from_utf8_lossy(rest);
            let mut parts = s.split_whitespace();
            if let (Some(id_str), Some(layout)) = (parts.next(), parts.next())
                && let Some(window_id) = parse_prefixed_id(id_str.as_bytes(), b'@')
            {
                events.push(TmuxEvent::LayoutChange {
                    window_id,
                    layout: layout.to_owned(),
                });
            }
            return;
        }
        if raw == b"%exit" || raw.starts_with(b"%exit ") {
            let reason = raw
                .strip_prefix(b"%exit ")
                .map(|r| String::from_utf8_lossy(r).trim().to_owned())
                .filter(|s| !s.is_empty());
            self.in_control_mode = false;
            self.consume_trailing_st = 1;
            self.in_block = None;
            events.push(TmuxEvent::Exit { reason });
        }
    }
}

fn parse_block_cmd_num(rest: &[u8]) -> Option<u64> {
    // Format: `<timestamp> <cmd_num> <flags>`
    let s = std::str::from_utf8(rest).ok()?;
    s.split_whitespace().nth(1)?.parse::<u64>().ok()
}

fn parse_prefixed_id(bytes: &[u8], prefix: u8) -> Option<u64> {
    let rest = bytes.strip_prefix(&[prefix])?;
    let end = rest
        .iter()
        .position(|&b| !b.is_ascii_digit())
        .unwrap_or(rest.len());
    std::str::from_utf8(&rest[..end]).ok()?.parse::<u64>().ok()
}

fn parse_output_line(rest: &[u8]) -> Option<(u64, &[u8])> {
    // Format: `%<pane_id> <octal-escaped-value>`
    let space = rest.iter().position(|&b| b == b' ')?;
    let pane_id = parse_prefixed_id(&rest[..space], b'%')?;
    Some((pane_id, &rest[space + 1..]))
}

fn parse_extended_output_line(rest: &[u8]) -> Option<(u64, &[u8])> {
    // Format: `%<pane_id> <age_ms> ... : <octal-escaped-value>`
    let space = rest.iter().position(|&b| b == b' ')?;
    let pane_id = parse_prefixed_id(&rest[..space], b'%')?;
    let sep = rest.windows(3).position(|w| w == b" : ")?;
    Some((pane_id, &rest[sep + 3..]))
}

/// Decodes tmux control-mode octal escape sequences (`\NNN`) back into raw VT bytes.
pub fn decode_tmux_octal(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'\\'
            && i + 3 < input.len()
            && is_octal(input[i + 1])
            && is_octal(input[i + 2])
            && is_octal(input[i + 3])
        {
            let val = ((input[i + 1] - b'0') as u16) * 64
                + ((input[i + 2] - b'0') as u16) * 8
                + ((input[i + 3] - b'0') as u16);
            out.push((val & 0xff) as u8);
            i += 4;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    out
}

#[inline]
fn is_octal(b: u8) -> bool {
    (b'0'..=b'7').contains(&b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_passthrough_fast_matches_feed_across_csi_double_esc_and_split_esc() {
        let mut parser = TmuxControlParser::default();
        let mut passthrough = Vec::new();
        let mut events = Vec::new();

        // 1. Pure CSI / SGR color chunks take the zero-copy fast path and pass through verbatim.
        let csi = b"\x1b[38;2;255;128;0mhello\x1b[0m\r\n\x1b[1;4H";
        assert!(parser.is_passthrough_fast(csi));
        parser.feed(csi, &mut passthrough, &mut events);
        assert_eq!(passthrough, csi);
        assert!(events.is_empty());
        assert!(!parser.is_active());

        // 2. Trailing ESC cannot take fast path because next chunk might be `P1000p`.
        passthrough.clear();
        let trailing_esc = b"abc\x1b";
        assert!(!parser.is_passthrough_fast(trailing_esc));
        parser.feed(trailing_esc, &mut passthrough, &mut events);
        assert_eq!(passthrough, b"abc");
        assert!(events.is_empty());

        // While partial prefix is buffered, even CSI bytes must go through `feed()`.
        let cont_csi = b"[32mok\x1b[0m";
        assert!(!parser.is_passthrough_fast(cont_csi));
        passthrough.clear();
        parser.feed(cont_csi, &mut passthrough, &mut events);
        assert_eq!(passthrough, b"\x1b[32mok\x1b[0m");
        assert!(events.is_empty());
        assert!(parser.is_passthrough_fast(b"\x1b[0m"));

        // 3. `\x1b\x1bP1000p` must reject fast path, pass the first `\x1b` through, and enter control mode.
        let double_esc_dcs = b"\x1b\x1bP1000p%output %1 hi\n";
        assert!(!parser.is_passthrough_fast(double_esc_dcs));
        passthrough.clear();
        events.clear();
        parser.feed(double_esc_dcs, &mut passthrough, &mut events);
        assert_eq!(passthrough, b"\x1b");
        assert!(parser.is_active());
        assert_eq!(
            events,
            vec![
                TmuxEvent::Entered,
                TmuxEvent::Output {
                    tmux_pane_id: 1,
                    data: b"hi".to_vec(),
                }
            ]
        );

        // Inside control mode, fast path stays false even for plain bytes.
        assert!(!parser.is_passthrough_fast(b"plain"));

        // 4. `%exit` followed by trailing ST (`\x1b\\`) keeps fast path false until ST is consumed.
        events.clear();
        passthrough.clear();
        parser.feed(b"%exit\n", &mut passthrough, &mut events);
        assert!(!parser.is_active());
        assert!(!parser.is_passthrough_fast(b"\x1b\\ok"));
        parser.feed(b"\x1b\\ok", &mut passthrough, &mut events);
        assert_eq!(passthrough, b"ok");
        assert!(parser.is_passthrough_fast(b"\x1b[31mred\x1b[0m"));
    }

    #[test]
    fn block_ignores_mismatched_end_error_begin_and_closes_only_on_matching_cmd_num() {
        let mut parser = TmuxControlParser::default();
        let mut passthrough = Vec::new();
        let mut events = Vec::new();

        parser.feed(
            b"\x1bP1000p\
              %end 1700000 99 0\r\n\
              %error 1700000 99 0\r\n\
              %begin 1700000 42 0\r\n\
              line 1\r\n\
              %end 1700000 99 0\r\n\
              %error 1700000 7 0\r\n\
              %begin 1700000 43 0\r\n\
              %end invalid\r\n\
              %exit fake\r\n\
              %end 1700000 42 0\r\n\
              %begin 1700000 44 0\r\n\
              oops\r\n\
              %error 1700000 44 0\r\n",
            &mut passthrough,
            &mut events,
        );

        assert!(parser.is_active());
        assert_eq!(
            events,
            vec![
                TmuxEvent::Entered,
                TmuxEvent::Response {
                    cmd_num: 42,
                    ok: true,
                    lines: vec![
                        "line 1".to_owned(),
                        "%end 1700000 99 0".to_owned(),
                        "%error 1700000 7 0".to_owned(),
                        "%begin 1700000 43 0".to_owned(),
                        "%end invalid".to_owned(),
                        "%exit fake".to_owned(),
                    ],
                },
                TmuxEvent::Response {
                    cmd_num: 44,
                    ok: false,
                    lines: vec!["oops".to_owned()],
                },
            ]
        );
    }

    #[test]
    fn osc8_st_inside_response_block_does_not_exit_control_mode() {
        let mut parser = TmuxControlParser::default();
        let mut passthrough = Vec::new();
        let mut events = Vec::new();

        parser.feed(
            b"\x1bP1000p%begin 1700000 1 0\r\n\x1b]8;;https://edda.dev\x1b\\link\x1b]8;;\x1b\\\r\n%end 1700000 1 0\r\n",
            &mut passthrough,
            &mut events,
        );

        assert!(
            parser.is_active(),
            "ST inside %begin..%end must not exit control mode"
        );
        assert!(passthrough.is_empty());
        assert_eq!(
            events,
            vec![
                TmuxEvent::Entered,
                TmuxEvent::Response {
                    cmd_num: 1,
                    ok: true,
                    lines: vec!["\x1b]8;;https://edda.dev\x1b\\link\x1b]8;;\x1b\\".to_owned()],
                },
            ]
        );
    }
}
