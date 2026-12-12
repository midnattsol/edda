//! Native `tmux -CC` (Control Mode) protocol parser, octal codec, layout parser, and command encoder.
//!
//! When a user runs `tmux -CC` (locally or over `ssh`), tmux emits DCS `\x1bP1000p` and switches
//! to line-oriented control notifications (`%output`, `%window-add`, `%layout-change`, etc.) until
//! `%exit` / `\x1b\\`. This module parses that stream with zero external dependencies so remote
//! tmux windows and splits become first-class native Edda tabs and splits.

use std::io::{self, Write};
use std::sync::{Arc, Mutex};

const DCS_ENTER: &[u8] = b"\x1bP1000p";

/// Events emitted by a `tmux -CC` control-mode gateway stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TmuxEvent {
    /// Gateway entered control mode (`\x1bP1000p`).
    Entered,
    /// Raw decoded VT bytes for a tmux pane (`%<id>`).
    Output { tmux_pane_id: u64, data: Vec<u8> },
    /// A tmux window (`@<id>`) was added.
    WindowAdd { window_id: u64 },
    /// A tmux window (`@<id>`) was closed.
    WindowClose { window_id: u64 },
    /// A tmux window (`@<id>`) was renamed.
    WindowRenamed { window_id: u64, name: String },
    /// A tmux window's pane layout changed.
    LayoutChange { window_id: u64, layout: String },
    /// A command response block (`%begin` .. `%end` / `%error`) completed.
    Response {
        cmd_num: u64,
        ok: bool,
        lines: Vec<String>,
    },
    /// Gateway exited control mode (`%exit` or ST `\x1b\\`).
    Exit { reason: Option<String> },
}

/// Parsed tmux layout tree (from `%layout-change` or `list-windows`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TmuxLayoutNode {
    Leaf {
        width: u16,
        height: u16,
        tmux_pane_id: u64,
    },
    Horizontal {
        width: u16,
        height: u16,
        children: Vec<TmuxLayoutNode>,
    },
    Vertical {
        width: u16,
        height: u16,
        children: Vec<TmuxLayoutNode>,
    },
}

impl TmuxLayoutNode {
    pub fn width(&self) -> u16 {
        match self {
            Self::Leaf { width, .. }
            | Self::Horizontal { width, .. }
            | Self::Vertical { width, .. } => *width,
        }
    }

    pub fn height(&self) -> u16 {
        match self {
            Self::Leaf { height, .. }
            | Self::Horizontal { height, .. }
            | Self::Vertical { height, .. } => *height,
        }
    }

    /// Collects all `(tmux_pane_id, width, height)` leaves in left-to-right order.
    pub fn collect_leaves(&self, out: &mut Vec<(u64, u16, u16)>) {
        match self {
            Self::Leaf {
                width,
                height,
                tmux_pane_id,
            } => out.push((*tmux_pane_id, *width, *height)),
            Self::Horizontal { children, .. } | Self::Vertical { children, .. } => {
                for c in children {
                    c.collect_leaves(out);
                }
            }
        }
    }
}

/// Stateful parser for a PTY byte stream that transparently detects and parses `tmux -CC`.
#[derive(Default)]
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
                    let line = std::mem::take(&mut self.line_buf);
                    self.process_control_line(&line, events);
                    continue;
                }

                // Check for ST (`\x1b\\`) ending DCS control mode.
                if b == b'\\' && self.line_buf.last() == Some(&0x1b) {
                    self.line_buf.pop();
                    if !self.line_buf.is_empty() {
                        let line = std::mem::take(&mut self.line_buf);
                        self.process_control_line(&line, events);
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
        if raw.is_empty() {
            if let Some((_, lines)) = &mut self.in_block {
                lines.push(String::new());
            }
            return;
        }

        // Handle response block termination first.
        if let Some(rest) = raw.strip_prefix(b"%end ") {
            if let Some((cmd_num, lines)) = self.in_block.take() {
                let parsed_num = parse_block_cmd_num(rest).unwrap_or(cmd_num);
                events.push(TmuxEvent::Response {
                    cmd_num: parsed_num,
                    ok: true,
                    lines,
                });
            }
            return;
        }
        if let Some(rest) = raw.strip_prefix(b"%error ") {
            if let Some((cmd_num, lines)) = self.in_block.take() {
                let parsed_num = parse_block_cmd_num(rest).unwrap_or(cmd_num);
                events.push(TmuxEvent::Response {
                    cmd_num: parsed_num,
                    ok: false,
                    lines,
                });
            }
            return;
        }
        if let Some(rest) = raw.strip_prefix(b"%begin ") {
            let cmd_num = parse_block_cmd_num(rest).unwrap_or(0);
            self.in_block = Some((cmd_num, Vec::new()));
            return;
        }

        // Inside `%begin ... %end`, every non-control line belongs to the command output.
        if let Some((_, lines)) = &mut self.in_block {
            lines.push(String::from_utf8_lossy(raw).into_owned());
            return;
        }

        // Asynchronous notifications:
        if let Some(rest) = raw.strip_prefix(b"%output ") {
            if let Some((pane_id, payload)) = parse_output_line(rest) {
                events.push(TmuxEvent::Output {
                    tmux_pane_id: pane_id,
                    data: decode_tmux_octal(payload),
                });
            }
            return;
        }
        if let Some(rest) = raw.strip_prefix(b"%extended-output ") {
            if let Some((pane_id, payload)) = parse_extended_output_line(rest) {
                events.push(TmuxEvent::Output {
                    tmux_pane_id: pane_id,
                    data: decode_tmux_octal(payload),
                });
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

/// Parses a tmux layout string (with optional leading 4-hex checksum, e.g. `bb62,159x48,0,0{...}`).
pub fn parse_tmux_layout(layout: &str) -> Option<TmuxLayoutNode> {
    let body = if let Some((prefix, rest)) = layout.split_once(',') {
        if prefix.len() == 4 && prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
            rest
        } else {
            layout
        }
    } else {
        return None;
    };
    let (node, rest) = parse_layout_node(body)?;
    if rest.is_empty() { Some(node) } else { None }
}

fn parse_layout_node(s: &str) -> Option<(TmuxLayoutNode, &str)> {
    let (width, s) = parse_u16_prefix(s)?;
    let s = s.strip_prefix('x')?;
    let (height, s) = parse_u16_prefix(s)?;
    let s = s.strip_prefix(',')?;
    let (_x, s) = parse_u16_prefix(s)?;
    let s = s.strip_prefix(',')?;
    let (_y, s) = parse_u16_prefix(s)?;

    if let Some(after_comma) = s.strip_prefix(',') {
        let (pane_id, rest) = parse_u64_prefix(after_comma)?;
        return Some((
            TmuxLayoutNode::Leaf {
                width,
                height,
                tmux_pane_id: pane_id,
            },
            rest,
        ));
    }

    let (is_horizontal, close_ch, mut rest) = if let Some(r) = s.strip_prefix('{') {
        (true, '}', r)
    } else {
        let r = s.strip_prefix('[')?;
        (false, ']', r)
    };

    let mut children = Vec::new();
    loop {
        let (child, after_child) = parse_layout_node(rest)?;
        children.push(child);
        if let Some(r) = after_child.strip_prefix(',') {
            rest = r;
        } else {
            rest = after_child.strip_prefix(close_ch)?;
            break;
        }
    }

    let node = if is_horizontal {
        TmuxLayoutNode::Horizontal {
            width,
            height,
            children,
        }
    } else {
        TmuxLayoutNode::Vertical {
            width,
            height,
            children,
        }
    };
    Some((node, rest))
}

fn parse_u16_prefix(s: &str) -> Option<(u16, &str)> {
    let end = s
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(s.len());
    if end == 0 {
        return None;
    }
    let val = s[..end].parse::<u16>().ok()?;
    Some((val, &s[end..]))
}

fn parse_u64_prefix(s: &str) -> Option<(u64, &str)> {
    let end = s
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(s.len());
    if end == 0 {
        return None;
    }
    let val = s[..end].parse::<u64>().ok()?;
    Some((val, &s[end..]))
}

/// Encodes raw terminal input bytes into `tmux -CC` `send-keys -H` command(s).
pub fn encode_tmux_send_keys(tmux_pane_id: u64, bytes: &[u8]) -> String {
    const CHUNK: usize = 96;
    let mut out = String::new();
    for chunk in bytes.chunks(CHUNK) {
        use std::fmt::Write as _;
        let _ = write!(out, "send-keys -H -t %{tmux_pane_id}");
        for &b in chunk {
            let _ = write!(out, " {b:02x}");
        }
        out.push('\n');
    }
    out
}

/// `Write` sink attached to a virtual `PtySession` that forwards keystrokes to a `tmux -CC` gateway.
pub struct TmuxPaneWriter {
    tmux_pane_id: u64,
    gateway_writer: Arc<Mutex<Box<dyn Write + Send>>>,
}

impl TmuxPaneWriter {
    pub fn new(tmux_pane_id: u64, gateway_writer: Arc<Mutex<Box<dyn Write + Send>>>) -> Self {
        Self {
            tmux_pane_id,
            gateway_writer,
        }
    }
}

impl Write for TmuxPaneWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let cmd = encode_tmux_send_keys(self.tmux_pane_id, buf);
        let mut w = self
            .gateway_writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        w.write_all(cmd.as_bytes())?;
        w.flush()?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut w = self
            .gateway_writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        w.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_tmux_octal_escapes_and_utf8() {
        let decoded = decode_tmux_octal(br"\033[32mhola\134mundo\015\012");
        assert_eq!(decoded, b"\x1b[32mhola\\mundo\r\n");

        let utf8 = decode_tmux_octal("café\\012".as_bytes());
        assert_eq!(utf8, "café\n".as_bytes());
    }

    #[test]
    fn parses_dcs_entry_notifications_blocks_and_exit() {
        let mut parser = TmuxControlParser::default();
        let mut passthrough = Vec::new();
        let mut events = Vec::new();

        // Split DCS entry across two chunks to verify streaming prefix handling.
        parser.feed(b"ssh ready\r\n\x1bP10", &mut passthrough, &mut events);
        assert_eq!(passthrough, b"ssh ready\r\n");
        assert!(events.is_empty());

        parser.feed(
            b"00p%begin 1700000 1 0\r\n@0\tbash\tbb62,80x24,0,0,0\t1\r\n%end 1700000 1 0\r\n\
              %output %0 hello\\015\\012\r\n\
              %extended-output %0 5 : world\\012\r\n\
              %window-renamed @0 prod\r\n\
              %layout-change @0 bb62,80x24,0,0,0\r\n\
              %exit detached\r\n\x1b\\back to shell",
            &mut passthrough,
            &mut events,
        );

        assert!(!parser.is_active());
        assert_eq!(passthrough, b"ssh ready\r\nback to shell");
        assert_eq!(
            events,
            vec![
                TmuxEvent::Entered,
                TmuxEvent::Response {
                    cmd_num: 1,
                    ok: true,
                    lines: vec!["@0\tbash\tbb62,80x24,0,0,0\t1".to_owned()],
                },
                TmuxEvent::Output {
                    tmux_pane_id: 0,
                    data: b"hello\r\n".to_vec(),
                },
                TmuxEvent::Output {
                    tmux_pane_id: 0,
                    data: b"world\n".to_vec(),
                },
                TmuxEvent::WindowRenamed {
                    window_id: 0,
                    name: "prod".to_owned(),
                },
                TmuxEvent::LayoutChange {
                    window_id: 0,
                    layout: "bb62,80x24,0,0,0".to_owned(),
                },
                TmuxEvent::Exit {
                    reason: Some("detached".to_owned()),
                },
            ]
        );
    }

    #[test]
    fn parses_nested_tmux_layout_tree() {
        let layout = "bb62,159x48,0,0{79x48,0,0,1,79x48,80,0[79x23,80,0,2,79x24,80,24,3]}";
        let tree = parse_tmux_layout(layout).expect("valid layout");
        let mut leaves = Vec::new();
        tree.collect_leaves(&mut leaves);
        assert_eq!(leaves, vec![(1, 79, 48), (2, 79, 23), (3, 79, 24)]);
        assert!(matches!(tree, TmuxLayoutNode::Horizontal { .. }));
    }

    #[test]
    fn encodes_send_keys_hex() {
        assert_eq!(
            encode_tmux_send_keys(3, b"ls\r"),
            "send-keys -H -t %3 6c 73 0d\n"
        );
    }
}
