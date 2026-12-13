//! Native `tmux -CC` control-mode protocol parser, layout tree, and pane writer.

mod layout;
mod parser;

use std::io::{self, Write};
use std::sync::{Arc, Mutex};

pub use layout::{TmuxLayoutNode, parse_tmux_layout};
pub use parser::TmuxControlParser;
#[cfg(test)]
pub use parser::decode_tmux_octal;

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

