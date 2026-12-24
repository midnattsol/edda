//! Native `tmux -CC` control-mode protocol parser, layout tree, and pane writer.

mod layout;
mod parser;

use std::collections::VecDeque;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TmuxCmdSource {
    Gateway,
    PaneWrite,
}

#[derive(Clone, Default)]
pub struct TmuxCmdQueue(Arc<Mutex<VecDeque<TmuxCmdSource>>>);

impl TmuxCmdQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_gateway(&self) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push_back(TmuxCmdSource::Gateway);
    }

    pub fn push_pane_write(&self, count: usize) {
        if count == 0 {
            return;
        }
        let mut q = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for _ in 0..count {
            q.push_back(TmuxCmdSource::PaneWrite);
        }
    }

    pub fn pop_front(&self) -> Option<TmuxCmdSource> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front()
    }

    pub fn clear(&self) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

pub struct TmuxGatewaySink {
    writer: Box<dyn Write + Send>,
    queue: TmuxCmdQueue,
}

impl TmuxGatewaySink {
    pub fn new(writer: Box<dyn Write + Send>, queue: TmuxCmdQueue) -> Self {
        Self { writer, queue }
    }

    pub fn send_gateway_cmd(&mut self, cmd: &[u8]) -> io::Result<()> {
        self.writer.write_all(cmd)?;
        self.writer.flush()?;
        self.queue.push_gateway();
        Ok(())
    }

    pub fn send_pane_write(&mut self, cmd: &[u8], line_count: usize) -> io::Result<()> {
        self.writer.write_all(cmd)?;
        self.writer.flush()?;
        self.queue.push_pane_write(line_count);
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

/// `Write` sink attached to a virtual `PtySession` that forwards keystrokes to a `tmux -CC` gateway.
pub struct TmuxPaneWriter {
    tmux_pane_id: u64,
    gateway_sink: Arc<Mutex<TmuxGatewaySink>>,
}

impl TmuxPaneWriter {
    pub fn new(tmux_pane_id: u64, gateway_sink: Arc<Mutex<TmuxGatewaySink>>) -> Self {
        Self {
            tmux_pane_id,
            gateway_sink,
        }
    }
}

impl Write for TmuxPaneWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let cmd = encode_tmux_send_keys(self.tmux_pane_id, buf);
        let lines = cmd.bytes().filter(|&b| b == b'\n').count();
        let mut sink = self
            .gateway_sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sink.send_pane_write(cmd.as_bytes(), lines)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut sink = self
            .gateway_sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sink.flush()
    }
}
