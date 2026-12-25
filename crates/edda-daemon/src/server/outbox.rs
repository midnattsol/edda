//! Outbound queues and backpressure for attached clients.
use super::*;

mod direct;
#[cfg(test)]
mod tests;

/// Maximum queued outbound bytes per attached subscriber before applying backpressure.
const OUTBOX_CAP_BYTES: usize = 2 * 1024 * 1024;
/// Coalesce adjacent PTY output chunks up to 256 KiB per wire frame.
const COALESCE_FRAME_BYTES: usize = 256 * 1024;
/// Per-write socket timeout so partial writes wake up regularly to check stall progress.
const OUTBOX_WRITE_TIMEOUT: Duration = Duration::from_millis(250);
/// Evict a subscriber only when zero socket write progress occurs for this long.
const OUTBOX_STALL_TIMEOUT: Duration = Duration::from_millis(500);
/// Short condvar wait slice while the PTY fan-out loop waits on a full subscriber queue.
const OUTBOX_WAIT_SLICE: Duration = Duration::from_millis(25);

pub(super) enum Outgoing {
    Response(Box<DaemonResp>),
    Data(Arc<[u8]>),
}

impl Outgoing {
    fn into_frame(self) -> std::io::Result<OutgoingFrame> {
        match self {
            Self::Response(response) => {
                let bytes = serde_json::to_vec(&response)
                    .map_err(|e| std::io::Error::new(ErrorKind::InvalidData, e))?;
                Ok(OutgoingFrame::Json(bytes))
            }
            Self::Data(bytes) => Ok(OutgoingFrame::Data(bytes.to_vec())),
        }
    }
}

enum OutgoingFrame {
    Json(Vec<u8>),
    Data(Vec<u8>),
    // A prior nonblocking send already wrote the prefix (possibly part of the header).
    Tail(Vec<u8>),
}

impl OutgoingFrame {
    fn byte_len(&self) -> usize {
        match self {
            Self::Json(bytes) | Self::Data(bytes) | Self::Tail(bytes) => bytes.len(),
        }
    }

    fn encode_into(&self, buf: &mut Vec<u8>) -> std::io::Result<()> {
        let (tag, payload) = match self {
            Self::Json(bytes) => (TAG_JSON, bytes.as_slice()),
            Self::Data(bytes) => (TAG_DATA, bytes.as_slice()),
            Self::Tail(bytes) => {
                buf.clear();
                buf.extend_from_slice(bytes);
                return Ok(());
            }
        };
        buf.clear();
        buf.reserve(5 + payload.len());
        buf.extend_from_slice(&crate::protocol::frame_header(tag, payload.len())?);
        buf.extend_from_slice(payload);
        Ok(())
    }
}

struct OutboxQueue {
    frames: VecDeque<OutgoingFrame>,
    pending_bytes: usize,
    closed: bool,
    in_flight: bool,
    last_progress: Instant,
}

impl OutboxQueue {
    fn new() -> Self {
        Self {
            frames: VecDeque::new(),
            pending_bytes: 0,
            closed: false,
            in_flight: false,
            last_progress: Instant::now(),
        }
    }

    fn is_stalled(&self, now: Instant) -> bool {
        self.in_flight && now.saturating_duration_since(self.last_progress) >= OUTBOX_STALL_TIMEOUT
    }

    fn can_push(&self, incoming_bytes: usize) -> bool {
        self.pending_bytes.saturating_add(incoming_bytes) <= OUTBOX_CAP_BYTES
            || (self.frames.is_empty() && !self.in_flight)
    }

    fn push(&mut self, frame: OutgoingFrame) {
        if self.frames.is_empty() && !self.in_flight {
            self.last_progress = Instant::now();
        }
        match frame {
            OutgoingFrame::Data(bytes) => {
                if let Some(OutgoingFrame::Data(prev)) = self.frames.back_mut()
                    && prev.len() + bytes.len() <= COALESCE_FRAME_BYTES
                {
                    prev.extend_from_slice(&bytes);
                    self.pending_bytes += bytes.len();
                    return;
                }
                self.pending_bytes += bytes.len();
                self.frames.push_back(OutgoingFrame::Data(bytes));
            }
            other => {
                self.pending_bytes += other.byte_len();
                self.frames.push_back(other);
            }
        }
    }
}

type OutboxShared = Arc<(Mutex<OutboxQueue>, Condvar)>;

// All writes for a subscriber share the same lock. Healthy sockets accept
// complete frames inline. Once a send stalls, the FIFO owns the socket.
pub(super) struct Outbox {
    socket: UnixStream,
    shared: Option<OutboxShared>,
    worker: Option<thread::JoinHandle<()>>,
}

enum TrySendData {
    Sent,
    Closed,
    Full(OutboxShared),
}

impl Outbox {
    pub(super) fn new(socket: UnixStream) -> Self {
        Self {
            socket,
            shared: None,
            worker: None,
        }
    }

    fn write_or_queue(&mut self, tag: u8, payload: &[u8]) -> std::io::Result<()> {
        let result = direct::send_frame(&self.socket, tag, payload).and_then(|tail| match tail {
            None => Ok(()),
            Some(bytes) => self.start_worker(bytes),
        });
        if result.is_err() {
            // A partial frame cannot be followed by another header.
            let _ = self.socket.shutdown(Shutdown::Both);
        }
        result
    }

    fn start_worker(&mut self, tail: Vec<u8>) -> std::io::Result<()> {
        let mut socket = self.socket.try_clone()?;
        socket.set_write_timeout(Some(OUTBOX_WRITE_TIMEOUT))?;
        let mut queue = OutboxQueue::new();
        queue.push(OutgoingFrame::Tail(tail));
        let shared = Arc::new((Mutex::new(queue), Condvar::new()));
        let worker_shared = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("edda-daemon-output".into())
            .spawn(move || {
                let mut buf = Vec::with_capacity(64 * 1024);
                loop {
                    let frame = {
                        let (lock, cvar) = &*worker_shared;
                        let mut q = lock
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        while q.frames.is_empty() && !q.closed {
                            q = cvar
                                .wait(q)
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                        }
                        let Some(frame) = q.frames.pop_front() else {
                            break;
                        };
                        q.pending_bytes = q.pending_bytes.saturating_sub(frame.byte_len());
                        q.in_flight = true;
                        q.last_progress = Instant::now();
                        cvar.notify_all();
                        frame
                    };

                    if frame.encode_into(&mut buf).is_err() {
                        let (lock, cvar) = &*worker_shared;
                        if let Ok(mut q) = lock.lock() {
                            q.in_flight = false;
                            q.closed = true;
                            q.frames.clear();
                            q.pending_bytes = 0;
                            cvar.notify_all();
                        }
                        let _ = socket.shutdown(Shutdown::Both);
                        break;
                    }

                    let mut pos = 0usize;
                    let mut last_progress = Instant::now();
                    let mut fatal = false;
                    while pos < buf.len() {
                        match socket.write(&buf[pos..]) {
                            Ok(0) => {
                                fatal = true;
                                break;
                            }
                            Ok(n) => {
                                pos += n;
                                let now = Instant::now();
                                last_progress = now;
                                if let Ok(mut q) = worker_shared.0.lock() {
                                    q.last_progress = now;
                                }
                            }
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    ErrorKind::WouldBlock
                                        | ErrorKind::TimedOut
                                        | ErrorKind::Interrupted
                                ) =>
                            {
                                if last_progress.elapsed() >= OUTBOX_STALL_TIMEOUT {
                                    fatal = true;
                                    break;
                                }
                            }
                            Err(_) => {
                                fatal = true;
                                break;
                            }
                        }
                    }

                    let (lock, cvar) = &*worker_shared;
                    if let Ok(mut q) = lock.lock() {
                        q.in_flight = false;
                        if fatal {
                            q.closed = true;
                            q.frames.clear();
                            q.pending_bytes = 0;
                        }
                        cvar.notify_all();
                    }
                    if fatal {
                        let _ = socket.shutdown(Shutdown::Both);
                        break;
                    }
                }
            })?;
        self.shared = Some(shared);
        self.worker = Some(worker);
        Ok(())
    }

    pub(super) fn flush_and_close(&mut self) {
        if let Some(shared) = self.shared.take() {
            let (lock, cvar) = &*shared;
            if let Ok(mut q) = lock.lock() {
                q.closed = true;
                cvar.notify_all();
            }
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }

    fn try_send_data(&mut self, bytes: &[u8]) -> TrySendData {
        let Some(shared) = &self.shared else {
            return if self.write_or_queue(TAG_DATA, bytes).is_ok() {
                TrySendData::Sent
            } else {
                let _ = self.socket.shutdown(Shutdown::Both);
                TrySendData::Closed
            };
        };
        let (lock, cvar) = &**shared;
        let Ok(mut q) = lock.lock() else {
            let _ = self.socket.shutdown(Shutdown::Both);
            return TrySendData::Closed;
        };
        if q.closed {
            return TrySendData::Closed;
        }
        if q.can_push(bytes.len()) {
            q.push(OutgoingFrame::Data(bytes.to_vec()));
            cvar.notify_one();
            return TrySendData::Sent;
        }
        if q.is_stalled(Instant::now()) {
            q.closed = true;
            q.frames.clear();
            q.pending_bytes = 0;
            cvar.notify_all();
            drop(q);
            let _ = self.socket.shutdown(Shutdown::Both);
            return TrySendData::Closed;
        }
        TrySendData::Full(Arc::clone(shared))
    }

    pub(super) fn send(&mut self, frame: Outgoing) -> std::io::Result<()> {
        let Some(shared) = &self.shared else {
            return match frame {
                Outgoing::Data(bytes) => self.write_or_queue(TAG_DATA, &bytes),
                Outgoing::Response(response) => {
                    let bytes = serde_json::to_vec(&response)
                        .map_err(|e| std::io::Error::new(ErrorKind::InvalidData, e))?;
                    self.write_or_queue(TAG_JSON, &bytes)
                }
            };
        };
        let frame = frame.into_frame()?;
        let frame_bytes = frame.byte_len();
        let (lock, cvar) = &**shared;
        let mut q = lock
            .lock()
            .map_err(|_| std::io::Error::other("outbox mutex poisoned"))?;
        loop {
            if q.closed {
                return Err(std::io::Error::other("subscriber closed"));
            }
            if q.can_push(frame_bytes) {
                q.push(frame);
                cvar.notify_one();
                return Ok(());
            }
            if q.is_stalled(Instant::now()) {
                q.closed = true;
                q.frames.clear();
                q.pending_bytes = 0;
                cvar.notify_all();
                drop(q);
                let _ = self.socket.shutdown(Shutdown::Both);
                return Err(std::io::Error::other("subscriber stalled"));
            }
            let (guard, _) = cvar
                .wait_timeout(q, OUTBOX_WAIT_SLICE)
                .map_err(|_| std::io::Error::other("outbox mutex poisoned"))?;
            q = guard;
        }
    }
}

impl Drop for Outbox {
    fn drop(&mut self) {
        self.flush_and_close();
    }
}

/// Reused across reads, keeping queue state private to this module.
#[derive(Default)]
pub(super) struct Delivery {
    pending: Vec<(u64, Arc<Mutex<Outbox>>, OutboxShared)>,
    dead: Vec<u64>,
}

impl Delivery {
    pub(super) fn send(
        &mut self,
        targets: &mut Vec<(u64, Arc<Mutex<Outbox>>)>,
        slice: &[u8],
    ) -> &[u64] {
        let Self { pending, dead } = self;
        pending.clear();
        dead.clear();
        // Pass 1: non-blocking push so healthy subscribers receive immediately.
        for (sid, stream) in targets.drain(..) {
            let res = stream.lock().ok().map(|mut s| s.try_send_data(slice));
            match res {
                Some(TrySendData::Sent) => {}
                Some(TrySendData::Closed) | None => dead.push(sid),
                Some(TrySendData::Full(shared)) => {
                    pending.push((sid, stream, shared));
                }
            }
        }
        // Pass 2: wait in 25 ms slices on full queues while progress continues.
        while !pending.is_empty() {
            {
                let (_, _, ref first_shared) = pending[0];
                let (lock, cvar) = &**first_shared;
                if let Ok(q) = lock.lock() {
                    let now = Instant::now();
                    if !q.closed && !q.can_push(slice.len()) && !q.is_stalled(now) {
                        let _ = cvar.wait_timeout(q, OUTBOX_WAIT_SLICE);
                    }
                }
            }
            let now = Instant::now();
            let mut idx = 0;
            while idx < pending.len() {
                let (sid, stream, shared) = &pending[idx];
                let (lock, cvar) = &**shared;
                let mut remove = false;
                let mut is_dead = false;
                if let Ok(mut q) = lock.lock() {
                    if q.closed {
                        is_dead = true;
                        remove = true;
                    } else if q.can_push(slice.len()) {
                        q.push(OutgoingFrame::Data(slice.to_vec()));
                        cvar.notify_one();
                        remove = true;
                    } else if q.is_stalled(now) {
                        q.closed = true;
                        q.frames.clear();
                        q.pending_bytes = 0;
                        cvar.notify_all();
                        is_dead = true;
                        remove = true;
                    }
                } else {
                    is_dead = true;
                    remove = true;
                }
                if is_dead {
                    if let Ok(s) = stream.lock() {
                        let _ = s.socket.shutdown(Shutdown::Both);
                    }
                    dead.push(*sid);
                }
                if remove {
                    pending.swap_remove(idx);
                } else {
                    idx += 1;
                }
            }
        }

        dead
    }
}
