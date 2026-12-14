//! One FIFO per PTY. Only the worker touches the potentially blocking OS writer.
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};

type Master = std::sync::Mutex<Box<dyn portable_pty::MasterPty + Send>>;
#[cfg(unix)]
type Remote = Arc<std::sync::Mutex<std::os::unix::net::UnixStream>>;

enum ReplyRoute {
    Direct,
    #[cfg(unix)]
    Local(std::sync::Weak<Master>),
    #[cfg(unix)]
    Remote(Remote),
}

impl ReplyRoute {
    fn send(&self, sink: &mut dyn Write, bytes: &[u8]) -> io::Result<()> {
        #[cfg(unix)]
        match self {
            Self::Local(master) => {
                // Check at delivery time. A TUI may already have restored the shell's
                // echo mode while its last device queries were still queued.
                let Some(master) = master.upgrade() else { return Ok(()) };
                if let Ok(pty) = master.lock()
                    && let Some(attrs) = pty.get_termios()
                    && attrs.local_flags.bits() & libc::ECHO != 0
                {
                    return Ok(());
                }
            }
            Self::Remote(stream) => {
                use crate::daemon::protocol::{ClientReq, write_json};
                let mut stream = stream.lock().map_err(|_| io::Error::other("daemon writer poisoned"))?;
                let text = String::from_utf8_lossy(bytes).into_owned();
                return write_json(&mut *stream, &ClientReq::DeviceReply { text });
            }
            Self::Direct => {}
        }
        sink.write_all(bytes)
    }
}

enum Request {
    Input(Arc<[u8]>, bool),
    #[cfg(unix)]
    Control(Box<dyn FnOnce() + Send>),
}

#[derive(Clone)]
pub(crate) struct PtyWriter {
    tx: mpsc::Sender<Request>,
    pending: Arc<AtomicUsize>,
    failed: Arc<AtomicBool>,
    wake: Option<async_channel::Sender<()>>,
}

// Account for tiny key events too. Reserve room for keys while the worker wakes
// up, even for a single paste larger than the normal queue budget.
const QUEUE_BYTES: usize = 32 * 1024 * 1024;

fn queue_cost(bytes: &[u8]) -> usize {
    bytes.len().clamp(256, QUEUE_BYTES - 64 * 1024)
}

impl PtyWriter {
    pub fn start(
        sink: Box<dyn Write + Send>,
        wake: async_channel::Sender<()>,
    ) -> Result<Self, String> {
        Self::start_worker(sink, Some(wake), ReplyRoute::Direct)
    }

    pub(crate) fn for_master(
        sink: Box<dyn Write + Send>,
        wake: Option<async_channel::Sender<()>>,
        master: &Arc<Master>,
    ) -> Result<Self, String> {
        #[cfg(unix)]
        let route = ReplyRoute::Local(Arc::downgrade(master));
        #[cfg(not(unix))]
        let route = { let _ = master; ReplyRoute::Direct };
        Self::start_worker(sink, wake, route)
    }

    #[cfg(unix)]
    pub(crate) fn for_remote(
        sink: Box<dyn Write + Send>,
        wake: async_channel::Sender<()>,
        stream: Option<Remote>,
    ) -> Result<Self, String> {
        let route = stream.map_or(ReplyRoute::Direct, ReplyRoute::Remote);
        Self::start_worker(sink, Some(wake), route)
    }

    fn start_worker(
        mut sink: Box<dyn Write + Send>,
        wake: Option<async_channel::Sender<()>>,
        replies: ReplyRoute,
    ) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel();
        let writer = Self {
            tx,
            pending: Arc::default(),
            failed: Arc::default(),
            wake,
        };
        let pending = writer.pending.clone();
        let failed = writer.failed.clone();
        let notify = writer.wake.clone();
        std::thread::Builder::new()
            .name("edda-pty-writer".into())
            .spawn(move || {
                while let Ok(request) = rx.recv() {
                    match request {
                        Request::Input(bytes, reply) => {
                            // The in-flight write no longer occupies queue capacity.
                            pending.fetch_sub(queue_cost(&bytes), Ordering::Relaxed);
                            let result = if reply {
                                replies.send(&mut sink, &bytes)
                            } else {
                                sink.write_all(&bytes)
                            }.and_then(|_| sink.flush());
                            if result.is_err() {
                                failed.store(true, Ordering::Release);
                                if let Some(notify) = &notify {
                                    let _ = notify.try_send(());
                                }
                                break;
                            }
                        }
                        #[cfg(unix)]
                        Request::Control(run) => run(),
                    }
                }
            })
            .map_err(|e| format!("spawn PTY writer failed: {e}"))?;
        Ok(writer)
    }

    pub fn input(&self, bytes: Arc<[u8]>) -> io::Result<()> {
        self.enqueue(bytes, false)
    }

    pub fn device_reply(&self, bytes: Arc<[u8]>) -> io::Result<()> {
        self.enqueue(bytes, true)
    }

    fn enqueue(&self, bytes: Arc<[u8]>, reply: bool) -> io::Result<()> {
        let cost = queue_cost(&bytes);
        let reserved = self
            .pending
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n + cost <= QUEUE_BYTES).then_some(n + cost)
            });
        if reserved.is_ok() && self.tx.send(Request::Input(bytes, reply)).is_ok() {
            return Ok(());
        }
        if reserved.is_ok() {
            self.pending.fetch_sub(cost, Ordering::Relaxed);
        }
        self.failed.store(true, Ordering::Release);
        if let Some(wake) = &self.wake {
            let _ = wake.try_send(());
        }
        Err(io::Error::other("PTY input queue full or disconnected"))
    }

    pub fn take_failure(&self) -> bool {
        self.failed.swap(false, Ordering::AcqRel)
    }

    #[cfg(unix)]
    pub fn control(&self, run: impl FnOnce() + Send + 'static) {
        let _ = self.tx.send(Request::Control(Box::new(run)));
    }
}

// tmux gateways use the same queue as the keyboard and terminal responses.
impl Write for PtyWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.input(buf.into())?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    struct PausedSink {
        release: mpsc::Receiver<()>,
        output: mpsc::Sender<Vec<u8>>,
    }

    impl Write for PausedSink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.release.recv_timeout(Duration::from_secs(2)).unwrap();
            self.output.send(buf.to_vec()).unwrap();
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn queue_rejects_whole_requests_and_reports_failure() {
        let (tx, rx) = mpsc::channel();
        let (wake, events) = async_channel::bounded(1);
        let writer = PtyWriter {
            tx,
            pending: Arc::new(AtomicUsize::new(QUEUE_BYTES - 256)),
            failed: Arc::default(),
            wake: Some(wake),
        };
        assert!(writer.input(vec![1; 257].into()).is_err());
        assert!(events.try_recv().is_ok());
        assert!(writer.take_failure());
        assert!(!writer.take_failure());
        assert!(rx.try_recv().is_err());
        writer.input(vec![1; 256].into()).unwrap();
        assert!(matches!(rx.try_recv(), Ok(Request::Input(bytes, false)) if bytes.len() == 256));
    }

    #[test]
    fn mouse_motion_and_drag_stay_inside_the_terminal_grid() {
        let (resume, release) = mpsc::channel();
        let (output, received) = mpsc::channel();
        let (wake, _) = async_channel::bounded(1);
        let sink = PausedSink { release, output };
        let session = crate::pty::PtySession::spawn_virtual(
            "mouse".into(), 27, 12, 8, 16, 100, Box::new(sink), wake,
        ).unwrap();
        session.feed_output(b"\x1b[?1002h\x1b[?1006h");
        assert!(!session.mouse_motion_active());
        session.feed_output(b"\x1b[?1003h");
        assert!(session.mouse_motion_active());
        for (button, expected) in [(3, b"\x1b[<35;27;12M"), (0, b"\x1b[<32;27;12M")] {
            session.send_mouse_event(button, 45, 99, true, true, false, false, false);
            resume.send(()).unwrap();
            assert_eq!(received.recv_timeout(Duration::from_secs(2)).unwrap(), expected);
        }
    }

    #[test]
    fn blocked_writer_does_not_block_paste_or_reorder_keys() {
        let (resume, release) = mpsc::channel();
        let (output, received) = mpsc::channel();
        let (wake, _) = async_channel::bounded(1);
        let sink = PausedSink { release, output };
        let session = crate::pty::PtySession::spawn_virtual(
            "writer".into(),
            80,
            24,
            8,
            16,
            100,
            Box::new(sink),
            wake,
        )
        .unwrap();
        session.feed_output(b"\x1b[?2004h");
        let text = "a".repeat(65536);
        session.write_paste(&text);
        session.write_input(b"b");
        resume.send(()).unwrap();
        resume.send(()).unwrap();
        let timeout = Duration::from_secs(2);
        assert_eq!(
            received.recv_timeout(timeout).unwrap(),
            format!("\x1b[200~{text}\x1b[201~").as_bytes()
        );
        assert_eq!(received.recv_timeout(timeout).unwrap(), b"b");
    }
}
