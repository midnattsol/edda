use std::io::{self, Write};
use std::sync::mpsc;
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
fn mouse_motion_and_drag_stay_inside_the_terminal_grid() {
    let (resume, release) = mpsc::channel();
    let (output, received) = mpsc::channel();
    let (wake, _) = async_channel::bounded(1);
    let sink = PausedSink { release, output };
    let session = crate::pty::PtySession::spawn_virtual(
        "mouse".into(),
        crate::pty::TerminalSize {
            cols: 27,
            rows: 12,
            cell_w: 8,
            cell_h: 16,
        },
        100,
        Box::new(sink),
        wake,
    )
    .unwrap();
    session.feed_output(b"\x1b[?1002h\x1b[?1006h");
    assert!(!session.mouse_motion_active());
    session.feed_output(b"\x1b[?1003h");
    assert!(session.mouse_motion_active());
    for (button, expected) in [(3, b"\x1b[<35;27;12M"), (0, b"\x1b[<32;27;12M")] {
        session.send_mouse_event(
            button,
            45,
            99,
            true,
            true,
            crate::pty::MouseModifiers {
                shift: false,
                alt: false,
                ctrl: false,
            },
        );
        resume.send(()).unwrap();
        assert_eq!(
            received.recv_timeout(Duration::from_secs(2)).unwrap(),
            expected
        );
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
        crate::pty::TerminalSize {
            cols: 80,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
        },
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
