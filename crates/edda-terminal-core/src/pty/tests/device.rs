use super::*;
use std::io::{self, Write};
use std::sync::{atomic::Ordering, mpsc};

struct Replies(mpsc::Sender<Vec<u8>>);
impl Write for Replies {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.send(data.to_vec()).unwrap();
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn pane(palette: &TerminalPalette) -> (PtySession, mpsc::Receiver<Vec<u8>>) {
    let (wake_tx, _) = async_channel::bounded(1);
    let (tx, rx) = mpsc::channel();
    let session = PtySession::spawn_virtual(
        "vt".into(),
        TerminalSize {
            cols: 40,
            rows: 4,
            cell_w: 8,
            cell_h: 16,
        },
        8,
        Box::new(Replies(tx)),
        PtyEvents {
            wake_tx,
            palette: palette.clone(),
        },
    )
    .unwrap();
    (session, rx)
}

fn read(rx: &mpsc::Receiver<Vec<u8>>) -> String {
    String::from_utf8(rx.recv_timeout(Duration::from_secs(2)).unwrap()).unwrap()
}

#[test]
fn queries_follow_the_theme_but_overrides_are_per_terminal() {
    let palette = TerminalPalette::default();
    palette.update(0x102030, 0xab126f, 0x123456, u32::from);
    let (a, ar) = pane(&palette);
    let (b, br) = pane(&palette);
    a.feed_output(b"\x1b]4;1;?\x1b\\\x1b]10;?;?;?\x07");
    assert_eq!(read(&ar), "\x1b]4;1;rgb:0000/0000/0101\x1b\\");
    assert_eq!(read(&ar), "\x1b]10;rgb:1010/2020/3030\x07");
    assert_eq!(read(&ar), "\x1b]11;rgb:abab/1212/6f6f\x07");
    assert_eq!(read(&ar), "\x1b]12;rgb:1212/3434/5656\x07");
    a.feed_output(b"\x1b]11;#abcdef\x07");
    palette.update(0x112233, 0x0000ff, 0x999999, u32::from);
    b.feed_output(b"\x1b]11;?\x07");
    assert_eq!(read(&br), "\x1b]11;rgb:0000/0000/ffff\x07");
    a.feed_output(b"\x1b]11;?\x07\x1b]111\x07\x1b]11;?\x07");
    assert_eq!(read(&ar), "\x1b]11;rgb:abab/cdcd/efef\x07");
    assert_eq!(read(&ar), "\x1b]11;rgb:0000/0000/ffff\x07");
}

#[test]
fn resize_and_replay_preserve_query_order_without_stale_replies() {
    let palette = TerminalPalette::default();
    palette.update(0x102030, 0, 0, |_| 0);
    let (mut pane, rx) = pane(&palette);
    pane.feed_output(b"\x1b[14t");
    assert_eq!(read(&rx), "\x1b[4;64;320t");
    pane.listener.replaying.store(true, Ordering::Release);
    pane.feed_output(b"\x1b]10;?\x07\x1b[14t");
    pane.listener.replaying.store(false, Ordering::Release);
    assert!(pane.resize(100, 30, 9, 17));
    pane.feed_output(b"\x1b[14t\x1b]10;?\x07\x1b[5n");
    assert_eq!(read(&rx), "\x1b[4;510;900t");
    assert_eq!(read(&rx), "\x1b]10;rgb:1010/2020/3030\x07");
    assert_eq!(read(&rx), "\x1b[0n");
    assert!(rx.try_recv().is_err());
}
