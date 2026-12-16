//! Comprehensive unit tests for DECSCUSR, underlines (SGR 58), OSC 7, OSC 9;4, and OSC 8/links.

use std::io::sink;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Instant;

use rio_vt::ansi::CursorShape;
use rio_vt::crosswords::Crosswords;
use rio_vt::crosswords::pos::Line;
use rio_vt::event::{EventListener, RioEvent, WindowId};
use rio_vt::performer::handler::Processor;

use super::extract::{extract_line, make_crosswords_size};
use super::osc133::{Osc133State, OscStreamScanner};
use super::*;

struct DummyListener;
impl EventListener for DummyListener {
    fn send_event(&self, _event: RioEvent, _window: WindowId) {}
}

fn spawn_test_virtual() -> PtySession {
    let (tx, _rx) = async_channel::unbounded();
    PtySession::spawn_virtual(
        "test".to_owned(),
        crate::pty::TerminalSize {
            cols: 80,
            rows: 10,
            cell_w: 8,
            cell_h: 16,
        },
        100,
        Box::new(sink()),
        tx,
    )
    .unwrap()
}

#[test]
fn decscusr_updates_cursor_shape_and_blinking_in_snapshot() {
    let session = spawn_test_virtual();
    let cases = [
        (b"\x1b[1 q".as_slice(), TermCursorShape::Block, true),
        (b"\x1b[2 q".as_slice(), TermCursorShape::Block, false),
        (b"\x1b[3 q".as_slice(), TermCursorShape::Underline, true),
        (b"\x1b[4 q".as_slice(), TermCursorShape::Underline, false),
        (b"\x1b[5 q".as_slice(), TermCursorShape::Beam, true),
        (b"\x1b[6 q".as_slice(), TermCursorShape::Beam, false),
        (b"\x1b[0 q".as_slice(), TermCursorShape::Block, false),
    ];

    for (seq, expected_shape, expected_blink) in cases {
        session.feed_output(seq);
        let snap = session.snapshot();
        assert_eq!(snap.cursor_shape, expected_shape);
        assert_eq!(snap.cursor_blinking, expected_blink);
    }
}

#[test]
fn extract_line_preserves_underline_kinds_sgr58_colors_and_trailing_spaces() {
    let cw_size = make_crosswords_size(60, 4, 480, 64, 8, 16);
    let mut term = Crosswords::new(
        cw_size,
        CursorShape::Block,
        DummyListener,
        WindowId::from(0),
        0,
        100,
    );
    let mut parser = Processor::default();
    parser.advance(
        &mut term,
        b"\x1b[4:1mS\x1b[4:2mD\x1b[4:3;58;2;255;10;20mC\x1b[4:4;58;5;214mT\x1b[4:5;59mA\x1b[0m\r\n\
          err\x1b[4:3;58;2;255;0;0m   \x1b[0m",
    );

    let row0 = extract_line(&term, Line(0), 60);
    assert_eq!(row0.spans.len(), 5);
    assert_eq!(row0.spans[0].underline, TermUnderline::Single);
    assert_eq!(row0.spans[0].underline_color, None);
    assert_eq!(row0.spans[1].underline, TermUnderline::Double);
    assert_eq!(row0.spans[2].underline, TermUnderline::Curly);
    assert_eq!(
        row0.spans[2].underline_color,
        Some(TermColor::Rgb(255, 10, 20))
    );
    assert_eq!(row0.spans[3].underline, TermUnderline::Dotted);
    assert_eq!(row0.spans[3].underline_color, Some(TermColor::Ansi(214)));
    assert_eq!(row0.spans[4].underline, TermUnderline::Dashed);
    assert_eq!(row0.spans[4].underline_color, None);

    // Trailing underlined spaces (e.g. Neovim diagnostics at end-of-line) must not be trimmed.
    let row1 = extract_line(&term, Line(1), 60);
    assert_eq!(row1.plain_text(), "err   ");
    assert_eq!(row1.spans.len(), 2);
    assert_eq!(row1.spans[1].text, "   ");
    assert_eq!(row1.spans[1].underline, TermUnderline::Curly);
    assert_eq!(
        row1.spans[1].underline_color,
        Some(TermColor::Rgb(255, 0, 0))
    );
}

#[test]
fn osc7_tracks_local_windows_and_remote_ssh_in_session() {
    let session = spawn_test_virtual();

    session.feed_output(b"\x1b]7;file://localhost/tmp/my%20workspace\x07");
    assert_eq!(
        session.current_cwd(),
        Some(PathBuf::from("/tmp/my workspace"))
    );
    assert_eq!(session.display_cwd().as_deref(), Some("/tmp/my workspace"));
    let snap = session.snapshot();
    assert_eq!(snap.title, "my workspace");
    assert_eq!(
        snap.osc7,
        Some(Osc7Location {
            host: None,
            path: "/tmp/my workspace".to_owned(),
            is_remote: false,
        })
    );

    // Windows drive path emitted via OSC 7 normalizes `/C:/...` -> `C:/...` on all platforms.
    session.feed_output(b"\x1b]7;file:///C:/Users/alice/code\x07");
    assert_eq!(
        session.current_cwd(),
        Some(PathBuf::from("C:/Users/alice/code"))
    );

    // Remote SSH host must be preserved (never dropped by rio-vt) and shown as host:path / host:base.
    session.feed_output(b"\x1b]7;file://ssh-prod-01.internal/srv/api\x07");
    let remote_snap = session.snapshot();
    assert_eq!(
        remote_snap.osc7,
        Some(Osc7Location {
            host: Some("ssh-prod-01.internal".to_owned()),
            path: "/srv/api".to_owned(),
            is_remote: true,
        })
    );
    assert_eq!(
        session.display_cwd().as_deref(),
        Some("ssh-prod-01.internal:/srv/api")
    );
    assert_eq!(remote_snap.title, "ssh-prod-01.internal:api");
    assert_eq!(session.current_cwd(), None);

    // Empty payload clears stored OSC 7 location.
    session.feed_output(b"\x1b]7;\x07");
    assert_eq!(session.osc7_location(), None);
}

#[test]
fn osc9_4_progress_and_same_chunk_osc133_ordering() {
    let session = spawn_test_virtual();

    // Standalone 9;4 states 1..4 and 0 + clamping.
    session.feed_output(b"\x1b]9;4;1;45\x07");
    assert_eq!(session.progress(), Some(ProgressStatus::Set(45)));
    assert_eq!(session.snapshot().progress, Some(ProgressStatus::Set(45)));

    session.feed_output(b"\x1b]9;4;2;150\x07");
    assert_eq!(session.progress(), Some(ProgressStatus::Error(100)));

    session.feed_output(b"\x1b]9;4;3\x07");
    assert_eq!(session.progress(), Some(ProgressStatus::Indeterminate));

    session.feed_output(b"\x1b]9;4;4;60\x07");
    assert_eq!(session.progress(), Some(ProgressStatus::Pause(60)));

    // 133;D when command_running was false must NOT wipe standalone progress.
    session.feed_output(b"\x1b]133;D;0\x07");
    assert_eq!(session.progress(), Some(ProgressStatus::Pause(60)));

    // Same-chunk ordering: 133;C -> 9;4;1;100 -> 133;D;0 MUST clear progress to None.
    session.feed_output(b"\x1b]133;C\x07building...\x1b]9;4;1;100\x07\x1b]133;D;0\x07");
    assert_eq!(session.progress(), None);
    assert_eq!(session.snapshot().progress, None);

    // Reverse order in same chunk: 133;D;0 clears previous run, then 9;4;1;25 sets 25%.
    session.feed_output(b"\x1b]133;C\x07\x1b]9;4;1;90\x07\x1b]133;D;0\x07\x1b]9;4;1;25\x07");
    assert_eq!(session.progress(), Some(ProgressStatus::Set(25)));

    // Explicit clear via 9;4;0.
    session.feed_output(b"\x1b]9;4;0\x07");
    assert_eq!(session.progress(), None);

    // Exited session always forces snapshot.progress = None.
    session.feed_output(b"\x1b]9;4;1;80\x07");
    assert_eq!(session.progress(), Some(ProgressStatus::Set(80)));
    session.exited.store(true, Ordering::Release);
    assert_eq!(session.snapshot().progress, None);
}

#[test]
fn osc_scanner_enforces_4k_cap_without_corrupting_stream() {
    let mut scanner = OscStreamScanner::default();
    let mut st = Osc133State::default();
    let mut prog = None;
    let mut osc7 = None;

    let mut payload = Vec::from(b"\x1b]7;file://localhost/".as_slice());
    payload.extend(std::iter::repeat_n(b'a', 5000));
    payload.push(0x07);
    payload.extend_from_slice(b"\x1b]9;4;1;77\x07");

    scanner.feed(
        &payload,
        &mut st,
        &mut prog,
        &mut osc7,
        None,
        Instant::now(),
    );
    assert_eq!(osc7, None, "oversized OSC payload must be discarded");
    assert_eq!(prog, Some(ProgressStatus::Set(77)));
}

#[test]
fn local_mockup_links_support_osc8_labels_and_plain_file_urls() {
    let session = spawn_test_virtual();
    session.feed_output(
        b"\x1b]8;id=demo;file:///tmp/Cynamon.html\x1b\\Abrir mockup\x1b]8;;\x1b\\\r\nfile:///tmp/My%20Mockup.html",
    );
    assert_eq!(
        session.url_at(0, 7).as_deref(),
        Some("file:///tmp/Cynamon.html")
    );
    assert_eq!(
        session.url_at(1, 10).as_deref(),
        Some("file:///tmp/My%20Mockup.html")
    );
    assert_eq!(session.url_at(0, 13), None);
}

#[test]
fn link_at_detects_osc8_urls_and_file_line_cols() {
    let session = spawn_test_virtual();
    session.feed_output(
        b"see \x1b]8;;https://edda.dev/docs\x07docs\x1b]8;;\x07 and src/pty/links.rs:42:5:\r\n\
          at 12:45:19 check https://example.org/a",
    );

    // OSC 8 spans cols 4..8 ("docs").
    assert_eq!(
        session.link_at(0, 5),
        Some(DetectedLink::Url {
            url: "https://edda.dev/docs".to_owned(),
            start_col: 4,
            end_col: 8,
        })
    );
    assert_eq!(
        session.url_at(0, 5).as_deref(),
        Some("https://edda.dev/docs")
    );

    // FileLine `src/pty/links.rs:42:5` starts at col 13 ("see docs and " = 13).
    assert_eq!(
        session.link_at(0, 15),
        Some(DetectedLink::FileLine {
            path: "src/pty/links.rs".to_owned(),
            line: 42,
            col: Some(5),
            start_col: 13,
            end_col: 34,
        })
    );

    // Clock `12:45:19` on row 1 must not match as FileLine, while URL does.
    assert_eq!(session.link_at(1, 5), None);
    assert_eq!(
        session.link_at(1, 20),
        Some(DetectedLink::Url {
            url: "https://example.org/a".to_owned(),
            start_col: 18,
            end_col: 39,
        })
    );

    // Regression: trailing period on FileLine, file:// exclusion, and balanced parens in URLs.
    let session2 = spawn_test_virtual();
    session2.feed_output(
        b"See src/foo.rs:42. and file:///tmp/foo.rs:42\r\n(https://en.wikipedia.org/wiki/Rust_(lang))",
    );
    assert_eq!(
        session2.link_at(0, 6),
        Some(DetectedLink::FileLine {
            path: "src/foo.rs".to_owned(),
            line: 42,
            col: None,
            start_col: 4,
            end_col: 17,
        })
    );
    assert_eq!(session2.link_at(0, 28), None);
    assert_eq!(
        session2.link_at(1, 5),
        Some(DetectedLink::Url {
            url: "https://en.wikipedia.org/wiki/Rust_(lang)".to_owned(),
            start_col: 1,
            end_col: 42,
        })
    );

    // Regression: OSC 7 percent-encoded %, #, ?, and spaces round-trip cleanly.
    session2.feed_output(b"\x1b]7;file://localhost/tmp/a%20b%25%23%3Fdir\x07");
    assert_eq!(
        session2.current_cwd(),
        Some(PathBuf::from("/tmp/a b%#?dir"))
    );
}

#[test]
fn zwj_and_vs16_emojis_keep_link_at_and_search_all_columns_aligned() {
    use unicode_width::UnicodeWidthStr;

    let session = spawn_test_virtual();
    session.feed_output("\x1b[?2027h👨‍👩‍👧‍👦 https://edda.dev\r\n❤️ src/main.rs:10".as_bytes());

    let zwj_prefix_w = "👨‍👩‍👧‍👦 ".width();
    let url_end = zwj_prefix_w + "https://edda.dev".len();
    assert_eq!(
        session.link_at(0, zwj_prefix_w + 2),
        Some(DetectedLink::Url {
            url: "https://edda.dev".to_owned(),
            start_col: zwj_prefix_w,
            end_col: url_end,
        })
    );

    let vs16_prefix_w = "❤️ ".width();
    let file_end = vs16_prefix_w + "src/main.rs:10".len();
    assert_eq!(
        session.link_at(1, vs16_prefix_w + 2),
        Some(DetectedLink::FileLine {
            path: "src/main.rs".to_owned(),
            line: 10,
            col: None,
            start_col: vs16_prefix_w,
            end_col: file_end,
        })
    );

    let req = std::sync::Arc::new(());
    let handle = session.term_handle(&req);
    let url_hits = handle.search_all("edda", true, None);
    let edda_start = zwj_prefix_w + "https://".len();
    assert_eq!(url_hits.len(), 1);
    assert_eq!(
        (url_hits[0].start_col, url_hits[0].end_col),
        (edda_start, edda_start + 4)
    );

    let file_hits = handle.search_all("main.rs", true, None);
    let main_start = vs16_prefix_w + "src/".len();
    assert_eq!(file_hits.len(), 1);
    assert_eq!(
        (file_hits[0].start_col, file_hits[0].end_col),
        (main_start, main_start + 7)
    );
}
