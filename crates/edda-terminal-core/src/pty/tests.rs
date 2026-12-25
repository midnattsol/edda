//! Unit tests for PTY snapshot extraction, OSC 133, Agent Radar, and URL detection.

use std::time::{Duration, Instant};

use rio_vt::ansi::CursorShape;
use rio_vt::crosswords::Crosswords;
use rio_vt::crosswords::pos::Line;
use rio_vt::event::{EventListener, RioEvent, WindowId};
use rio_vt::performer::handler::Processor;

use super::extract::{extract_line, make_crosswords_size, normalize_size};
use super::frame::{
    BURST_SETTLE_MS, ERASE_GRACE_MS, FULL_ERASE_MS, MAX_COALESCE_MS, REDRAW_GRACE_MS,
};
use super::osc133::{Osc133State, OscStreamScanner};
use super::query::{
    extract_last_command_block_from_lines, extract_plain_line, filter_lines,
    recent_plain_text_locked,
};
use super::radar::{SyncTiming, detect_needs_input};
use super::*;

struct DummyListener;
impl EventListener for DummyListener {
    fn send_event(&self, _event: RioEvent, _window: WindowId) {}
}

#[test]
fn extracts_url_at_column() {
    let line = "see https://github.com/raphamorim/rio, thanks!";
    assert_eq!(
        find_url_at_col(line, 10).as_deref(),
        Some("https://github.com/raphamorim/rio")
    );
    assert_eq!(find_url_at_col(line, 1), None);

    // Wide CJK chars occupy 2 display columns each: "中文 " = 5 cols, URL starts at col 5.
    let wide_line = "中文 https://example.com/a";
    assert_eq!(find_url_at_col(wide_line, 4), None);
    assert_eq!(
        find_url_at_col(wide_line, 5).as_deref(),
        Some("https://example.com/a")
    );
}

#[test]
fn agent_radar_rearms_substantial_work_after_acknowledge_mid_stream() {
    let mut t = SyncTiming::default();
    let t0 = Instant::now();
    t.record_output(t0);
    t.record_output(t0 + Duration::from_millis(400));
    // User focuses tab mid-stream: acknowledge resets work_started_at.
    t.acknowledge();
    assert!(!t.substantial_work);
    // Output continues within WORKING_WINDOW_MS; burst must re-arm and reach substantial_work.
    t.record_output(t0 + Duration::from_millis(500));
    t.record_output(t0 + Duration::from_millis(1_000));
    t.record_output(t0 + Duration::from_millis(1_500));
    t.record_output(t0 + Duration::from_millis(1_800));
    assert!(
        t.substantial_work,
        "continuous stream after acknowledge must re-arm substantial_work"
    );
}

#[test]
fn extract_line_trims_blank_lines_and_coalesces_styles() {
    let cw_size = make_crosswords_size(40, 4, 320, 64, 8, 16);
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
        b"hello \x1b[1;31mred\x1b[0m   \r\n\x1b[42m  \x1b[0m",
    );

    // Row 0: "hello " (default) + "red" (bold red), trailing default spaces trimmed.
    let row0 = extract_line(&term, Line(0), 40);
    assert_eq!(row0.plain_text(), "hello red");
    assert_eq!(row0.spans.len(), 2);
    assert!(!row0.spans[0].bold);
    assert!(row0.spans[1].bold);
    assert_eq!(row0.spans[1].text, "red");

    // Row 1: trailing spaces WITH green background must be preserved.
    let row1 = extract_line(&term, Line(1), 40);
    assert_eq!(row1.spans.len(), 1);
    assert_eq!(row1.spans[0].text, "  ");
    assert!(row1.spans[0].bg.is_some());

    // Row 2: completely blank row produces zero spans.
    let row2 = extract_line(&term, Line(2), 40);
    assert!(row2.spans.is_empty());

    let mut plain = String::new();
    extract_plain_line(&term, Line(0), 40, &mut plain);
    assert_eq!(plain, "hello red");
}

#[test]
fn normalize_size_clamps_bounds() {
    let (cols, rows, cw, ch, wpx, hpx) = normalize_size(2, 1, 1, 2);
    assert_eq!((cols, rows, cw, ch, wpx, hpx), (10, 4, 4, 8, 40, 32));
}

#[test]
fn last_work_duration_resets_cleanly_after_acknowledge() {
    let mut t = SyncTiming::default();
    assert_eq!(t.last_work_duration_secs(), 0);
    let t0 = Instant::now();
    t.record_output(t0);
    for step in 1..=6 {
        t.record_output(t0 + Duration::from_millis(step * 400));
    }
    assert_eq!(t.last_work_duration_secs(), 2);
    t.acknowledge();
    assert_eq!(t.last_work_duration_secs(), 0);
    assert!(!t.substantial_work);
}

#[test]
fn filter_lines_and_recent_plain_text_handle_blank_viewport_and_bounds() {
    let cw_size = make_crosswords_size(40, 20, 320, 320, 8, 16);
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
        b"ERROR one\r\ninfo line\r\n\x1b[31merror two\x1b[0m\r\nError THREE",
    );

    // Even though rows 4..20 are blank, recent_plain_text(3) must return the last 3 non-blank lines.
    let recent = recent_plain_text_locked(&term, 3);
    assert_eq!(recent, "info line\nerror two\nError THREE");

    // Bounded filter_lines keeps the most recent `max_lines` matches and preserves ANSI styles.
    let term = std::sync::Mutex::new(term);
    let (matched, total_non_empty) = filter_lines(&term, "  ERROR ", None, 2, || false);
    assert_eq!(total_non_empty, 4);
    assert_eq!(matched.len(), 2);
    assert_eq!(matched[0].plain_text(), "error two");
    assert_eq!(matched[0].spans[0].fg, TermColor::Ansi(1));
    assert_eq!(matched[1].plain_text(), "Error THREE");

    // Regex mode supports patterns like alternation.
    let re = regex::RegexBuilder::new("error (one|three)")
        .case_insensitive(true)
        .build()
        .unwrap();
    let (re_matched, _) = filter_lines(&term, "error (one|three)", Some(&re), 10, || false);
    assert_eq!(re_matched.len(), 2);
    assert_eq!(re_matched[0].plain_text(), "ERROR one");
    assert_eq!(re_matched[1].plain_text(), "Error THREE");
}

#[test]
fn extract_last_command_block_ignores_cleared_history_and_wrapped_clocks() {
    // Cleared screen with only an empty prompt must NOT resurrect old scrollback commands.
    let history = vec![
        "> ll".to_owned(),
        "total 100K".to_owned(),
        "~".to_owned(),
        "                     12:4".to_owned(),
        "5:19".to_owned(),
        ">".to_owned(),
    ];
    let cleared_screen = vec![
        "~                     12:45:29".to_owned(),
        ">".to_owned(),
        String::new(),
    ];
    assert_eq!(
        extract_last_command_block_from_lines(history, cleared_screen),
        ""
    );

    // Normal screen with wrapped clock above trailing prompt strips all prompt noise.
    let screen = vec![
        "~                     12:45:29".to_owned(),
        "> free".to_owned(),
        "Mem: 100 50".to_owned(),
        String::new(),
        "~".to_owned(),
        "                     12:4".to_owned(),
        "5:36".to_owned(),
        ">".to_owned(),
    ];
    assert_eq!(
        extract_last_command_block_from_lines(Vec::new(), screen),
        "> free\nMem: 100 50"
    );
}

#[test]
fn osc133_scanner_tracks_command_lifecycle_and_exit_code() {
    let mut scanner = OscStreamScanner::default();
    let mut st = Osc133State::default();
    let mut prog = None;
    let mut osc7 = None;
    let t0 = Instant::now();

    scanner.feed(
        b"\x1b]133;A\x07prompt\x1b]133;B\x07cmd\x1b]133;C\x07",
        &mut st,
        &mut prog,
        &mut osc7,
        None,
        t0,
    );
    assert!(st.command_running);
    assert_eq!(st.last_exit_code, None);

    scanner.feed(
        b"output\r\n\x1b]133;D;127\x1b\\",
        &mut st,
        &mut prog,
        &mut osc7,
        None,
        t0 + Duration::from_secs(2),
    );
    assert!(!st.command_running);
    assert_eq!(st.last_exit_code, Some(127));
}

#[test]
fn detects_interactive_approval_and_password_prompts() {
    let make_line = |text: &str| TermLine {
        wrapped: false,
        spans: vec![TermSpan {
            text: text.to_owned(),
            fg: TermColor::DefaultFg,
            ..Default::default()
        }]
        .into(),
    };

    assert_eq!(
        detect_needs_input(&[make_line("Do you want to continue? [Y/n]")]),
        Some(InputHint::Confirmation)
    );
    assert_eq!(
        detect_needs_input(&[make_line("[sudo] password for user:")]),
        Some(InputHint::Password)
    );
    assert_eq!(
        detect_needs_input(&[make_line("total 100K"), make_line("drwxr-xr-x 2 user")]),
        None
    );
}

#[test]
fn kitty_chunked_rgb24_frame_updates_and_retires_texture() {
    let (tx, _rx) = async_channel::bounded(16);
    let session = PtySession::spawn_virtual(
        "arcade".to_owned(),
        crate::pty::TerminalSize {
            cols: 80,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
        },
        100,
        Box::new(std::io::sink()),
        tx,
    )
    .unwrap();
    // Enter alt-screen and transmit a chunked 64x40 RGB24 frame (`edda-arcade` format).
    session.feed_output(b"\x1b[?1049h\x1b[?25l\x1b[>11u\x1b[2J\x1b[H");
    let build_frame = |fill: u8| -> Vec<u8> {
        const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let rgb = vec![fill; 64 * 40 * 3];
        let mut b64 = Vec::with_capacity((rgb.len() / 3) * 4);
        for c in rgb.as_chunks::<3>().0 {
            let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
            b64.push(B64[((n >> 18) & 63) as usize]);
            b64.push(B64[((n >> 12) & 63) as usize]);
            b64.push(B64[((n >> 6) & 63) as usize]);
            b64.push(B64[(n & 63) as usize]);
        }
        let mut out = b"\x1b[2;2H".to_vec();
        let mut off = 0;
        let mut first = true;
        while off < b64.len() {
            let end = (off + 4096).min(b64.len());
            let more = u8::from(end < b64.len());
            if first {
                out.extend_from_slice(
                    format!("\x1b_Ga=T,f=24,s=64,v=40,c=78,r=22,C=1,i=1,p=1,q=2,m={more};")
                        .as_bytes(),
                );
                first = false;
            } else {
                out.extend_from_slice(format!("\x1b_Gm={more},q=2;").as_bytes());
            }
            out.extend_from_slice(&b64[off..end]);
            out.extend_from_slice(b"\x1b\\");
            off = end;
        }
        out
    };

    session.feed_output(&build_frame(42));
    let snap1 = session.snapshot();
    assert_eq!(
        snap1.images.len(),
        1,
        "chunked RGB24 Kitty frame must appear in snapshot"
    );
    assert_eq!(snap1.images[0].col, 1);
    assert_eq!(snap1.images[0].vis_row, 1.0);
    assert_eq!(snap1.images[0].cols, 78.0);
    assert_eq!(snap1.images[0].rows, 22.0);
    let id1 = snap1.images[0].image.id;

    // Second frame replaces i=1 in place; snap1 still holds id1 so retirement waits.
    session.feed_output(&build_frame(180));
    let snap2 = session.snapshot();
    assert_eq!(snap2.images.len(), 1);
    assert_ne!(snap2.images[0].image.id, id1);
    assert!(session.drain_retired_textures().is_empty());

    // Dropping snap1 frees the last external reference so VRAM cleanup drains id1.
    drop(snap1);
    let retired = session.drain_retired_textures();
    assert_eq!(retired.len(), 1);
    assert_eq!(retired[0].id, id1);
}

#[test]
fn kitty_keyboard_flags_remain_lock_free_under_term_contention() {
    let (tx, _rx) = async_channel::bounded(16);
    let session = PtySession::spawn_virtual(
        "arcade".to_owned(),
        crate::pty::TerminalSize {
            cols: 80,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
        },
        100,
        Box::new(std::io::sink()),
        tx,
    )
    .unwrap();
    session.feed_output(b"\x1b[?1049h\x1b[>11u");

    // Hold the terminal mutex (simulating reader thread parsing a 256 KB Kitty graphics frame).
    let _held = session.lock_term();
    let flags = session.kitty_keyboard_flags();
    assert!(flags.contains(crate::pty::KittyKeyboardFlags::DISAMBIGUATE_ESC_CODES));
    assert!(flags.contains(crate::pty::KittyKeyboardFlags::REPORT_EVENT_TYPES));
    assert!(flags.contains(crate::pty::KittyKeyboardFlags::REPORT_ALL_KEYS_AS_ESC));
    assert!(session.alt_screen_active());
}

#[test]
fn search_keeps_newest_matches_in_display_order() {
    let (tx, _) = async_channel::bounded(1);
    let session = PtySession::spawn_virtual(
        "search".into(),
        crate::pty::TerminalSize {
            cols: 160,
            rows: 10,
            cell_w: 8,
            cell_h: 16,
        },
        5000,
        Box::new(std::io::sink()),
        tx,
    )
    .unwrap();
    session.feed_output(format!("{}\r\n", "a".repeat(150)).repeat(5000).as_bytes());
    let request = Arc::new(());
    let handle = session.term_handle(&request);
    let regex = regex::Regex::new("a").unwrap();
    for re in [None, Some(&regex)] {
        let hits = handle.search_all("a", false, re);
        assert_eq!(hits.len(), 20_000);
        assert_eq!((hits[0].abs_row, hits[0].start_col), (4866, 100));
        assert_eq!((hits[19999].abs_row, hits[19999].start_col), (4999, 149));
        assert!(
            hits.windows(2)
                .all(|p| { (p[0].abs_row, p[0].start_col) < (p[1].abs_row, p[1].start_col) })
        );
    }
    // A superseded request must not wait for or read the grid.
    drop(request);
    assert!(handle.search_all("a", false, None).is_empty());
    assert_eq!(handle.filter_lines("a", None, 10).1, 0);
}

#[test]
fn scan_resumes_at_absolute_row_after_output_scrolls() {
    use std::cell::Cell;
    let (tx, _) = async_channel::bounded(1);
    let session = PtySession::spawn_virtual(
        "scroll".into(),
        crate::pty::TerminalSize {
            cols: 40,
            rows: 10,
            cell_w: 8,
            cell_h: 16,
        },
        200,
        Box::new(std::io::sink()),
        tx,
    )
    .unwrap();
    session.feed_output("hit\r\n".repeat(210).as_bytes());
    let batches = Cell::new(0);
    let hits = super::query::search_all(&session.term, "hit", true, None, || {
        batches.set(batches.get() + 1);
        if batches.get() == 2 {
            session.feed_output("hit\r\n".repeat(10).as_bytes());
        }
        false
    });
    assert!(batches.get() > 2);
    assert_eq!(hits.last().unwrap().abs_row, 209);
    assert!(hits.windows(2).all(|p| p[0].abs_row + 1 == p[1].abs_row));
    assert_eq!(hits.len(), 199);
}

fn small_terminal() -> PtySession {
    let (wake, _) = async_channel::bounded(1);
    PtySession::spawn_virtual(
        "history".into(),
        crate::pty::TerminalSize {
            cols: 40,
            rows: 4,
            cell_w: 8,
            cell_h: 16,
        },
        8,
        Box::new(std::io::sink()),
        wake,
    )
    .unwrap()
}

fn after_write(session: &PtySession, ms: u64) -> Option<TermSnapshot> {
    let written = session.timing.lock().unwrap().frame.last_write_at.unwrap();
    session.take_ready_snapshot_at(written + Duration::from_millis(ms))
}

fn filled_terminal() -> PtySession {
    let (wake, _) = async_channel::bounded(1);
    let session = PtySession::spawn_virtual(
        "frame".into(),
        TerminalSize {
            cols: 40,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
        },
        64,
        Box::new(std::io::sink()),
        wake,
    )
    .unwrap();
    repaint(&session);
    assert!(after_write(&session, MAX_COALESCE_MS).is_some());
    session
}

fn repaint(session: &PtySession) {
    for row in 1..=24 {
        session.feed_output(format!("\x1b[{row};1Habcdefghijklmnop").as_bytes());
    }
}

#[test]
fn interactive_footer_survives_redraws_but_not_generation() {
    let session = small_terminal();
    let stale = session.snapshot();
    session.feed_output(b"\x1b]133;C\x07");
    for (screen, expected) in [
        ("Thinking (esc to cancel)\r\n? for shortcuts", "working"),
        ("? for shortcuts", "needs_input"),
        ("? for shortcuts", "needs_input"),
        ("↑/↓ Navigate · enter Confirm", "needs_input"),
        ("writing (esc to interrupt)\r\n? for shortcuts", "working"),
        ("log: do you want to continue?", "working"),
        ("building", "working"),
    ] {
        session.feed_output(format!("\x1b[2J\x1b[H{screen}").as_bytes());
        session.timing.lock().unwrap().work_started_at =
            Some(Instant::now() - Duration::from_secs(2));
        let activity = session.activity_state();
        assert_eq!(activity, PaneActivity::Working);
        assert_eq!(
            session.live_status(Some(&stale)).as_str(),
            expected,
            "{screen}"
        );
        for active in [true, false] {
            assert_eq!(
                session.title_activity(active, activity, None, Some(&stale))
                    == TitleActivity::Waiting,
                expected == "needs_input",
                "{screen}"
            );
        }
    }
}

#[test]
fn progress_pause_and_resume_work_without_prompt_text() {
    let session = small_terminal();
    session.feed_output(b"\x1b]133;C\x07");
    for (sequence, expected, title) in [
        ("3", "working", TitleActivity::Working),
        ("4;50", "needs_input", TitleActivity::Waiting),
        ("1;60", "working", TitleActivity::Working),
    ] {
        session.feed_output(format!("\x1b]9;4;{sequence}\x07").as_bytes());
        assert_eq!(session.live_status(None).as_str(), expected);
        assert_eq!(
            session.title_activity(false, session.activity_state(), session.progress(), None),
            title
        );
    }
    session.feed_output(b"\x1b]9;4;4\x07\x1b]133;D;0\x07");
    assert_eq!(session.live_status(None), PaneLiveStatus::Done);
    session.acknowledge_attention();
    assert_eq!(session.live_status(None), PaneLiveStatus::Idle);
}

#[test]
fn explicit_resume_overrides_stale_footer_until_progress_clears() {
    let pane = small_terminal();
    pane.feed_output(b"\x1b]133;C\x07? for shortcuts");
    for (state, expected, title) in [
        ("4", "needs_input", TitleActivity::Waiting),
        ("3", "working", TitleActivity::Working),
        ("1;70", "working", TitleActivity::Working),
        ("0", "needs_input", TitleActivity::Waiting),
    ] {
        pane.feed_output(format!("\x1b]9;4;{state}\x07").as_bytes());
        let snap = pane.snapshot();
        assert_eq!(pane.control_status(Some(&snap)), (expected, None, 0));
        assert_eq!(
            pane.title_activity(false, pane.activity_state(), pane.progress(), Some(&snap)),
            title
        );
    }
}

mod device;
mod input;
mod jobs;
#[cfg(unix)]
mod persistence;
mod redraw;
#[cfg(unix)]
mod sandbox;
mod scrollback;
mod viewport;
