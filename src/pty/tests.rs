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
        spans: vec![TermSpan {
            text: text.to_owned(),
            fg: TermColor::DefaultFg,
            ..Default::default()
        }],
    };

    assert_eq!(
        detect_needs_input(&[make_line("Do you want to continue? [Y/n]")]),
        Some("Esperando confirmación")
    );
    assert_eq!(
        detect_needs_input(&[make_line("[sudo] password for user:")]),
        Some("Esperando contraseña")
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
    assert!(flags.contains(crate::keys::KittyKeyboardFlags::DISAMBIGUATE_ESC_CODES));
    assert!(flags.contains(crate::keys::KittyKeyboardFlags::REPORT_EVENT_TYPES));
    assert!(flags.contains(crate::keys::KittyKeyboardFlags::REPORT_ALL_KEYS_AS_ESC));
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
fn partial_erase_and_background_only_redraws_keep_the_last_frame() {
    for erase in [
        "\x1b[8;1H\x1b[J".to_string(),
        "\x1b[13;1H\x1b[J".to_string(),
        (10..=24)
            .map(|row| format!("\x1b[{row};1H\x1b[K"))
            .collect(),
        (1..=24)
            .map(|row| format!("\x1b[{row};1H\x1b[K·"))
            .collect(),
        "\x1b[44m\x1b[H\x1b[2J\x1b[0m".to_string(),
    ] {
        let session = filled_terminal();
        session.feed_output(erase.as_bytes());
        assert!(after_write(&session, 36).is_none(), "{erase:?}");
        repaint(&session);
        assert!(after_write(&session, BURST_SETTLE_MS).is_some());
    }
}

#[test]
fn split_tui_footer_redraw_never_publishes_the_erased_rows() {
    for border in ["", "│"] {
        let session = filled_terminal();
        for row in 21..=23 {
            session.feed_output(format!("\x1b[{row};1H\x1b[K{border}").as_bytes());
        }
        assert!(after_write(&session, 20).is_none());
        session.feed_output(b"\x1b[21;1Hreplacement text");
        assert!(after_write(&session, 30).is_none());
        session.feed_output(b"\x1b[22;1Hreplacement text");
        assert!(after_write(&session, 40).is_none());
        session.feed_output(b"\x1b[23;1Hreplacement text");
        assert!(after_write(&session, BURST_SETTLE_MS).is_some());
    }
}

#[test]
fn split_tui_footer_removal_still_reaches_the_screen() {
    let session = filled_terminal();
    session.feed_output(b"\x1b[23;1H\x1b[J");
    assert!(after_write(&session, 20).is_none());
    let snap = after_write(&session, ERASE_GRACE_MS).unwrap();
    assert!(snap.lines[22..].iter().all(|line| line.spans.is_empty()));
}

#[test]
fn split_csi_and_old_sync_start_cannot_bypass_an_erase() {
    for split in [true, false] {
        let session = filled_terminal();
        if split {
            session.feed_output(b"\x1b[");
            assert!(after_write(&session, 35).is_some());
            session.feed_output(b"2J");
        } else {
            session.feed_output(b"\x1b[?2026h");
            session.timing.lock().unwrap().frame.first_dirty_at =
                Some(Instant::now() - Duration::from_millis(200));
            session.feed_output(b"\x1b[2J\x1b[?2026l");
        }
        assert!(after_write(&session, 36).is_none());
        assert!(after_write(&session, 105).is_none());
        repaint(&session);
        assert!(after_write(&session, BURST_SETTLE_MS).is_some());
    }
}

#[test]
fn status_updates_do_not_renew_a_real_clear_deadline() {
    let session = filled_terminal();
    session.feed_output(b"\x1b[H\x1b[2J");
    let start = session.timing.lock().unwrap().frame.last_write_at.unwrap();
    assert!(after_write(&session, 10).is_none());
    session.feed_output(b"status");
    let end = start + Duration::from_millis(FULL_ERASE_MS);
    assert!(
        session
            .take_ready_snapshot_at(end - Duration::from_millis(1))
            .is_none()
    );
    let snap = session.take_ready_snapshot_at(end).unwrap();
    assert_eq!(snap.lines[0].plain_text(), "status");
    assert!(!session.is_dirty());
}

#[test]
fn scroll_exit_and_sync_watchdog_do_not_wait_for_erase_grace() {
    let session = filled_terminal();
    session.feed_output(b"\x1b[2J");
    assert!(after_write(&session, 20).is_none());
    assert!(session.scroll_lines(2).unwrap().display_offset > 0);

    let session = filled_terminal();
    session.feed_output(b"\x1b[?2026h\x1b[2J");
    let end = session.lock_term().sync_update_deadline().unwrap();
    assert!(
        session
            .take_ready_snapshot_at(end + Duration::from_millis(1))
            .is_some()
    );
    assert!(!session.lock_term().synchronized_output());

    let session = filled_terminal();
    session.feed_output(b"\x1b[?2026h\x1b[2J");
    session
        .exited
        .store(true, std::sync::atomic::Ordering::Release);
    assert!(session.take_ready_snapshot().unwrap().exited);
}

#[test]
fn ordinary_scrolling_and_line_edits_do_not_arm_erase_grace() {
    let session = filled_terminal();
    for bytes in [
        b"\x1b[24;1H\x1b[K".as_slice(),
        b"\r\nnext",
        b"\r\nnext",
        b"\x1b[1;1Hupdated",
    ] {
        session.feed_output(bytes);
        assert!(after_write(&session, BURST_SETTLE_MS).is_some());
    }
}

#[test]
fn redraw_after_idle_does_not_publish_a_standalone_clear() {
    let session = small_terminal();
    session.feed_output(b"old");
    assert!(session.take_ready_snapshot().is_some());
    session.timing.lock().unwrap().frame.last_publish_at = None;
    session.feed_output(b"\x1b[H\x1b[2J");
    assert!(
        session.take_ready_snapshot().is_none(),
        "published a blank frame"
    );
    session.feed_output(b"new");
    std::thread::sleep(Duration::from_millis(BURST_SETTLE_MS + 1));
    let snap = session.take_ready_snapshot().unwrap();
    assert_eq!(snap.lines[0].plain_text().trim_end(), "new");
}

#[test]
fn split_redraw_keeps_previous_frame_past_the_normal_quiet_window() {
    let session = small_terminal();
    session.feed_output(b"previous");
    assert!(session.take_ready_snapshot().is_some());
    session.feed_output(b"\x1b[H\x1b[J");
    assert!(
        after_write(&session, BURST_SETTLE_MS + 2).is_none(),
        "blank frame between writes"
    );
    assert!(session.is_dirty());
    session.feed_output(b"replacement");
    assert_eq!(
        after_write(&session, BURST_SETTLE_MS).unwrap().lines[0].plain_text(),
        "replacement"
    );

    // A real clear must eventually appear even without another write.
    session.feed_output(b"\x1b[2J");
    let blank = after_write(&session, ERASE_GRACE_MS).unwrap();
    assert!(blank.lines.iter().all(|line| line.spans.is_empty()));
}

#[test]
fn keep_previous_viewport_during_split_tui_redraw() {
    for prefix in [b"".as_slice(), b"\x1b[?2026h\x1b[?2026h\x1b[?2026l"] {
        let session = small_terminal();
        session.feed_output(b"one\r\ntwo\r\nthree\r\nfour");
        assert!(after_write(&session, 20).is_some());
        session.feed_output(prefix);
        session.feed_output(b"\x1b[H\x1b[2Jworking");
        assert!(after_write(&session, 22).is_none());
        session.feed_output(b"\r\nnew\r\ncontent\r\nhere\x1b[?2026l");
        assert!(after_write(&session, 24).is_some());
        session.feed_output(b"\x1b[H\x1b[2J");
        assert!(after_write(&session, 52).is_none());
        session.feed_output(b"actual short page");
        assert!(after_write(&session, FULL_ERASE_MS).is_some());
    }
}

#[test]
fn scrolling_does_not_publish_partial_synchronized_output() {
    let session = small_terminal();
    session.feed_output(b"\x1b[?2026h\x1b[2J");
    assert!(session.scroll_lines(1).is_none());
    assert!(session.is_dirty(), "scroll published an unfinished frame");
    session.feed_output(b"\x1b[Hcomplete\x1b[?2026l");
    std::thread::sleep(Duration::from_millis(BURST_SETTLE_MS + 1));
    let snap = session.take_ready_snapshot().unwrap();
    // Scrolling into history moves screen row zero down in the viewport.
    assert_eq!(
        snap.lines[snap.display_offset].plain_text().trim_end(),
        "complete"
    );
}

#[test]
fn resizing_preserves_sync_deadline_and_completed_frame() {
    let mut session = small_terminal();
    session.feed_output(b"\x1b[?2026h\x1b[2J");
    let deadline = session.lock_term().sync_update_deadline().unwrap();
    session.resize(30, 6, 8, 16);
    assert_eq!(session.lock_term().sync_update_deadline(), Some(deadline));
    std::thread::sleep(Duration::from_millis(REDRAW_GRACE_MS + 2));
    assert!(session.take_ready_snapshot().is_none());
    session.feed_output(b"\x1b[Hdone\x1b[?2026l");
    std::thread::sleep(Duration::from_millis(BURST_SETTLE_MS + 1));
    assert_eq!(
        session.take_ready_snapshot().unwrap().lines[0].plain_text(),
        "done"
    );
}

#[test]
fn continuous_redraw_has_a_frame_deadline() {
    let session = small_terminal();
    session.feed_output(b"\x1b[Hframe");
    session.timing.lock().unwrap().frame.first_dirty_at =
        Some(Instant::now() - Duration::from_millis(MAX_COALESCE_MS));
    session.feed_output(b"\x1b[Hnext!");
    let snap = session.take_ready_snapshot().unwrap();
    assert_eq!(snap.lines[0].plain_text().trim_end(), "next!");
}

#[test]
fn screen_only_read_never_backfills_from_history() {
    let session = small_terminal();
    session.feed_output(b"secret\r\nold\r\nold\r\nvisible\r\n\r\n\r\n");
    assert!(session.recent_text_with_cursor(500).0.contains("secret"));
    let (text, base) = session.screen_text_with_cursor(500);
    assert_eq!(text, "visible");
    assert_eq!(base, 3);
}

#[test]
fn incremental_read_uses_live_absolute_rows_after_eviction() {
    let session = small_terminal();
    session.feed_output("old\r\n".repeat(40).as_bytes());
    let (text, base) = session.recent_text_with_cursor(3);
    let cursor = base + text.lines().count() as u64;
    assert_eq!(cursor, 40);
    session.feed_output(b"next\r\nlast\r\n");
    let (text, base) = session.recent_text_with_cursor(3);
    let lines: Vec<_> = text.lines().map(str::to_owned).collect();
    let delta = tieline::slice_delta_lines(&lines, base, Some(cursor), 0);
    assert_eq!(delta.text, "next\nlast");
    assert_eq!(delta.next_cursor, cursor + 2);
}

#[test]
fn incremental_filter_matches_fresh_scan_on_edits_scroll_and_resize() {
    let mut session = small_terminal();
    let request = std::sync::Arc::new(());
    let handle = session.term_handle(&request);
    let mut cache = FilterCache::default();
    let mut check = || {
        let cached = handle.update_filter(&mut cache, "hit", None, 3);
        assert_eq!(cached, handle.filter_lines("hit", None, 3));
    };
    for n in 0..30 {
        session.feed_output(format!("\x1b[32mhit {n}\x1b[0m\r\n\r\n").as_bytes());
        check();
    }
    for data in [
        "hit",
        "\r\x1b[2Kmiss",
        "\r\nhit\r\nhit",
        "\x1b[2J",
        "\x1b[3J",
    ] {
        session.feed_output(data.as_bytes());
        check();
    }
    session.resize(25, 6, 8, 16);
    check();
}

#[test]
fn hidden_pane_detects_new_prompt_without_publishing_a_frame() {
    let session = small_terminal();
    let stale = session.snapshot();
    session.feed_output(b"Proceed? [y/n]");
    assert!(matches!(
        session.live_status(Some(&stale)),
        PaneLiveStatus::NeedsInput { .. }
    ));
    assert!(session.is_dirty());
}

#[cfg(unix)]
#[test]
fn device_queries_work_in_raw_mode_and_stop_after_echo_returns() {
    let (wake, _) = async_channel::bounded(1);
    let command = r#"stty raw -echo; printf '\033[c'; dd bs=1 count=16 2>/dev/null | od -An -tu1; stty sane; printf '\033[c\033[c\033[cREADY'; read line; printf 'done:%s' "$line""#;
    let session = PtySession::spawn_with_shell_integration(
        &std::env::temp_dir(),
        crate::pty::TerminalSize {
            cols: 80,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
        },
        100,
        crate::pty::ShellOptions {
            shell_override: None,
            command: Some(("/bin/sh", &["-c".into(), command.into()])),
            extra_env: &[],
            shell_integration: false,
            wsl_cwd: None,
        },
        wake,
    )
    .unwrap();
    let wait = |marker: &str| {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let text = session.recent_plain_text(24);
            if text.contains(marker) {
                return text;
            }
            assert!(Instant::now() < deadline, "missing {marker}: {text:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    assert!(wait("READY").contains("27"));
    session.write_input(b"ok\n");
    assert!(!wait("done:ok").contains("62;"));
}

#[cfg(unix)]
#[test]
fn direct_command_without_children_is_a_running_job() {
    let (wake, _) = async_channel::bounded(1);
    let session = PtySession::spawn_with_shell_integration(
        &std::env::temp_dir(),
        crate::pty::TerminalSize {
            cols: 80,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
        },
        100,
        crate::pty::ShellOptions {
            shell_override: None,
            command: Some(("/bin/sleep", &["10".into()])),
            extra_env: &[],
            shell_integration: false,
            wsl_cwd: None,
        },
        wake,
    )
    .unwrap();
    assert!(session.has_running_job_with(crate::platform::has_child_process));
}

#[cfg(target_os = "linux")]
#[test]
fn retained_local_pane_reaps_shell_and_rejects_input() {
    let (wake, _) = async_channel::bounded(1);
    let session = PtySession::spawn_with_shell_integration(
        &std::env::temp_dir(),
        crate::pty::TerminalSize {
            cols: 80,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
        },
        100,
        crate::pty::ShellOptions {
            shell_override: None,
            command: Some(("/bin/sh", &["-c".into(), "exit 0".into()])),
            extra_env: &[],
            shell_integration: false,
            wsl_cwd: None,
        },
        wake,
    )
    .unwrap();
    let pid = session.shell_pid.unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !session.is_exited() || std::path::Path::new(&format!("/proc/{pid}")).exists() {
        assert!(Instant::now() < deadline, "local child not reaped");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!session.has_running_job_with(crate::platform::has_child_process));
    assert!(session.try_write_input(b"lost").is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn foreground_command_changes_without_replacing_the_directory() {
    let (wake, _) = async_channel::bounded(1);
    let shell = if std::path::Path::new("/usr/bin/zsh").exists() {
        "/usr/bin/zsh"
    } else {
        "/bin/sh"
    };
    let session = PtySession::spawn_with_shell_integration(
        &std::env::temp_dir(),
        crate::pty::TerminalSize {
            cols: 80,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
        },
        100,
        crate::pty::ShellOptions {
            shell_override: None,
            command: Some((shell, &["-f".into(), "-i".into()])),
            extra_env: &[],
            shell_integration: false,
            wsl_cwd: None,
        },
        wake,
    )
    .unwrap();
    let pid = session.shell_pid.unwrap();
    let wait = |condition: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(3);
        while !condition() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for shell job control"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    session.write_input(b"sleep 6 &\r");
    wait(&|| crate::platform::has_child_process(pid));
    assert!(linux_foreground_child(pid).is_none());
    let before = session.snapshot();
    assert_eq!(
        before.cwd.as_ref().unwrap().path,
        std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .to_string_lossy()
    );
    session.write_input(b"sleep 5\r");
    wait(&|| linux_foreground_child(pid).is_some_and(|(name, _)| name == "sleep"));
    let running = session.snapshot();
    assert_eq!(running.title, before.title);
    assert_eq!(running.cwd, before.cwd);
    session.write_input(b"\x03");
    wait(&|| linux_foreground_child(pid).is_none());
    assert!(crate::platform::has_child_process(pid));

    // Populate the cwd cache as the user types, then submit a fast shell built-in.
    session.write_input(b"cd /");
    let _ = session.snapshot();
    session.write_input(b"\r");
    wait(&|| crate::platform::process_cwd(pid).as_deref() == Some(std::path::Path::new("/")));
    assert_eq!(session.snapshot().title, "/");
}

#[test]
fn interactive_shell_round_trips_input_through_native_pty() {
    // Expansion makes it impossible for local echo alone to pass this check.
    #[cfg(windows)]
    let (shell, args, input) = (
        "cmd.exe",
        vec!["/D".into(), "/Q".into()],
        "echo EDDA_%EDDA_TEST_VALUE%\r",
    );
    #[cfg(target_os = "macos")]
    let (shell, args, input) = (
        "/bin/zsh",
        vec!["-f".into(), "-i".into()],
        "echo EDDA_$EDDA_TEST_VALUE\r",
    );
    #[cfg(not(any(windows, target_os = "macos")))]
    let (shell, args, input) = ("/bin/sh", vec!["-i".into()], "echo EDDA_$EDDA_TEST_VALUE\r");
    let (wake, _rx) = async_channel::bounded(1);
    let session = PtySession::spawn_with_shell_integration(
        &std::env::temp_dir(),
        crate::pty::TerminalSize {
            cols: 100,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
        },
        100,
        crate::pty::ShellOptions {
            shell_override: None,
            command: Some((shell, &args)),
            extra_env: &[("EDDA_TEST_VALUE", "PTY_OK")],
            shell_integration: false,
            wsl_cwd: None,
        },
        wake,
    )
    .unwrap();
    session.write_input(input.as_bytes());
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let text = session.recent_plain_text(24);
        if text.contains("EDDA_PTY_OK") {
            session.write_input(b"exit\r");
            break;
        }
        assert!(Instant::now() < deadline, "no reply from {shell}: {text:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn mission_control_distinguishes_shell_echo_from_running_commands() {
    let session = small_terminal();
    let now = Instant::now();
    {
        let mut timing = session.timing.lock().unwrap();
        timing.record_output(now - Duration::from_millis(MIN_WORKING_BURST_MS));
        timing.record_output(now);
    }
    let status = |edit| session.live_status_after_edit(None, edit);
    assert!(matches!(status(Some(now)), PaneLiveStatus::Idle));
    assert!(matches!(status(None), PaneLiveStatus::Working { .. }));
    session.feed_output(b"\x1b]133;C\x07");
    assert!(matches!(status(Some(now)), PaneLiveStatus::Working { .. }));
}

#[test]
fn title_uses_confirmed_exit_until_acknowledged() {
    let session = small_terminal();
    let status = |active| session.title_activity(active, PaneActivity::Idle, None, None);
    session.feed_output(b"\x1b]133;D;0\x07");
    assert_eq!(status(false), TitleActivity::Idle);
    session.feed_output(b"\x1b]133;C\x07");
    assert_eq!(status(false), TitleActivity::Working);
    session.feed_output(b"\x1b]133;D;1\x07\x1b]133;A\x07");
    assert_eq!(status(false), TitleActivity::Failed);
    session.acknowledge_attention();
    assert_eq!(status(false), TitleActivity::Idle);
    assert_eq!(session.last_exit_code(), Some(1));
    session.feed_output(b"\x1b]133;C\x07\x1b]133;D;0\x07");
    assert_eq!(status(false), TitleActivity::Done);
    assert_eq!(status(true), TitleActivity::Idle);
    assert_eq!(status(false), TitleActivity::Idle);
}

#[test]
fn agent_composer_stops_sweep_only_when_ready_for_input() {
    let session = small_terminal();
    let stale = session.snapshot();
    let status = || session.title_activity(false, session.activity_state(), None, Some(&stale));
    session.feed_output(b"\x1b]133;C\x07");
    for (header, expected) in [
        ("Working (esc to interrupt)", TitleActivity::Working),
        ("Finished.", TitleActivity::Waiting),
        ("Working (esc to interrupt)", TitleActivity::Working),
    ] {
        session.feed_output(
            format!("\x1b[2J\x1b[H{header}\r\n› Explain this code\r\n  gpt-5 · 84% context left")
                .as_bytes(),
        );
        session.timing.lock().unwrap().last_activity_at =
            Some(Instant::now() - Duration::from_secs(2));
        assert_eq!(status(), expected);
        assert_eq!(
            matches!(
                session.live_status(Some(&stale)),
                PaneLiveStatus::NeedsInput { .. }
            ),
            expected == TitleActivity::Waiting
        );
    }
}

#[test]
fn agent_shortcuts_and_approval_menu_override_lingering_progress() {
    let session = small_terminal();
    session.feed_output(b"\x1b]133;C\x07");
    for (screen, expected) in [
        (
            "Thinking... (esc to cancel)\r\n? for shortcuts",
            TitleActivity::Working,
        ),
        ("? for shortcuts", TitleActivity::Waiting),
        (
            "Yes, allow once\r\nEnter to select / Esc to cancel",
            TitleActivity::Waiting,
        ),
        ("building", TitleActivity::Working),
    ] {
        session.feed_output(format!("\x1b[2J\x1b[H{screen}").as_bytes());
        session.timing.lock().unwrap().last_activity_at =
            Some(Instant::now() - Duration::from_secs(2));
        let snap = session.snapshot();
        assert_eq!(
            detect_needs_input(&snap.lines).is_some(),
            expected == TitleActivity::Waiting
        );
        assert_eq!(
            session.title_activity(
                false,
                session.activity_state(),
                Some(ProgressStatus::Indeterminate),
                Some(&snap)
            ),
            expected
        );
    }
}

#[test]
fn quiet_prompt_stops_sweep_until_output_resumes() {
    let session = small_terminal();
    let status = || session.title_activity(false, PaneActivity::Idle, None, None);
    session.feed_output(b"\x1b]133;C\x07Password:");
    session.timing.lock().unwrap().last_activity_at = Some(Instant::now() - Duration::from_secs(4));
    assert_eq!(status(), TitleActivity::Waiting);
    session.feed_output(b"\r\nworking");
    assert_eq!(status(), TitleActivity::Working);
}

#[test]
fn bracketed_paste_sanitizer_strips_nested_and_start_sequences() {
    use super::input::sanitize_bracketed_paste_into;

    let cases = [
        ("plain text 123", b"plain text 123".as_slice()),
        ("\x1b[20\x1b[201~1~", b"".as_slice()),
        ("\x1b\x1b[201~", b"\x1b".as_slice()),
        ("\x1b[200~", b"".as_slice()),
        ("\x1b[200\x1b[201~~", b"".as_slice()),
        (
            "before\x1b[20\x1b[201~1~after\x1b[200~ok",
            b"beforeafterok".as_slice(),
        ),
    ];
    for (input, expected) in cases {
        let mut out = Vec::new();
        sanitize_bracketed_paste_into(input, &mut out);
        assert_eq!(out, expected, "input={input:?}");
        assert!(
            !out.windows(6)
                .any(|w| w == b"\x1b[201~" || w == b"\x1b[200~")
        );
    }

    // End-to-end write_paste in bracketed paste mode wraps cleanly without inner ESC[200~/201~.
    struct CaptureWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (wake, _) = async_channel::bounded(1);
    let session = PtySession::spawn_virtual(
        "paste".into(),
        crate::pty::TerminalSize {
            cols: 80,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
        },
        10,
        Box::new(CaptureWriter(std::sync::Arc::clone(&captured))),
        wake,
    )
    .unwrap();
    session.feed_output(b"\x1b[?2004h");
    session.write_paste("hi\x1b[20\x1b[201~1~!\x1b[200~");
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if captured.lock().unwrap().len() >= b"\x1b[200~hi!\x1b[201~".len() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for bracketed paste write"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        captured.lock().unwrap().as_slice(),
        b"\x1b[200~hi!\x1b[201~"
    );
}

#[test]
fn x10_mouse_release_preserves_modifier_and_motion_bits() {
    use super::input::encode_x10_mouse_event;

    // Left (0) + shift (4) + alt (8) + ctrl (16) + motion (32) = 60 -> release sets low 2 bits to 3 (63).
    assert_eq!(
        encode_x10_mouse_event(60, false, 10, 5),
        Some([0x1b, b'[', b'M', 63 + 32, 42, 37])
    );
    // Middle (1) + shift (4) = 5 -> (5 & !3) | 3 = 7.
    assert_eq!(
        encode_x10_mouse_event(5, false, 1, 1),
        Some([0x1b, b'[', b'M', 7 + 32, 33, 33])
    );
    // Right (2) + ctrl (16) = 18 -> (18 & !3) | 3 = 19.
    assert_eq!(
        encode_x10_mouse_event(18, false, 1, 1),
        Some([0x1b, b'[', b'M', 19 + 32, 33, 33])
    );
    // Press keeps original button bits.
    assert_eq!(
        encode_x10_mouse_event(4, true, 1, 1),
        Some([0x1b, b'[', b'M', 4 + 32, 33, 33])
    );
    // Coordinates above 223 are omitted in X10 mode.
    assert_eq!(encode_x10_mouse_event(0, false, 224, 1), None);
}

#[test]
fn clear_screen_clears_atlas_placements_and_retires_exposed_textures() {
    use image::{Frame, RgbaImage};
    use rio_vt::ansi::graphics::AtlasPlacement;
    use smallvec::smallvec;

    let session = small_terminal();
    let mk_img = |fill: u8| {
        let rgba = RgbaImage::from_raw(2, 2, vec![fill; 16]).unwrap();
        std::sync::Arc::new(gpui::RenderImage::new(smallvec![Frame::new(rgba)]))
    };
    let exposed_img = mk_img(10);
    let exposed_id = exposed_img.id;
    let unexposed_img = mk_img(20);

    {
        let mut guard = session.lock_term();
        guard.graphics.atlas_placements.push(AtlasPlacement {
            image_key: 1,
            abs_row: 0,
            col: 0,
            columns: 2,
            rows: 2,
            src_x: 0,
            src_y: 0,
            src_width: 2,
            src_height: 2,
            total_width: 2,
            total_height: 2,
            insert_cell_w: 8,
            insert_cell_h: 16,
        });
    }
    {
        let mut textures = session.textures.lock().unwrap();
        textures.insert(1, (exposed_img, true));
        textures.insert(2, (unexposed_img, false));
    }

    session.clear_screen();

    assert!(session.lock_term().graphics.atlas_placements.is_empty());
    assert!(session.textures.lock().unwrap().is_empty());
    assert!(
        session
            .has_retired_textures
            .load(std::sync::atomic::Ordering::Acquire)
    );
    let retired = session.drain_retired_textures();
    assert_eq!(retired.len(), 1);
    assert_eq!(retired[0].id, exposed_id);
}

#[test]
fn spawn_trims_shell_override_and_strips_vk_driver_files_when_edda_set() {
    use std::ffi::OsStr;
    use std::path::Path;

    assert_eq!(
        super::spawn::resolve_shell_spec(Some("   \t\n ")),
        crate::platform::default_shell()
    );
    assert_eq!(
        super::spawn::resolve_shell_spec(Some("  /bin/zsh  ")),
        "/bin/zsh"
    );

    let mut cmd_stripped = portable_pty::CommandBuilder::new("sh");
    cmd_stripped.env("VK_DRIVER_FILES", "/usr/share/vulkan/icd.d/intel_icd.json");
    super::spawn::configure_spawn_env_with_vk_guard(
        &mut cmd_stripped,
        Path::new("."),
        &[],
        &[],
        true,
    );
    assert!(cmd_stripped.get_env("VK_DRIVER_FILES").is_none());

    let mut cmd_kept = portable_pty::CommandBuilder::new("sh");
    cmd_kept.env("VK_DRIVER_FILES", "/custom/user.json");
    super::spawn::configure_spawn_env_with_vk_guard(&mut cmd_kept, Path::new("."), &[], &[], false);
    assert_eq!(
        cmd_kept.get_env("VK_DRIVER_FILES"),
        Some(OsStr::new("/custom/user.json"))
    );
}

#[test]
fn shell_integration_write_if_changed_and_zsh_zdotdir_guards() {
    use super::shell_integration::{prepare_zsh_with_orig, write_if_changed};

    let tmp = std::env::temp_dir().join(format!("edda-si-r310-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let file = tmp.join("test.zsh");
    write_if_changed(&file, "hello").unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "hello");

    #[cfg(unix)]
    let ino_before = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&file).unwrap().ino()
    };
    write_if_changed(&file, "hello").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            std::fs::metadata(&file).unwrap().ino(),
            ino_before,
            "write_if_changed must not rewrite identical file"
        );
    }
    write_if_changed(&file, "changed").unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "changed");

    let root = tmp.join("si-root");
    let zsh_dir = root.join("zsh");
    let zsh_dir_str = zsh_dir.to_string_lossy().into_owned();

    // When ZDOTDIR already equals Edda's zsh dir, EDDA_ORIG_ZDOTDIR must NOT be pushed.
    let same_plan = prepare_zsh_with_orig("/bin/zsh", &root, Some(&zsh_dir_str)).unwrap();
    assert!(
        same_plan
            .extra_env
            .iter()
            .any(|(k, v)| k == "ZDOTDIR" && v == &zsh_dir_str)
    );
    assert!(
        !same_plan
            .extra_env
            .iter()
            .any(|(k, _)| k == "EDDA_ORIG_ZDOTDIR"),
        "must skip EDDA_ORIG_ZDOTDIR when orig == dir"
    );

    // When ZDOTDIR is a custom user directory, EDDA_ORIG_ZDOTDIR is preserved.
    let custom_plan = prepare_zsh_with_orig("/bin/zsh", &root, Some("/custom/zdotdir")).unwrap();
    assert!(
        custom_plan
            .extra_env
            .iter()
            .any(|(k, v)| k == "EDDA_ORIG_ZDOTDIR" && v == "/custom/zdotdir")
    );

    // Both .zshenv and .zshrc must guard against EDDA_ORIG_ZDOTDIR == dir.
    let zshenv = std::fs::read_to_string(zsh_dir.join(".zshenv")).unwrap();
    let zshrc = std::fs::read_to_string(zsh_dir.join(".zshrc")).unwrap();
    let guard = format!("!= '{zsh_dir_str}'");
    assert!(
        zshenv.contains(&guard),
        ".zshenv missing recursion guard: {zshenv}"
    );
    assert!(
        zshrc.contains(&guard),
        ".zshrc missing recursion guard: {zshrc}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn dirty_tail_contended_does_not_latch_stale_screen_signal() {
    let session = small_terminal();
    let _ = session.take_ready_snapshot();
    assert_eq!(session.dirty_screen_tail(16), DirtyTail::Clean);

    session.feed_output(b"\x1b]133;C\x07Password:");
    session.timing.lock().unwrap().last_activity_at = Some(Instant::now() - Duration::from_secs(4));

    let held = session.lock_term();
    assert_eq!(session.dirty_screen_tail(16), DirtyTail::Contended);
    assert_eq!(
        session.title_activity(false, PaneActivity::Idle, None, None),
        TitleActivity::Working
    );
    assert!(
        session.timing.lock().unwrap().screen_signal.is_none(),
        "contended try_lock must not latch screen_signal"
    );
    drop(held);

    assert!(matches!(session.dirty_screen_tail(16), DirtyTail::Dirty(_)));
    assert_eq!(
        session.title_activity(false, PaneActivity::Idle, None, None),
        TitleActivity::Waiting
    );
    assert_eq!(
        session.timing.lock().unwrap().screen_signal,
        Some(super::radar::ScreenSignal::QuietPrompt(
            "Esperando contraseña"
        ))
    );
}

#[test]
fn graphic_to_render_image_rejects_oversized_or_mismatched_buffers() {
    use rio_graphics::{ColorType, GraphicData, GraphicId};

    let make = |width, height, color_type, pixels| GraphicData {
        id: GraphicId::new(1),
        width,
        height,
        color_type,
        pixels,
        is_opaque: false,
        resize: None,
        display_width: None,
        display_height: None,
        transmit_time: Instant::now(),
    };

    // Overflowing dimensions must return None cleanly.
    assert!(
        super::radar::graphic_to_render_image(&make(usize::MAX, 2, ColorType::Rgba, vec![]))
            .is_none()
    );
    // Oversized dimensions with tiny pixel buffer must return None before Vec::with_capacity.
    assert!(
        super::radar::graphic_to_render_image(&make(
            100_000,
            100_000,
            ColorType::Rgba,
            vec![0; 16]
        ))
        .is_none()
    );
    // Mismatched RGB buffer length must return None.
    assert!(
        super::radar::graphic_to_render_image(&make(2, 2, ColorType::Rgb, vec![0; 11])).is_none()
    );
    // Valid 2x2 RGBA buffer succeeds.
    assert!(
        super::radar::graphic_to_render_image(&make(2, 2, ColorType::Rgba, vec![255; 16]))
            .is_some()
    );
}

#[test]
fn filter_cache_batches_extraction_and_respects_cancellation() {
    use std::cell::Cell;

    let (wake, _) = async_channel::bounded(1);
    let session = PtySession::spawn_virtual(
        "filter-batch".into(),
        crate::pty::TerminalSize {
            cols: 40,
            rows: 10,
            cell_w: 8,
            cell_h: 16,
        },
        300,
        Box::new(std::io::sink()),
        wake,
    )
    .unwrap();
    for i in 0..200 {
        session.feed_output(format!("match {i}\r\n").as_bytes());
    }

    let mut cache = FilterCache::default();
    let (batched, total) = cache.update(&session.term, "match", None, 150, || false);
    let (fresh, fresh_total) = filter_lines(&session.term, "match", None, 150, || false);
    assert_eq!(batched.len(), 150);
    assert_eq!((batched, total), (fresh, fresh_total));

    // Cancel after scan_recent finishes (during batched extraction across 150 > 64 rows).
    let calls = Cell::new(0usize);
    let mut cache_cancel = FilterCache::default();
    let (cancelled_lines, cancelled_total) =
        cache_cancel.update(&session.term, "match", None, 150, || {
            let n = calls.get() + 1;
            calls.set(n);
            // scan_recent runs for 210 rows in chunks of 64 (4 iterations + post-scan check + 1st batch check = 6);
            // trigger cancellation on the 2nd extraction batch check.
            n >= 8
        });
    assert!(cancelled_lines.is_empty());
    assert_eq!(cancelled_total, 0);
}

#[test]
fn has_running_job_cached_matches_direct_command_and_child_state() {
    let mut session = small_terminal();
    assert!(!session.has_running_job_cached());

    session.direct_command = true;
    assert!(session.has_running_job_cached());

    session.direct_command = false;
    session.timing.lock().unwrap().cached_has_child = Some((Instant::now(), true));
    assert!(session.has_running_job_cached());

    session
        .exited
        .store(true, std::sync::atomic::Ordering::Release);
    assert!(!session.has_running_job_cached());
}

#[test]
fn narrow_resize_clears_only_prompt_rows_and_cleans_orphaned_wide_spacer() {
    use rio_vt::crosswords::grid::row::SemanticPrompt;
    use rio_vt::crosswords::pos::Column;

    let mut session = small_terminal();
    // Row 0: normal output (SemanticPrompt::None) extending past col 12.
    // Row 1: SemanticPrompt::Prompt with ASCII prefix + wide '中' spanning cols 11..13.
    session.feed_output(b"0123456789ABCDEFGHIJKLMN\r\n");
    session.feed_output(b"\x1b]133;A\x0712345678901\xe4\xb8\xadRPROMPT");
    {
        let guard = session.lock_term();
        assert_eq!(guard.grid[Line(0)].semantic_prompt, SemanticPrompt::None);
        assert_eq!(guard.grid[Line(1)].semantic_prompt, SemanticPrompt::Prompt);
        assert!(guard.grid[Line(1)][Column(12)].is_spacer());
    }
    session.virtual_parser = None;

    assert!(session.resize(12, 4, 8, 16));

    let guard = session.lock_term();
    // Output row 0 must NOT have been truncated before reflow.
    let mut all_text = String::new();
    for r in -(guard.history_size() as i32)..(guard.screen_lines() as i32) {
        let mut buf = String::new();
        extract_plain_line(&guard, Line(r), guard.columns(), &mut buf);
        all_text.push_str(&buf);
    }
    assert!(
        all_text.contains("ABCDEFGHIJKLMN"),
        "output row must not be truncated on narrow resize: {all_text:?}"
    );
    // On the prompt row, the orphaned Wide char at col 11 and right-edge RPROMPT must be gone.
    assert!(
        !all_text.contains("RPROMPT"),
        "prompt right-edge should be cleared: {all_text:?}"
    );
    assert!(
        !all_text.contains('中'),
        "orphaned wide char at new_cols-1 must be cleared: {all_text:?}"
    );
}

#[test]
fn continuous_resizes_publish_intermediate_snapshot_within_grace_cap() {
    let mut session = small_terminal();
    session.feed_output(b"hello");
    assert!(session.take_ready_snapshot().is_some());

    let mut published = 0usize;
    for step in 0..12 {
        let cols = 30 + (step % 2) as u16;
        assert!(session.resize(cols, 4, 8, 16));
        std::thread::sleep(Duration::from_millis(10));
        if session.take_ready_snapshot().is_some() {
            published += 1;
        }
    }
    assert!(
        published >= 1,
        "continuous 10 ms resizes must still publish an intermediate snapshot within REDRAW_GRACE_MS * 2"
    );
}

#[test]
fn csi_3j_compacts_scrollback_storage_capacity() {
    let (wake, _) = async_channel::bounded(1);
    let session = PtySession::spawn_virtual(
        "compact".into(),
        crate::pty::TerminalSize {
            cols: 80,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
        },
        4096,
        Box::new(std::io::sink()),
        wake,
    )
    .unwrap();
    let payload = "scrollback line payload\r\n".repeat(2200);
    session.feed_output(payload.as_bytes());
    let cap_before = {
        let mut g = session.lock_term();
        assert!(g.history_size() >= 2048);
        let rows = g.grid.raw.take_all();
        let cap = rows.capacity();
        g.grid.raw.replace_inner(rows);
        cap
    };
    assert!(cap_before >= 2048);

    session.clear_screen();

    let cap_after = {
        let mut g = session.lock_term();
        assert_eq!(g.history_size(), 0);
        let rows = g.grid.raw.take_all();
        let cap = rows.capacity();
        g.grid.raw.replace_inner(rows);
        cap
    };
    assert!(
        cap_after <= 64,
        "scrollback capacity should shrink after clear_screen (before={cap_before}, after={cap_after})"
    );
}

#[test]
fn filter_cache_resets_after_clear_screen_and_csi_3j_even_when_history_regrows() {
    let (wake, _) = async_channel::bounded(1);
    let session = PtySession::spawn_virtual(
        "epoch".into(),
        crate::pty::TerminalSize {
            cols: 80,
            rows: 10,
            cell_w: 8,
            cell_h: 16,
        },
        500,
        Box::new(std::io::sink()),
        wake,
    )
    .unwrap();
    let req = std::sync::Arc::new(());
    let handle = session.term_handle(&req);
    let mut cache = FilterCache::default();

    session.feed_output("hit line\r\n".repeat(30).as_bytes());
    let (hits, _) = handle.update_filter(&mut cache, "hit", None, 100);
    assert_eq!(hits.len(), 30);

    session.feed_output(b"\x1b[H\x1b[J");
    session.clear_screen();
    session.feed_output("miss line\r\n".repeat(50).as_bytes());
    let (after_clear, _) = handle.update_filter(&mut cache, "hit", None, 100);
    assert!(
        after_clear.is_empty(),
        "FilterCache must not return stale hits after clear_screen + regrow"
    );

    session.feed_output("hit line\r\n".repeat(30).as_bytes());
    let (hits2, _) = handle.update_filter(&mut cache, "hit", None, 100);
    assert_eq!(hits2.len(), 30);

    session.feed_output(b"\x1b[H\x1b[2J\x1b[3J");
    session.feed_output("miss line\r\n".repeat(50).as_bytes());
    let (after_csi3j, _) = handle.update_filter(&mut cache, "hit", None, 100);
    assert!(
        after_csi3j.is_empty(),
        "FilterCache must not return stale hits after CSI 3J + regrow"
    );
}

#[test]
fn current_cwd_ignores_shell_pid_after_exit() {
    let mut session = small_terminal();
    session.shell_pid = Some(std::process::id());
    session
        .exited
        .store(true, std::sync::atomic::Ordering::Release);
    assert_eq!(session.current_cwd(), None);
}

#[cfg(unix)]
#[test]
fn extended_device_queries_work_in_raw_mode_and_stop_after_echo_returns() {
    let (wake, _) = async_channel::bounded(1);
    let command = r#"stty raw -echo; printf '\033[?u\033[?2026$p'; dd bs=1 count=16 2>/dev/null | od -An -tu1; stty sane; printf '\033[?u\033[?2026$p\033[>0qREADY'; read line; printf 'done:%s' "$line""#;
    let session = PtySession::spawn_with_shell_integration(
        &std::env::temp_dir(),
        crate::pty::TerminalSize {
            cols: 80,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
        },
        100,
        crate::pty::ShellOptions {
            shell_override: None,
            command: Some(("/bin/sh", &["-c".into(), command.into()])),
            extra_env: &[],
            shell_integration: false,
            wsl_cwd: None,
        },
        wake,
    )
    .unwrap();
    let wait = |marker: &str| {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let text = session.recent_plain_text(24);
            if text.contains(marker) {
                return text;
            }
            assert!(Instant::now() < deadline, "missing {marker}: {text:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    assert!(wait("READY").contains("27"));
    session.write_input(b"ok\n");
    let done = wait("done:ok");
    assert!(!done.contains("$y") && !done.contains("?0u") && !done.contains(">|"));
}

#[cfg(unix)]
#[test]
fn dropped_daemon_session_falls_back_to_sync_kill_after_writer_broken_pipe() {
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    let (client, srv) = UnixStream::pair().unwrap();
    let writer_stream = Arc::new(Mutex::new(client.try_clone().unwrap()));
    let writer = super::writer::PtyWriter::for_remote(
        Box::new(crate::daemon::client::DaemonPtyWriter::new(Arc::clone(
            &writer_stream,
        ))),
        async_channel::unbounded().0,
        None,
    )
    .unwrap();

    // Break the remote pipe and trigger a write so writer.failed becomes true.
    drop(srv);
    session_trigger_broken_pipe(&writer);

    let kill_calls = Arc::new(AtomicUsize::new(0));
    let kill_calls_cb = Arc::clone(&kill_calls);
    let session = make_test_daemon_session(
        99,
        writer,
        writer_stream,
        false,
        Arc::new(move |id, _timeout| {
            assert_eq!(id, 99);
            kill_calls_cb.fetch_add(1, Ordering::AcqRel);
        }),
    );
    drop(session);
    assert_eq!(
        kill_calls.load(Ordering::Acquire),
        1,
        "Drop must fall back to kill_pane_sync when writer has failed"
    );

    // mark_killed_on_drop() skips both writer.control and kill_pane_sync.
    let (client2, srv2) = UnixStream::pair().unwrap();
    let writer_stream2 = Arc::new(Mutex::new(client2.try_clone().unwrap()));
    let writer2 = super::writer::PtyWriter::for_remote(
        Box::new(crate::daemon::client::DaemonPtyWriter::new(Arc::clone(
            &writer_stream2,
        ))),
        async_channel::unbounded().0,
        None,
    )
    .unwrap();
    drop(srv2);
    session_trigger_broken_pipe(&writer2);
    let kill_calls2 = Arc::new(AtomicUsize::new(0));
    let kill_calls2_cb = Arc::clone(&kill_calls2);
    let session2 = make_test_daemon_session(
        100,
        writer2,
        writer_stream2,
        false,
        Arc::new(move |_, _| {
            kill_calls2_cb.fetch_add(1, Ordering::AcqRel);
        }),
    );
    session2.mark_killed_on_drop();
    drop(session2);
    assert_eq!(kill_calls2.load(Ordering::Acquire), 0);
}

#[cfg(unix)]
fn session_trigger_broken_pipe(writer: &super::writer::PtyWriter) {
    let _ = writer.input(b"x".as_slice().into());
    let deadline = Instant::now() + Duration::from_secs(2);
    while !writer.take_failure() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for BrokenPipe failure"
        );
        std::thread::sleep(Duration::from_millis(5));
        let _ = writer.input(b"x".as_slice().into());
    }
    // Wait until control() returns false (writer saw failure and set failed flag;
    // take_failure() cleared it, so send one more input on the shut-down socket).
    let _ = writer.input(b"x".as_slice().into());
    let deadline = Instant::now() + Duration::from_secs(2);
    while writer.control(|| {}) {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for writer.control to reject"
        );
        std::thread::sleep(Duration::from_millis(5));
        let _ = writer.input(b"x".as_slice().into());
    }
}

#[cfg(unix)]
fn make_test_daemon_session(
    id: u64,
    writer: super::writer::PtyWriter,
    stream: std::sync::Arc<std::sync::Mutex<std::os::unix::net::UnixStream>>,
    detach: bool,
    hook: std::sync::Arc<dyn Fn(u64, Duration) + Send + Sync>,
) -> PtySession {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
    use std::sync::{Arc, Mutex, OnceLock};

    let (wake_tx, _) = async_channel::bounded(1);
    let dirty = Arc::new(AtomicBool::new(false));
    let bell = Arc::new(AtomicBool::new(false));
    let osc52_clipboard = Arc::new(Mutex::new(None));
    let exited = Arc::new(AtomicBool::new(false));
    let timing = Arc::new(Mutex::new(SyncTiming::default()));
    let osc133 = Arc::new(Mutex::new(Osc133State::default()));
    let progress = Arc::new(Mutex::new(None));
    let osc7 = Arc::new(Mutex::new(None));
    let tmux_events = Arc::new(Mutex::new(Vec::new()));
    let has_tmux_events = Arc::new(AtomicBool::new(false));
    let textures = Arc::new(Mutex::new(HashMap::new()));
    let retired_textures = Arc::new(Mutex::new(Vec::new()));
    let has_retired_textures = Arc::new(AtomicBool::new(false));
    let listener = super::radar::EddaEventListener {
        writer: writer.clone(),
        textures: Arc::clone(&textures),
        retired_textures: Arc::clone(&retired_textures),
        has_retired_textures: Arc::clone(&has_retired_textures),
        dirty: Arc::clone(&dirty),
        bell: Arc::clone(&bell),
        replaying: Arc::new(AtomicBool::new(false)),
        osc52_clipboard: Arc::clone(&osc52_clipboard),
        wake_tx: wake_tx.clone(),
        pending_pty_writes: Arc::new(Mutex::new(Vec::new())),
        pending_graphics: Arc::new(Mutex::new(Vec::new())),
    };
    let cw = Crosswords::new(
        make_crosswords_size(80, 24, 640, 384, 8, 16),
        CursorShape::Block,
        listener.clone(),
        WindowId::from(0),
        0,
        100,
    );
    let cached_mode = Arc::new(AtomicU32::new(cw.mode().bits()));
    PtySession {
        turn_monitor: None,
        profile: None,
        title: "test".to_owned(),
        term: Arc::new(Mutex::new(cw)),
        listener,
        cached_mode,
        history_epoch: Arc::new(AtomicU64::new(0)),
        textures,
        retired_textures,
        has_retired_textures,
        dirty,
        bell,
        osc52_clipboard,
        exited,
        timing,
        osc133,
        progress,
        osc7,
        local_host: None,
        tmux_events,
        has_tmux_events,
        tmux_cmd_queue: crate::tmux::TmuxCmdQueue::new(),
        tmux_gateway_sink: OnceLock::new(),
        virtual_parser: None,
        wake_tx,
        writer,
        master: None,
        child: None,
        daemon_handle: Some(super::session::DaemonHandle {
            id,
            stream,
            detach: Arc::new(AtomicBool::new(detach)),
            killed: Arc::new(AtomicBool::new(false)),
            kill_sync_hook: Some(hook),
        }),
        last_size: (80, 24, 8, 16),
        shell_pid: None,
        direct_command: false,
        wsl_distro: None,
        sandbox_meta: Default::default(),
    }
}

#[cfg(unix)]
#[test]
fn spawn_with_sandbox_enforces_strict_landlock_resize_scrub_and_coverage() {
    use edda::execution::{
        CoverageDomain, CoverageRegistry, ExecutionCoverage, ExecutionSessionId,
    };
    use edda::sandbox::{ExecutionSandbox, LaunchTarget, SandboxLevel, SandboxPolicy};

    let tmp = std::env::temp_dir().join(format!("edda-pty-sb-test-{}", std::process::id()));
    let ws = tmp.join("ws");
    let outside = tmp.join("outside");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let sb = ExecutionSandbox::new("edda");
    let caps = sb.probe_capabilities();
    let policy = if caps.landlock.is_supported() {
        SandboxPolicy::strict_offline_workspace(ws.clone())
    } else {
        SandboxPolicy {
            level: SandboxLevel::Restricted,
            writable_paths: vec![ws.clone()],
            ..SandboxPolicy::default()
        }
    };
    let sid = ExecutionSessionId::new("ses-pty-local-sb");
    let launch_plan = sb
        .prepare_launch_plan(sid.clone(), LaunchTarget::UserShell, policy)
        .expect("prepare local pty launch plan");

    let blocked = outside.join("blocked.txt");
    let allowed = ws.join("allowed.txt");
    let script = format!(
        "[ -z \"${{EDDA_ADAPTER_TOKEN:-}}\" ] && echo TOKEN_SCRUBBED || echo TOKEN_LEAKED; \
         (printf 'bad' > '{}' 2>/dev/null && echo WROTE_OUT || echo BLOCKED_OUT); \
         (printf 'ok' > '{}' && echo WROTE_IN); \
         stty size; read line; stty size; printf 'REPLY:%s\\n' \"$line\"",
        blocked.display(),
        allowed.display()
    );

    let (wake_tx, _wake_rx) = async_channel::unbounded();
    let cmd_args = ["-c".to_owned(), script];
    let mut session = PtySession::spawn_with_sandbox(
        &ws,
        crate::pty::TerminalSize {
            cols: 80,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
        },
        200,
        crate::pty::ShellOptions {
            shell_override: None,
            command: Some(("/bin/sh", &cmd_args)),
            extra_env: &[("EDDA_ADAPTER_TOKEN", "do-not-leak")],
            shell_integration: false,
            wsl_cwd: None,
        },
        &launch_plan,
        wake_tx,
    )
    .expect("spawn_with_sandbox");

    let report = session
        .sandbox_applied_report()
        .expect("SandboxAppliedReport attached");
    assert_eq!(report.session_id, sid);
    assert_eq!(session.execution_session_id().as_ref(), Some(&sid));
    assert!(session.daemon_process_registration().is_none());

    let reg = Arc::new(CoverageRegistry::new());
    reg.set_session_snapshot(sid.clone(), report.coverage.clone());
    session.attach_coverage_registry(Arc::clone(&reg), sid.clone());
    let live_cov = session.execution_coverage_snapshot();
    if caps.landlock.is_supported() {
        assert_eq!(
            live_cov.get(CoverageDomain::FileSystem),
            ExecutionCoverage::Enforced
        );
    }

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if session.recent_plain_text(20).contains("24 80") {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    session.resize(100, 35, 8, 16);
    session.write_input(b"hello\n");

    while Instant::now() < deadline {
        if session.recent_plain_text(20).contains("REPLY:hello") {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let text = session.recent_plain_text(40);
    assert!(text.contains("TOKEN_SCRUBBED"), "pty={text:?}");
    assert!(text.contains("WROTE_IN"), "pty={text:?}");
    assert!(text.contains("35 100"), "resize failed: pty={text:?}");
    assert!(text.contains("REPLY:hello"), "pty={text:?}");
    if caps.landlock.is_supported() {
        assert!(text.contains("BLOCKED_OUT"), "pty={text:?}");
        assert!(!blocked.exists());
    }
    assert!(allowed.exists());

    // Live CoverageRegistry updates surface via execution_coverage_snapshot().
    reg.update_domain(
        &sid,
        CoverageDomain::ToolCall,
        ExecutionCoverage::Cooperative,
        "live test update",
    );
    assert_eq!(
        session
            .execution_coverage_snapshot()
            .get(CoverageDomain::ToolCall),
        ExecutionCoverage::Cooperative
    );

    drop(session);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[test]
fn spawn_with_sandbox_brokered_net_and_strict_refusal() {
    use edda::execution::ExecutionSessionId;
    use edda::sandbox::net::{AllowedEndpoint, NetworkMode};
    use edda::sandbox::{ExecutionSandbox, LaunchTarget, SandboxLevel, SandboxPolicy};

    let tmp = std::env::temp_dir().join(format!("edda-pty-net-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let sb = ExecutionSandbox::new("edda");
    let caps = sb.probe_capabilities();
    if !caps.network_namespace.is_supported() {
        let mut strict_netns = SandboxPolicy::strict_offline_workspace(tmp.clone());
        strict_netns.require_network_namespace = true;
        let err = sb.prepare_launch_plan(
            ExecutionSessionId::new("ses-pty-strict-refuse"),
            LaunchTarget::UserShell,
            strict_netns,
        );
        assert!(err.is_err());
    }

    let broker_policy = SandboxPolicy {
        level: SandboxLevel::Restricted,
        writable_paths: vec![tmp.clone()],
        network_mode: NetworkMode::BrokeredEndpoints {
            allow_loopback: true,
            allowed_endpoints: vec![AllowedEndpoint::host_port("127.0.0.1", 443)],
        },
        require_net_enforcement: false,
        ..SandboxPolicy::default()
    };
    let launch_plan = sb
        .prepare_launch_plan(
            ExecutionSessionId::new("ses-pty-broker"),
            LaunchTarget::UserShell,
            broker_policy,
        )
        .expect("restricted brokered plan");

    let (wake_tx, _wake_rx) = async_channel::unbounded();
    let broker_args = [
        "-c".to_owned(),
        "printf 'BROKER=%s\\n' \"$EDDA_NET_BROKER\"".to_owned(),
    ];
    let session = PtySession::spawn_with_sandbox(
        &tmp,
        crate::pty::TerminalSize {
            cols: 80,
            rows: 24,
            cell_w: 8,
            cell_h: 16,
        },
        100,
        crate::pty::ShellOptions {
            shell_override: None,
            command: Some(("/bin/sh", &broker_args)),
            extra_env: &[],
            shell_integration: false,
            wsl_cwd: None,
        },
        &launch_plan,
        wake_tx,
    )
    .expect("spawn_with_sandbox brokered");

    let report = session.sandbox_applied_report().expect("report");
    let addr = report.broker_addr.expect("broker_addr should be assigned");

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if session
            .recent_plain_text(20)
            .contains(&format!("BROKER=tcp://{addr}"))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        session
            .recent_plain_text(20)
            .contains(&format!("BROKER=tcp://{addr}"))
    );

    drop(session);
    let _ = std::fs::remove_dir_all(&tmp);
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
