//! Unit tests for PTY snapshot extraction, OSC 133, Agent Radar, and URL detection.

use std::time::{Duration, Instant};

use rio_vt::ansi::CursorShape;
use rio_vt::crosswords::Crosswords;
use rio_vt::crosswords::pos::Line;
use rio_vt::event::{EventListener, RioEvent, WindowId};
use rio_vt::performer::handler::Processor;

use super::extract::{extract_line, make_crosswords_size, normalize_size};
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
        t.record_output(t0, 64);
        t.record_output(t0 + Duration::from_millis(400), 64);
        // User focuses tab mid-stream: acknowledge resets work_started_at.
        t.acknowledge();
        assert!(!t.substantial_work);
        // Output continues within WORKING_WINDOW_MS; burst must re-arm and reach substantial_work.
        t.record_output(t0 + Duration::from_millis(500), 64);
        t.record_output(t0 + Duration::from_millis(1_000), 64);
        t.record_output(t0 + Duration::from_millis(1_500), 64);
        t.record_output(t0 + Duration::from_millis(1_800), 64);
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
        parser.advance(&mut term, b"hello \x1b[1;31mred\x1b[0m   \r\n\x1b[42m  \x1b[0m");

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
        t.record_output(t0, 64);
        for step in 1..=6 {
            t.record_output(t0 + Duration::from_millis(step * 400), 64);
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
            80,
            24,
            8,
            16,
            100,
            Box::new(std::io::sink()),
            tx,
        ).unwrap();
        // Enter alt-screen and transmit a chunked 64x40 RGB24 frame (`edda-arcade` format).
        session.feed_output(b"\x1b[?1049h\x1b[?25l\x1b[>11u\x1b[2J\x1b[H");
        let build_frame = |fill: u8| -> Vec<u8> {
            const B64: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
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
        assert_eq!(snap1.images.len(), 1, "chunked RGB24 Kitty frame must appear in snapshot");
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
            80,
            24,
            8,
            16,
            100,
            Box::new(std::io::sink()),
            tx,
        ).unwrap();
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
            160,
            10,
            8,
            16,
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
            40,
            10,
            8,
            16,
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
        "history".into(), 40, 4, 8, 16, 8, Box::new(std::io::sink()), wake,
    ).unwrap()
}

#[test]
fn redraw_after_idle_does_not_publish_a_standalone_clear() {
    let session = small_terminal();
    session.feed_output(b"old");
    assert!(session.take_ready_snapshot().is_some());
    session.timing.lock().unwrap().last_publish_at = None;
    session.feed_output(b"\x1b[H\x1b[2J");
    assert!(session.take_ready_snapshot().is_none(), "published a blank frame");
    session.feed_output(b"new");
    std::thread::sleep(Duration::from_millis(BURST_SETTLE_MS + 1));
    let snap = session.take_ready_snapshot().unwrap();
    assert_eq!(snap.lines[0].plain_text().trim_end(), "new");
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
    assert_eq!(snap.lines[snap.display_offset].plain_text().trim_end(), "complete");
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
    assert_eq!(session.take_ready_snapshot().unwrap().lines[0].plain_text(), "done");
}

#[test]
fn continuous_redraw_has_a_frame_deadline() {
    let session = small_terminal();
    session.feed_output(b"\x1b[Hframe");
    session.timing.lock().unwrap().first_dirty_at =
        Some(Instant::now() - Duration::from_millis(MAX_COALESCE_MS));
    session.feed_output(b"\x1b[Hnext!");
    let snap = session.take_ready_snapshot().unwrap();
    assert_eq!(snap.lines[0].plain_text().trim_end(), "next!");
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
    for data in ["hit", "\r\x1b[2Kmiss", "\r\nhit\r\nhit", "\x1b[2J", "\x1b[3J"] {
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
    assert!(matches!(session.live_status(Some(&stale), false), PaneLiveStatus::NeedsInput { .. }));
    assert!(session.is_dirty());
}

#[cfg(unix)]
#[test]
fn device_queries_work_in_raw_mode_and_stop_after_echo_returns() {
    let (wake, _) = async_channel::bounded(1);
    let command = r#"stty raw -echo; printf '\033[c'; dd bs=1 count=16 2>/dev/null | od -An -tu1; stty sane; printf '\033[c\033[c\033[cREADY'; read line; printf 'done:%s' "$line""#;
    let session = PtySession::spawn_with_shell_integration(
        &std::env::temp_dir(), 80, 24, 8, 16, 100, None,
        Some(("/bin/sh", &["-c".into(), command.into()])), &[], wake, false, None,
    ).unwrap();
    let wait = |marker: &str| {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let text = session.recent_plain_text(24);
            if text.contains(marker) { return text; }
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
        &std::env::temp_dir(), 80, 24, 8, 16, 100, None,
        Some(("/bin/sleep", &["10".into()])), &[], wake, false, None,
    ).unwrap();
    assert!(session.has_running_job());
}

#[cfg(target_os = "linux")]
#[test]
fn retained_local_pane_reaps_shell_and_rejects_input() {
    let (wake, _) = async_channel::bounded(1);
    let session = PtySession::spawn_with_shell_integration(
        &std::env::temp_dir(), 80, 24, 8, 16, 100, None,
        Some(("/bin/sh", &["-c".into(), "exit 0".into()])), &[], wake, false, None,
    ).unwrap();
    let pid = session.shell_pid.unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !session.is_exited() || std::path::Path::new(&format!("/proc/{pid}")).exists() {
        assert!(Instant::now() < deadline, "local child not reaped");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!session.has_running_job());
    assert!(session.try_write_input(b"lost").is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn tab_title_ignores_background_jobs_and_tracks_foreground_command() {
    let (wake, _) = async_channel::bounded(1);
    let shell = if std::path::Path::new("/usr/bin/zsh").exists() {
        "/usr/bin/zsh"
    } else {
        "/bin/sh"
    };
    let session = PtySession::spawn_with_shell_integration(
        &std::env::temp_dir(), 80, 24, 8, 16, 100, None,
        Some((shell, &["-f".into(), "-i".into()])), &[], wake, false, None,
    ).unwrap();
    let pid = session.shell_pid.unwrap();
    let wait = |condition: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(3);
        while !condition() {
            assert!(Instant::now() < deadline, "timed out waiting for shell job control");
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    session.write_input(b"sleep 6 &\r");
    wait(&|| crate::platform::has_child_process(pid));
    assert!(linux_foreground_child(pid).is_none());
    session.write_input(b"sleep 5\r");
    wait(&|| linux_foreground_child(pid).is_some_and(|(name, _)| name == "sleep"));
    session.write_input(b"\x03");
    wait(&|| linux_foreground_child(pid).is_none());
    assert!(crate::platform::has_child_process(pid));
}

#[test]
fn interactive_shell_round_trips_input_through_native_pty() {
    // Expansion makes it impossible for local echo alone to pass this check.
    #[cfg(windows)]
    let (shell, args, input) = ("cmd.exe", vec!["/D".into(), "/Q".into()], "echo EDDA_%EDDA_TEST_VALUE%\r");
    #[cfg(target_os = "macos")]
    let (shell, args, input) = ("/bin/zsh", vec!["-f".into(), "-i".into()], "echo EDDA_$EDDA_TEST_VALUE\r");
    #[cfg(not(any(windows, target_os = "macos")))]
    let (shell, args, input) = ("/bin/sh", vec!["-i".into()], "echo EDDA_$EDDA_TEST_VALUE\r");
    let (wake, _rx) = async_channel::bounded(1);
    let session = PtySession::spawn_with_shell_integration(
        &std::env::temp_dir(), 100, 24, 8, 16, 100, None,
        Some((shell, &args)), &[("EDDA_TEST_VALUE", "PTY_OK")], wake, false, None,
    ).unwrap();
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
        timing.record_output(now - Duration::from_millis(MIN_WORKING_BURST_MS), 1);
        timing.record_output(now, 1);
    }
    let status = |edit| session.live_status_after_edit(None, false, edit);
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
fn quiet_prompt_stops_sweep_until_output_resumes() {
    let session = small_terminal();
    let status = || session.title_activity(false, PaneActivity::Idle, None, None);
    session.feed_output(b"\x1b]133;C\x07Password:");
    session.timing.lock().unwrap().last_activity_at =
        Some(Instant::now() - Duration::from_secs(4));
    assert_eq!(status(), TitleActivity::Waiting);
    session.feed_output(b"\r\nworking");
    assert_eq!(status(), TitleActivity::Working);
}
