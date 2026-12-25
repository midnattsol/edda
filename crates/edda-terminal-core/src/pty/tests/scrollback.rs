use super::*;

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
        Some(crate::pty::radar::ScreenSignal::QuietPrompt(
            InputHint::Password
        ))
    );
}

#[test]
fn graphic_to_terminal_image_rejects_oversized_or_mismatched_buffers() {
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
        crate::pty::listener::graphic_to_terminal_image(&make(
            usize::MAX,
            2,
            ColorType::Rgba,
            vec![]
        ))
        .is_none()
    );
    // Oversized dimensions with tiny pixel buffer must return None before Vec::with_capacity.
    assert!(
        crate::pty::listener::graphic_to_terminal_image(&make(
            100_000,
            100_000,
            ColorType::Rgba,
            vec![0; 16]
        ))
        .is_none()
    );
    // Mismatched RGB buffer length must return None.
    assert!(
        crate::pty::listener::graphic_to_terminal_image(&make(2, 2, ColorType::Rgb, vec![0; 11]))
            .is_none()
    );
    // Valid 2x2 RGBA buffer succeeds.
    assert!(
        crate::pty::listener::graphic_to_terminal_image(&make(
            2,
            2,
            ColorType::Rgba,
            vec![255; 16]
        ))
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

#[test]
fn selection_spans_history_and_screen_in_both_directions_without_scrolling() {
    use crate::{pane::PaneId, selection::TextSelection};

    let session = small_terminal();
    session.feed_output(
        "one\r\ntwo\r\n中e\u{301}!!\r\nfour\r\nfive\r\nsix\r\nseven\r\neight".as_bytes(),
    );
    let bottom = after_write(&session, 10).unwrap();
    let mut sel = TextSelection {
        pane_id: PaneId(1),
        anchor: (6, 3),
        head: (1, 1),
        dragging: true,
        rectangular: false,
    };
    let expected = "wo\n中e\u{301}!!\nfour\nfive\nsix\nsev";
    assert_eq!(
        session.selection_text(sel, &bottom).as_deref(),
        Some(expected)
    );
    assert_eq!(session.snapshot().display_offset, 0);
    let top = session.scroll_lines(20).unwrap();
    assert_eq!(top.viewport_top_abs, 0);
    std::mem::swap(&mut sel.anchor, &mut sel.head);
    assert_eq!(session.selection_text(sel, &top).as_deref(), Some(expected));
    assert_eq!(session.snapshot().display_offset, 4);
    sel.rectangular = true;
    assert_eq!(
        session.selection_text(sel, &top).as_deref(),
        Some("wo\n中e\u{301}\nou\niv\nix\nev")
    );
    assert_eq!(
        session.selection_text(sel, &bottom),
        session.selection_text(sel, &top)
    );
}

#[test]
fn selection_crosses_multiple_extraction_batches_without_skips_or_duplicates() {
    use crate::{pane::PaneId, selection::TextSelection};

    let session = small_terminal();
    session.set_scrollback_lines(200);
    let rows = (0..160)
        .map(|row| format!("row{row:03}"))
        .collect::<Vec<_>>();
    session.feed_output(rows.join("\r\n").as_bytes());
    let snap = session.scroll_lines(72).unwrap();
    let sel = TextSelection {
        pane_id: PaneId(1),
        anchor: (157, 6),
        head: (3, 0),
        dragging: false,
        rectangular: false,
    };
    assert_eq!(
        session.selection_text(sel, &snap).unwrap(),
        rows[3..=157].join("\n")
    );
    assert_eq!(session.snapshot().display_offset, 72);
}

#[test]
fn selection_joins_only_soft_wraps_across_the_scrollback_boundary() {
    use crate::{pane::PaneId, selection::TextSelection};

    let session = small_terminal();
    let line = format!("{} 中end", "x".repeat(39));
    session.feed_output(format!("{line}\r\ntwo\r\nthree\r\nfour").as_bytes());
    let bottom = after_write(&session, 10).unwrap();
    assert_eq!(bottom.viewport_top_abs, 1);
    let full = TextSelection {
        pane_id: PaneId(1),
        anchor: (0, 0),
        head: (2, usize::MAX),
        dragging: false,
        rectangular: false,
    };
    let expected = format!("{line}\ntwo");
    let top = session.scroll_lines(1).unwrap();
    assert!(top.lines[0].wrapped);
    assert!(!top.lines[1].wrapped);
    for snap in [&bottom, &top] {
        assert_eq!(session.selection_text(full, snap).unwrap(), expected);
        let block = TextSelection {
            head: (1, 2),
            rectangular: true,
            ..full
        };
        assert_eq!(
            session.selection_text(block, snap).as_deref(),
            Some("xx\n中")
        );
    }
}

#[test]
fn selection_uses_absolute_rows_after_eviction_and_never_reads_a_different_buffer() {
    use crate::{pane::PaneId, selection::TextSelection};
    let session = small_terminal();
    for row in 0..24 {
        session.feed_output(format!("{row:02}\x1b[8msecret\x1b[28m\r\n").as_bytes());
    }
    let snap = after_write(&session, 10).unwrap();
    assert!(snap.viewport_top_abs > snap.history_size as i64);
    let sel = TextSelection {
        pane_id: PaneId(1),
        anchor: (18, 0),
        head: (23, usize::MAX),
        dragging: false,
        rectangular: false,
    };
    assert_eq!(
        session.selection_text(sel, &snap).as_deref(),
        Some("18\n19\n20\n21\n22\n23")
    );
    assert_eq!(
        session.selection_text(
            TextSelection {
                anchor: (1, 0),
                ..sel
            },
            &snap
        ),
        None
    );
    session.feed_output(b"\x1b[?1049hOTHER");
    assert_eq!(session.selection_text(sel, &snap), None);
    session.feed_output(b"\x1b[?1049l\x1b[3J");
    assert_eq!(session.selection_text(sel, &snap), None);
}
