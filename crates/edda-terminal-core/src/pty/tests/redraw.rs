use super::*;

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
