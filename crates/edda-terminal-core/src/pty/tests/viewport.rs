use super::*;
use std::sync::Arc;

fn update(session: &PtySession, data: &[u8]) -> TermSnapshot {
    session.feed_output(data);
    let snap = after_write(session, 1000).expect("a settled viewport");
    assert_eq!(snap.lines, session.snapshot().lines, "after {data:?}");
    snap
}

#[test]
fn unchanged_lines_are_shared_and_old_frames_stay_immutable() {
    let session = small_terminal();
    let first = update(&session, b"one\r\ntwo\r\nthree");
    let second = update(&session, b"\x1b[2;1H\x1b[1mT");
    assert!(Arc::ptr_eq(&first.lines[0].spans, &second.lines[0].spans));
    assert!(Arc::ptr_eq(&first.lines[2].spans, &second.lines[2].spans));
    assert!(!Arc::ptr_eq(&first.lines[1].spans, &second.lines[1].spans));
    assert_eq!(first.lines[1].plain_text(), "two");
    assert_eq!(second.lines[1].plain_text(), "Two");
    assert!(second.lines[1].spans[0].bold);
}

#[test]
fn incremental_matches_full_after_scroll_reflow_screen_swap_and_erase() {
    let mut session = small_terminal();
    for data in [
        "first\r\nsecond\r\nthird\r\nfourth",
        "\r\nfifth",
        "\x1b[2;4r\x1b[4;1H\nsixth",
        "\x1b[r\x1b[1;1H\x1b[1L",
        "\x1b[3;1H\x1b[M",
        "\x1b[?1049h\x1b[2J\x1b[Halternate",
        "\x1b[?1049l",
        "\x1b[2;1H\x1b[42m\x1b[K\x1b[0m",
        "\x1b[1;1He",
        "\u{301}",
        "漢字👩‍💻",
        "\x1b[1;2H\x1b[P",
        "\x1b[36;4:3mabcdef\x1b[0m",
        "\x1b[2J",
        "\x1b[Hnew",
        "\x1bc",
    ] {
        update(&session, data.as_bytes());
    }
    for i in 0..24 {
        update(
            &session,
            format!("line {i} \x1b[38;5;{i}mcolor\x1b[0m\r\n").as_bytes(),
        );
    }
    let scroll = session.scroll_lines(2).unwrap();
    assert_eq!(scroll.lines, session.snapshot().lines);
    update(&session, b"bottom");
    let home = session.scroll_lines(-2).unwrap_or_else(|| {
        session
            .take_ready_snapshot_at(Instant::now() + Duration::from_secs(2))
            .unwrap()
    });
    assert_eq!(home.lines, session.snapshot().lines);
    for cols in [15, 80, 40] {
        assert!(session.resize(cols, 5, 9, 17));
        update(&session, "快".as_bytes());
    }
}

#[test]
fn hidden_glyphs_keep_cell_width_and_strikeout_survives_blank_trimming() {
    let s = small_terminal();
    let frame = update(
        &s,
        "A\x1b[8m漢e\u{301}\x1b[28mB\x1b[2mC\x1b[22mD\x1b[9m  \x1b[29m ".as_bytes(),
    );
    let line = &frame.lines[0];
    assert_eq!(line.plain_text(), "A   BCD  ");
    assert!(line.spans.iter().any(|sp| sp.text == "C" && sp.dim));
    assert!(line.spans.iter().any(|sp| sp.text == "D" && !sp.dim));
    assert!(line.spans.last().unwrap().strikeout);
    assert_eq!(frame.cursor_col, 10);
    assert!(s.visible_plain_text().starts_with("A   BCD"));
    update(&s, b"\r\nvisible\x1b[8minvisible\x1b[28m");
    assert!(!s.visible_plain_text().contains("invisible"));
}

#[test]
fn interactive_echo_avoids_a_timer_but_cannot_expose_an_intermediate_sync_frame() {
    let s = small_terminal();
    s.feed_output(b"test");
    s.take_ready_snapshot().unwrap();
    s.write_keyboard_input(b"x", Instant::now());
    s.feed_output(b"x");
    assert_eq!(after_write(&s, 0).unwrap().lines[0].plain_text(), "testx");
    s.write_keyboard_input(b"y", Instant::now());
    s.feed_output(b"\x1b[?2026hy");
    assert!(after_write(&s, 0).is_none());
    assert!(s.pending_frame_delay().is_some());
    s.feed_output(b"z");
    assert!(s.pending_frame_delay().is_some());
    s.feed_output(b"\x1b[?2026l");
    assert!(s.pending_frame_delay().is_none());
    assert_eq!(after_write(&s, 5).unwrap().lines[0].plain_text(), "testxyz");
}

#[test]
fn new_output_wakes_a_held_erase_before_the_deadline() {
    let s = filled_terminal();
    s.feed_output(b"\x1b[2J");
    assert!(after_write(&s, 8).is_none());
    assert!(s.pending_frame_delay().is_some());
    repaint(&s);
    assert!(s.pending_frame_delay().is_none());
    assert!(after_write(&s, BURST_SETTLE_MS).is_some());
}

#[test]
fn attribution_expires_if_there_is_no_output_but_survives_a_slow_redraw() {
    let s = small_terminal();
    s.write_keyboard_input(b"1", Instant::now() - Duration::from_secs(2));
    s.feed_output(b"unrelated");
    assert!(s.timing.lock().unwrap().frame.keyboard_at.is_none());
    s.take_ready_snapshot().unwrap();
    let first = Instant::now();
    s.write_keyboard_input(b"x", first);
    s.write_keyboard_input(b"y", Instant::now());
    s.feed_output(b"\x1b[?2026hxy");
    assert!(after_write(&s, 0).is_none());
    assert_eq!(s.timing.lock().unwrap().frame.keyboard_at, Some(first));
    s.feed_output(b"\x1b[?2026l");
    assert!(after_write(&s, 400).is_some());
    assert!(s.timing.lock().unwrap().frame.keyboard_at.is_none());
}

#[test]
fn scrolling_shares_only_the_clean_rows_that_stayed_visible() {
    let session = small_terminal();
    let mut previous = update(&session, b"one\r\ntwo\r\nthree\r\nfour");
    // Include history rollover and a modification of an existing row before scrolling.
    for i in 0..20 {
        let data = format!("\x1b[3;1H{i:02}\x1b[4;1H\r\nnew-{i}");
        let next = update(&session, data.as_bytes());
        assert!(Arc::ptr_eq(&previous.lines[1].spans, &next.lines[0].spans));
        assert!(!Arc::ptr_eq(&previous.lines[2].spans, &next.lines[1].spans));
        previous = next;
    }
}

#[test]
fn mixed_edits_always_match_independent_full_extraction() {
    let session = small_terminal();
    let ops = [
        "abc",
        "\r\n",
        "a\u{301}👋🏼",
        "\x1b[2;4r",
        "\x1b[r",
        "\x1b[2;1H",
        "\x1b[2K",
        "\x1b[1L",
        "\x1b[2M",
        "\x1b[4;1H\n",
        "\x1b[2S",
        "\x1b[1T",
        "\x1b[?1049h",
        "\x1b[?1049l",
        "\x1b[2J",
        "\x1b[3J",
        "\x1b[0m",
        "\x1b[1;4;44m",
        "\x1b[3;2H界",
        "\x1b[2P",
        "\x1b[2@",
        "\x1b[2X",
    ];
    let mut seed = 41_u32;
    for _ in 0..500 {
        let mut chunk = String::new();
        for _ in 0..3 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            chunk.push_str(ops[(seed >> 8) as usize % ops.len()]);
        }
        update(&session, chunk.as_bytes());
    }
}

#[test]
fn palette_updates_apply_to_existing_runs_and_reset_even_when_scrolling() {
    let s = small_terminal();
    let first = update(&s, b"one\r\n\x1b[31mred\x1b[0m\r\nthree\r\nfour");
    assert_eq!(first.lines[1].spans[0].fg, TermColor::Ansi(1));
    let changed = update(
        &s,
        b"\x1b]4;1;#224466\x07\x1b]10;#112233\x07\x1b]11;#abcdef\x07\x1b]12;#123456\x07\r\nfive",
    );
    assert_eq!(
        changed.lines[0].spans[0].fg,
        TermColor::Rgb(0x22, 0x44, 0x66)
    );
    assert_eq!(changed.colors.fg, Some(0x112233));
    assert_eq!(changed.colors.bg, Some(0xabcdef));
    assert_eq!(changed.colors.cursor, Some(0x123456));
    let reset = update(&s, b"\x1b]104;1\x07\x1b]110\x07\x1b]111\x07\x1b]112\x07");
    assert_eq!(reset.lines[0].spans[0].fg, TermColor::Ansi(1));
    assert_eq!(reset.colors, Default::default());
}
