use super::*;
use crate::pty::TermSpan;
use crate::theme::TermColor;

fn make_line(parts: &[(&str, bool, bool)]) -> TermLine {
    TermLine {
        wrapped: false,
        spans: parts
            .iter()
            .map(|&(text, bold, italic)| TermSpan {
                text: text.to_owned(),
                fg: TermColor::DefaultFg,
                bold,
                italic,
                ..Default::default()
            })
            .collect(),
    }
}

#[test]
fn cell_char_at_handles_ascii_wide_cjk_trailing_and_combining_marks() {
    // ASCII across spans
    let ascii = make_line(&[("ab", false, false), ("c", true, true)]);
    assert_eq!(
        cell_char_at(&ascii, 0),
        Some(("a".to_owned(), 1, false, false))
    );
    assert_eq!(
        cell_char_at(&ascii, 2),
        Some(("c".to_owned(), 1, true, true))
    );
    assert_eq!(cell_char_at(&ascii, 3), None);

    // Wide CJK ('中' occupies cols 0..2, trailing cell at col 1 yields None, 'x' is at col 2)
    let cjk = make_line(&[("中x", false, false)]);
    assert_eq!(
        cell_char_at(&cjk, 0),
        Some(("中".to_owned(), 2, false, false))
    );
    assert_eq!(cell_char_at(&cjk, 1), None);
    assert_eq!(
        cell_char_at(&cjk, 2),
        Some(("x".to_owned(), 1, false, false))
    );

    // Combining mark stays attached to base cell and does not shift following cell
    let combining = make_line(&[("e\u{0301}y", true, false)]);
    assert_eq!(
        cell_char_at(&combining, 0),
        Some(("e\u{0301}".to_owned(), 1, true, false))
    );
    assert_eq!(
        cell_char_at(&combining, 1),
        Some(("y".to_owned(), 1, true, false))
    );
}

#[test]
fn box_rules_merge_across_cells_and_keep_unicode_column_positions() {
    let line = make_line(&[("中───", false, false), ("│X", true, false)]);
    let (mut text, mut runs, mut decors) = build_line_text_runs_and_decors(
        &line,
        None,
        None,
        &[],
        None,
        &font("monospace"),
        crate::theme::THEMES[0],
    );
    prepare_rules(&mut text, &mut runs, &mut decors);
    assert_eq!(text, "中    X");
    assert_eq!(runs.iter().map(|r| r.len).sum::<usize>(), text.len());
    assert_eq!(decors.len(), 2);
    assert_eq!((decors[0].start_col, decors[0].end_col), (2, 5));
    assert_eq!(decors[1].start_col, 5);
    assert_eq!(line.plain_text(), "中───│X");
}

#[test]
fn clusters_keep_the_following_glyph_on_its_cell() {
    for (prefix, width) in [("A", 1), ("漢", 2), ("🔥", 2), ("👨‍💻", 2), ("e\u{301}", 1)]
    {
        let text = format!("{prefix}X");
        let columns = cluster_columns(&text);
        assert!(columns[..prefix.len()].iter().all(|&col| col == 0));
        assert_eq!(columns[prefix.len()..], [width, width + 1]);
        let line = make_line(&[(&text, false, false)]);
        assert_eq!(cell_char_at(&line, width).unwrap().0, "X");
    }
}

#[test]
fn hash_row_is_sensitive_to_selection_matches_and_active_match() {
    let line = make_line(&[("cargo test", false, false)]);
    let base = hash_row(&line, None, None, &[], None);

    let with_sel = hash_row(&line, None, Some((0, 5)), &[], None);
    let with_other_sel = hash_row(&line, None, Some((0, 6)), &[], None);
    assert_ne!(base, with_sel);
    assert_ne!(with_sel, with_other_sel);

    let m = SearchMatch {
        abs_row: 10,
        start_col: 6,
        end_col: 10,
    };
    let with_match = hash_row(&line, None, None, &[m], None);
    assert_ne!(base, with_match);
    assert_ne!(with_sel, with_match);

    let with_active = hash_row(&line, None, None, &[m], Some((6, 10)));
    assert_ne!(with_match, with_active);

    let with_cursor = hash_row(&line, Some(2), None, &[], None);
    assert_ne!(base, with_cursor);
}

#[test]
fn filter_frame_key_hits_on_identical_inputs_and_misses_on_changes_or_style_reset() {
    let mut cache = PaneLineCache::default();
    let font_fam = SharedString::from("monospace");
    cache.sync_style(14.0f32.to_bits(), &crate::theme::THEMES[0], &font_fam, true);

    let lines = Rc::new(vec![make_line(&[("error line", false, false)])]);
    let prepared = Rc::new(vec![(None, Rc::default())]);
    let key = FilterFrameKey::new(&lines, 0..1, "error".to_owned(), None);
    cache.store_filter_prepared(key.clone(), &lines, Rc::clone(&prepared));

    // Exact match returns the cached Rc in O(1).
    let hit = cache.get_filter_prepared(&key, &lines).expect("cache hit");
    assert!(Rc::ptr_eq(&hit, &prepared));

    // Changing visible range, query_lower, regex_str, or lines_len misses.
    let diff_visible = FilterFrameKey::new(&lines, 0..0, "error".to_owned(), None);
    assert!(cache.get_filter_prepared(&diff_visible, &lines).is_none());

    let diff_query = FilterFrameKey::new(&lines, 0..1, "warn".to_owned(), None);
    assert!(cache.get_filter_prepared(&diff_query, &lines).is_none());

    let diff_regex = FilterFrameKey::new(&lines, 0..1, String::new(), Some("err.*".to_owned()));
    assert!(cache.get_filter_prepared(&diff_regex, &lines).is_none());

    let mut diff_len_key = key.clone();
    diff_len_key.lines_len = 2;
    assert!(cache.get_filter_prepared(&diff_len_key, &lines).is_none());

    // Different Rc allocation with identical contents misses (Weak ptr_eq check).
    let other_lines = Rc::new(vec![make_line(&[("error line", false, false)])]);
    let other_key = FilterFrameKey::new(&other_lines, 0..1, "error".to_owned(), None);
    assert!(
        cache
            .get_filter_prepared(&other_key, &other_lines)
            .is_none()
    );

    // Font/theme/ligatures change clears filter cache.
    cache.sync_style(15.0f32.to_bits(), &crate::theme::THEMES[0], &font_fam, true);
    assert!(cache.get_filter_prepared(&key, &lines).is_none());
}

#[test]
fn cursor_cell_hit_requires_same_snapshot_position_and_style() {
    let spec = CursorPaintSpec {
        row: 1,
        col: 2,
        kind: CursorPaintKind::Block,
    };
    let mut cache = PaneLineCache {
        cursor_cell: Some((42, spec, 2, false)),
        ..Default::default()
    };
    assert_eq!(cache.cached_cursor_cell(42, spec).unwrap().0, 2);
    assert!(cache.cached_cursor_cell(43, spec).is_none());
    assert!(
        cache
            .cached_cursor_cell(42, CursorPaintSpec { col: 3, ..spec })
            .is_none()
    );
    cache.sync_style(
        16.0_f32.to_bits(),
        &crate::theme::THEMES[0],
        &SharedString::from("mono"),
        false,
    );
    assert!(cache.cached_cursor_cell(42, spec).is_none());
}

#[test]
fn cursor_glyph_cache_and_cell_width_handle_all_cursor_shapes_and_style_resets() {
    let mut cache = PaneLineCache::default();
    let font_fam = SharedString::from("monospace");
    cache.sync_style(14.0f32.to_bits(), &crate::theme::THEMES[0], &font_fam, true);

    let shaped = ShapedLine::default();
    cache.store_cursor_glyph("A".to_owned(), false, false, shaped);
    assert!(cache.get_cursor_glyph("A", false, false).is_some());
    assert!(cache.get_cursor_glyph("B", false, false).is_none());
    assert!(cache.get_cursor_glyph("A", true, false).is_none());
    assert!(cache.get_cursor_glyph("A", false, true).is_none());

    // Style/theme/ligature change invalidates cached cursor glyph.
    cache.sync_style(14.0f32.to_bits(), &crate::theme::THEMES[1], &font_fam, true);
    assert!(cache.get_cursor_glyph("A", false, false).is_none());

    // cursor_cell_width_and_glyph_key resolves width_cells for every cursor kind,
    // and only requests glyph caching for non-space Block cursors.
    let lines = vec![make_line(&[("中 ", true, false)])];
    assert_eq!(
        cursor_cell_width_and_glyph_key(
            &lines,
            CursorPaintSpec {
                row: 0,
                col: 0,
                kind: CursorPaintKind::Block,
            },
        ),
        Some((2, Some(("中".to_owned(), true, false))))
    );
    assert_eq!(
        cursor_cell_width_and_glyph_key(
            &lines,
            CursorPaintSpec {
                row: 0,
                col: 2,
                kind: CursorPaintKind::Block,
            },
        ),
        Some((1, None))
    );
    assert_eq!(
        cursor_cell_width_and_glyph_key(
            &lines,
            CursorPaintSpec {
                row: 0,
                col: 0,
                kind: CursorPaintKind::HollowBlock,
            },
        ),
        Some((2, None))
    );
    assert_eq!(
        cursor_cell_width_and_glyph_key(
            &lines,
            CursorPaintSpec {
                row: 0,
                col: 0,
                kind: CursorPaintKind::Underline,
            },
        ),
        Some((2, None))
    );
    assert_eq!(
        cursor_cell_width_and_glyph_key(
            &lines,
            CursorPaintSpec {
                row: 0,
                col: 0,
                kind: CursorPaintKind::Beam,
            },
        ),
        Some((2, None))
    );
    assert_eq!(
        cursor_cell_width_and_glyph_key(
            &lines,
            CursorPaintSpec {
                row: 1,
                col: 0,
                kind: CursorPaintKind::Block,
            },
        ),
        None
    );
}

#[test]
fn align_to_grid_snaps_cluster_base_and_preserves_secondary_x_offset() {
    let text = "e\u{0301}x";
    let mut shaped = ShapedLine::default();
    shaped.text = SharedString::from(text);
    *shaped = Arc::new(gpui::LineLayout {
        font_size: px(14.0),
        width: px(20.0),
        ascent: px(12.0),
        descent: px(3.0),
        len: text.len(),
        runs: vec![gpui::ShapedRun {
            font_id: gpui::FontId(0),
            glyphs: vec![
                gpui::ShapedGlyph {
                    id: gpui::GlyphId(1),
                    position: point(px(1.5), px(0.0)),
                    index: 0,
                    is_emoji: false,
                },
                gpui::ShapedGlyph {
                    id: gpui::GlyphId(2),
                    position: point(px(4.75), px(-1.0)),
                    index: 1,
                    is_emoji: false,
                },
                gpui::ShapedGlyph {
                    id: gpui::GlyphId(3),
                    position: point(px(10.5), px(0.0)),
                    index: 3,
                    is_emoji: false,
                },
            ],
        }],
    });

    let aligned = align_to_grid(shaped, 8.0);
    let glyphs = &aligned.runs[0].glyphs;
    assert_eq!(f32::from(glyphs[0].position.x), 0.0);
    assert!((f32::from(glyphs[1].position.x) - 3.25).abs() < 1e-4);
    assert_eq!(f32::from(glyphs[2].position.x), 8.0);
    assert_eq!(f32::from(aligned.width), 16.0);
}

#[test]
fn dim_and_strike_change_both_the_row_key_and_shaping() {
    let line = make_line(&[("dim", false, false)]);
    let t = crate::theme::THEMES[0];
    let base = hash_row(&line, None, None, &[], None);
    for dim in [true, false] {
        let mut changed = line.clone();
        let span = std::sync::Arc::make_mut(&mut changed.spans)
            .first_mut()
            .unwrap();
        span.dim = dim;
        span.strikeout = !dim;
        assert_ne!(base, hash_row(&changed, None, None, &[], None));
        let (_, runs, _) = build_line_text_runs_and_decors(
            &changed,
            None,
            None,
            &[],
            None,
            &gpui::font("monospace"),
            t,
        );
        assert_eq!(runs[0].color.a < t.fg_hsla().a, dim);
        assert_eq!(runs[0].strikethrough.is_some(), !dim);
    }
}

#[test]
fn text_runs_cover_default_gaps_styled_utf8_and_cursor_padding() {
    let line = make_line(&[
        ("a", false, false),
        ("漢", true, false),
        ("bc", false, false),
    ]);
    let t = crate::theme::THEMES[0];
    for cursor in [None, Some(0), Some(3), Some(8)] {
        let (text, runs) =
            build_line_text_and_runs(&line, cursor, None, &[], None, &font("monospace"), t);
        let mut offset = 0;
        for run in &runs {
            assert_ne!(run.len, 0);
            offset += run.len;
            assert!(text.is_char_boundary(offset));
        }
        assert_eq!(offset, text.len());
        if cursor == Some(8) {
            assert_eq!(text, "a漢bc    ");
            assert_eq!(runs.last().unwrap().background_color, Some(t.cursor_hsla()));
        }
    }
}

#[test]
fn dynamic_palette_changes_invalidate_the_pane_but_leave_the_base_theme_intact() {
    let base = crate::theme::THEMES[0];
    let mut cache = PaneLineCache::default();
    let font = SharedString::from("monospace");
    cache.sync_style(14.0f32.to_bits(), &base, &font, true);
    cache.last_snap_gen = 31;
    let modified = base.for_terminal(crate::pty::TerminalDefaults {
        fg: Some(0xaabbcc),
        bg: Some(0x102030),
        cursor: Some(0x112233),
    });
    cache.sync_style(14.0f32.to_bits(), &modified, &font, true);
    assert_eq!(cache.last_snap_gen, 0);
    assert_eq!(modified.bg, 0x102030);
    assert_ne!(modified.cursor, base.cursor);
    assert_eq!(base.bg, crate::theme::THEMES[0].bg);
}

#[test]
fn row_identity_hits_follow_scroll_and_never_blend_overlays() {
    let mut cache = PaneLineCache::default();
    let lines = ["one", "two", "three", "four"].map(|s| make_line(&[(s, false, false)]));
    let prepared = || {
        Rc::new(
            (0..3)
                .map(|_| (None, Rc::new(vec![])))
                .collect::<Vec<PreparedRow>>(),
        )
    };
    cache.align_rows(0, 3, true);
    for (i, line) in lines[..3].iter().enumerate() {
        assert!(cache.reuse_row(i, line, 0).is_none());
    }
    cache.last_prepared = prepared();
    let shift = cache.align_rows(1, 3, true);
    for (i, line) in lines[1..3].iter().enumerate() {
        let cached = cache.reuse_row(i, line, shift).unwrap();
        assert!(Rc::ptr_eq(&cached.1, &cache.last_prepared[i + 1].1));
    }
    assert!(cache.reuse_row(2, &lines[3], shift).is_none());
    cache.last_prepared = prepared();
    let shift = cache.align_rows(0, 3, true);
    assert!(cache.reuse_row(0, &lines[0], shift).is_none());
    // An edited row with identical text must fall back to the content cache.
    let different = make_line(&[("two", false, false)]);
    assert!(cache.reuse_row(1, &different, shift).is_none());
    let last = cache.reuse_row(2, &lines[2], shift).unwrap();
    assert!(Rc::ptr_eq(&last.1, &cache.last_prepared[1].1));
    cache.align_rows(0, 3, false);
    cache.align_rows(0, 3, true);
    assert!(cache.reuse_row(0, &lines[0], 0).is_none());
}
