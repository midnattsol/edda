use super::*;

fn assert_rect_within_bounds(rect: PlacementRect, cols: u16, rows: u16) {
    assert!(
        rect.cols <= cols,
        "rect.cols ({}) exceeded terminal cols ({cols})",
        rect.cols
    );
    assert!(
        rect.rows <= rows,
        "rect.rows ({}) exceeded terminal rows ({rows})",
        rect.rows
    );
    assert!(
        rect.left_col <= cols,
        "rect.left_col ({}) exceeded terminal cols ({cols})",
        rect.left_col
    );
    assert!(
        rect.top_row <= rows,
        "rect.top_row ({}) exceeded terminal rows ({rows})",
        rect.top_row
    );
    if rect.cols > 0 {
        assert!(rect.left_col >= 1);
        assert!(rect.left_col + rect.cols - 1 <= cols);
    }
    if rect.rows > 0 {
        assert!(rect.top_row >= 1);
        assert!(rect.top_row + rect.rows - 1 <= rows);
    }
}

#[test]
fn fit_placement_rect_landscape_preserves_aspect_ratio() {
    // 80x24 with 8x16 cells (640x384), 320x200 frame (1.6 aspect)
    let rect = fit_placement_rect(80, 24, 640, 384, 320, 200);
    assert_rect_within_bounds(rect, 80, 24);
    assert_eq!(rect.rows, 22);
    assert_eq!(rect.cols, 70);
    let rendered_aspect = (f32::from(rect.cols) * 8.0) / (f32::from(rect.rows) * 16.0);
    assert!((rendered_aspect - 1.6).abs() < 0.05);
}

#[test]
fn fit_placement_rect_portrait_preserves_aspect_ratio() {
    // 80x24 with 8x16 cells, portrait 200x400 frame (0.5 aspect)
    let rect = fit_placement_rect(80, 24, 640, 384, 200, 400);
    assert_rect_within_bounds(rect, 80, 24);
    assert_eq!(rect.rows, 22);
    assert_eq!(rect.cols, 22);
    let rendered_aspect = (f32::from(rect.cols) * 8.0) / (f32::from(rect.rows) * 16.0);
    assert!((rendered_aspect - 0.5).abs() < 0.05);
}

#[test]
fn fit_placement_rect_zero_pixel_size_uses_fallback_cell_ratio() {
    let rect_zero = fit_placement_rect(80, 24, 0, 0, 320, 200);
    let rect_default = fit_placement_rect(80, 24, 640, 384, 320, 200);
    assert_eq!(
        (
            rect_zero.left_col,
            rect_zero.top_row,
            rect_zero.cols,
            rect_zero.rows
        ),
        (
            rect_default.left_col,
            rect_default.top_row,
            rect_default.cols,
            rect_default.rows
        )
    );
    assert_rect_within_bounds(rect_zero, 80, 24);
}

#[test]
fn fit_placement_rect_tiny_and_zero_terminal_bounds_never_overflow() {
    for &(cols, rows) in &[
        (10, 4),
        (15, 5),
        (8, 3),
        (4, 2),
        (2, 1),
        (0, 0),
        (10, 0),
        (0, 10),
    ] {
        for &(fw, fh) in &[(320, 200), (200, 400), (800, 100), (0, 0)] {
            let rect = fit_placement_rect(cols, rows, 0, 0, fw, fh);
            assert_rect_within_bounds(rect, cols, rows);
            if cols == 0 || rows == 0 {
                assert_eq!(rect.cols, 0);
                assert_eq!(rect.rows, 0);
            } else {
                assert!(rect.cols >= 1);
                assert!(rect.rows >= 1);
            }
        }
    }
    // Specific check for 10x4 with 320x200 frame (8x16 cells -> 9x3 preserves 1.5 ~ 1.6)
    let tiny = fit_placement_rect(10, 4, 0, 0, 320, 200);
    assert_eq!(
        (tiny.left_col, tiny.top_row, tiny.cols, tiny.rows),
        (1, 2, 9, 3)
    );
}

#[test]
fn invoked_as_tetris_and_cli_parsing() {
    assert!(invoked_as_tetris_from(Some("tetris")));
    assert!(invoked_as_tetris_from(Some("/usr/local/bin/edda-tetris")));
    assert!(invoked_as_tetris_from(Some("EDDA-TETRIS")));
    assert!(!invoked_as_tetris_from(Some("edda-arcade")));
    assert!(!invoked_as_tetris_from(None));
    let _ = invoked_as_tetris();

    assert_eq!(
        parse_cli_args(false, ["tetris".to_owned()]),
        CliAction::Run {
            builtin: BuiltinGame::Tetris,
            core: None,
            rom: None,
        }
    );
    assert_eq!(
        parse_cli_args(false, ["--game".to_owned(), "tetris".to_owned()]),
        CliAction::Run {
            builtin: BuiltinGame::Tetris,
            core: None,
            rom: None,
        }
    );
    assert_eq!(
        parse_cli_args(
            invoked_as_tetris_from(Some("/usr/bin/edda-tetris")),
            std::iter::empty::<String>()
        ),
        CliAction::Run {
            builtin: BuiltinGame::Tetris,
            core: None,
            rom: None,
        }
    );
    assert_eq!(
        parse_cli_args(true, ["-g".to_owned(), "starfighter".to_owned()]),
        CliAction::Run {
            builtin: BuiltinGame::Starfighter,
            core: None,
            rom: None,
        }
    );
    assert_eq!(
        parse_cli_args(
            false,
            [
                "--core".to_owned(),
                "fbneo.so".to_owned(),
                "mslug.zip".to_owned()
            ]
        ),
        CliAction::Run {
            builtin: BuiltinGame::Starfighter,
            core: Some(PathBuf::from("fbneo.so")),
            rom: Some(PathBuf::from("mslug.zip")),
        }
    );
    assert_eq!(
        parse_cli_args(false, ["--help".to_owned()]),
        CliAction::Help
    );
}
