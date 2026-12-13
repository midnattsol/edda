//! Unit tests for Mission Control state, layout math, and preview helpers.

use std::path::Path;

use crate::pane::PaneId;
use crate::pty::{PaneLiveStatus, TermLine};

use super::state::*;

    #[test]
    fn adaptive_grid_cols_scales_for_normal_and_compact() {
        assert_eq!(adaptive_grid_cols(1, GridDensity::Normal), 1);
        assert_eq!(adaptive_grid_cols(2, GridDensity::Normal), 2);
        assert_eq!(adaptive_grid_cols(4, GridDensity::Normal), 2);
        assert_eq!(adaptive_grid_cols(6, GridDensity::Normal), 3);
        assert_eq!(adaptive_grid_cols(9, GridDensity::Normal), 3);

        assert_eq!(adaptive_grid_cols(1, GridDensity::Compact), 1);
        assert_eq!(adaptive_grid_cols(4, GridDensity::Compact), 2);
        assert_eq!(adaptive_grid_cols(6, GridDensity::Compact), 3);
        assert_eq!(adaptive_grid_cols(7, GridDensity::Compact), 4);
        assert_eq!(adaptive_grid_cols(12, GridDensity::Compact), 4);
    }

    #[test]
    fn urgency_rank_prioritizes_needs_input_then_failed_then_working() {
        let ranks = [
            urgency_rank(&PaneLiveStatus::NeedsInput { hint: "Confirmar" }),
            urgency_rank(&PaneLiveStatus::Failed { exit_code: 1 }),
            urgency_rank(&PaneLiveStatus::Working { elapsed_secs: 5 }),
            urgency_rank(&PaneLiveStatus::Done),
            urgency_rank(&PaneLiveStatus::Idle),
        ];
        assert!(ranks.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn status_filter_and_grant_scope_cycle_cleanly() {
        let mut f = StatusFilter::All;
        f.toggle(StatusFilter::Failed);
        assert_eq!(f, StatusFilter::Failed);
        f.toggle(StatusFilter::Failed);
        assert_eq!(f, StatusFilter::All);

        assert_eq!(
            next_grant_scope(tieline::CapabilityScope::None),
            tieline::CapabilityScope::ReadOnly
        );
        assert_eq!(
            next_grant_scope(tieline::CapabilityScope::ReadOnly),
            tieline::CapabilityScope::ReadWrite
        );
        assert_eq!(
            next_grant_scope(tieline::CapabilityScope::ReadWrite),
            tieline::CapabilityScope::None
        );
    }

    #[test]
    fn state_scrolling_and_clamping_respects_density() {
        let mut mc = MissionControlState {
            density: GridDensity::Compact,
            ..Default::default()
        };
        // 16 cards in Compact => 4 cols x 4 rows, 3 visible rows => max_scroll = 1
        assert!(mc.scroll_rows(1, 16));
        assert_eq!(mc.scroll_row, 1);
        assert!(!mc.scroll_rows(1, 16));
        assert!(mc.move_selection(15, 16));
        assert_eq!(mc.selected, 15);
        assert_eq!(mc.scroll_row, 1);
    }

    #[test]
    fn shorten_cwd_trims_deep_paths() {
        assert_eq!(
            shorten_cwd(Path::new("/var/log/nginx/sites/edda")),
            "…/sites/edda"
        );
        assert_eq!(shorten_cwd(Path::new("/tmp/edda")), "/tmp/edda");
    }

    #[test]
    fn focus_mode_and_pins_toggle_cleanly() {
        let mut mc = MissionControlState::default();
        let p1 = PaneId(1);
        let p2 = PaneId(2);

        // Toggling focus with no pins pins the fallback pane and enables focus mode.
        mc.toggle_focus_mode(Some(p1));
        assert!(mc.focus_mode);
        assert!(mc.is_pinned(p1));

        // Adding a second pin keeps focus mode active.
        mc.toggle_pin(p2);
        assert!(mc.is_pinned(p2));
        assert_eq!(mc.pinned_panes.len(), 2);

        // Removing all pins automatically turns off focus mode.
        mc.toggle_pin(p1);
        assert!(mc.focus_mode);
        mc.toggle_pin(p2);
        assert!(!mc.focus_mode);
        assert!(mc.pinned_panes.is_empty());
    }

    #[test]
    fn enter_live_clears_transient_modes() {
        let mut mc = MissionControlState {
            filter_focused: true,
            broadcast_mode: true,
            replying_pane: Some(PaneId(3)),
            ..Default::default()
        };
        mc.enter_live(PaneId(7));
        assert_eq!(mc.interactive_pane, Some(PaneId(7)));
        assert!(!mc.filter_focused);
        assert!(!mc.broadcast_mode);
        assert_eq!(mc.replying_pane, None);
        mc.exit_live();
        assert_eq!(mc.interactive_pane, None);
    }

    #[test]
    fn preview_cursor_includes_blank_prompt_line() {
        let lines = vec![
            TermLine {
                spans: vec![crate::pty::TermSpan {
                    text: "hello".to_owned(),
                    fg: crate::theme::TermColor::DefaultFg,
                    bg: None,
                    bold: false,
                    italic: false,
                    underline: false,
                }],
            },
            TermLine { spans: Vec::new() },
        ];
        let (preview, cursor) = extract_preview_lines_with_cursor(&lines, Some((1, 4)), 10);
        assert_eq!(preview.len(), 2);
        assert_eq!(cursor, Some((1, 4)));
    }
