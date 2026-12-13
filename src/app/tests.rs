//! Unit tests for core application helpers.

use super::*;
use super::diff::compute_line_diff;
use super::tab_groups::{move_tab_with_groups, next_tab_index};
use crate::pane::PaneNode;

    fn dummy_tab(id: u64, group_id: Option<TabGroupId>) -> Tab {
        Tab {
            id,
            root: PaneNode::Leaf(PaneId(id)),
            focused_pane: PaneId(id),
            zoomed: false,
            is_working: false,
            needs_attention: false,
            custom_title: None,
            group_id,
        }
    }

    #[test]
    fn compute_line_diff_detects_added_removed_and_same_lines() {
        let before = vec![
            "Mem:  100  50".to_owned(),
            "Swap:   8   0".to_owned(),
        ];
        let after = vec![
            "Mem:  100  60".to_owned(),
            "Swap:   8   0".to_owned(),
            "Extra:  1".to_owned(),
        ];
        let rows = compute_line_diff(&before, &after);
        assert_eq!(
            rows,
            vec![
                DiffRow::Removed("Mem:  100  50".to_owned()),
                DiffRow::Added("Mem:  100  60".to_owned()),
                DiffRow::Same("Swap:   8   0".to_owned()),
                DiffRow::Added("Extra:  1".to_owned()),
            ]
        );
    }

    #[test]
    fn move_tab_with_groups_jumps_cleanly_left_and_right() {
        let mut tabs = vec![
            dummy_tab(1, Some(10)),
            dummy_tab(2, Some(10)),
            dummy_tab(3, None),
        ];
        let mut active = 2;

        // Ungrouped tab moving left past a 2-tab group should jump to index 0 (not get stuck).
        assert!(move_tab_with_groups(&mut tabs, &mut active, -1));
        assert_eq!(active, 0);
        assert_eq!(tabs.iter().map(|t| t.id).collect::<Vec<_>>(), vec![3, 1, 2]);

        // Moving right jumps back past the 2-tab group to index 2.
        assert!(move_tab_with_groups(&mut tabs, &mut active, 1));
        assert_eq!(active, 2);
        assert_eq!(tabs.iter().map(|t| t.id).collect::<Vec<_>>(), vec![1, 2, 3]);

        // Reordering within a group swaps members.
        active = 0;
        assert!(move_tab_with_groups(&mut tabs, &mut active, 1));
        assert_eq!(active, 1);
        assert_eq!(tabs.iter().map(|t| t.id).collect::<Vec<_>>(), vec![2, 1, 3]);

        // Moving the group right past ungrouped tab 3 moves the whole group block contiguously.
        assert!(move_tab_with_groups(&mut tabs, &mut active, 1));
        assert_eq!(active, 2);
        assert_eq!(tabs.iter().map(|t| t.id).collect::<Vec<_>>(), vec![3, 2, 1]);
    }

    #[test]
    fn next_tab_index_skips_collapsed_groups() {
        let tabs = vec![
            dummy_tab(1, None),
            dummy_tab(2, Some(10)),
            dummy_tab(3, Some(10)),
            dummy_tab(4, None),
        ];
        let groups = vec![TabGroup {
            id: 10,
            name: "work".to_owned(),
            color_idx: 0,
            collapsed: true,
        }];
        assert_eq!(next_tab_index(&tabs, &groups, 0, 1), Some(3));
        assert_eq!(next_tab_index(&tabs, &groups, 3, -1), Some(0));
    }

    #[test]
    fn shell_escape_path_quotes_spaces_and_single_quotes() {
        assert_eq!(shell_escape_path("/tmp/simple_file-1.txt"), "/tmp/simple_file-1.txt");
        assert_eq!(shell_escape_path("/tmp/my file.txt"), "'/tmp/my file.txt'");
        assert_eq!(shell_escape_path("/tmp/it's.txt"), "'/tmp/it'\\''s.txt'");
    }

    #[test]
    fn painted_layout_row_at_y_handles_fractional_hidpi_rows() {
        // Simulate 40 rows painted at 18.45px pitch (e.g. fractional HiDPI rounding vs 19px nominal).
        let row_bounds: Vec<(f32, f32)> = (0..40)
            .map(|r| {
                let top = 44.0 + r as f32 * 18.45;
                (top, top + 18.45)
            })
            .collect();
        let layout = PanePaintedLayout {
            origin_x: 12.0,
            cell_w: Some(9.5),
            row_bounds,
        };
        assert_eq!(layout.row_at_y(0.0), Some(0));
        assert_eq!(layout.row_at_y(44.5), Some(0));
        // Clicking the center of row 34 must land on row 34 (not drift to row 33).
        let row34_mid = 44.0 + 34.5 * 18.45;
        assert_eq!(layout.row_at_y(row34_mid), Some(34));
        assert_eq!(layout.row_at_y(5000.0), Some(39));
    }
