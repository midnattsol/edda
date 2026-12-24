//! Recursive split-pane tree powering tabs, resizable splits, and spatial pane navigation.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PaneId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SplitId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitAxis {
    Horizontal,
    Vertical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Left,
    Right,
    Up,
    Down,
}

#[derive(Debug, Clone, Copy)]
struct Rect {
    x: f32,
    y: f32,
    w: f32,
    h: f32,
}

impl Rect {
    fn cx(self) -> f32 {
        self.x + self.w * 0.5
    }

    fn cy(self) -> f32 {
        self.y + self.h * 0.5
    }
}

#[derive(Debug, Clone)]
pub enum PaneNode {
    Leaf(PaneId),
    Split {
        id: SplitId,
        axis: SplitAxis,
        ratio: f32,
        first: Box<PaneNode>,
        second: Box<PaneNode>,
    },
}

impl PaneNode {
    /// Splits the leaf `target` along `axis`, inserting `new_pane` as the second child.
    pub fn split(
        &mut self,
        target: PaneId,
        axis: SplitAxis,
        split_id: SplitId,
        new_pane: PaneId,
    ) -> bool {
        match self {
            PaneNode::Leaf(id) if *id == target => {
                *self = PaneNode::Split {
                    id: split_id,
                    axis,
                    ratio: 0.5,
                    first: Box::new(PaneNode::Leaf(target)),
                    second: Box::new(PaneNode::Leaf(new_pane)),
                };
                true
            }
            PaneNode::Leaf(_) => false,
            PaneNode::Split { first, second, .. } => {
                first.split(target, axis, split_id, new_pane)
                    || second.split(target, axis, split_id, new_pane)
            }
        }
    }

    /// Updates the split ratio (clamped to `[0.15, 0.85]`) for `target_split`.
    pub fn set_ratio(&mut self, target_split: SplitId, new_ratio: f32) -> bool {
        match self {
            PaneNode::Leaf(_) => false,
            PaneNode::Split {
                id,
                ratio,
                first,
                second,
                ..
            } => {
                if *id == target_split {
                    if !new_ratio.is_finite() {
                        return false;
                    }
                    let clamped = new_ratio.clamp(0.15, 0.85);
                    if (clamped - *ratio).abs() > f32::EPSILON {
                        *ratio = clamped;
                        return true;
                    }
                    return false;
                }
                first.set_ratio(target_split, new_ratio)
                    || second.set_ratio(target_split, new_ratio)
            }
        }
    }

    /// Removes `target` from the tree, collapsing its parent split if needed.
    pub fn remove(self, target: PaneId) -> Option<Self> {
        match self {
            PaneNode::Leaf(id) => (id != target).then_some(PaneNode::Leaf(id)),
            PaneNode::Split {
                id,
                axis,
                ratio,
                first,
                second,
            } => {
                let first_res = first.remove(target);
                let second_res = second.remove(target);
                match (first_res, second_res) {
                    (Some(f), Some(s)) => Some(PaneNode::Split {
                        id,
                        axis,
                        ratio,
                        first: Box::new(f),
                        second: Box::new(s),
                    }),
                    (Some(only), None) | (None, Some(only)) => Some(only),
                    (None, None) => None,
                }
            }
        }
    }

    pub fn leaf_count(&self) -> usize {
        match self {
            PaneNode::Leaf(_) => 1,
            PaneNode::Split { first, second, .. } => first.leaf_count() + second.leaf_count(),
        }
    }

    pub fn contains(&self, target: PaneId) -> bool {
        match self {
            PaneNode::Leaf(id) => *id == target,
            PaneNode::Split { first, second, .. } => {
                first.contains(target) || second.contains(target)
            }
        }
    }

    pub fn first_leaf(&self) -> PaneId {
        match self {
            PaneNode::Leaf(id) => *id,
            PaneNode::Split { first, .. } => first.first_leaf(),
        }
    }

    pub fn for_each_leaf(&self, f: &mut impl FnMut(PaneId)) {
        match self {
            PaneNode::Leaf(id) => f(*id),
            PaneNode::Split { first, second, .. } => {
                first.for_each_leaf(f);
                second.for_each_leaf(f);
            }
        }
    }

    /// Adjusts the nearest ancestor split matching `axis` that contains `target` by `delta`.
    pub fn adjust_split_near(&mut self, target: PaneId, axis: SplitAxis, delta: f32) -> bool {
        match self {
            PaneNode::Leaf(_) => false,
            PaneNode::Split {
                axis: node_axis,
                ratio,
                first,
                second,
                ..
            } => {
                let in_first = first.contains(target);
                let in_second = !in_first && second.contains(target);
                if !in_first && !in_second {
                    return false;
                }
                let child_adjusted = if in_first {
                    first.adjust_split_near(target, axis, delta)
                } else {
                    second.adjust_split_near(target, axis, delta)
                };
                if child_adjusted {
                    return true;
                }
                if *node_axis == axis {
                    let next = (*ratio + delta).clamp(0.15, 0.85);
                    if (next - *ratio).abs() > f32::EPSILON {
                        *ratio = next;
                        return true;
                    }
                }
                false
            }
        }
    }

    /// Finds the nearest neighboring pane in the given spatial `direction`.
    pub fn navigate(&self, from: PaneId, direction: Direction) -> Option<PaneId> {
        let mut rects = Vec::new();
        self.collect_rects(
            Rect {
                x: 0.0,
                y: 0.0,
                w: 1.0,
                h: 1.0,
            },
            &mut rects,
        );
        let (_, cur) = rects.iter().copied().find(|(id, _)| *id == from)?;

        let eps = 1e-4;
        let mut best: Option<(PaneId, f32)> = None;

        for (id, r) in rects {
            if id == from {
                continue;
            }
            let (in_dir, primary_gap, overlap, sec_delta) = match direction {
                Direction::Right => (
                    r.x >= cur.x + cur.w - eps,
                    (r.x - (cur.x + cur.w)).max(0.0),
                    r.y.max(cur.y) < (r.y + r.h).min(cur.y + cur.h) - eps,
                    (r.cy() - cur.cy()).abs(),
                ),
                Direction::Left => (
                    r.x + r.w <= cur.x + eps,
                    (cur.x - (r.x + r.w)).max(0.0),
                    r.y.max(cur.y) < (r.y + r.h).min(cur.y + cur.h) - eps,
                    (r.cy() - cur.cy()).abs(),
                ),
                Direction::Down => (
                    r.y >= cur.y + cur.h - eps,
                    (r.y - (cur.y + cur.h)).max(0.0),
                    r.x.max(cur.x) < (r.x + r.w).min(cur.x + cur.w) - eps,
                    (r.cx() - cur.cx()).abs(),
                ),
                Direction::Up => (
                    r.y + r.h <= cur.y + eps,
                    (cur.y - (r.y + r.h)).max(0.0),
                    r.x.max(cur.x) < (r.x + r.w).min(cur.x + cur.w) - eps,
                    (r.cx() - cur.cx()).abs(),
                ),
            };

            if !in_dir {
                continue;
            }
            let secondary_dist = if overlap {
                sec_delta * 0.1
            } else {
                sec_delta + 10.0
            };
            let score = primary_gap * 100.0 + secondary_dist;
            if best.is_none_or(|(_, b)| score < b) {
                best = Some((id, score));
            }
        }

        best.map(|(id, _)| id)
    }

    fn collect_rects(&self, rect: Rect, out: &mut Vec<(PaneId, Rect)>) {
        match self {
            PaneNode::Leaf(id) => out.push((*id, rect)),
            PaneNode::Split {
                axis: SplitAxis::Horizontal,
                ratio,
                first,
                second,
                ..
            } => {
                let w1 = rect.w * *ratio;
                let w2 = rect.w - w1;
                first.collect_rects(Rect { w: w1, ..rect }, out);
                second.collect_rects(
                    Rect {
                        x: rect.x + w1,
                        w: w2,
                        ..rect
                    },
                    out,
                );
            }
            PaneNode::Split {
                axis: SplitAxis::Vertical,
                ratio,
                first,
                second,
                ..
            } => {
                let h1 = rect.h * *ratio;
                let h2 = rect.h - h1;
                first.collect_rects(Rect { h: h1, ..rect }, out);
                second.collect_rects(
                    Rect {
                        y: rect.y + h1,
                        h: h2,
                        ..rect
                    },
                    out,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_resize_and_remove_collapses_cleanly() {
        let mut root = PaneNode::Leaf(PaneId(1));
        assert!(root.split(PaneId(1), SplitAxis::Horizontal, SplitId(10), PaneId(2)));
        assert!(root.split(PaneId(2), SplitAxis::Vertical, SplitId(11), PaneId(3)));
        assert!(root.set_ratio(SplitId(10), 0.7));
        assert_eq!(root.leaf_count(), 3);
        assert!(root.contains(PaneId(2)));
        assert!(!root.contains(PaneId(99)));
        assert_eq!(root.first_leaf(), PaneId(1));

        let collect = |node: &PaneNode| {
            let mut visited = Vec::new();
            node.for_each_leaf(&mut |id| visited.push(id));
            visited
        };
        assert_eq!(collect(&root), vec![PaneId(1), PaneId(2), PaneId(3)]);

        let root = root.remove(PaneId(2)).expect("still has 2 panes");
        assert_eq!(collect(&root), vec![PaneId(1), PaneId(3)]);

        let root = root.remove(PaneId(1)).expect("still has 1 pane");
        assert_eq!(collect(&root), vec![PaneId(3)]);

        assert!(root.remove(PaneId(3)).is_none());
    }

    #[test]
    fn spatial_navigation_moves_across_nested_splits() {
        let mut root = PaneNode::Leaf(PaneId(1));
        root.split(PaneId(1), SplitAxis::Horizontal, SplitId(10), PaneId(2));
        root.split(PaneId(2), SplitAxis::Vertical, SplitId(11), PaneId(3));

        assert_eq!(root.navigate(PaneId(1), Direction::Right), Some(PaneId(2)));
        assert_eq!(root.navigate(PaneId(2), Direction::Down), Some(PaneId(3)));
        assert_eq!(root.navigate(PaneId(3), Direction::Up), Some(PaneId(2)));
        assert_eq!(root.navigate(PaneId(3), Direction::Left), Some(PaneId(1)));
        assert_eq!(root.navigate(PaneId(1), Direction::Left), None);
    }

    #[test]
    fn set_ratio_returns_true_only_when_clamped_ratio_changes() {
        let mut root = PaneNode::Leaf(PaneId(1));
        root.split(PaneId(1), SplitAxis::Horizontal, SplitId(10), PaneId(2));

        // Initial ratio is 0.5; setting 0.5 again returns false.
        assert!(!root.set_ratio(SplitId(10), 0.5));

        // Non-finite ratios return false and do not alter ratio.
        assert!(!root.set_ratio(SplitId(10), f32::NAN));
        assert!(!root.set_ratio(SplitId(10), f32::INFINITY));
        assert!(!root.set_ratio(SplitId(10), f32::NEG_INFINITY));

        // Missing split id returns false.
        assert!(!root.set_ratio(SplitId(999), 0.7));

        // Changing to 0.7 returns true; repeating 0.7 returns false.
        assert!(root.set_ratio(SplitId(10), 0.7));
        assert!(!root.set_ratio(SplitId(10), 0.7));

        // Clamping to upper bound 0.85: first time changes from 0.7 -> 0.85 (true),
        // subsequent out-of-range moves stay clamped at 0.85 (false).
        assert!(root.set_ratio(SplitId(10), 0.95));
        assert!(!root.set_ratio(SplitId(10), 0.99));
        assert!(!root.set_ratio(SplitId(10), 0.85));

        // Clamping to lower bound 0.15: first time changes 0.85 -> 0.15 (true),
        // further moves below 0.15 stay clamped (false).
        assert!(root.set_ratio(SplitId(10), 0.01));
        assert!(!root.set_ratio(SplitId(10), -0.5));
        assert!(!root.set_ratio(SplitId(10), 0.15));
    }
}
