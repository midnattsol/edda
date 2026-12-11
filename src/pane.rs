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
                    *ratio = new_ratio.clamp(0.15, 0.85);
                    return true;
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

    pub fn leaves(&self) -> Vec<PaneId> {
        let mut out = Vec::new();
        self.collect_leaves(&mut out);
        out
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
            let (in_dir, primary_gap, secondary_dist) = match direction {
                Direction::Right => {
                    let ok = r.x >= cur.x + cur.w - eps;
                    let overlap = r.y.max(cur.y) < (r.y + r.h).min(cur.y + cur.h) - eps;
                    let gap = (r.x - (cur.x + cur.w)).max(0.0);
                    let sec = if overlap {
                        (r.cy() - cur.cy()).abs() * 0.1
                    } else {
                        (r.cy() - cur.cy()).abs() + 10.0
                    };
                    (ok, gap, sec)
                }
                Direction::Left => {
                    let ok = r.x + r.w <= cur.x + eps;
                    let overlap = r.y.max(cur.y) < (r.y + r.h).min(cur.y + cur.h) - eps;
                    let gap = (cur.x - (r.x + r.w)).max(0.0);
                    let sec = if overlap {
                        (r.cy() - cur.cy()).abs() * 0.1
                    } else {
                        (r.cy() - cur.cy()).abs() + 10.0
                    };
                    (ok, gap, sec)
                }
                Direction::Down => {
                    let ok = r.y >= cur.y + cur.h - eps;
                    let overlap = r.x.max(cur.x) < (r.x + r.w).min(cur.x + cur.w) - eps;
                    let gap = (r.y - (cur.y + cur.h)).max(0.0);
                    let sec = if overlap {
                        (r.cx() - cur.cx()).abs() * 0.1
                    } else {
                        (r.cx() - cur.cx()).abs() + 10.0
                    };
                    (ok, gap, sec)
                }
                Direction::Up => {
                    let ok = r.y + r.h <= cur.y + eps;
                    let overlap = r.x.max(cur.x) < (r.x + r.w).min(cur.x + cur.w) - eps;
                    let gap = (cur.y - (r.y + r.h)).max(0.0);
                    let sec = if overlap {
                        (r.cx() - cur.cx()).abs() * 0.1
                    } else {
                        (r.cx() - cur.cx()).abs() + 10.0
                    };
                    (ok, gap, sec)
                }
            };

            if !in_dir {
                continue;
            }
            let score = primary_gap * 100.0 + secondary_dist;
            if best.is_none_or(|(_, b)| score < b) {
                best = Some((id, score));
            }
        }

        best.map(|(id, _)| id)
    }

    fn collect_leaves(&self, out: &mut Vec<PaneId>) {
        match self {
            PaneNode::Leaf(id) => out.push(*id),
            PaneNode::Split { first, second, .. } => {
                first.collect_leaves(out);
                second.collect_leaves(out);
            }
        }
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
        assert_eq!(root.leaves(), vec![PaneId(1), PaneId(2), PaneId(3)]);

        let root = root.remove(PaneId(2)).expect("still has 2 panes");
        assert_eq!(root.leaves(), vec![PaneId(1), PaneId(3)]);

        let root = root.remove(PaneId(1)).expect("still has 1 pane");
        assert_eq!(root.leaves(), vec![PaneId(3)]);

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
}
