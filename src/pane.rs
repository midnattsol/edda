//! Recursive split-pane tree powering tabs and arbitrary horizontal/vertical splits.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PaneId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitAxis {
    Horizontal,
    Vertical,
}

#[derive(Debug, Clone)]
pub enum PaneNode {
    Leaf(PaneId),
    Split {
        axis: SplitAxis,
        first: Box<PaneNode>,
        second: Box<PaneNode>,
    },
}

impl PaneNode {
    /// Splits the leaf `target` along `axis`, inserting `new_pane` as the second child.
    pub fn split(&mut self, target: PaneId, axis: SplitAxis, new_pane: PaneId) -> bool {
        match self {
            PaneNode::Leaf(id) if *id == target => {
                *self = PaneNode::Split {
                    axis,
                    first: Box::new(PaneNode::Leaf(target)),
                    second: Box::new(PaneNode::Leaf(new_pane)),
                };
                true
            }
            PaneNode::Leaf(_) => false,
            PaneNode::Split { first, second, .. } => {
                first.split(target, axis, new_pane) || second.split(target, axis, new_pane)
            }
        }
    }

    /// Removes `target` from the tree, collapsing its parent split if needed.
    /// Returns `None` if `target` was the only remaining leaf in this tree.
    pub fn remove(self, target: PaneId) -> Option<Self> {
        match self {
            PaneNode::Leaf(id) => (id != target).then_some(PaneNode::Leaf(id)),
            PaneNode::Split {
                axis,
                first,
                second,
            } => {
                let first_res = first.remove(target);
                let second_res = second.remove(target);
                match (first_res, second_res) {
                    (Some(f), Some(s)) => Some(PaneNode::Split {
                        axis,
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

    fn collect_leaves(&self, out: &mut Vec<PaneId>) {
        match self {
            PaneNode::Leaf(id) => out.push(*id),
            PaneNode::Split { first, second, .. } => {
                first.collect_leaves(out);
                second.collect_leaves(out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_remove_collapses_cleanly() {
        let mut root = PaneNode::Leaf(PaneId(1));
        assert!(root.split(PaneId(1), SplitAxis::Horizontal, PaneId(2)));
        assert!(root.split(PaneId(2), SplitAxis::Vertical, PaneId(3)));
        assert_eq!(root.leaves(), vec![PaneId(1), PaneId(2), PaneId(3)]);

        let root = root.remove(PaneId(2)).expect("still has 2 panes");
        assert_eq!(root.leaves(), vec![PaneId(1), PaneId(3)]);

        let root = root.remove(PaneId(1)).expect("still has 1 pane");
        assert_eq!(root.leaves(), vec![PaneId(3)]);

        assert!(root.remove(PaneId(3)).is_none());
    }
}
