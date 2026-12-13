//! Recursive `tmux` layout string parser and layout tree representation.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TmuxLayoutNode {
    Leaf {
        width: u16,
        height: u16,
        tmux_pane_id: u64,
    },
    Horizontal {
        width: u16,
        height: u16,
        children: Vec<TmuxLayoutNode>,
    },
    Vertical {
        width: u16,
        height: u16,
        children: Vec<TmuxLayoutNode>,
    },
}

impl TmuxLayoutNode {
    pub fn width(&self) -> u16 {
        match self {
            Self::Leaf { width, .. }
            | Self::Horizontal { width, .. }
            | Self::Vertical { width, .. } => *width,
        }
    }

    pub fn height(&self) -> u16 {
        match self {
            Self::Leaf { height, .. }
            | Self::Horizontal { height, .. }
            | Self::Vertical { height, .. } => *height,
        }
    }

    /// Collects all `(tmux_pane_id, width, height)` leaves in left-to-right order.
    pub fn collect_leaves(&self, out: &mut Vec<(u64, u16, u16)>) {
        match self {
            Self::Leaf {
                width,
                height,
                tmux_pane_id,
            } => out.push((*tmux_pane_id, *width, *height)),
            Self::Horizontal { children, .. } | Self::Vertical { children, .. } => {
                for c in children {
                    c.collect_leaves(out);
                }
            }
        }
    }
}

/// Parses a tmux layout string (with optional leading 4-hex checksum, e.g. `bb62,159x48,0,0{...}`).
pub fn parse_tmux_layout(layout: &str) -> Option<TmuxLayoutNode> {
    let body = if let Some((prefix, rest)) = layout.split_once(',') {
        if prefix.len() == 4 && prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
            rest
        } else {
            layout
        }
    } else {
        return None;
    };
    let (node, rest) = parse_layout_node(body)?;
    if rest.is_empty() { Some(node) } else { None }
}

fn parse_layout_node(s: &str) -> Option<(TmuxLayoutNode, &str)> {
    let (width, s) = parse_u16_prefix(s)?;
    let s = s.strip_prefix('x')?;
    let (height, s) = parse_u16_prefix(s)?;
    let s = s.strip_prefix(',')?;
    let (_x, s) = parse_u16_prefix(s)?;
    let s = s.strip_prefix(',')?;
    let (_y, s) = parse_u16_prefix(s)?;

    if let Some(after_comma) = s.strip_prefix(',') {
        let (pane_id, rest) = parse_u64_prefix(after_comma)?;
        return Some((
            TmuxLayoutNode::Leaf {
                width,
                height,
                tmux_pane_id: pane_id,
            },
            rest,
        ));
    }

    let (is_horizontal, close_ch, mut rest) = if let Some(r) = s.strip_prefix('{') {
        (true, '}', r)
    } else {
        let r = s.strip_prefix('[')?;
        (false, ']', r)
    };

    let mut children = Vec::new();
    loop {
        let (child, after_child) = parse_layout_node(rest)?;
        children.push(child);
        if let Some(r) = after_child.strip_prefix(',') {
            rest = r;
        } else {
            rest = after_child.strip_prefix(close_ch)?;
            break;
        }
    }

    let node = if is_horizontal {
        TmuxLayoutNode::Horizontal {
            width,
            height,
            children,
        }
    } else {
        TmuxLayoutNode::Vertical {
            width,
            height,
            children,
        }
    };
    Some((node, rest))
}

fn parse_u16_prefix(s: &str) -> Option<(u16, &str)> {
    let end = s
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(s.len());
    if end == 0 {
        return None;
    }
    let val = s[..end].parse::<u16>().ok()?;
    Some((val, &s[end..]))
}

fn parse_u64_prefix(s: &str) -> Option<(u64, &str)> {
    let end = s
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(s.len());
    if end == 0 {
        return None;
    }
    let val = s[..end].parse::<u64>().ok()?;
    Some((val, &s[end..]))
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::tmux::{TmuxControlParser, TmuxEvent, decode_tmux_octal, encode_tmux_send_keys};

    #[test]
    fn decodes_tmux_octal_escapes_and_utf8() {
        let decoded = decode_tmux_octal(br"\033[32mhola\134mundo\015\012");
        assert_eq!(decoded, b"\x1b[32mhola\\mundo\r\n");

        let utf8 = decode_tmux_octal("café\\012".as_bytes());
        assert_eq!(utf8, "café\n".as_bytes());
    }

    #[test]
    fn parses_dcs_entry_notifications_blocks_and_exit() {
        let mut parser = TmuxControlParser::default();
        let mut passthrough = Vec::new();
        let mut events = Vec::new();

        // Split DCS entry across two chunks to verify streaming prefix handling.
        parser.feed(b"ssh ready\r\n\x1bP10", &mut passthrough, &mut events);
        assert_eq!(passthrough, b"ssh ready\r\n");
        assert!(events.is_empty());

        parser.feed(
            b"00p%begin 1700000 1 0\r\n@0\tbash\tbb62,80x24,0,0,0\t1\r\n%end 1700000 1 0\r\n\
              %output %0 hello\\015\\012\r\n\
              %extended-output %0 5 : world\\012\r\n\
              %window-renamed @0 prod\r\n\
              %layout-change @0 bb62,80x24,0,0,0\r\n\
              %exit detached\r\n\x1b\\back to shell",
            &mut passthrough,
            &mut events,
        );

        assert!(!parser.is_active());
        assert_eq!(passthrough, b"ssh ready\r\nback to shell");
        assert_eq!(
            events,
            vec![
                TmuxEvent::Entered,
                TmuxEvent::Response {
                    cmd_num: 1,
                    ok: true,
                    lines: vec!["@0\tbash\tbb62,80x24,0,0,0\t1".to_owned()],
                },
                TmuxEvent::Output {
                    tmux_pane_id: 0,
                    data: b"hello\r\n".to_vec(),
                },
                TmuxEvent::Output {
                    tmux_pane_id: 0,
                    data: b"world\n".to_vec(),
                },
                TmuxEvent::WindowRenamed {
                    window_id: 0,
                    name: "prod".to_owned(),
                },
                TmuxEvent::LayoutChange {
                    window_id: 0,
                    layout: "bb62,80x24,0,0,0".to_owned(),
                },
                TmuxEvent::Exit {
                    reason: Some("detached".to_owned()),
                },
            ]
        );
    }

    #[test]
    fn parses_nested_tmux_layout_tree() {
        let layout = "bb62,159x48,0,0{79x48,0,0,1,79x48,80,0[79x23,80,0,2,79x24,80,24,3]}";
        let tree = parse_tmux_layout(layout).expect("valid layout");
        let mut leaves = Vec::new();
        tree.collect_leaves(&mut leaves);
        assert_eq!(leaves, vec![(1, 79, 48), (2, 79, 23), (3, 79, 24)]);
        assert!(matches!(tree, TmuxLayoutNode::Horizontal { .. }));
    }

    #[test]
    fn encodes_send_keys_hex() {
        assert_eq!(
            encode_tmux_send_keys(3, b"ls\r"),
            "send-keys -H -t %3 6c 73 0d\n"
        );
    }
}
