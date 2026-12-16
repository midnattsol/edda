//! Hyperlink (`OSC 8`), URL (`http(s)://`), and `file:line(:col)` detection for terminal rows.

use rio_vt::crosswords::pos::{Column, Line};

use super::DetectedLink;
use super::extract::display_width;
use super::query::extract_plain_line;
use super::session::PtySession;

impl PtySession {
    /// Resolves a clickable link (OSC 8 hyperlink, `http(s)://` URL, or `file:line(:col)`) at
    /// visible `(vis_row, col)`.
    pub fn link_at(&self, vis_row: usize, col: usize) -> Option<DetectedLink> {
        let mut buf = String::new();
        {
            let Ok(guard) = self.term.try_lock() else {
                return None;
            };
            let cols = guard.columns();
            if vis_row >= guard.screen_lines() || col >= cols {
                return None;
            }
            let offset = guard.display_offset() as i32;
            let line_idx = Line(vis_row as i32 - offset);
            if let Some(hl) = guard.cell_hyperlink(line_idx, Column(col)) {
                let uri = hl.uri();
                if !uri.is_empty() {
                    let target_id = guard.cell_hyperlink_id(line_idx, Column(col));
                    let mut start_col = col;
                    while start_col > 0 {
                        let prev = start_col - 1;
                        let same = (target_id.is_some()
                            && guard.cell_hyperlink_id(line_idx, Column(prev)) == target_id)
                            || guard
                                .cell_hyperlink(line_idx, Column(prev))
                                .is_some_and(|h| h.uri() == uri);
                        if !same {
                            break;
                        }
                        start_col = prev;
                    }
                    let mut end_col = col + 1;
                    while end_col < cols {
                        let same = (target_id.is_some()
                            && guard.cell_hyperlink_id(line_idx, Column(end_col)) == target_id)
                            || guard
                                .cell_hyperlink(line_idx, Column(end_col))
                                .is_some_and(|h| h.uri() == uri);
                        if !same {
                            break;
                        }
                        end_col += 1;
                    }
                    return Some(DetectedLink::Url {
                        url: uri.to_owned(),
                        start_col,
                        end_col,
                    });
                }
            }
            extract_plain_line(&guard, line_idx, cols, &mut buf);
        }
        find_link_at_col(&buf, col)
    }

    /// Resolves a URL at visible `(row, col)` from either native OSC 8 hyperlinks or `http(s)://` text.
    #[cfg(test)]
    pub fn url_at(&self, vis_row: usize, col: usize) -> Option<String> {
        match self.link_at(vis_row, col) {
            Some(DetectedLink::Url { url, .. }) => Some(url),
            _ => None,
        }
    }
}

#[cfg(test)]
pub fn find_url_at_col(line: &str, target_col: usize) -> Option<String> {
    find_url_span_at_col(line, target_col).map(|(url, _, _)| url)
}

/// Detects a URL (`http://`/`https://`) or `file:line(:col)` reference at `target_col`.
pub fn find_link_at_col(line: &str, target_col: usize) -> Option<DetectedLink> {
    if let Some((url, start_col, end_col)) = find_url_span_at_col(line, target_col) {
        return Some(DetectedLink::Url {
            url,
            start_col,
            end_col,
        });
    }
    find_file_line_at_col(line, target_col)
}

fn find_url_span_at_col(line: &str, target_col: usize) -> Option<(String, usize, usize)> {
    let mut scan = 0usize;
    while scan < line.len() {
        let rest = &line[scan..];
        let Some((rel, prefix)) = ["https://", "http://", "file:///"]
            .into_iter()
            .filter_map(|prefix| rest.find(prefix).map(|pos| (pos, prefix)))
            .min_by_key(|&(pos, _)| pos)
        else {
            break;
        };
        let byte_start = scan + rel;
        let tail = &line[byte_start..];
        let mut byte_len = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`'))
            .unwrap_or(tail.len());
        let mut candidate = &tail[..byte_len];
        while has_trailing_url_punct(candidate) {
            byte_len -= 1;
            candidate = &tail[..byte_len];
        }
        let col_start = display_width(&line[..byte_start]);
        let col_end = col_start + display_width(candidate);
        // A trailing editor line number is not part of a local file URL.
        let location = prefix == "file:///"
            && candidate
                .rsplit_once(':')
                .is_some_and(|(_, suffix)| parse_positive_usize(suffix).is_some());
        if !location
            && target_col >= col_start
            && target_col < col_end
            && candidate.len() > prefix.len()
        {
            return Some((candidate.to_owned(), col_start, col_end));
        }
        scan = byte_start + byte_len.max(1);
    }
    None
}

fn has_trailing_url_punct(s: &str) -> bool {
    if s.ends_with(['.', ',', ';', ':']) {
        return true;
    }
    let unmatched = |open: u8, close: u8| {
        s.bytes().filter(|&b| b == close).count() > s.bytes().filter(|&b| b == open).count()
    };
    (s.ends_with(')') && unmatched(b'(', b')'))
        || (s.ends_with(']') && unmatched(b'[', b']'))
        || (s.ends_with('}') && unmatched(b'{', b'}'))
}

fn is_link_delimiter(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '"' | '\'' | '`' | '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';'
        )
}

fn find_file_line_at_col(line: &str, target_col: usize) -> Option<DetectedLink> {
    let mut byte_idx = 0usize;
    let len = line.len();
    while byte_idx < len {
        let rest = &line[byte_idx..];
        let Some(first_non_delim_rel) = rest.find(|c: char| !is_link_delimiter(c)) else {
            break;
        };
        let tok_start = byte_idx + first_non_delim_rel;
        let after = &line[tok_start..];
        let tok_len = after.find(is_link_delimiter).unwrap_or(after.len());
        let tok_end = tok_start + tok_len;
        byte_idx = tok_end;

        let raw_tok = &line[tok_start..tok_end];
        let tok = raw_tok.trim_end_matches([':', '.']);
        let Some((path, line_num, col_num)) = parse_file_line_token(tok) else {
            continue;
        };

        let start_col = display_width(&line[..tok_start]);
        let end_col = start_col + display_width(tok);
        if target_col >= start_col && target_col < end_col {
            return Some(DetectedLink::FileLine {
                path: path.to_owned(),
                line: line_num,
                col: col_num,
                start_col,
                end_col,
            });
        }
    }
    None
}

fn parse_file_line_token(tok: &str) -> Option<(&str, usize, Option<usize>)> {
    let (before_last, last_str) = tok.rsplit_once(':')?;
    let last_num = parse_positive_usize(last_str)?;

    let (path, line_num, col_num) = if let Some((before_prev, prev_str)) =
        before_last.rsplit_once(':')
        && let Some(prev_num) = parse_positive_usize(prev_str)
    {
        (before_prev, prev_num, Some(last_num))
    } else {
        (before_last, last_num, None)
    };

    if !is_plausible_file_path(path) {
        return None;
    }
    Some((path, line_num, col_num))
}

fn parse_positive_usize(s: &str) -> Option<usize> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val = s.parse::<usize>().ok()?;
    (val >= 1).then_some(val)
}

fn is_plausible_file_path(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    if let Some(p) = path.get(..7)
        && (p.eq_ignore_ascii_case("http://") || p.eq_ignore_ascii_case("file://"))
    {
        return false;
    }
    if let Some(p) = path.get(..8)
        && p.eq_ignore_ascii_case("https://")
    {
        return false;
    }
    if path.contains('/') || path.contains('\\') {
        return true;
    }
    if let Some((_, ext)) = path.rsplit_once('.') {
        return !ext.is_empty()
            && ext.chars().all(|c| c.is_ascii_alphanumeric())
            && ext.chars().any(|c| c.is_ascii_alphabetic());
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_file_line_col_and_rejects_clocks_and_hosts() {
        let rustc = "  --> src/foo.rs:42:10: expected `;`";
        assert_eq!(
            find_link_at_col(rustc, 6),
            Some(DetectedLink::FileLine {
                path: "src/foo.rs".to_owned(),
                line: 42,
                col: Some(10),
                start_col: 6,
                end_col: 22,
            })
        );
        // Trailing colon after column is excluded from range.
        assert_eq!(find_link_at_col(rustc, 22), None);

        let win = r"error in C:\Users\dev\app\main.rs:120:4";
        assert_eq!(
            find_link_at_col(win, 12),
            Some(DetectedLink::FileLine {
                path: r"C:\Users\dev\app\main.rs".to_owned(),
                line: 120,
                col: Some(4),
                start_col: 9,
                end_col: 39,
            })
        );

        let bare = "open main.rs:12 now";
        assert_eq!(
            find_link_at_col(bare, 5),
            Some(DetectedLink::FileLine {
                path: "main.rs".to_owned(),
                line: 12,
                col: None,
                start_col: 5,
                end_col: 15,
            })
        );

        assert_eq!(find_link_at_col("time 12:45:19 ok", 7), None);
        assert_eq!(
            find_link_at_col("http://localhost:8080/a", 2),
            Some(DetectedLink::Url {
                url: "http://localhost:8080/a".to_owned(),
                start_col: 0,
                end_col: 23,
            })
        );
        assert_eq!(find_file_line_at_col("http://localhost:8080/a", 2), None);
        assert_eq!(find_link_at_col("bind localhost:8080", 7), None);
        assert_eq!(find_link_at_col("bind 127.0.0.1:8080", 7), None);

        // Trailing sentence period after line number is stripped.
        assert_eq!(
            find_link_at_col("See src/foo.rs:42.", 5),
            Some(DetectedLink::FileLine {
                path: "src/foo.rs".to_owned(),
                line: 42,
                col: None,
                start_col: 4,
                end_col: 17,
            })
        );

        // file:// URIs must not match as FileLine.
        assert_eq!(find_link_at_col("open file:///tmp/foo.rs:42", 10), None);

        // Balanced parentheses in URLs are preserved while unmatched wrapping ones are stripped.
        assert_eq!(
            find_link_at_col("(see https://en.wikipedia.org/wiki/Rust_(lang))", 10),
            Some(DetectedLink::Url {
                url: "https://en.wikipedia.org/wiki/Rust_(lang)".to_owned(),
                start_col: 5,
                end_col: 46,
            })
        );
    }
}
