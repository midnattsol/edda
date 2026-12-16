//! Shell history loader and fast fzf-style fuzzy matcher (zero external dependencies).
//!
//! Reads `~/.zsh_history` (including extended timestamps, multiline continuations, and zsh
//! metafied UTF-8 bytes), `~/.bash_history`, and `~/.local/share/fish/fish_history`,
//! deduplicates keeping the most recent occurrence, and scores multi-term fuzzy queries.

use std::borrow::Cow;
use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const MAX_HISTORY_ENTRIES: usize = 20_000;
const MAX_HISTORY_FILE_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct HistoryEntry {
    pub command: String,
    lower: String,
    /// Optional unix timestamp (from zsh extended history / fish).
    pub timestamp: Option<u64>,
}

#[cfg(test)]
impl HistoryEntry {
    pub(crate) fn from_command(command: impl Into<String>, timestamp: Option<u64>) -> Self {
        let command = command.into();
        let lower = if command.is_ascii() {
            command.to_ascii_lowercase()
        } else {
            command.chars().map(fold_char_lower).collect()
        };
        Self {
            command,
            lower,
            timestamp,
        }
    }
}

#[derive(Clone, Debug)]
pub struct HistoryMatch {
    pub entry_idx: usize,

    /// Sorted, deduplicated character indices in `HistoryEntry::command` that matched.
    pub matched_chars: Vec<usize>,
}

/// Loads deduplicated shell history (most recent first).
pub fn load_shell_history() -> Vec<HistoryEntry> {
    let mut raw: Vec<(String, Option<u64>)> = Vec::new();

    if let Some(histfile) = std::env::var_os("HISTFILE").filter(|v| !v.is_empty()) {
        let path = PathBuf::from(histfile);
        if path.is_file() {
            parse_history_file(&path, &mut raw);
        }
    }

    if raw.is_empty()
        && let Some(home) = crate::platform::home_dir()
    {
        let candidates = vec![
            home.join(".zsh_history"),
            home.join(".bash_history"),
            home.join(".local/share/fish/fish_history"),
        ];
        #[cfg(windows)]
        let mut candidates = candidates;
        #[cfg(windows)]
        if let Some(appdata) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
            candidates.insert(
                0,
                PathBuf::from(appdata)
                    .join("Microsoft")
                    .join("Windows")
                    .join("PowerShell")
                    .join("PSReadLine")
                    .join("ConsoleHost_history.txt"),
            );
        }
        for path in &candidates {
            if path.is_file() {
                parse_history_file(path, &mut raw);
                if !raw.is_empty() {
                    break;
                }
            }
        }
    }

    deduplicate_recent_first(raw)
}

fn read_history_tail(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    if len <= MAX_HISTORY_FILE_BYTES {
        let mut buf = Vec::with_capacity(len as usize);
        file.read_to_end(&mut buf)?;
        return Ok(buf);
    }
    file.seek(SeekFrom::Start(len - MAX_HISTORY_FILE_BYTES))?;
    let mut buf = Vec::with_capacity(MAX_HISTORY_FILE_BYTES as usize);
    file.read_to_end(&mut buf)?;
    if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
        buf.drain(..=pos);
    }
    Ok(buf)
}

fn parse_history_file(path: &Path, out: &mut Vec<(String, Option<u64>)>) {
    let Ok(bytes) = read_history_tail(path) else {
        return;
    };
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();

    if name.contains("fish") || bytes.starts_with(b"- cmd: ") {
        parse_fish_history(&String::from_utf8_lossy(&bytes), out);
    } else if name.contains("zsh") || bytes.starts_with(b": ") {
        let decoded = unmeta_zsh(&bytes);
        parse_zsh_history(&String::from_utf8_lossy(&decoded), out);
    } else {
        parse_bash_history(&String::from_utf8_lossy(&bytes), out);
    }
}

/// Decodes zsh's metafication (`0x83` followed by `byte ^ 0x20`) back into raw UTF-8 bytes.
fn unmeta_zsh(bytes: &[u8]) -> Cow<'_, [u8]> {
    if !bytes.contains(&0x83) {
        return Cow::Borrowed(bytes);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x83 && i + 1 < bytes.len() {
            out.push(bytes[i + 1] ^ 0x20);
            i += 2;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Cow::Owned(out)
}

fn parse_zsh_history(text: &str, out: &mut Vec<(String, Option<u64>)>) {
    let mut pending_cmd: Option<(String, Option<u64>)> = None;

    for raw_line in text.lines() {
        if let Some((ref mut cmd, _)) = pending_cmd {
            cmd.push('\n');
            if let Some(stripped) = raw_line.strip_suffix('\\') {
                cmd.push_str(stripped);
            } else {
                cmd.push_str(raw_line);
                if let Some(done) = pending_cmd.take() {
                    out.push(done);
                }
            }
            continue;
        }

        let (ts, rest) = parse_zsh_header(raw_line);
        if let Some(stripped) = rest.strip_suffix('\\') {
            pending_cmd = Some((stripped.to_owned(), ts));
        } else {
            out.push((rest.to_owned(), ts));
        }
    }
    if let Some(done) = pending_cmd {
        out.push(done);
    }
}

fn parse_zsh_header(line: &str) -> (Option<u64>, &str) {
    // Extended zsh format: `: <timestamp>:<elapsed>;<command>`
    if let Some(rest) = line.strip_prefix(": ")
        && let Some((meta, cmd)) = rest.split_once(';')
        && let Some((ts_str, _elapsed)) = meta.split_once(':')
        && let Ok(ts) = ts_str.trim().parse::<u64>()
    {
        return (Some(ts), cmd);
    }
    (None, line)
}

fn parse_bash_history(text: &str, out: &mut Vec<(String, Option<u64>)>) {
    let mut next_ts: Option<u64> = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix('#')
            && let Ok(ts) = rest.trim().parse::<u64>()
        {
            next_ts = Some(ts);
            continue;
        }
        out.push((line.to_owned(), next_ts.take()));
    }
}

fn parse_fish_history(text: &str, out: &mut Vec<(String, Option<u64>)>) {
    let mut current_cmd: Option<String> = None;
    let mut current_ts: Option<u64> = None;

    for line in text.lines() {
        if let Some(cmd) = line.strip_prefix("- cmd: ") {
            if let Some(prev) = current_cmd.take() {
                out.push((prev, current_ts.take()));
            }
            current_cmd = Some(unescape_fish_cmd(cmd));
            current_ts = None;
        } else if let Some(when) = line.trim_start().strip_prefix("when: ")
            && let Ok(ts) = when.trim().parse::<u64>()
        {
            current_ts = Some(ts);
        }
    }
    if let Some(prev) = current_cmd {
        out.push((prev, current_ts));
    }
}

fn unescape_fish_cmd(cmd: &str) -> String {
    if !cmd.contains('\\') {
        return cmd.to_owned();
    }
    let mut out = String::with_capacity(cmd.len());
    let mut chars = cmd.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Maps each character 1-to-1 to its primary lowercase form so `lower.chars()` indices
/// always match `command.chars()` indices (even for chars like `İ` whose full lowercase expands).
#[inline]
fn fold_char_lower(c: char) -> char {
    if c.is_ascii() {
        c.to_ascii_lowercase()
    } else {
        c.to_lowercase().next().unwrap_or(c)
    }
}

fn deduplicate_recent_first(raw: Vec<(String, Option<u64>)>) -> Vec<HistoryEntry> {
    let mut seen: HashSet<&str> = HashSet::with_capacity(raw.len().min(MAX_HISTORY_ENTRIES));
    let mut entries = Vec::with_capacity(raw.len().min(MAX_HISTORY_ENTRIES));

    for (cmd, timestamp) in raw.iter().rev() {
        let trimmed = cmd.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed) {
            let command = trimmed.to_owned();
            let lower = if command.is_ascii() {
                command.to_ascii_lowercase()
            } else {
                command.chars().map(fold_char_lower).collect()
            };
            entries.push(HistoryEntry {
                command,
                lower,
                timestamp: *timestamp,
            });
            if entries.len() >= MAX_HISTORY_ENTRIES {
                break;
            }
        }
    }
    entries
}

/// Filters and ranks `entries` against an fzf-style multi-term `query`.
/// Empty queries return all entries in recency order.
pub fn filter_history(entries: &[HistoryEntry], query: &str) -> Vec<HistoryMatch> {
    let q_trimmed = query.trim();
    if q_trimmed.is_empty() {
        return (0..entries.len())
            .map(|entry_idx| HistoryMatch {
                entry_idx,

                matched_chars: Vec::new(),
            })
            .collect();
    }

    let q_lower: String = if q_trimmed.is_ascii() {
        q_trimmed.to_ascii_lowercase()
    } else {
        q_trimmed.chars().map(fold_char_lower).collect()
    };
    let token_strs: Vec<&str> = q_lower.split_whitespace().collect();
    let query_is_ascii = q_lower.is_ascii();
    let mut token_chars: Option<Vec<Vec<char>>> = None;

    let mut h_chars: Vec<char> = Vec::new();
    let mut pos_scratch: Vec<usize> = Vec::new();
    let mut scored: Vec<(i32, usize)> = Vec::new();

    for (entry_idx, entry) in entries.iter().enumerate() {
        pos_scratch.clear();
        let score = if query_is_ascii && entry.lower.is_ascii() {
            match_all_tokens_ascii(&token_strs, &entry.lower, &mut pos_scratch)
        } else {
            let tc = token_chars
                .get_or_insert_with(|| token_strs.iter().map(|t| t.chars().collect()).collect());
            h_chars.clear();
            h_chars.extend(entry.lower.chars());
            match_all_tokens_chars(tc, &h_chars, &mut pos_scratch)
        };

        if let Some(score) = score {
            scored.push((score, entry_idx));
        }
    }

    // Higher score first; tie-break by recency (lower entry_idx is newer).
    scored.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    // Only compute highlight character positions for the top 100 entries (UI shows 12 at a time),
    // eliminating up to 20,000 Vec<usize> heap allocations per keystroke.
    const HIGHLIGHT_TOP_N: usize = 100;
    let mut matches = Vec::with_capacity(scored.len());
    for (rank, (_, entry_idx)) in scored.into_iter().enumerate() {
        let matched_chars = if rank < HIGHLIGHT_TOP_N {
            let entry = &entries[entry_idx];
            pos_scratch.clear();
            if query_is_ascii && entry.lower.is_ascii() {
                let _ = match_all_tokens_ascii(&token_strs, &entry.lower, &mut pos_scratch);
            } else {
                let tc = token_chars.get_or_insert_with(|| {
                    token_strs.iter().map(|t| t.chars().collect()).collect()
                });
                h_chars.clear();
                h_chars.extend(entry.lower.chars());
                let _ = match_all_tokens_chars(tc, &h_chars, &mut pos_scratch);
            }
            if token_strs.len() > 1 {
                pos_scratch.sort_unstable();
                pos_scratch.dedup();
            }
            pos_scratch.clone()
        } else {
            Vec::new()
        };
        matches.push(HistoryMatch {
            entry_idx,
            matched_chars,
        });
    }
    matches
}

fn match_all_tokens_ascii(
    tokens: &[&str],
    haystack_lower: &str,
    out_positions: &mut Vec<usize>,
) -> Option<i32> {
    let mut total_score: i32 = 0;
    for &token in tokens {
        let score = match_single_token_ascii(token, haystack_lower, out_positions)?;
        total_score = total_score.saturating_add(score);
    }
    total_score = total_score.saturating_sub((haystack_lower.len() as i32) / 16);
    Some(total_score)
}

fn match_single_token_ascii(
    needle: &str,
    haystack: &str,
    out_positions: &mut Vec<usize>,
) -> Option<i32> {
    let n_bytes = needle.as_bytes();
    let h_bytes = haystack.as_bytes();
    if n_bytes.is_empty() {
        return Some(0);
    }
    if n_bytes.len() > h_bytes.len() {
        return None;
    }

    // Fast path: exact contiguous substring match via std SIMD memmem.
    if let Some(start) = haystack.find(needle) {
        let boundary = if start == 0 || is_word_sep_byte(h_bytes[start - 1]) {
            24
        } else {
            0
        };
        let score = 40 + boundary + (n_bytes.len() as i32) * 16 - (start as i32).min(20);
        out_positions.extend(start..start + n_bytes.len());
        return Some(score);
    }

    // Fuzzy subsequence scan with boundary & consecutive bonuses.
    let saved_len = out_positions.len();
    let mut score: i32 = 0;
    let mut n_idx = 0usize;
    let mut prev_match: Option<usize> = None;

    for (h_idx, &hb) in h_bytes.iter().enumerate() {
        if hb == n_bytes[n_idx] {
            out_positions.push(h_idx);
            let mut bonus = 4;
            if let Some(prev) = prev_match {
                if h_idx == prev + 1 {
                    bonus += 16;
                } else {
                    bonus -= ((h_idx - prev - 1) as i32).min(8);
                }
            }
            if h_idx == 0 || is_word_sep_byte(h_bytes[h_idx - 1]) {
                bonus += 12;
            }
            score = score.saturating_add(bonus);
            prev_match = Some(h_idx);
            n_idx += 1;
            if n_idx == n_bytes.len() {
                return Some(score);
            }
        }
    }

    out_positions.truncate(saved_len);
    None
}

fn match_all_tokens_chars(
    tokens: &[Vec<char>],
    h_chars: &[char],
    out_positions: &mut Vec<usize>,
) -> Option<i32> {
    let mut total_score: i32 = 0;
    for token in tokens {
        let score = match_single_token_chars(token, h_chars, out_positions)?;
        total_score = total_score.saturating_add(score);
    }
    // Small recency-friendly compactness preference: shorter commands rank slightly higher on tie.
    total_score = total_score.saturating_sub((h_chars.len() as i32) / 16);
    Some(total_score)
}

fn match_single_token_chars(
    needle: &[char],
    haystack: &[char],
    out_positions: &mut Vec<usize>,
) -> Option<i32> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }

    // Fast path: exact contiguous substring match (best possible alignment).
    if let Some(start) = find_substring_chars(haystack, needle) {
        let boundary = if start == 0 || is_word_sep(haystack[start - 1]) {
            24
        } else {
            0
        };
        let score = 40 + boundary + (needle.len() as i32) * 16 - (start as i32).min(20);
        out_positions.extend(start..start + needle.len());
        return Some(score);
    }

    // Fuzzy subsequence scan with boundary & consecutive bonuses.
    let saved_len = out_positions.len();
    let mut score: i32 = 0;
    let mut n_idx = 0usize;
    let mut prev_match: Option<usize> = None;

    for (h_idx, &hc) in haystack.iter().enumerate() {
        if hc == needle[n_idx] {
            out_positions.push(h_idx);
            let mut bonus = 4;
            if let Some(prev) = prev_match {
                if h_idx == prev + 1 {
                    bonus += 16;
                } else {
                    bonus -= ((h_idx - prev - 1) as i32).min(8);
                }
            }
            if h_idx == 0 || is_word_sep(haystack[h_idx - 1]) {
                bonus += 12;
            }
            score = score.saturating_add(bonus);
            prev_match = Some(h_idx);
            n_idx += 1;
            if n_idx == needle.len() {
                return Some(score);
            }
        }
    }

    out_positions.truncate(saved_len);
    None
}

fn find_substring_chars(haystack: &[char], needle: &[char]) -> Option<usize> {
    let first = needle[0];
    let limit = haystack.len().checked_sub(needle.len())?;
    for i in 0..=limit {
        if haystack[i] == first && haystack[i..i + needle.len()] == *needle {
            return Some(i);
        }
    }
    None
}

#[inline]
fn is_word_sep(c: char) -> bool {
    matches!(c, ' ' | '\t' | '/' | '-' | '_' | '.' | '=' | ':' | '|')
}

#[inline]
fn is_word_sep_byte(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b'/' | b'-' | b'_' | b'.' | b'=' | b':' | b'|'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_zsh_extended_multiline_and_metafied_history() {
        let sample =
            ": 1700000001:0;git status\n: 1700000002:0;echo \\\nhello\n: 1700000003:0;git status\n";
        let mut raw = Vec::new();
        parse_zsh_history(sample, &mut raw);
        let entries = deduplicate_recent_first(raw);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].command, "git status");
        assert_eq!(entries[0].timestamp, Some(1_700_000_003));
        assert_eq!(entries[1].command, "echo \nhello");

        // Zsh metafied 'ñ' (UTF-8: 0xC3 0xB1 -> 0x83 0xE3 0x83 0x91)
        let decoded = unmeta_zsh(&[0x83, 0xE3, 0x83, 0x91]);
        assert_eq!(String::from_utf8(decoded.into_owned()).unwrap(), "ñ");
        // Plain UTF-8 without 0x83 borrows without copying.
        assert!(matches!(unmeta_zsh(b"git status"), Cow::Borrowed(_)));
    }

    #[test]
    fn parses_fish_history_escapes_correctly() {
        let sample =
            "- cmd: echo \\\\n\n  when: 1700000010\n- cmd: echo a\\nb\n  when: 1700000020\n";
        let mut raw = Vec::new();
        parse_fish_history(sample, &mut raw);
        let entries = deduplicate_recent_first(raw);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].command, "echo a\nb");
        assert_eq!(entries[0].timestamp, Some(1_700_000_020));
        // Escaped backslash followed by literal 'n' stays "\n", not newline.
        assert_eq!(entries[1].command, "echo \\n");
    }

    #[test]
    fn fuzzy_ranks_exact_and_multi_term_matches() {
        let entries = deduplicate_recent_first(vec![
            ("cargo test --offline".to_owned(), None),
            ("git commit -m 'fix'".to_owned(), None),
            ("cargo build --release --offline".to_owned(), None),
        ]);
        let hits = filter_history(&entries, "cargo rel");
        assert!(!hits.is_empty());
        assert_eq!(
            entries[hits[0].entry_idx].command,
            "cargo build --release --offline"
        );
        assert!(!hits[0].matched_chars.is_empty());
    }

    #[test]
    fn unicode_expanding_lowercase_keeps_char_indices_aligned() {
        // 'İ' (U+0130) expands to 2 chars under str::to_lowercase(), which would shift
        // subsequent char indices unless folded 1-to-1.
        let entries = deduplicate_recent_first(vec![("echo İstanbul".to_owned(), None)]);
        let hits = filter_history(&entries, "bul");
        assert_eq!(hits.len(), 1);
        let chars: Vec<char> = entries[0].command.chars().collect();
        let matched: String = hits[0].matched_chars.iter().map(|&i| chars[i]).collect();
        assert_eq!(matched, "bul");
    }
}
