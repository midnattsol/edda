//! Shell history loader and fast fzf-style fuzzy matcher (zero external dependencies).
//!
//! Reads `~/.zsh_history` (including extended timestamps, multiline continuations, and zsh
//! metafied UTF-8 bytes), `~/.bash_history`, and `~/.local/share/fish/fish_history`,
//! deduplicates keeping the most recent occurrence, and scores multi-term fuzzy queries.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

const MAX_HISTORY_ENTRIES: usize = 20_000;

#[derive(Clone, Debug)]
pub struct HistoryEntry {
    pub command: String,
    lower: String,
    /// Optional unix timestamp (from zsh extended history / fish).
    pub timestamp: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct HistoryMatch {
    pub entry_idx: usize,
    pub score: i32,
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
        && let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
    {
        let candidates = [
            home.join(".zsh_history"),
            home.join(".bash_history"),
            home.join(".local/share/fish/fish_history"),
        ];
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

fn parse_history_file(path: &Path, out: &mut Vec<(String, Option<u64>)>) {
    let Ok(bytes) = std::fs::read(path) else {
        return;
    };
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();

    if name == "fish_history" {
        parse_fish_history(&String::from_utf8_lossy(&bytes), out);
    } else if name.contains("zsh") || bytes.starts_with(b": ") {
        let decoded = unmeta_zsh(&bytes);
        parse_zsh_history(&String::from_utf8_lossy(&decoded), out);
    } else {
        parse_bash_history(&String::from_utf8_lossy(&bytes), out);
    }
}

/// Decodes zsh's metafication (`0x83` followed by `byte ^ 0x20`) back into raw UTF-8 bytes.
fn unmeta_zsh(bytes: &[u8]) -> Vec<u8> {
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
    out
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
            current_cmd = Some(cmd.replace("\\n", "\n"));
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

fn deduplicate_recent_first(raw: Vec<(String, Option<u64>)>) -> Vec<HistoryEntry> {
    let mut seen = HashSet::with_capacity(raw.len().min(MAX_HISTORY_ENTRIES));
    let mut entries = Vec::with_capacity(raw.len().min(MAX_HISTORY_ENTRIES));

    for (cmd, timestamp) in raw.into_iter().rev() {
        let trimmed = cmd.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_owned()) {
            let command = trimmed.to_owned();
            let lower = command.to_lowercase();
            entries.push(HistoryEntry {
                command,
                lower,
                timestamp,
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
    let q_lower = query.trim().to_lowercase();
    if q_lower.is_empty() {
        return (0..entries.len())
            .map(|entry_idx| HistoryMatch {
                entry_idx,
                score: 0,
                matched_chars: Vec::new(),
            })
            .collect();
    }

    let tokens: Vec<Vec<char>> = q_lower
        .split_whitespace()
        .map(|t| t.chars().collect())
        .collect();

    let mut matches = Vec::new();
    for (entry_idx, entry) in entries.iter().enumerate() {
        if let Some((score, matched_chars)) = match_all_tokens(&tokens, &entry.lower) {
            matches.push(HistoryMatch {
                entry_idx,
                score,
                matched_chars,
            });
        }
    }

    // Higher score first; tie-break by recency (lower entry_idx is newer).
    matches.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.entry_idx.cmp(&b.entry_idx)));
    matches
}

fn match_all_tokens(tokens: &[Vec<char>], haystack_lower: &str) -> Option<(i32, Vec<usize>)> {
    let h_chars: Vec<char> = haystack_lower.chars().collect();
    let mut total_score: i32 = 0;
    let mut all_positions: Vec<usize> = Vec::new();

    for token in tokens {
        let (score, positions) = match_single_token(token, &h_chars)?;
        total_score += score;
        all_positions.extend(positions);
    }

    // Small recency-friendly compactness preference: shorter commands rank slightly higher on tie.
    total_score -= (h_chars.len() as i32) / 16;
    all_positions.sort_unstable();
    all_positions.dedup();
    Some((total_score, all_positions))
}

fn match_single_token(needle: &[char], haystack: &[char]) -> Option<(i32, Vec<usize>)> {
    if needle.is_empty() {
        return Some((0, Vec::new()));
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
        let positions = (start..start + needle.len()).collect();
        return Some((score, positions));
    }

    // Fuzzy subsequence scan with boundary & consecutive bonuses.
    let mut positions = Vec::with_capacity(needle.len());
    let mut score: i32 = 0;
    let mut n_idx = 0usize;
    let mut prev_match: Option<usize> = None;

    for (h_idx, &hc) in haystack.iter().enumerate() {
        if hc == needle[n_idx] {
            positions.push(h_idx);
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
            score += bonus;
            prev_match = Some(h_idx);
            n_idx += 1;
            if n_idx == needle.len() {
                return Some((score, positions));
            }
        }
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_zsh_extended_multiline_and_metafied_history() {
        let sample = ": 1700000001:0;git status\n: 1700000002:0;echo \\\nhello\n: 1700000003:0;git status\n";
        let mut raw = Vec::new();
        parse_zsh_history(sample, &mut raw);
        let entries = deduplicate_recent_first(raw);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].command, "git status");
        assert_eq!(entries[0].timestamp, Some(1_700_000_003));
        assert_eq!(entries[1].command, "echo \nhello");

        // Zsh metafied 'ñ' (UTF-8: 0xC3 0xB1 -> 0x83 0xE3 0x83 0x91)
        let decoded = unmeta_zsh(&[0x83, 0xE3, 0x83, 0x91]);
        assert_eq!(String::from_utf8(decoded).unwrap(), "ñ");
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
        assert_eq!(entries[hits[0].entry_idx].command, "cargo build --release --offline");
        assert!(!hits[0].matched_chars.is_empty());
    }
}
