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
    let sample = "- cmd: echo \\\\n\n  when: 1700000010\n- cmd: echo a\\nb\n  when: 1700000020\n";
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
