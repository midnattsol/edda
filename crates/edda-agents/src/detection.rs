//! Display hints only. These matches never grant bridge access.

/// Screen detection also works for remote sessions where the local
/// process tree only sees the transport.
pub fn detect_agent_from_text(plain: &str) -> Option<&'static str> {
    if plain.trim().is_empty() {
        return None;
    }
    let lower = plain.to_ascii_lowercase();
    crate::catalog::agents().iter().find_map(|agent| {
        let banner = agent.banner.as_deref()?;
        let program = agent.programs.first()?;
        lower.contains(banner).then_some(program.as_str())
    })
}

fn contains_word(haystack: &str, needle: &str) -> bool {
    !needle.is_empty()
        && haystack.match_indices(needle).any(|(start, word)| {
            let end = start + word.len();
            haystack[..start]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_alphanumeric())
                && haystack[end..]
                    .chars()
                    .next()
                    .is_none_or(|c| !c.is_alphanumeric())
        })
}

/// Match a configured program at word boundaries in a command line or title.
pub fn looks_like_agent_label(raw: &str) -> Option<&'static str> {
    let lower = raw.to_ascii_lowercase();
    crate::catalog::agents()
        .iter()
        .flat_map(|agent| &agent.programs)
        .map(String::as_str)
        .find(|agent| contains_word(&lower, agent))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_known_agent_names_case_insensitively() {
        assert_eq!(looks_like_agent_label("Claude Code"), Some("claude"));
        assert_eq!(looks_like_agent_label("opencode · edda"), Some("opencode"));
        assert_eq!(
            looks_like_agent_label("aider --model sonnet"),
            Some("aider")
        );
        assert_eq!(looks_like_agent_label("/usr/local/bin/agy"), Some("agy"));
        assert_eq!(
            looks_like_agent_label("Antigravity CLI 1.5"),
            Some("antigravity")
        );
        assert_eq!(
            looks_like_agent_label("node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"),
            Some("claude")
        );
        assert_eq!(looks_like_agent_label("strategy"), None);
        assert_eq!(looks_like_agent_label("example"), None);
        assert_eq!(looks_like_agent_label("zsh"), None);
    }

    #[test]
    fn detects_agent_from_screen_tui_banner() {
        assert_eq!(
            detect_agent_from_text(">_ OpenAI Codex (v0.179.0)"),
            Some("codex")
        );
        assert_eq!(
            detect_agent_from_text("  Antigravity CLI 1.5.30  "),
            Some("antigravity")
        );
        assert_eq!(detect_agent_from_text("Claude Code v1.0"), Some("claude"));
        assert_eq!(detect_agent_from_text("ls -la /tmp"), None);
    }

    #[test]
    fn word_boundaries_support_non_ascii_titles() {
        assert!(contains_word("xárbol árbol", "árbol"));
        assert!(!contains_word("xárbol", "árbol"));
        assert!(!contains_word("title", ""));
    }
}
