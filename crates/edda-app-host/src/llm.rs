//! LLM-friendly clipboard formatter and Secret Shield automatic redaction facade.

use std::path::Path;

pub use edda_security_core::redact::redact_secrets;

/// Formats terminal output into a clean, redacted Markdown code block ready to paste into an LLM.
pub fn format_for_llm(cwd: Option<&Path>, raw_text: &str) -> (String, usize) {
    let trimmed = raw_text.trim();
    let (redacted, count) = redact_secrets(trimmed);
    let header = cwd
        .map(|p| format!("# cwd: {}\n", p.display()))
        .unwrap_or_default();
    let md = format!("```sh\n{header}{redacted}\n```");
    (md, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_markdown_block_with_cwd() {
        let (md, count) = format_for_llm(Some(Path::new("/home/user/app")), "cargo test\nerror");
        assert_eq!(count, 0);
        assert!(md.starts_with("```sh\n# cwd: /home/user/app\ncargo test"));
        assert!(md.ends_with("\n```"));
    }

    #[test]
    fn redacts_secrets_via_format_for_llm() {
        let (md, count) = format_for_llm(
            None,
            "export OPENAI_API_KEY=sk-proj-1234567890abcdefghijklmno",
        );
        assert_eq!(count, 1);
        assert!(md.contains("OPENAI_API_KEY=[REDACTED_API_KEY]"));
        assert!(!md.contains("1234567890abcdefghijklmno"));
    }
}
