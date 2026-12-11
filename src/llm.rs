//! LLM-friendly clipboard formatter and Secret Shield automatic redaction.

use std::borrow::Cow;
use std::path::Path;
use std::sync::OnceLock;

use regex::{Captures, Regex, Replacer};

struct SecretRule {
    regex: Regex,
    replacement: &'static str,
}

struct CountingReplacer<'a> {
    replacement: &'a str,
    count: &'a mut usize,
}

impl Replacer for CountingReplacer<'_> {
    fn replace_append(&mut self, caps: &Captures<'_>, dst: &mut String) {
        let matched = caps.get(0).map_or("", |m| m.as_str());
        if matched.contains("[REDACTED") {
            dst.push_str(matched);
            return;
        }
        *self.count += 1;
        self.replacement.replace_append(caps, dst);
    }
}

fn secret_rules() -> &'static [SecretRule] {
    static RULES: OnceLock<Vec<SecretRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let specs: &[(&str, &str)] = &[
            // OpenAI / Anthropic / Stripe / xAI secret keys
            (
                r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b",
                "[REDACTED_API_KEY]",
            ),
            // GitHub personal / fine-grained / OAuth tokens
            (
                r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b",
                "[REDACTED_GH_TOKEN]",
            ),
            // Google API keys
            (r"\bAIza[0-9A-Za-z_-]{35}\b", "[REDACTED_GOOGLE_KEY]"),
            // AWS Access Key IDs
            (r"\bAKIA[0-9A-Z]{16}\b", "[REDACTED_AWS_KEY]"),
            // Slack tokens
            (r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b", "[REDACTED_SLACK_TOKEN]"),
            // JWTs
            (
                r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
                "[REDACTED_JWT]",
            ),
            // Bearer tokens
            (
                r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}",
                "${1}[REDACTED_TOKEN]",
            ),
            // URLs with embedded credentials (postgres://user:pass@host, https://user:pass@host)
            (
                r"((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|https?)://[^:\s/@]+:)[^@\s/]+(@)",
                "${1}[REDACTED]${2}",
            ),
            // Env / config secret assignments (KEY=value, SECRET: value, PASSWORD=value)
            (
                r#"(?i)(\b[A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY)\b\s*[:=]\s*["']?)[^\s"';]{8,}"#,
                "${1}[REDACTED]",
            ),
        ];

        specs
            .iter()
            .filter_map(|(pat, rep)| {
                Regex::new(pat).ok().map(|regex| SecretRule {
                    regex,
                    replacement: rep,
                })
            })
            .collect()
    })
}

/// Redacts common API keys, tokens, JWTs, DB passwords, and secret env vars.
/// Returns `(redacted_text, total_redactions)`.
pub fn redact_secrets(input: &str) -> (String, usize) {
    let mut current = Cow::Borrowed(input);
    let mut count = 0usize;

    for rule in secret_rules() {
        let before = count;
        let replaced = rule.regex.replace_all(
            &current,
            CountingReplacer {
                replacement: rule.replacement,
                count: &mut count,
            },
        );
        if count > before {
            current = Cow::Owned(replaced.into_owned());
        }
    }

    (current.into_owned(), count)
}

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
    fn redacts_api_keys_urls_and_env_secrets() {
        let sample = "export OPENAI_API_KEY=sk-proj-1234567890abcdefghijklmno\n\
                      db=postgres://admin:supersecret99@localhost:5432/app\n\
                      ghp_abcdefghijklmnopqrstuvwxyz123456\n\
                      Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature1234567890";
        let (out, count) = redact_secrets(sample);
        assert_eq!(count, 4, "expected exact 4 redactions without double-counting");
        assert!(out.contains("OPENAI_API_KEY=[REDACTED_API_KEY]"));
        assert!(!out.contains("1234567890abcdefghijklmno"));
        assert!(!out.contains("supersecret99"));
        assert!(!out.contains("ghp_abcdef"));
        assert!(!out.contains("signature1234567890"));
        assert!(out.contains("postgres://admin:[REDACTED]@localhost:5432/app"));
        // Already-redacted text must be idempotent (0 additional redactions).
        let (out2, count2) = redact_secrets(&out);
        assert_eq!(count2, 0);
        assert_eq!(out2, out);
    }

    #[test]
    fn formats_markdown_block_with_cwd() {
        let (md, count) = format_for_llm(Some(Path::new("/home/user/app")), "cargo test\nerror");
        assert_eq!(count, 0);
        assert!(md.starts_with("```sh\n# cwd: /home/user/app\ncargo test"));
        assert!(md.ends_with("\n```"));
    }
}
