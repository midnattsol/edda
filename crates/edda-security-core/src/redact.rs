//! Secret Shield automatic redaction for credentials, tokens, keys, and URLs.

use std::borrow::Cow;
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
        // Skip only a complete placeholder. A quoted password may contain a
        // previously redacted token alongside other sensitive text.
        let value = caps
            .get(1)
            .map_or(matched, |prefix| &matched[prefix.as_str().len()..]);
        let value = if caps.get(2).is_some() {
            value.trim_end_matches('@')
        } else {
            value
        };
        let value = value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .unwrap_or(value);
        if matches!(
            value,
            "[REDACTED]"
                | "[REDACTED_API_KEY]"
                | "[REDACTED_GH_TOKEN]"
                | "[REDACTED_GOOGLE_KEY]"
                | "[REDACTED_AWS_KEY]"
                | "[REDACTED_SLACK_TOKEN]"
                | "[REDACTED_JWT]"
                | "[REDACTED_TOKEN]"
                | "[REDACTED_PRIVATE_KEY]"
        ) {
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
            // AWS Access Key IDs (long-term AKIA and STS temporary ASIA)
            (r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "[REDACTED_AWS_KEY]"),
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
            // PEM private key blocks
            (
                r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                "[REDACTED_PRIVATE_KEY]",
            ),
            // Keep JSON syntactically valid, including escaped quotes in values and hyphenated keys.
            (
                r#"(?is)("[A-Z0-9_-]*(?:API[-_]?KEY|ACCESS[-_]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE[-_]?KEY)(?:[-_][A-Z0-9_-]+)?"\s*:\s*)"(?:[^"\\]|\\.)+""#,
                r#"${1}"[REDACTED]""#,
            ),
            // Shell/config assignments. Quoted values can span lines.
            (
                r#"(?is)(\b[A-Z0-9_]*(?:API_KEY|ACCESS_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY)(?:_[A-Z0-9_]+)?\b[ \t]*[:=][ \t]*)(?:"(?:[^"\\]|\\.)+"|'(?:[^'\\]|\\.)+'|[^\s"';]{4,})"#,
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
        assert_eq!(
            count, 4,
            "expected exact 4 redactions without double-counting"
        );
        assert!(out.contains("OPENAI_API_KEY=[REDACTED_API_KEY]"));
        assert!(!out.contains("1234567890abcdefghijklmno"));
        assert!(!out.contains("supersecret99"));
        assert!(!out.contains("ghp_abcdef"));
        assert!(!out.contains("signature1234567890"));
        assert!(out.contains("postgres://admin:[REDACTED]@localhost:5432/app"));
        let (out2, count2) = redact_secrets(&out);
        assert_eq!(count2, 0);
        assert_eq!(out2, out);
    }

    #[test]
    fn redacts_suffixed_quoted_short_and_pem_secrets() {
        let sample = "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n\
                      SECRET_KEY=supersecretvalue123\n\
                      JWT_SECRET_KEY=myjwtsecretkey123\n\
                      PRIVATE_KEY_PEM=rawprivatekeyvalue\n\
                      ACCESS_KEY=myaccesskeyvalue\n\
                      DB_PASSWORD=\"my secret phrase\"\n\
                      PASSWORD=\"foo\\\"bar_secret\"\n\
                      API_SECRET='single quoted phrase'\n\
                      PASSWORD=hunter2\n\
                      -----BEGIN RSA PRIVATE KEY-----\n\
                      MIIEowIBAAKCAQEA1234567890abcdef\n\
                      -----END RSA PRIVATE KEY-----\n\
                      PRIVATE_KEY_PEM=\"-----BEGIN PRIVATE KEY-----\n\
                      MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n\
                      -----END PRIVATE KEY-----\"";
        let (out, count) = redact_secrets(sample);
        assert_eq!(count, 11, "expected 11 redactions, got {count}: {out}");
        for leaked in [
            "wJalrXUtnFEMI",
            "supersecretvalue123",
            "myjwtsecretkey123",
            "rawprivatekeyvalue",
            "myaccesskeyvalue",
            "my secret phrase",
            "bar_secret",
            "single quoted phrase",
            "hunter2",
            "MIIEowIBAAKCAQEA1234567890abcdef",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
        ] {
            assert!(!out.contains(leaked), "leaked secret `{leaked}` in: {out}");
        }
        assert!(out.contains("AWS_SECRET_ACCESS_KEY=[REDACTED]"));
        assert!(out.contains("SECRET_KEY=[REDACTED]"));
        assert!(out.contains("JWT_SECRET_KEY=[REDACTED]"));
        assert!(out.contains("DB_PASSWORD=[REDACTED]"));
        assert!(out.contains("API_SECRET=[REDACTED]"));
        assert!(out.contains("PASSWORD=[REDACTED]"));
        assert!(out.contains("[REDACTED_PRIVATE_KEY]"));

        let (out2, count2) = redact_secrets(&out);
        assert_eq!(count2, 0, "second pass should redact nothing: {out2}");
        assert_eq!(out2, out);
    }

    #[test]
    fn redacts_structured_multiline_and_partially_masked_values() {
        let json = r#"{"API_KEY":"fake_\"example","ok":1}"#;
        let (clean, count) = redact_secrets(json);
        assert_eq!(count, 1);
        assert_eq!(clean, r#"{"API_KEY":"[REDACTED]","ok":1}"#);
        assert_eq!(redact_secrets(&clean), (clean, 0));
        for sample in [
            "DB_PASSWORD=\"first\nsecond\"",
            "TOKEN=\"before [REDACTED] after\"",
            "SECRET_KEY=[REDACTED]suffix",
        ] {
            let (out, count) = redact_secrets(sample);
            assert_eq!(count, 1);
            assert_eq!(out.split_once('=').unwrap().1, "[REDACTED]");
        }
    }

    #[test]
    fn redacts_sts_asia_keys_and_hyphenated_json_secret_keys() {
        let sample = concat!(
            "sts=ASIAIOSFODNN7EXAMPLE\n",
            r#"{"aws-secret-key":"wJalrXUtnFEMI/K7MDENG","api-key":"my-secret-api-val","access-token":"tok-123456","ok":"plain"}"#
        );
        let (out, count) = redact_secrets(sample);
        assert_eq!(count, 4, "expected 4 redactions, got {count}: {out}");
        assert!(out.contains("sts=[REDACTED_AWS_KEY]"));
        assert!(out.contains(r#""aws-secret-key":"[REDACTED]""#));
        assert!(out.contains(r#""api-key":"[REDACTED]""#));
        assert!(out.contains(r#""access-token":"[REDACTED]""#));
        assert!(out.contains(r#""ok":"plain""#));

        let (out2, count2) = redact_secrets(&out);
        assert_eq!(count2, 0, "second pass should redact nothing: {out2}");
        assert_eq!(out2, out);
    }

    #[test]
    fn avoids_false_positives_on_normal_tokens() {
        let benign = "max_tokens=4096\nsecrets=true\ntoken_count=10\nkey=val";
        let (out, count) = redact_secrets(benign);
        assert_eq!(count, 0, "unexpected redaction in benign text: {out}");
        assert_eq!(out, benign);
    }
}
