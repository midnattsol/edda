//! Cross-platform OSC 7 (`file://host/path`) current working directory parser.

use super::Osc7Location;

/// Parses an OSC 7 payload (after `\x1b]7;`).
///
/// Returns:
/// - `Some(None)` when the payload is empty (resets stored OSC 7 location).
/// - `Some(Some(location))` when a valid `file://` or `kitty-shell-cwd://` URI is parsed.
/// - `None` when the payload is malformed or uses an unsupported scheme.
pub fn parse_osc7_payload(payload: &str, local_host: Option<&str>) -> Option<Option<Osc7Location>> {
    if payload.is_empty() {
        return Some(None);
    }

    let rest = strip_scheme_ci(payload, "file://")
        .or_else(|| strip_scheme_ci(payload, "kitty-shell-cwd://"))?;

    let slash_idx = rest.find('/')?;
    let host_raw = &rest[..slash_idx];
    let mut path_raw = &rest[slash_idx..];
    if let Some(q_or_f) = path_raw.find(['?', '#']) {
        path_raw = &path_raw[..q_or_f];
    }

    let mut path = percent_decode(path_raw);
    if is_windows_drive_path(&path) {
        path.remove(0);
    }

    let host_decoded = percent_decode(host_raw);
    let host_trimmed = host_decoded.strip_suffix('.').unwrap_or(&host_decoded);
    let local_trimmed = local_host.map(|lh| lh.strip_suffix('.').unwrap_or(lh));
    let is_local = host_trimmed.is_empty()
        || host_trimmed.eq_ignore_ascii_case("localhost")
        || local_trimmed.is_some_and(|lh| host_trimmed.eq_ignore_ascii_case(lh));

    let location = if is_local {
        Osc7Location {
            host: None,
            path,
            is_remote: false,
        }
    } else {
        Osc7Location {
            host: Some(host_trimmed.to_owned()),
            path,
            is_remote: true,
        }
    };

    Some(Some(location))
}

fn strip_scheme_ci<'a>(s: &'a str, scheme: &str) -> Option<&'a str> {
    let prefix = s.get(..scheme.len())?;
    prefix
        .eq_ignore_ascii_case(scheme)
        .then(|| &s[scheme.len()..])
}

fn is_windows_drive_path(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() >= 3
        && b[0] == b'/'
        && b[1].is_ascii_alphabetic()
        && b[2] == b':'
        && (b.len() == 3 || b[3] == b'/' || b[3] == b'\\')
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_local_windows_remote_and_encoded_osc7() {
        assert_eq!(parse_osc7_payload("", Some("devbox")), Some(None));

        assert_eq!(
            parse_osc7_payload("file://devbox/home/alice/my%20proj?x=1#top", Some("devbox")),
            Some(Some(Osc7Location {
                host: None,
                path: "/home/alice/my proj".to_owned(),
                is_remote: false,
            }))
        );

        assert_eq!(
            parse_osc7_payload("FILE://LOCALHOST/Users/bob", Some("devbox")),
            Some(Some(Osc7Location {
                host: None,
                path: "/Users/bob".to_owned(),
                is_remote: false,
            }))
        );

        assert_eq!(
            parse_osc7_payload("file:///C:/Users/alice/src", None),
            Some(Some(Osc7Location {
                host: None,
                path: "C:/Users/alice/src".to_owned(),
                is_remote: false,
            }))
        );

        assert_eq!(
            parse_osc7_payload("file://prod-1.internal./var/log/app%ZZ", Some("devbox")),
            Some(Some(Osc7Location {
                host: Some("prod-1.internal".to_owned()),
                path: "/var/log/app%ZZ".to_owned(),
                is_remote: true,
            }))
        );
    }
}
