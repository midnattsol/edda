//! Silent, non-blocking daily update check against GitHub Releases (zero extra dependencies).

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CHECK_INTERVAL_SECS: u64 = 24 * 60 * 60;
const LATEST_RELEASE_URL: &str = "https://api.github.com/repos/midnattsol/edda/releases/latest";

/// Checks at most once every 24 hours if a newer Edda release is published on GitHub.
/// Returns `Some("vX.Y.Z")` only when a strictly newer semver tag is found.
pub fn check_for_newer_release_blocking() -> Option<String> {
    if std::env::var_os("EDDA_NO_UPDATE_CHECK").is_some() {
        return None;
    }
    let stamp_path = stamp_file_path()?;
    if checked_recently(&stamp_path) {
        return None;
    }
    write_check_timestamp(&stamp_path);

    let body = fetch_latest_release_json()?;
    let tag = extract_tag_name(&body)?;
    if is_newer_version(env!("CARGO_PKG_VERSION"), &tag) {
        Some(tag)
    } else {
        None
    }
}

fn stamp_file_path() -> Option<PathBuf> {
    crate::platform::cache_dir().map(|d| d.join("last_update_check"))
}

fn checked_recently(path: &Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return false;
    };
    let Ok(last_secs) = raw.trim().parse::<u64>() else {
        return false;
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    now_secs.saturating_sub(last_secs) < CHECK_INTERVAL_SECS
}

fn write_check_timestamp(path: &Path) {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let _ = crate::platform::atomic_write(path, now_secs.to_string().as_bytes());
}

fn fetch_latest_release_json() -> Option<String> {
    #[cfg(not(windows))]
    {
        let out = std::process::Command::new("curl")
            .args([
                "-fsSL",
                "--max-time",
                "4",
                "-H",
                "Accept: application/vnd.github+json",
                "-H",
                "User-Agent: edda-terminal",
                LATEST_RELEASE_URL,
            ])
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let script = format!(
            "$ProgressPreference='SilentlyContinue'; \
             (Invoke-WebRequest -UseBasicParsing -TimeoutSec 4 -Headers @{{'User-Agent'='edda-terminal'}} -Uri '{LATEST_RELEASE_URL}').Content"
        );
        let out = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

fn extract_tag_name(json: &str) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(json).ok()?;
    let tag = val.get("tag_name")?.as_str()?.trim();
    (!tag.is_empty()).then(|| tag.to_owned())
}

pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let s = raw.trim().trim_start_matches(['v', 'V']);
    let core = s.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

/// Delay before firing the background update check so startup stays 100% instant.
pub const STARTUP_DELAY: Duration = Duration::from_secs(3);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_tags_and_extracts_json_tag() {
        assert!(is_newer_version("0.1.0", "v0.2.0"));
        assert!(is_newer_version("0.1.0", "v0.1.1"));
        assert!(is_newer_version("0.9.5", "v1.0.0"));
        assert!(!is_newer_version("0.2.0", "v0.2.0"));
        assert!(!is_newer_version("0.2.1", "v0.2.0"));
        assert_eq!(
            extract_tag_name(r#"{"tag_name":"v0.3.0","draft":false}"#).as_deref(),
            Some("v0.3.0")
        );
    }
}
