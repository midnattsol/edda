//! Identify the executable, independent of the versions of its linked libraries.
use std::sync::OnceLock;

static BUILD: OnceLock<AppBuild> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppBuild {
    pub version: &'static str,
    pub build_id: &'static str,
    pub tieline_version: &'static str,
}

impl AppBuild {
    /// Set once by the executable, before dispatching any subcommand or starting a window.
    pub fn install(self) {
        assert_eq!(
            *BUILD.get_or_init(|| self),
            self,
            "conflicting executable build information"
        );
    }

    /// Standalone library users and unit tests need no executable build script.
    pub fn current() -> Self {
        BUILD.get().copied().unwrap_or(Self {
            version: env!("CARGO_PKG_VERSION"),
            build_id: "0",
            tieline_version: "development",
        })
    }
}

fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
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
