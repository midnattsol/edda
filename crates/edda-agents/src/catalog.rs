//! Declarative descriptions of the agents shipped with Edda.
//! Only the bundled catalog may describe a launch that can receive credentials.
//! Detection, installation and the runtime bridge are independent opt-ins.

use serde::Deserialize;
use std::sync::LazyLock;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    agent: Vec<Agent>,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Agent {
    pub key: String,
    pub label: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub programs: Vec<String>,
    pub banner: Option<String>,
    pub root: Option<Root>,
    pub mcp: Option<Mcp>,
    pub hooks: Option<Hooks>,
    pub bridge: Option<Bridge>,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Root {
    pub flag: String,
    pub env: String,
    pub default: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpFormat {
    JsonStdio,
    JsonLocal,
    TomlStdio,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mcp {
    pub id: String,
    pub file: String,
    pub skills: String,
    pub detect: Vec<String>,
    pub format: McpFormat,
    pub servers: Vec<String>,
    #[serde(default)]
    pub incompatible: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HookLayout {
    Entries,
    NamedGroup { timeout: u32 },
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hooks {
    pub key: String,
    pub label: String,
    pub id: String,
    pub file: String,
    pub event: String,
    pub turn_events: Vec<String>,
    pub layout: HookLayout,
    pub proxy: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    TurnsOnly,
    Tools,
    ManagedGuard,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bridge {
    pub id: String,
    pub aliases: Vec<String>,
    pub binary: String,
    pub launch: Option<String>,
    pub access: Access,
}

impl Agent {
    pub fn matches(&self, name: &str) -> bool {
        self.key.eq_ignore_ascii_case(name)
            || self.aliases.iter().any(|a| a.eq_ignore_ascii_case(name))
    }
}

impl Bridge {
    /// Consent names are explicit. Never infer them from process or banner detection.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        [self.id.as_str(), self.binary.as_str()]
            .into_iter()
            .chain(self.aliases.iter().map(String::as_str))
    }
}

pub fn agents() -> &'static [Agent] {
    static CATALOG: LazyLock<Catalog> = LazyLock::new(|| {
        toml::from_str(include_str!("../catalog.toml")).expect("invalid bundled agent catalog")
    });
    &CATALOG.agent
}

pub fn roots() -> impl Iterator<Item = &'static Root> {
    agents().iter().filter_map(|a| a.root.as_ref())
}

pub fn bridges() -> impl Iterator<Item = &'static Bridge> {
    agents().iter().filter_map(|a| a.bridge.as_ref())
}

pub fn bridge(id: &str) -> Option<&'static Bridge> {
    bridges().find(|b| b.names().any(|name| name == id))
}

pub fn turns_only(id: &str) -> bool {
    bridge(id).is_some_and(|b| b.access == Access::TurnsOnly)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::path::{Component, Path};

    fn relative(path: &str) {
        assert!(!path.is_empty());
        assert!(
            Path::new(path)
                .components()
                .all(|c| matches!(c, Component::Normal(_) | Component::CurDir)),
            "{path}"
        );
    }

    #[test]
    fn catalog_has_unique_ids_safe_paths_and_consistent_capabilities() {
        let mut selectors = HashSet::new();
        let mut identities = HashSet::new();
        let mut servers = HashSet::new();
        let mut markers = HashSet::new();
        for agent in agents() {
            for name in std::iter::once(&agent.key).chain(&agent.aliases) {
                assert!(selectors.insert(name.to_ascii_lowercase()), "{name}");
            }
            if let Some(root) = &agent.root {
                relative(&root.default);
                assert!(root.flag.starts_with("--"));
            }
            if let Some(spec) = &agent.mcp {
                assert!(servers.insert(&spec.id));
                relative(&spec.file);
                relative(&spec.skills);
                for path in &spec.detect {
                    relative(path);
                }
                assert!(!spec.servers.is_empty());
                if spec.format == McpFormat::TomlStdio {
                    assert_eq!(spec.servers.len(), 1);
                }
            }
            if let Some(hooks) = &agent.hooks {
                relative(&hooks.file);
                assert!(markers.insert(&hooks.id));
                let b = agent.bridge.as_ref().unwrap();
                assert!(b.names().any(|n| n == hooks.key));
                assert!(!hooks.turn_events.contains(&hooks.event));
                if hooks.proxy.is_some() {
                    assert_eq!(b.access, Access::ManagedGuard);
                }
            }
            if let Some(b) = &agent.bridge {
                assert_eq!(Path::new(&b.binary).file_name().unwrap(), b.binary.as_str());
                for name in b.names() {
                    assert!(identities.insert(name), "{name}");
                    assert_eq!(bridge(name), Some(b));
                    assert_eq!(turns_only(name), b.access == Access::TurnsOnly);
                }
                if let Some(launch) = &b.launch {
                    assert!(agent.programs.contains(launch));
                    assert_eq!(bridge(launch), Some(b));
                }
            }
        }
        assert!(!servers.is_empty() && !markers.is_empty());
    }
}
