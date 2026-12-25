mod support;
use support::{build_binary, exe_name, temp_dir};

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
#[cfg(unix)]
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    process::{Child, Stdio},
    sync::Mutex,
    thread,
};

use edda::audit::AuditConfig;
use edda::credential_broker::{
    CredentialBrokerError, InMemorySecretStore, SecretDeliveryContext, SecretLeaseRequest,
    SecretRefId, SecretStoreBackend, SecretValue,
};
use edda::execution::{
    AuthorizationBinding, AuthorizationError, CoverageDomain, ExecutionAction, ExecutionContext,
    ExecutionCoordinator, ExecutionCoverage, ExecutionDecision, ExecutionHookKind, ExecutionOrigin,
    ExecutionRequest, ExecutionRequestId, ExecutionSessionId, ExecutionTarget, HostApplicationId,
    PolicyEpoch, ScopeRef, SensitivityTier,
};
use edda::identity::{ExecutionActor, ExecutionActorKind, ExecutionIdentity, IdentityTrust};
use edda::plugin_host::{HostAppConfig, PluginHost, PluginHostConfig, hash_file_sha256};
use edda::policy::{PolicyDecisionKind, PolicyEnforcement, PolicyScopeLevel, ScopedPolicyRule};
use edda::protection::{
    ProtectionOrigin, ProtectionOverride, ScopeTargetDigest, resolve_protection, sha256_hex,
};
use edda::security_runtime::{PendingOperation, ProductionSecurityRuntime, RevalidationContext};
#[cfg(unix)]
use edda::{audit::AuditFilter, execution::SessionCoverageSnapshot, sandbox::LaunchTarget};

fn claude_hook(
    adapter: Option<&Path>,
    env: &[(String, String)],
    payload: &[u8],
) -> std::process::Output {
    let isolated = IsolatedEddaEnv::new("optional-claude");
    let mut cmd = match adapter {
        Some(path) => {
            let mut cmd = Command::new(path);
            cmd.arg("managed-hook");
            cmd
        }
        None => {
            let mut cmd = isolated.cmd();
            cmd.args(["adapters", "claude-hook"]);
            cmd
        }
    };
    for key in edda::sandbox::ADAPTER_BRIDGE_ENV_SCRUB_KEYS
        .into_iter()
        .chain([
            "EDDA_ADAPTER_ENDPOINT",
            "EDDA_ADAPTER_SOCKET",
            "EDDA_PROTECTED_SCOPE",
            "EDDA_CLAUDE_DEFER",
        ])
    {
        cmd.env_remove(key);
    }
    let input = isolated.root.path().join("hook.json");
    std::fs::write(&input, payload).unwrap();
    cmd.env("TERM_PROGRAM", "edda")
        .env("EDDA_PANE_ID", "1")
        .envs(env.iter().map(|(key, value)| (key, value)))
        .stdin(std::fs::File::open(input).unwrap())
        .output()
        .unwrap()
}

#[test]
fn global_claude_hook_abstains_in_shells_but_blocks_incomplete_adapter_sessions() {
    let echo = br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo hola"}}"#;
    let binary = build_adapter_bin("claude-code", "edda-adapter-claude-code");
    for adapter in [None, Some(binary.as_path())] {
        let manual = claude_hook(adapter, &[], echo);
        assert!(manual.status.success(), "{manual:?}");
        assert!(manual.stdout.is_empty() && manual.stderr.is_empty());
        for key in edda::sandbox::ADAPTER_BRIDGE_ENV_SCRUB_KEYS
            .into_iter()
            .chain([
                "EDDA_ADAPTER_ENDPOINT",
                "EDDA_ADAPTER_SOCKET",
                "EDDA_PROTECTED_SCOPE",
            ])
        {
            let partial = claude_hook(adapter, &[(key.into(), "1".into())], echo);
            assert_eq!(partial.status.code(), Some(2), "{key}: {partial:?}");
        }
    }
}

struct IsolatedEddaEnv {
    root: tempfile::TempDir,
    home: PathBuf,
    config_home: PathBuf,
    data_home: PathBuf,
    cache_home: PathBuf,
    runtime_dir: PathBuf,
}

impl IsolatedEddaEnv {
    fn new(label: &str) -> Self {
        let root = temp_dir(label);
        let home = root.path().join("home");
        let config_home = root.path().join("config");
        let data_home = root.path().join("data");
        let cache_home = root.path().join("cache");
        let runtime_dir = root.path().join("runtime");
        for dir in [&home, &config_home, &data_home, &cache_home, &runtime_dir] {
            std::fs::create_dir_all(dir).expect("create isolated XDG dir");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&runtime_dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod runtime dir 0700");
        }
        Self {
            root,
            home,
            config_home,
            data_home,
            cache_home,
            runtime_dir,
        }
    }

    fn cmd(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_edda"));
        cmd.env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.config_home)
            .env("XDG_DATA_HOME", &self.data_home)
            .env("XDG_CACHE_HOME", &self.cache_home)
            .env("XDG_RUNTIME_DIR", &self.runtime_dir)
            .env("APPDATA", &self.config_home)
            .env("LOCALAPPDATA", &self.data_home)
            .env("EDDA_NO_UPDATE_CHECK", "1")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("WAYLAND_SOCKET")
            .env_remove("DISPLAY")
            .env_remove("ZED_HEADLESS")
            .env_remove("EDDA_SOCKET")
            .env_remove("EDDA_PANE_ID")
            .env_remove("DBUS_SESSION_BUS_ADDRESS");
        cmd
    }
}

#[cfg(unix)]
struct ChildProcessGuard(Option<Child>);

#[cfg(unix)]
impl ChildProcessGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn as_mut(&mut self) -> Option<&mut Child> {
        self.0.as_mut()
    }
}

#[cfg(unix)]
impl Drop for ChildProcessGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn build_and_stage_aws_shield(plugins_dir: &Path) -> (PathBuf, String) {
    let crate_dir = repo_root().join("plugins/aws-shield");
    let built = build_binary(&crate_dir, "aws-shield");
    let staged_dir = plugins_dir.join("aws-shield");
    let staged_bin_dir = staged_dir.join("target/debug");
    std::fs::create_dir_all(&staged_bin_dir).expect("mkdir staged aws-shield");
    std::fs::copy(
        crate_dir.join("plugin.toml"),
        staged_dir.join("plugin.toml"),
    )
    .expect("copy plugin.toml");
    let staged_bin = staged_bin_dir.join(exe_name("aws-shield"));
    std::fs::copy(&built, &staged_bin).expect("copy aws-shield bin");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staged_bin, std::fs::Permissions::from_mode(0o755))
            .expect("chmod aws-shield");
    }
    let sha = hash_file_sha256(&staged_bin).expect("hash aws-shield");
    (staged_dir, sha)
}

fn build_adapter_bin(dir: &str, bin: &str) -> PathBuf {
    let crate_dir = repo_root().join("adapters").join(dir);
    build_binary(&crate_dir, bin)
}

#[cfg(unix)]
fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(15));
    }
    pred()
}

#[cfg(unix)]
#[path = "production_integration_e2e/bridge.rs"]
mod bridge;
#[path = "production_integration_e2e/confirmations.rs"]
mod confirmations;
#[cfg(unix)]
#[path = "production_integration_e2e/control.rs"]
mod control;
#[path = "production_integration_e2e/credentials.rs"]
mod credentials;
#[cfg(target_os = "linux")]
#[path = "production_integration_e2e/daemon.rs"]
mod daemon;
#[cfg(unix)]
#[path = "production_integration_e2e/headless.rs"]
mod headless;
#[cfg(target_os = "linux")]
#[path = "production_integration_e2e/recovery.rs"]
mod recovery;

#[cfg(unix)]
fn runtime_with_shield(
    env: &IsolatedEddaEnv,
    plugins_dir: PathBuf,
) -> (ProductionSecurityRuntime, Arc<PluginHost>) {
    let host_cfg = HostAppConfig::isolated_in(
        env.root.path(),
        "edda",
        "Edda",
        vec![
            "workspace".to_owned(),
            "terminal".to_owned(),
            "tab".to_owned(),
            "agent".to_owned(),
            "pty".to_owned(),
        ],
    );
    host_cfg.ensure_dirs().expect("ensure host dirs");

    let plugin_host = Arc::new(PluginHost::with_app_config(host_cfg.clone()));
    let mut ph_cfg = PluginHostConfig {
        search_dirs: vec![plugins_dir],
        data_root: Some(host_cfg.plugin_data_dir()),
        locale: "en".to_owned(),
        plugin_settings: BTreeMap::from([(
            "com.edda.aws-shield".to_owned(),
            BTreeMap::from([(
                "strict_destructive_block".to_owned(),
                serde_json::json!(true),
            )]),
        )]),
        ..Default::default()
    };
    plugin_host.reload(ph_cfg.clone());
    let consent = plugin_host
        .approve_consent("com.edda.aws-shield")
        .expect("approve aws-shield");
    ph_cfg
        .enabled_plugins
        .insert("com.edda.aws-shield".to_owned());
    ph_cfg
        .consented_plugins
        .insert("com.edda.aws-shield".to_owned(), consent);
    plugin_host.reload(ph_cfg);

    let audit_cfg = AuditConfig::new(host_cfg.audit_dir(), "edda");
    let rt = ProductionSecurityRuntime::new_isolated(
        plugin_host.execution_coordinator(),
        host_cfg.clone(),
        audit_cfg,
        edda::fs_mediation::FsPolicyConfig {
            allowed_roots: vec![env.home.clone()],
            ..Default::default()
        },
        Arc::new(InMemorySecretStore::new()),
    )
    .expect("new_isolated runtime");
    (rt, plugin_host)
}
