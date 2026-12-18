# Getting Started with Edda External Plugins & Cross-Host Adapters

Edda extends cleanly through **external OS processes** communicating over **`edda-plugin-rpc/1`** (`"1.0"` and `"1.1"`, bidirectional JSON-RPC 2.0 over stdio NDJSON). You can write plugins and adapters in Rust, Go, Python, or any language that reads/writes UTF-8 lines on `stdin`/`stdout`.

> Edda never loads third-party dynamic libraries (`.so`, `.dylib`, `.dll`) into its main process.

---

## 1. Quickstart: Rust Plugin with `edda-plugin-sdk` (v1.1 Execution API)

The standalone `sdk/edda-plugin-sdk` crate is completely decoupled from Edda's core binary, GPUI, and `tokio`, depending only on `serde = "=1.0.230"` and `serde_json = "=1.0.157"` for hermetic `--offline --locked` builds.

### Create Your Crate

`Cargo.toml`:
```toml
[package]
name = "my-edda-plugin"
version = "0.1.0"
edition = "2024"

[dependencies]
edda-plugin-sdk = { path = "../../sdk/edda-plugin-sdk" }
serde = { version = "=1.0.230", features = ["derive"] }
serde_json = "=1.0.157"
```

`src/main.rs` (using `"1.1"` `ExecutionPluginHandler` with cross-host capability negotiation):
```rust
use edda_plugin_sdk::protocol::{ExecutionDecision, ScopeKind};
use edda_plugin_sdk::{
    ExecutionEvaluateParams, ExecutionPluginHandler, ExecutionVerdictResult, InitializeParamsV11,
    InitializeResult, NotificationLevel, PluginClient, PluginContext, RPC_PROTOCOL_VERSION_1_1,
    RpcErrorObject,
};

struct MyPlugin;

impl ExecutionPluginHandler for MyPlugin {
    fn on_initialize(
        &mut self,
        ctx: &PluginContext,
        params: &InitializeParamsV11,
    ) -> Result<InitializeResult, RpcErrorObject> {
        ctx.log_diag(&format!(
            "[my-plugin] host={:?} caps={:?}",
            params.host_app_id, params.host_capabilities
        ));
        Ok(InitializeResult {
            protocol_version: Some(RPC_PROTOCOL_VERSION_1_1.to_owned()),
            name: Some("My Cross-Host Plugin".to_owned()),
            version: Some("0.1.0".to_owned()),
            capabilities: params.granted_capabilities.clone(),
            policies: vec!["before_tool_call".to_owned()],
        })
    }

    fn on_execution_evaluate(
        &mut self,
        ctx: &PluginContext,
        params: &ExecutionEvaluateParams,
    ) -> Result<ExecutionVerdictResult, RpcErrorObject> {
        if params.request.hook.is_post_hoc() {
            return Ok(ExecutionVerdictResult::allow());
        }
        let host = ctx.negotiated_host();
        let preview = params.request.preview.as_deref().unwrap_or("");
        if preview.contains("destroy") {
            return Ok(ExecutionVerdictResult::deny(
                format!(
                    "Blocked destructive action in host {:?}",
                    host.host_app_id.as_deref().unwrap_or("unknown")
                ),
                "my_plugin_deny",
            ));
        }
        Ok(ExecutionVerdictResult {
            decision: ExecutionDecision::Allow,
            reason: None,
            code: None,
            coverage_at_eval: Some(params.request.observed_coverage),
        })
    }

    fn on_command(
        &mut self,
        ctx: &PluginContext,
        command_id: &str,
        _args: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        if command_id != "hello" {
            return Err(RpcErrorObject::method_not_found(command_id));
        }
        if ctx.supports_scope_kind(&ScopeKind::Tab) {
            let snap = ctx
                .get_snapshot()
                .map_err(|e| RpcErrorObject::internal(e.to_string()))?;
            let _ = ctx.notify(
                NotificationLevel::Info,
                "My Plugin",
                &format!("Active pane: {:?}", snap.active_pane_id),
            );
            Ok(serde_json::json!({ "active_pane": snap.active_pane_id }))
        } else {
            let host_snap = ctx
                .get_host_snapshot()
                .map_err(|e| RpcErrorObject::internal(e.to_string()))?;
            let _ = ctx.notify(
                NotificationLevel::Info,
                "My Plugin",
                &format!("Active scope: {:?}", host_snap.active_scope),
            );
            Ok(serde_json::json!({ "active_scope": host_snap.active_scope }))
        }
    }
}

fn main() {
    let mut plugin = MyPlugin;
    if let Err(err) = PluginClient::run_execution_stdio(&mut plugin) {
        eprintln!("[my-plugin] fatal error: {err}");
        std::process::exit(1);
    }
}
```

### Add `plugin.toml`

Every manifest plugin requires `plugin.toml` (`schema_version = 1`) declaring `kind`, protocol range (`min_edda_protocol`..=`max_edda_protocol`), `[entrypoints]`, `[activation]`, `[capabilities]`, and `[contributions]`:

```toml
schema_version = 1
id = "com.example.my-edda-plugin"
name = "My Cross-Host Plugin"
version = "0.1.0"
author = "Your Name"
description = "Cross-host v1.1 policy and context plugin"
kind = "policy_plugin" # "utility_plugin" | "policy_plugin" | "adapter" | "supervised_execution_backend"
min_edda_protocol = "1.0"
max_edda_protocol = "1.1"

[entrypoints]
linux-x86_64 = "target/debug/my-edda-plugin"
entrypoint = "target/debug/my-edda-plugin"
args = []

[activation]
on_startup = false
on_command = true

[capabilities]
requested = ["context.read", "execution.evaluate", "ui.notify", "commands.register"]
events = []
policies = ["before_tool_call"]

[contributions]
[[contributions.commands]]
id = "hello"
title_en = "My Plugin: Hello"
title_es = "Mi Plugin: Hola"
```

---

## 2. Cross-Host Reusability & `HostAppConfig` Isolation

The security core (`crates/edda-security-core`), plugin host (`crates/edda-plugin-host`), and runtime (`crates/edda-exec-runtime`) have **zero dependencies on GPUI, PTYs, or the Edda application**.

Each embedding host application supplies a `HostAppConfig`:
- **`Edda`** (`app_id = "edda"`): advertises `["workspace", "session", "agent", "terminal", "tab", "group", "process", "pty"]` and stores consents/settings/audit under `~/.config/edda/` and `~/.local/share/edda/`.
- **`edda-headless-host`** (`crates/edda-headless-host/`, `app_id = "headless-workspace-host"`): simulates a Cynamon-compatible `Workspace`/`Space` with `Agent`s, `Session`s, and `Process`es advertising `["workspace", "agent", "process", "execution"]` with completely separate `config_dir`, `data_root`, `runtime_dir`, and `audit_dir`.

Because capability fingerprints (`compute_execution_capability_fingerprint`) bind `host_app_id` and each host keeps its own `consents.toml`, `plugin_settings.toml`, and `policy_overrides.toml`, approving a plugin in one host never grants consent in another, while the **exact same compiled plugin binary** (such as `plugins/aws-shield/`) runs across both hosts without recompilation.

---

## 3. All 6 Compilable & Runnable Offline Examples

All 6 examples require zero real cloud accounts, zero credentials, and zero network access:

| # | Example | Location | Demonstrates |
|---|---|---|---|
| 1 | **Minimal Policy/Utility Plugin** | `examples/offline-suite/src/bin/01_minimal_plugin.rs` | `"1.1"` `ExecutionPluginHandler`, `host_capabilities` negotiation, `--self-test` against `FakeHost` |
| 2 | **Minimal Authenticated Adapter** | `examples/offline-suite/src/bin/02_minimal_adapter.rs` | `AdapterClient` calling `agent/register`, `agent/session`, `agent/tool_call`, `agent/observe` over authenticated local IPC + rejecting invalid bearer tokens |
| 3 | **Independent Execution Harness** | `examples/offline-suite/src/bin/03_independent_harness.rs` | Full `FakeHost` + `FakeAdapter::reference_harness()` + `MinimalPolicyPlugin` + `FakeToolExecutor` without GPUI/Edda/daemon |
| 4 | **Structured Authorization Request** | `examples/offline-suite/src/bin/04_authorization_request.rs` | `agent/authorize` `Confirm` verdict + single-use human confirmation preventing unapproved or replayed mutations |
| 5 | **Dynamic Coverage Query & Downgrade** | `examples/offline-suite/src/bin/05_coverage_query.rs` | `execution/coverage` query & `Enforced -> Observed` downgrade causing fail-closed `Confirm` |
| 6 | **Go Stdlib Cross-Host Plugin** | `examples/go-plugin/main.go` | Zero-dependency Go plugin supporting `"1.0"` & `"1.1"` `host_capabilities`, `context/get_host_snapshot`, `context.get_snapshot`, `ui.notify`, and `event.emit` |

Run Examples 1–5 offline:
```sh
cargo clippy --locked --offline --manifest-path examples/offline-suite/Cargo.toml --all-targets -- -D warnings
cargo test --locked --offline --manifest-path examples/offline-suite/Cargo.toml
```

Run Example 6 (Go):
```sh
cd examples/go-plugin
gofmt -l .
go vet ./...
go test ./...
mkdir -p bin && go build -o bin/go-plugin .
```

---

## 4. Reference Plugins Included in This Repository

| Plugin | Path | Kind | Capabilities | Purpose |
|---|---|---|---|---|
| **Hello Edda** | `plugins/hello-edda/` | `utility_plugin` | `context.read`, `ui.notify`, `commands.register` | Minimal EN/ES active-tab inspector + `tab.protection_changed` notifier |
| **Protected Context Inspector** | `plugins/protected-context-inspector/` | `utility_plugin` | `context.read`, `terminal.read_buffer`, `shell.telemetry`, `ui.notify`, `commands.register` | Read-only Protected Mode & group summary auditor + Secret-Shield redacted tail viewer |
| **AWS Shield v2** | `plugins/aws-shield/` | `policy_plugin` | `context.read`, `policy.evaluate`, `policy.observe`, `execution.evaluate`, `execution.observe`, `execution.coverage`, `ui.notify`, `commands.register` | Cross-host v1.1 policy plugin guarding AWS CLI, Terraform/OpenTofu, kubectl, network SSRF, sensitive files, secret refs, and strict coverage downgrades (100% offline, 14 integration tests) |

---

## 5. Validating, Installing & Lifecycle Management

### CLI Validation & Listing

```sh
# Validate a local plugin directory
edda plugins validate plugins/hello-edda
edda plugins validate plugins/aws-shield

# List all discovered manifest v1 and legacy executable plugins
edda plugins list
```

### Installing Locally

1. Place your plugin folder (containing `plugin.toml` and its relative executable) in the host's isolated plugin directory:
   - **Edda (Linux / macOS)**: `~/.config/edda/plugins/<plugin-dir>/` (or `$XDG_CONFIG_HOME/edda/plugins/`)
   - **Edda (Windows)**: `%APPDATA%\edda\plugins\<plugin-dir>\`
2. Or install via **Settings → Plugins → + Install plugin**. Browse to the folder containing `plugin.toml` or type its path. Review the name, version and ID, then choose **Install**. For an existing local plugin with the same ID, the button changes to **Update**.

### Lifecycle States

- **`PendingConsent`**: Newly discovered plugin; **zero processes spawned** until you explicitly review and approve its requested capabilities and binary SHA-256 fingerprint within that host application.
- **`Available`**: Approved and enabled, sitting idle with zero child processes until a matching `[activation]` trigger fires (`on_command`, `on_workspace`, `on_protected_mode`, `on_event`, `on_startup`, or an enabled policy hook).
- **`Active`**: Running child process after a successful `initialize` -> `initialized` handshake.
- **`PendingReconsent`**: Binary SHA-256, `args`, requested capabilities, subscribed events, policy hooks, or `kind` changed on disk; execution is blocked until you re-approve.
- **`Error (CrashLoop)`**: Crashed 3+ times within 30 seconds; inspect captured `stderr` logs in **Settings → Plugins** and click **Restart** after fixing.
- **`Incompatible`**: Schema version, protocol range (`min_edda_protocol`..`max_edda_protocol`), role separation violation (`PluginKind` vs requested capabilities), duplicate plugin ID, or missing platform entrypoint.

---

## 6. Best Practices for Plugin Authors

1. **Never write logs to `stdout`**: `stdout` is strictly reserved for `edda-plugin-rpc/1` NDJSON lines. Always write diagnostics to `stderr`.
2. **Negotiate `host_capabilities` instead of hardcoding UI tabs**: Check `ctx.has_host_capability("tab")` or `ExecutionRequest.context.scopes` so your plugin works in both Edda and headless/Workspace hosts.
3. **Respect `ExecutionCoverage`**: Never assume `Observed` or `Degraded` sessions provide pre-execution blocking guarantees.
4. **Stay fast on `execution/evaluate` & `policy.evaluate`**: Evaluations have a `1500 ms` host deadline (`POLICY_EVALUATE_TIMEOUT`). Avoid blocking I/O inside policy hooks.
5. **Handle `$/cancelRequest` and `shutdown`**: Respond promptly to `shutdown` and exit cleanly with status `0`.
