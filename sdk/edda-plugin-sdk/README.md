# `edda-plugin-sdk`

Standalone, offline-locked Rust SDK for building external Edda plugins and agent adapters over the `edda-plugin-rpc/1` bidirectional JSON-RPC 2.0 protocol (`"1.0"` & `"1.1"`).

## Features

- **Zero `tokio` / zero bloat**: Uses `std::thread` + `std::sync::mpsc` and depends only on `serde = "=1.0.230"` and `serde_json = "=1.0.157"`.
- **1 MiB Frame Enforcement**: Symmetrical bounded NDJSON line reader/writer rejecting oversized frames with `-32600` (`FrameTooLarge`).
- **100% Backward Compatible `"1.0"` Coverage**:
  - Lifecycle: `initialize`, `initialized`, `$/cancelRequest`, `shutdown`
  - Context & Buffers: `context.get_snapshot`, `terminal.read_buffer` (Secret Shield redacted host-side)
  - Terminal Writes: `terminal.send`, `terminal.propose_send`
  - UI & Commands: `ui.notify`, `command.execute`
  - Events: `event.emit` (`tab.focused`, `tab.protection_changed`, `group.protection_changed`, `terminal.cwd_changed`, `terminal.command_lifecycle`, `tab.closed`, `window.closed`, plus `"1.1"` execution/adapter events)
  - Legacy Policy Hooks: `policy.evaluate` (`before_paste`, `before_broadcast`, `before_agent_write`, `before_external_write`, `before_close`, `before_protection_change`, `before_command`)
- **`"1.1"` Cross-Host Execution API & Agent Adapter Support**:
  - Host capability negotiation via `PluginContext::host_app_id()`, `host_capabilities()`, `has_host_capability()`, `negotiated_host()`, and `ExecutionPluginHandler` (`execution/evaluate`, `execution/coverage`, `context/get_host_snapshot`).
  - All 19 `ExecutionHookKind`s, `ScopeKind` / `ScopeRef` / `HostContextSnapshot`, `ExecutionCoverage`, `ExecutionRequest`, `ExecutionResult`, and R3 `PluginCapability` variants (`agent.*`, `execution.*`, `credential.broker_ref`).
  - Authenticated local IPC bridge client (`AdapterClient`, `BridgeRequestFrame`, `BridgeResponseFrame`) over Unix Domain Sockets or Windows Named Pipes reading `EDDA_ADAPTER_TOKEN` from environment/config (zero open HTTP).
- **Offline Testing Utilities (`edda_plugin_sdk::testing`)**:
  - `FakeHost` (Edda & headless Workspace presets), `FakeAdapter`, `FakeToolExecutor`, and deterministic offline `fixtures` requiring zero real cloud APIs, credentials, or UI processes.

## Usage

Add a path dependency in your standalone plugin or adapter `Cargo.toml`:

```toml
[dependencies]
edda-plugin-sdk = { path = "../../sdk/edda-plugin-sdk" }
serde = { version = "=1.0.230", features = ["derive"] }
serde_json = "=1.0.157"
```

- For `"1.0"` or hybrid plugins, implement `PluginHandler` and call `PluginClient::run_stdio(&mut handler)`.
- For `"1.1"` cross-host execution policy plugins, implement `ExecutionPluginHandler` and call `PluginClient::run_execution_stdio(&mut handler)`.
- For agent adapters, construct `AdapterClient::from_env()` (or `AdapterClientConfig::with_token_from_env(...)`) to invoke `register`, `session`, `authorize`, `tool_call`, `observe`, and `coverage`.

Keep `stdout` strictly reserved for NDJSON RPC messages; log diagnostics to `stderr` via `ctx.log_diag(...)`.

## Verification

```sh
cargo fmt --manifest-path sdk/edda-plugin-sdk/Cargo.toml --check
cargo clippy --manifest-path sdk/edda-plugin-sdk/Cargo.toml --all-targets --offline --locked -- -D warnings
cargo test --manifest-path sdk/edda-plugin-sdk/Cargo.toml --offline --locked
```
