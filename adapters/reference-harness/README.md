# Edda Reference Execution Harness (`edda-adapter-harness`)

Native host-agnostic reference adapter & `supervised_execution_backend` implementing full `edda-plugin-rpc/1` `"1.1"` and authenticated local bridge mediation across all 8 execution hooks:

- `before_process_spawn` (`ExecutionAction::ProcessSpawn`)
- `before_tool_call` (`ExecutionAction::ToolCall`)
- `before_file_read` (`ExecutionAction::FileRead`)
- `before_file_write` (`ExecutionAction::FileWrite`)
- `before_file_delete` (`ExecutionAction::FileDelete`)
- `before_network_request` (`ExecutionAction::NetworkRequest`)
- `before_secret_access` (`ExecutionAction::SecretAccess`)
- `after_action` (`ExecutionCoverage::Observed` post-hoc audit)

## Cross-Host Compatibility & Coverage Honesty

- Negotiates `host_app_id` and `host_capabilities` cleanly with both **Edda** (`workspace`, `session`, `agent`, `terminal`, `tab`, `group`, `process`, `pty`) and **non-Edda Workspace hosts** (e.g., `headless-workspace-host` with `workspace`, `session`, `agent`, `process` and zero terminals/tabs/groups).
- Reports **`Enforced`** strictly when coupled with an active OS sandbox (`SandboxPosture::StrictOsEnforced`), **`Cooperative`** when sandbox is `Off` or `Observe` (`SandboxPosture::ObserveOrOff`), and **`Degraded`** when supervision/bridge guarantees are lost.

## Build & Verify Offline

```sh
cargo fmt --manifest-path adapters/reference-harness/Cargo.toml --check
cargo clippy --locked --offline --manifest-path adapters/reference-harness/Cargo.toml --all-targets -- -D warnings
cargo test --locked --offline --manifest-path adapters/reference-harness/Cargo.toml
```
