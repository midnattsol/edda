# Edda Adapter for Claude Code (`edda-adapter-claude-code`)

Bridges [Claude Code's official hooks contract](https://code.claude.com/docs/en/hooks) (`PreToolUse`, `PermissionRequest`, `PostToolUse`, `Stop`) into Edda's host-agnostic Execution API (`edda-plugin-rpc/1` `"1.1"`) over an authenticated local UDS / Windows Named Pipe bridge (`EDDA_ADAPTER_SOCKET` / `EDDA_ADAPTER_ENDPOINT` + 256-bit `EDDA_ADAPTER_TOKEN`).

Zero TUI scraping, zero ANSI parsing, zero `Enter` interception, and zero open HTTP listeners.

## Use with Edda

From the repository root, run `cargo install --locked --path adapters/claude-code` and then `edda adapters install claude --yes`. The second command also upgrades the old global hook. Grant access separately in Settings → Plugins. To remove the integration, run `edda adapters uninstall claude --yes` before `cargo uninstall edda-adapter-claude-code`.

Edda registers `managed-hook` for PreToolUse. It stays silent outside managed sessions, blocks incomplete sessions and leaves Claude’s own permission prompts intact on approval. The standalone installer below uses a different configuration marker and mode.

## Supported Modes

- **`--plugin-rpc` (default)**: Runs as an `edda-plugin-rpc/1` `"1.1"` plugin over `stdin`/`stdout` NDJSON.
- **`hook [--defer]`**: Reads a Claude Code hook JSON payload from `stdin`, evaluates pre-execution requests (`PreToolUse`, `PermissionRequest`) or logs post-execution telemetry (`PostToolUse`, `Stop`) over `AdapterClient`, prints JSON to `stdout`, and exits `2` + `stderr` on deny.
- **`install --config <path> --yes [--overwrite]`**: Atomically installs Edda hooks into the specified `settings.json` path (backup + `0600` temp + `sync_all` + rename, preserving all existing user hooks).
- **`uninstall --config <path> --yes`**: Atomically removes only Edda-managed entries (`edda_adapter_id = "com.edda.adapter.claude-code"`).
- **`limitations`**: Outputs machine-readable honest coverage and limitation metadata.

## Honest Coverage & Limitations

- **`Cooperative`** when hooks are installed and bridged to Edda's local adapter socket.
- **`PostToolUse` is strictly `Observed`**: it executes after the tool runs and cannot undo or block side effects.
- **Cannot override Claude's explicit deny rules**: returning `"allow"` from a hook never overrides Claude Code's own explicit `permissions.deny` configuration.
- **Unhooked / SSH fallback**: interactive runs without installed hooks, subshells outside hook scope, or remote SSH sessions revert to `Observed` / `Unknown`.
- **Fail-closed pre-execution**: if the Edda bridge times out, rejects auth, or crashes during `PreToolUse` / `PermissionRequest`, the adapter fails closed (exit code `2` + `stderr` + `permissionDecision: "deny"`).

## Build & Verify Offline

```sh
cargo fmt --manifest-path adapters/claude-code/Cargo.toml --check
cargo clippy --locked --offline --manifest-path adapters/claude-code/Cargo.toml --all-targets -- -D warnings
cargo test --locked --offline --manifest-path adapters/claude-code/Cargo.toml
```
