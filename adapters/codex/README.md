# Edda Adapter for OpenAI Codex CLI (`edda-adapter-codex`)

Bridges OpenAI Codex CLI's official structured interfaces into Edda's Execution API (`edda-plugin-rpc/1` `"1.1"`) over an authenticated local UDS / Windows Named Pipe bridge (`EDDA_ADAPTER_SOCKET` / `EDDA_ADAPTER_ENDPOINT` + `EDDA_ADAPTER_TOKEN`):

1. **`codex app-server` JSON-RPC 2.0 Bidirectional Approval Bridge**:
   - Handles `item/commandExecution/requestApproval` -> `BeforeCommand`
   - Handles `item/fileChange/requestApproval` -> `BeforeFileWrite`
   - Handles `item/tool/requestApproval` / `tool/call` -> `BeforeToolCall`
   - Handles completion notifications (`item/completed`, `turn/completed`) -> `AfterAction` (`Observed`)
2. **`hooks.json` (`SessionStart`, `PreToolUse`, `PostToolUse`, `Stop`)**:
   - Synchronous `PreToolUse` gating with JSON verdict + exit code `2` + `stderr` on deny
   - `SessionStart` session lifecycle registration & `PostToolUse` / `Stop` `Observed` telemetry
3. **`edda-plugin-rpc/1` `"1.1"` Plugin Mode** (`--plugin-rpc`).

## Honest Coverage & Limitations

- **`Cooperative`** when launched via `codex app-server` or with trusted `hooks.json`.
- **Untrusted directories disable project-local hooks**: `.codex/hooks.json` and `.codex/config.toml` are ignored by Codex CLI in untrusted directories unless explicitly trusted/reviewed (`/hooks`).
- **`approval_policy = "never"`**: unhandled approvals fail/cancel rather than prompting interactively; the adapter fails closed and never upgrades `never` into implicit acceptance.
- **Plain TUI fallback**: launching plain `codex` TUI without `app-server` or installed hooks degrades to `Observed` / `Unavailable`.
- **`PostToolUse` is strictly `Observed`**: cannot undo already-executed commands or edits.

## Build & Verify Offline

```sh
cargo fmt --manifest-path adapters/codex/Cargo.toml --check
cargo clippy --locked --offline --manifest-path adapters/codex/Cargo.toml --all-targets -- -D warnings
cargo test --locked --offline --manifest-path adapters/codex/Cargo.toml
```
