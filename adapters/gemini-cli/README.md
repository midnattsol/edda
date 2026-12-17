# Edda Adapter for Google Gemini CLI (`edda-adapter-gemini-cli`)

Bridges [Gemini CLI's official hooks contract](https://geminicli.com/docs/hooks) (`BeforeTool`, `AfterTool`, `BeforeAgent`, `AfterAgent`) into Edda's Execution API (`edda-plugin-rpc/1` `"1.1"`) over an authenticated local UDS / Windows Named Pipe bridge (`EDDA_ADAPTER_SOCKET` / `EDDA_ADAPTER_ENDPOINT` + `EDDA_ADAPTER_TOKEN`).

## Supported Modes

- **`--plugin-rpc` (default)**: Runs as an `edda-plugin-rpc/1` `"1.1"` plugin over `stdin`/`stdout` NDJSON.
- **`hook`**: Reads Gemini CLI hook JSON from `stdin`, evaluates `BeforeTool` via `AdapterClient` (`agent/authorize`), logs `AfterTool` / `AfterAgent` via `agent/observe`, and registers `BeforeAgent` via `agent/session`.
  - Outputs strictly clean JSON on `stdout` (`{"decision":"allow"|"deny"|"ask","reason":"..."}`).
  - On `"deny"` (or bridge failure/timeout), exits with code `2` and writes the denial reason to `stderr`.
  - `"ask"` overrides `--yolo` and allowlists inside Gemini CLI's `CoreToolScheduler`.
- **`install --config <path> --yes [--overwrite]`**: Atomically installs hooks into a caller-supplied `settings.json` path.
- **`uninstall --config <path> --yes`**: Atomically removes only Edda-managed entries (`edda_adapter_id = "com.edda.adapter.gemini-cli"`).
- **`limitations`**: Outputs machine-readable honest coverage and limitation metadata.

## Honest Coverage & Limitations

- **`Cooperative`** when `BeforeTool` hook is installed and bridged to Edda.
- **`AfterTool` and `AfterAgent` are strictly `Observed`**: post-execution audit/telemetry only; cannot reverse executed tools.
- **Pure JSON stdout invariant**: on exit `0`, `stdout` must carry strictly valid JSON (all diagnostics go to `stderr`).
- **Unhooked / remote fallback**: unhooked or remote invocations degrade to `Observed` / `Unavailable`.

## Build & Verify Offline

```sh
cargo fmt --manifest-path adapters/gemini-cli/Cargo.toml --check
cargo clippy --locked --offline --manifest-path adapters/gemini-cli/Cargo.toml --all-targets -- -D warnings
cargo test --locked --offline --manifest-path adapters/gemini-cli/Cargo.toml
```
