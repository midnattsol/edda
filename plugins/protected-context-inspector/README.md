# `protected-context-inspector` (Reference Plugin)

Read-only diagnostic plugin for Edda that inspects Protected Mode state, group protection summaries, shell telemetry capabilities, and Secret-Shield redacted terminal buffer tails.

## Capabilities & Security Boundaries

- **Read-only by design**: Requests `context.read`, `terminal.read_buffer`, `shell.telemetry`, `ui.notify`, and `commands.register` — never requests `terminal.write`.
- **Secret Shield**: All buffer lines read via `terminal.read_buffer` are automatically redacted host-side by `crate::llm::redact_secrets` before crossing IPC; the plugin reports `redaction_count` without ever seeing raw credentials.
- **Lazy activation**: Activates on command (`on_command`), when any tab enters Protected Mode (`on_protected_mode`), or on protection change events.

## Commands

- `inspect_active`: Summarizes the active tab/pane's `protected`, `origin`, `override_mode`, `ShellTelemetryCapability`, and active process status.
- `inspect_protected_tabs`: Audits all protected tabs and `TabGroup` protection summaries across windows.
- `read_redacted_tail`: Fetches up to `max_buffer_lines` (default `80`) redacted lines from the active pane.
- `recent_telemetry`: Returns the bounded ringbuffer (last 64 events) of observed protection, CWD, and command lifecycle events.

## Build & Verify

```sh
cargo fmt --manifest-path plugins/protected-context-inspector/Cargo.toml --check
cargo clippy --manifest-path plugins/protected-context-inspector/Cargo.toml --all-targets --offline --locked -- -D warnings
cargo test --manifest-path plugins/protected-context-inspector/Cargo.toml --offline --locked
```
