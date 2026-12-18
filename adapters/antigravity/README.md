# Antigravity CLI turn reporting

This optional executable reports the state of a managed Antigravity CLI session in Edda. It does not enforce tool policy or send terminal input.

1. From the repository root, build with `cargo build --locked --release --manifest-path adapters/antigravity/Cargo.toml`. Place `adapters/antigravity/target/release/edda-adapter-antigravity` next to the matching Edda binary or on its PATH.
2. Install from **Settings → Plugins → Antigravity CLI** or use `edda adapters install agy --yes`. The installer manages the named group `com.edda.adapter.antigravity` in `~/.gemini/config/hooks.json`. It preserves other groups and backs up changes. Use `edda adapters uninstall agy --yes` to remove that group.
3. Grant access in Settings and start a fresh profile with startup command `agy --no-server` so the session has its own server. Inspect the active configuration with `/hooks`.
4. With Edda control enabled and read access granted, use `edda ctl status <pane_id>` to check `agent_state`. A null value indicates no current report.

The adapter uses the [native Antigravity CLI hook format](https://antigravity.google/docs/hooks/?tab=cli). It maps `SessionStart` to `ready`, `PreInvocation` to `working` and `Stop` to `completed`. Completion means the conversation loop stopped. It does not indicate task success. A model invocation finishing or a child conversation stopping does not finish the parent turn. Child filtering requires payloads with `rootConversationId`. This client integration does not report a separate permission wait or session close.

Hook input stays local. Only the adapter ID, scoped Edda session ID and state go to the bridge. Hooks outside managed sessions return without reporting.
