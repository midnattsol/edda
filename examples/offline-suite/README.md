# `examples/offline-suite` (Offline Examples 1–5)

Five self-contained, compilable, and runnable Rust examples built against `sdk/edda-plugin-sdk` (`--locked --offline`, pinning `serde = "=1.0.230"` and `serde_json = "=1.0.157"` with zero `tokio` or network calls).

Combined with Example 6 (`examples/go-plugin/`), these cover all 6 reference SDK & cross-host examples:

1. **`01_minimal_plugin`**: Minimal `edda-plugin-rpc/1` `"1.1"` policy/utility plugin implementing `ExecutionPluginHandler` with `host_capabilities` negotiation (`--self-test` runs offline against `FakeHost`).
2. **`02_minimal_adapter`**: Minimal authenticated local adapter using `AdapterClient` over `std::io::pipe()` to call `agent/register`, `agent/session`, `agent/tool_call`, and `agent/observe`, verifying invalid bearer tokens are rejected.
3. **`03_independent_harness`**: Independent execution harness running `FakeHost::headless_workspace_preset()` + `FakeAdapter::reference_harness()` + `MinimalPolicyPlugin` + `FakeToolExecutor` without GPUI, Edda UI, PTY, or daemon.
4. **`04_authorization_request`**: Structured authorization request (`agent/authorize`) & single-use confirmation flow ensuring `Confirm` verdicts block mutation until explicitly approved once and reject replays.
5. **`05_coverage_query`**: Dynamic `execution/coverage` query & downgrade handling (`Enforced -> Observed`), verifying `agent/tool_call` fails closed when pre-execution enforcement is lost.

## Build & Verify Offline

```sh
cargo fmt --manifest-path examples/offline-suite/Cargo.toml --check
cargo clippy --locked --offline --manifest-path examples/offline-suite/Cargo.toml --all-targets -- -D warnings
cargo test --locked --offline --manifest-path examples/offline-suite/Cargo.toml
```

Run any example binary directly:

```sh
cargo run --locked --offline --manifest-path examples/offline-suite/Cargo.toml --bin 01_minimal_plugin -- --self-test
cargo run --locked --offline --manifest-path examples/offline-suite/Cargo.toml --bin 02_minimal_adapter
cargo run --locked --offline --manifest-path examples/offline-suite/Cargo.toml --bin 03_independent_harness
cargo run --locked --offline --manifest-path examples/offline-suite/Cargo.toml --bin 04_authorization_request
cargo run --locked --offline --manifest-path examples/offline-suite/Cargo.toml --bin 05_coverage_query
```
