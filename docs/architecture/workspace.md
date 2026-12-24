# Edda workspace

The `edda-terminal` package builds the `edda` command. The executable installs
build metadata and dispatches CLI commands before GPUI creates any windows.
Its library, `edda`, re-exports the host API for integrations. The other
packages in the default build are libraries. All eight share a version through
`[workspace.package]` in the root manifest. Common dependency versions live
in `[workspace.dependencies]`.

## Where changes belong

| Package | Responsibility |
| --- | --- |
| [edda-terminal](../../src/) | Process startup, CLI dispatch, diagnostics and the application icon |
| [edda-agents](../../crates/edda-agents/) | Client discovery, setup, status, MCP configuration, skills and managed hooks |
| [edda-control](../../crates/edda-control/) | Tieline requests and subscriptions, socket discovery, `ctl`, `coord` and the stdio MCP server |
| [edda-daemon](../../crates/edda-daemon/) | Persistent sessions, client and server protocol, sandboxed PTY process creation and input queues |
| [edda-terminal-core](../../crates/edda-terminal-core/) | Local and attached PTY sessions, VT parsing, scrollback, selection, pane geometry and tmux |
| [edda-app-host](../../crates/edda-app-host/) | Edda-specific security runtime, plugin wiring, adapter consent and turn monitoring |
| [edda-platform](../../crates/edda-platform/) | OS paths, process inspection, WSL and GPU selection, executable metadata |
| [edda-ui](../../crates/edda-ui/) | GPUI, desktop state, user settings, key handling, window lifecycle, rendering and benchmarks |

The security, execution, plugin, coordination and configuration primitives
remain in `edda-security-core`, `edda-exec-runtime`, `edda-plugin-host`,
`edda-coordination` and `edda-adapter-install`. The private
`edda-headless-host` exercises those primitives in another application.

## Dependency boundaries

- The [agent catalog](../../crates/edda-agents/catalog.toml) describes client
  paths and configuration formats. A client with a supported format can be
  added there. Protocol-specific hook executables live under
  [adapters/](../../adapters/). The terminal, daemon and MCP router have
  no dependency on client configuration. The application adds both the active
  and default configuration paths to its filesystem policy. This includes
  the MCP configuration, installation records, hook files and skills.
  Standalone execution hosts retain their baseline protections for sensitive
  files in a workspace.
- The terminal uses the daemon client for attached sessions and the same PTY
  launcher for local sessions. The daemon owns the child and forwards bytes.
  VT parsing and scrollback stay in the terminal core. The executable passes
  an optional audit directory to the daemon so it can run without the plugin host.
- The control server delivers typed requests to the desktop application.
  Pane operations and user approval run there. The server uses real sessions
  and the application host as test fixtures through development dependencies.
- The desktop owns GPUI objects. Terminal snapshots carry image data and
  identifiers. The renderer creates and retires GPU images for its window.
  The terminal observes turn activity through a read-only interface.
- `edda-app-host` and `edda-plugin-host` serve different consumers. The former
  selects Edda policies and connects adapters. The latter is reusable by
  other applications. When launching an adapter, the desktop prepares its
  scoped token before spawning the child. Requests wait until the pane's
  profile, group and protection settings are visible in the bridge snapshot.
  Launch failure cancels the credential. Revocation, expiry and the bridge
  timeout also deny early requests.
  Inside the desktop crate, `edda::` is the local name
  for `edda-app-host`. The executable depends on the desktop, so the desktop
  cannot import the executable's library.

## Local checks

Keep each first-party Rust source file within 600 lines, including tests.
The architecture check also verifies that headless libraries stay independent
of GPUI and that client setup stays outside the PTY, daemon and control crates.
It checks that the default build has one executable and one release version.

Run a focused suite during development. For example, the first two commands
below work without a display or the desktop renderer.

```sh
cargo test --locked -p edda-agents
cargo test --locked -p edda-terminal-core -p edda-daemon -p edda-control
cargo test --locked -p edda-ui
cargo test --locked -p edda-terminal --test agent_setup_e2e
python3 scripts/check-architecture.py
cargo test --locked --workspace --exclude edda-gpui-linux
cargo clippy --locked --workspace --exclude edda-gpui-linux --no-deps --all-targets -- -D warnings
```

`cargo test --locked` covers the executable, integration tests and its
default application libraries. The workspace command also checks the
reusable libraries and the headless host. On Linux the local GPUI backend
still builds as a dependency. See [publishing](../publishing.md) for registry
order and package verification.
