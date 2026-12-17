# Cross-Language Agent Adapter Development Guide (`edda-plugin-rpc/1` v1.1 & Local Bridge)

This guide explains how to build, authenticate, install, and verify external coding-agent adapters in **Rust**, **Go**, or **any other language** capable of speaking UTF-8 NDJSON over `stdin`/`stdout` and Unix Domain Sockets / Windows Named Pipes.

All Edda agent adapters avoid brittle TUI scraping, ANSI screen heuristics, and `Enter` keystroke interception. Instead, adapters integrate through **documented vendor contracts** (hooks, `app-server` JSON-RPC, or supervised execution harnesses) and forward normalized `ExecutionRequest`s to the host over Edda's authenticated local IPC channels.

---

## 1. Plugin Taxonomy (`PluginKind`) & Adapter Lifecycle

Every `plugin.toml` (`schema_version = 1`) declares one of four roles (`kind`):

| `PluginKind` | Role | Examples | Protocol |
|---|---|---|---|
| `adapter` | Bridges an external agent's native hooks/JSON-RPC into `edda-plugin-rpc/1` `"1.1"`. | `adapters/claude-code/`, `adapters/codex/`, `adapters/gemini-cli/` | `1.1` |
| `supervised_execution_backend` | Executes or mediates tool/process launches inside an isolated runtime/sandbox and reports `Enforced` when coupled with an OS sandbox. | `adapters/reference-harness/` (`edda-adapter-harness`) | `1.1` |
| `policy_plugin` | Evaluates host-forwarded `ExecutionRequest`s (`execution/evaluate` or `policy.evaluate`) without holding raw secrets or spawning tools. | `plugins/aws-shield/` | `1.0` / `1.1` |
| `utility_plugin` | Context inspection, UI notifications, and palette commands (default when `kind` is omitted in `"1.0"` manifests). | `plugins/hello-edda/`, `examples/go-plugin/` | `1.0` / `1.1` |

### Standard Adapter Session Lifecycle

1. **Discover & Consent**: Host parses `plugin.toml`, hashes the platform entrypoint (`SHA-256`), computes the v1.1 capability fingerprint, and requires explicit user approval before spawning or accepting adapter calls.
2. **Register (`agent/register`)**: Adapter declares `adapter_id`, `agent_name`, `agent_version`, `supported_hooks`, `reported_coverage`, and requested capabilities.
3. **Session (`agent/session`)**: Adapter opens a session (`action: "start"`) bound to an `ExecutionSessionId`, `ExecutionIdentity`, `ScopeRef`s, and per-domain `SessionCoverageSnapshot`.
4. **Pre-Execution Gate (`agent/authorize` / `agent/tool_call`)**: Synchronous pre-execution check before a tool, shell command, file edit, network request, or secret lease executes.
5. **Post-Hoc Observation (`agent/observe`)**: Immutable post-execution telemetry (`hook: "after_action"`, `coverage: "observed"`). Cannot reverse or allow-override already-executed actions.
6. **Cleanup / Degraded**: On session close (`action: "close"`), adapter disconnects, or crash-loop (3 crashes in 30s), `AdapterRegistry` downgrades active sessions to `Degraded` and revokes pending single-use `HumanAuthorizationToken`s.

---

## 2. Wire Protocols & Authenticated Local Bridge

Adapters use two complementary local transports—**zero open HTTP listeners** (`http://127.0.0.1:<port>` is explicitly forbidden):

### 2.1 `edda-plugin-rpc/1` (`"1.1"`) over `stdin` / `stdout` NDJSON

- **Framing**: UTF-8 JSON-RPC 2.0 objects (`"jsonrpc": "2.0"`), terminated by `\n` (trailing `\r` stripped).
- **Frame Limit**: Strict **`1 MiB` (`1_048_576` bytes)** per line in both directions (`MAX_FRAME_BYTES`). Oversized lines must be drained to `\n` without unbounded allocation and rejected with `-32600` (`"FrameTooLarge"`).
- **`stderr` Separation**: Never write logs, debug prints, or warnings to `stdout`. Always write diagnostics to `stderr`. (For Gemini CLI hooks, non-JSON bytes on `stdout` break `BeforeTool` parsing.)
- **Concurrency**: Use a dedicated reader thread/goroutine dispatching incoming JSON-RPC responses by `id` while routing incoming requests/notifications to a bounded queue (`capacity = 64..128`), so synchronous host callbacks never deadlock.

### 2.2 Authenticated Local Bridge (`EDDA_ADAPTER_SOCKET` / `EDDA_ADAPTER_ENDPOINT` + `EDDA_ADAPTER_TOKEN`)

Short-lived hook binaries invoked by external CLIs (`PreToolUse`, `BeforeTool`, `hooks.json`, or `codex app-server`) connect to the host's `AdapterBridge` (`crates/edda-plugin-host/src/adapters/bridge.rs`) over kernel-authenticated local IPC:

- **Unix (Linux & macOS)**:
  - Private `0700` runtime directory, `0600` Unix domain socket at `<runtime_dir>/<app_id>-adapters-<pid>-<seq>.sock` (provided via `EDDA_ADAPTER_SOCKET` or `EDDA_ADAPTER_ENDPOINT`, optionally prefixed with `unix://`).
  - Host verifies kernel peer credentials on `accept()`: `SO_PEERCRED` (`uid == geteuid()`) on Linux, `LOCAL_PEERCRED` / `getpeereid` on macOS, recording peer `os_pid` as `IdentityTrust::VerifiedOs`.
- **Windows**:
  - Named pipe `\\.\pipe\<app_id>-adapter-<pid>-<seq>` with an owner-only SDDL DACL, `PIPE_REJECT_REMOTE_CLIENTS`, and `GetNamedPipeClientProcessId`.
- **256-Bit Per-Session Bearer Token**:
  - Passed in `EDDA_ADAPTER_TOKEN` (64 lowercase hex chars generated via OS-backed `getrandom`, never written to `config.toml` or logs) and verified host-side in constant time.

#### `BridgeRequestFrame` Wire Format (Adapter → Host)

Send one NDJSON line per request and read one `RpcResponse` NDJSON line:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "token": "<64-hex-char-EDDA_ADAPTER_TOKEN>",
  "method": "agent/authorize",
  "params": {
    "request": { "...": "ExecutionRequest" },
    "require_human_confirm": true
  }
}
```

#### `BridgeResponseFrame` Wire Format (Host → Adapter)

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "decision": "deny",
    "authorized": false,
    "reason": "Blocked by policy",
    "code": "aws_shield_deny",
    "coverage": "cooperative"
  }
}
```

Supported bridge methods (`crates/edda-plugin-host/src/capabilities.rs`):

| Method | Required Capability | Purpose |
|---|---|---|
| `agent/register` | `agent.register` | Register adapter metadata and nominal coverage |
| `agent/session` | `agent.session` | `start`, `update`, or `close` an `ExecutionSession` |
| `agent/authorize` | `agent.authorize` | Pre-execution gate returning `allow` / `confirm` / `deny` + `authorized` |
| `agent/tool_call` | `agent.tool_call` | Simplified tool call authorization |
| `agent/observe` | `agent.observe` | Post-hoc `after_action` telemetry (`Observed`) |
| `execution/evaluate` | `execution.evaluate` | Evaluate an `ExecutionRequest` against active policy plugins |
| `execution/coverage` | `execution.coverage` | Report or query per-domain `SessionCoverageSnapshot` |
| `context/get_host_snapshot` | `context.read` | Query host-agnostic `HostContextSnapshot` |

---

## 3. Capability Negotiation & Cross-Host Portability

Adapters and `PolicyPlugin`s must work across **both Edda** (terminal/tab/group UI) and **non-Edda Workspace hosts** (such as `edda-headless-host` or Space-oriented workspaces without tabs/PTYs) **without recompilation**.

### `plugin.toml` Template for `"1.1"` Adapters

```toml
schema_version = 1
id = "com.example.adapter.my-agent"
name = "My Agent Adapter"
version = "0.1.0"
author = "Your Name"
description = "Official hook adapter for My Agent"
kind = "adapter"                      # or "supervised_execution_backend"
min_edda_protocol = "1.1"
max_edda_protocol = "1.1"

[entrypoints]
linux-x86_64 = "target/debug/my-agent-adapter"
linux-aarch64 = "target/debug/my-agent-adapter"
macos-aarch64 = "target/debug/my-agent-adapter"
macos-x86_64 = "target/debug/my-agent-adapter"
windows-x86_64 = "target/debug/my-agent-adapter.exe"
entrypoint = "target/debug/my-agent-adapter"
args = ["--plugin-rpc"]

[activation]
on_startup = false
on_command = true

[capabilities]
requested = [
  "commands.register",
  "agent.register",
  "agent.session",
  "agent.observe",
  "agent.authorize",
  "agent.tool_call",
  "execution.evaluate",
  "execution.coverage",
]
events = []
policies = [] # Role boundary: kind="adapter" uses AdapterBridge; only "policy_plugin" / "supervised_execution_backend" declare policies here.
```

> **Important (`manifest.rs` & `adapters/mod.rs` role rules):** Any entry in `[capabilities].policies` requires `"execution.evaluate"` (or `"policy.evaluate"`) in `[capabilities].requested`, and `validate_plugin_role` forbids `kind = "adapter"` from declaring non-empty `policies` (`only policy_plugin` and `supervised_execution_backend` register direct policy evaluation hooks). `plugin.toml` uses `#[serde(deny_unknown_fields)]`, so unknown keys fail manifest validation.

### Host Capability Negotiation (`InitializeParamsV11`)

During `initialize`, the host sends:

```json
{
  "protocol_version": "1.1",
  "edda_version": "0.2.0",
  "plugin_id": "com.example.adapter.my-agent",
  "granted_capabilities": ["..."],
  "subscribed_events": [],
  "settings": {},
  "locale": "en",
  "host_app_id": "headless-workspace-host",
  "host_capabilities": ["workspace", "session", "agent", "process"]
}
```

- **Never assume `terminal`, `tab`, or `group` exist**: inspect `host_capabilities` (`workspace`, `session`, `agent`, `terminal`, `tab`, `group`, `process`, `pty`) before attaching terminal/tab `ScopeRef`s.
- **Consent isolation**: Each host isolates consents, settings, audit logs, and adapter sockets under `<config_dir>/<host_app_id>/`.

---

## 4. `ExecutionCoverage` Honesty & Anti-Silent-Downgrade

Every adapter must report its **true, verifiable** `ExecutionCoverage` per `CoverageDomain` (`command_exec`, `tool_call`, `file_system`, `network`, `process_tree`, `credential_access`):

| Tier | Strength | When Allowed |
|---|---|---|
| `enforced` | Highest | Only when coupled with an active OS sandbox (`ExecutionSandbox::Strict` on Linux with Landlock/seccomp/namespaces) that blocks bypasses at the kernel boundary. |
| `cooperative` | Pre-exec | Active synchronous pre-execution hook (`PreToolUse`, `BeforeTool`, `codex app-server requestApproval`, or supervised harness without OS sandbox). |
| `observed` | Post-hoc | Telemetry only (`PostToolUse`, `AfterTool`, `Stop`, `after_action`). **Never** claim `cooperative` or `enforced` for post-execution hooks. |
| `degraded` | Impaired | Bridge timeout, disconnect, sandbox loss, or supervision loss. |
| `unavailable` | None | Untrusted `.codex/hooks.json` directory, unhooked interactive run, or missing bridge credentials. |
| `unsupported` | None | Platform or host lacks the required primitive. |
| `unknown` | Lowest | Remote SSH / opaque session where hook attachment cannot be verified. |

**Anti-Silent-Downgrade Invariant:**
1. Any transition to a lower rank emits `execution.coverage_changed` and writes an audit record.
2. Policies with `minimum_coverage` fail closed (`Confirm` or `Deny`, never `Allow`) when coverage is below threshold.
3. Unauthenticated or timed-out pre-execution hooks **must fail closed** (exit code `2` / `"deny"` / `"cancel"`), never silently `"allow"`.

---

## 5. Deadlines, Cancellation & Backpressure

- **Deadlines**: Host bridge and `policy.evaluate` / `execution/evaluate` calls enforce a **`1,500 ms`** default timeout (`ADAPTER_BRIDGE_TIMEOUT`, `DEFAULT_ADAPTER_REQUEST_DEADLINE`). Keep hook evaluation fast and free of blocking external I/O.
- **Cancellation**: Handle `$/cancelRequest` notifications (`{ "id": <RpcId> }`) cleanly if your adapter tracks async work.
- **Backpressure**: `AdapterBridge` caps concurrent in-flight connections (`MAX_BRIDGE_INFLIGHT = 32`), and `AdapterRegistry` bounds concurrent requests per adapter (`DEFAULT_ADAPTER_MAX_CONCURRENT_REQUESTS = 16`). Under saturation or `Degraded` state, requests are rejected immediately rather than queuing unboundedly.
- **No Unbounded State**: Bound all in-memory buffers, frame sizes (`1 MiB`), and session tables.

---

## 6. Atomic, Consented Config Installation

Adapters that configure external agent CLIs (Claude Code `settings.json`, Codex `hooks.json` / `config.toml`, Gemini CLI `settings.json`) must follow these safety rules:

1. **Explicit User Consent**: Never silently mutate `~/.claude`, `~/.codex`, `~/.gemini`, or project configs without an explicit consent flag/approval (`InstallConsent { approved: true, allow_overwrite }`).
2. **Symlink Defense**: Check `symlink_metadata(target_path)` before reading or writing; refuse symlinked target files.
3. **Preservation & Tagging**: Parse existing JSON/TOML, preserve all user settings and user-defined hooks, and tag only Edda-managed entries with `"edda_adapter_id": "<adapter-id>"` (or a delimited `# BEGIN EDDA ...` TOML block).
4. **Atomic Replacement with Rollback Backup**:
   - Ensure parent directory exists (`0700` on Unix).
   - Copy existing file to `.<name>.edda-bak.<pid>.<seq>` (`0600` on Unix).
   - Write new contents to sibling temp file `.<name>.edda-tmp.<pid>.<seq>` (`0600` on Unix), call `sync_all()`, and atomically `rename()` into place.
5. **Clean Idempotent Uninstall**: Remove only entries matching `edda_adapter_id` and leave user hooks intact.
6. **Test Hygiene**: Tests must operate exclusively on isolated temporary directories (`std::env::temp_dir()` / `mktemp -d`), never touching real user home directories.

---

## 7. Cross-Language Implementation Examples

### 7.1 Rust (`edda-plugin-sdk`)

```rust
use edda_plugin_sdk::protocol::{
    AgentAuthorizeParams, AgentAuthorizeResult, ExecutionCoverage, ExecutionDecision,
    METHOD_AGENT_AUTHORIZE,
};
use edda_plugin_sdk::{AdapterClient, ClientError};

pub fn authorize_over_bridge(
    req: edda_plugin_sdk::ExecutionRequest,
) -> Result<(ExecutionDecision, ExecutionCoverage), ClientError> {
    // Reads EDDA_ADAPTER_ENDPOINT / EDDA_ADAPTER_SOCKET + EDDA_ADAPTER_TOKEN.
    // Explicitly rejects http://, https://, ws://, tcp:// endpoints.
    let client = AdapterClient::from_env()?;
    let res: AgentAuthorizeResult = client.authorize(&AgentAuthorizeParams {
        request: req,
        require_human_confirm: true,
    })?;
    Ok((res.decision, res.coverage))
}
```

See the four production adapters in this repo for complete patterns:
- `adapters/claude-code/` (`PreToolUse`, `PermissionRequest`, `PostToolUse`, `Stop`)
- `adapters/codex/` (`codex app-server` JSON-RPC 2.0 + `hooks.json` + `config.toml`)
- `adapters/gemini-cli/` (`BeforeTool`, `AfterTool`, `BeforeAgent`, `AfterAgent`)
- `adapters/reference-harness/` (all 8 execution hooks + `FakeToolExecutor` + cross-host `HostProfile`)

### 7.2 Go (Standard Library Only)

A Go hook binary requires zero third-party packages—only `net`, `os`, `bufio`, `encoding/json`, and `time`:

```go
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

const maxFrameBytes = 1048576 // 1 MiB

type bridgeRequest struct {
	JSONRPC string      `json:"jsonrpc"`
	ID      int64       `json:"id"`
	Token   string      `json:"token"`
	Method  string      `json:"method"`
	Params  interface{} `json:"params"`
}

type bridgeResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *struct {
		Code    int64  `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

func callEddaBridge(method string, params interface{}) (json.RawMessage, error) {
	endpoint := os.Getenv("EDDA_ADAPTER_ENDPOINT")
	if endpoint == "" {
		endpoint = os.Getenv("EDDA_ADAPTER_SOCKET")
	}
	token := strings.TrimSpace(os.Getenv("EDDA_ADAPTER_TOKEN"))
	if endpoint == "" || token == "" {
		return nil, errors.New("missing EDDA_ADAPTER_SOCKET / EDDA_ADAPTER_TOKEN")
	}
	lower := strings.ToLower(endpoint)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "tcp://") || strings.HasPrefix(lower, "ws://") {
		return nil, fmt.Errorf("forbidden network endpoint: %s", endpoint)
	}
	sockPath := strings.TrimPrefix(endpoint, "unix://")

	conn, err := net.DialTimeout("unix", sockPath, 1500*time.Millisecond)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))

	frame, err := json.Marshal(bridgeRequest{
		JSONRPC: "2.0",
		ID:      1,
		Token:   token,
		Method:  method,
		Params:  params,
	})
	if err != nil {
		return nil, err
	}
	frame = append(frame, '\n')
	if len(frame) > maxFrameBytes {
		return nil, errors.New("outgoing frame exceeds 1 MiB limit")
	}
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}

	reader := bufio.NewReaderSize(conn, 64*1024)
	line, err := reader.ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	if len(line) > maxFrameBytes {
		return nil, errors.New("incoming frame exceeds 1 MiB limit")
	}

	var resp bridgeResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, err
	}
	if resp.Error != nil {
		return nil, fmt.Errorf("rpc error %d: %s", resp.Error.Code, resp.Error.Message)
	}
	return resp.Result, nil
}
```

### 7.3 Any Language Checklist (Python, C, Zig, Swift, etc.)

1. **Read `EDDA_ADAPTER_SOCKET` / `EDDA_ADAPTER_ENDPOINT` and `EDDA_ADAPTER_TOKEN`**; reject any `http://`, `https://`, `ws://`, or `tcp://` value.
2. **Enforce `1 MiB` line caps** on both reads and writes; strip `\r\n`, serialize compact single-line JSON + `\n`.
3. **Send `BridgeRequestFrame`** including `"jsonrpc": "2.0"`, `"id"`, `"token"`, `"method"`, and `"params"`.
4. **Fail closed on pre-execution errors**: if the socket fails, times out (> 1500 ms), or returns an RPC error, exit `2` + write the reason to `stderr` (and/or return `"deny"` / `"cancel"` in the agent's native schema).
5. **Keep `stdout` pure** for the host RPC or vendor hook schema; route all logs to `stderr`.
6. **Report honest `ExecutionCoverage`**: never report `cooperative` for post-hoc hooks (`Observed`), and never report `enforced` without an active OS sandbox.

---

## 8. Troubleshooting & Offline Verification

### Common Issues

- **`invalid adapter bearer token` (`-32002`)**: The hook process was spawned without `EDDA_ADAPTER_TOKEN` or with a stale token from a prior host session. Ensure the host launches the agent inside an environment containing the active bridge's `EDDA_ADAPTER_SOCKET` and `EDDA_ADAPTER_TOKEN`.
- **`unauthorized peer UID`**: Another OS user attempted to connect to the `0600` Unix socket (`SO_PEERCRED` / `LOCAL_PEERCRED` mismatch).
- **Gemini CLI fails parsing hook output**: Ensure zero `println!` / debug output is written to `stdout` on exit `0`—only a single valid JSON object (`{"decision":"allow"|"ask"|"deny","reason":"..."}` or `{}`).
- **Codex `.codex/hooks.json` does not fire**: Codex disables project-local `.codex/hooks.json` and `.codex/config.toml` in untrusted directories until reviewed/trusted via `/hooks`; verify trust status or launch via `codex app-server`.
- **Standalone `--locked --offline` build fails inside root workspace**: Excluded crates under `adapters/*` must declare an empty `[workspace]` table in their `Cargo.toml` and pin `serde = "=1.0.230"`, `serde_json = "=1.0.157"` in their standalone `Cargo.lock`.

### Verification Commands

Run offline lint, formatting, and tests for each adapter:

```sh
for name in claude-code codex gemini-cli reference-harness; do
  cargo fmt --manifest-path "adapters/$name/Cargo.toml" --check
  cargo clippy --locked --offline --manifest-path "adapters/$name/Cargo.toml" --all-targets -- -D warnings
  cargo test --locked --offline --manifest-path "adapters/$name/Cargo.toml"
done
```
