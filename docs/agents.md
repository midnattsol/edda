# AI Agents (`edda ctl` & `edda mcp`)

Edda exposes a local **`tieline/1`** IPC server (`$XDG_RUNTIME_DIR/edda.sock`, `0600` permissions) for scripting and AI agent integration.

## Optional agent hooks

The terminal and MCP server work without agent adapters. The optional executables are `edda-adapter-antigravity`, `edda-adapter-claude-code`, `edda-adapter-codex` and `edda-adapter-gemini-cli`. Install the selected binary next to Edda or in an absolute directory on its PATH. Use `edda adapters list --json` to check the resolved executable and hook status. Installing hooks and granting bridge access are separate operations.

For Claude Code, [install the adapter](../adapters/claude-code/README.md) and repair any old global hook. The legacy `edda adapters claude-hook` command delegates managed sessions only to a sibling executable. Missing adapters block managed sessions. Ordinary shells without bridge credentials or a protected scope remain unaffected.

### Enable turn reporting

Build the selected adapter from the same checkout as Edda and place it next to Edda or on its PATH. In **Settings → Plugins**, install or repair the hooks and grant access to that adapter. Existing tool guards can remain active during the upgrade. A guard alone cannot report all turn boundaries.

Start a new Edda profile with a literal startup command such as `agy --no-server`, `claude`, `codex` or `gemini`. An absolute executable path works too. Shell scripts and commands typed into an existing shell do not receive adapter credentials. A shared server or detached process that lacks the scoped environment cannot report a turn for the pane. See [Antigravity CLI setup](../adapters/antigravity/README.md).

The optional SDK method `AdapterClient::report_turn` sends `agent/turn` over the authenticated adapter bridge. Supply the canonical adapter ID, the host-issued `EDDA_EXECUTION_SESSION_ID` and an `AgentTurnState`. The bridge checks consent, the scoped token and the observation capability. The reply field `recorded` indicates whether a live pane monitor accepted the update. A report contains no tool arguments, prompt text or answer. It grants no permissions.

## Enabling & Permissions

Enable it in **Settings → AI & Agents** (`Ctrl+,`) or in `config.toml`:

```toml
[control]
enabled = true
allow_spawn = true
allow_read = "shared"   # "none" | "shared" | "all"
allow_send = "shared"   # "none" | "shared" | "all"
```

Inside Edda, `ctl` and `mcp` use the window socket in `EDDA_SOCKET`. An explicit `--socket` takes precedence. Outside Edda, the default is the most recently opened control socket. If a persistent shell still points to a closed window, use `--socket` to select the intended window.

When the OS identifies the local `edda ctl` executable and its parent, auto-shared panes belong to the invoking process. Run subsequent `ctl` commands from the same shell or script. Persistent MCP clients retain their own process identity.

Tabs and splits created through `ctl` or MCP preserve the current keyboard focus. Use the pane ID returned by the operation to address the new terminal.

With `"shared"` (default), only panes explicitly shared from Mission Control (`Ctrl+M`) or the pane context menu (or spawned via `ctl`/`mcp` without `--private`) are accessible.

## Built-in AI Workflow Features

- **Send to ▸ (Pane Context Menu & Command Palette)**: Right-click any pane → **Send to ▸** to route the active selection (or last command + output block) formatted as Markdown with **Secret Shield** redaction straight into another pane or AI coding agent (`agy`, `antigravity`, `claude`, `codex`, `opencode`, `aider`, `gemini`, `goose`, `copilot`, `cursor-agent`, `hermes`, `amp`), detected across 4 layers (native `tieline` ownership, cross-platform `sysinfo` process tree, visible screen TUI signature for SSH/Docker/WSL, and tab/OSC title). Hovering a target highlights its pane live.
- **1-Click Failed Command Pill**: When shell integration (`OSC 133`) is enabled and a command exits non-zero, a **`✗ Exit <code> · Copy for AI`** pill appears in the titlebar to copy the failed command + output redacted for any LLM.
- **Live Agent Activity Log**: Open **Settings (`Ctrl+,`) → AI & Agents** to inspect the in-memory audit trail of recent `spawn`, `read`, `send`, and `route` operations with timestamps and resolved client process names.

---

## `edda ctl`

```sh
edda ctl [--socket <path>] [--idempotency-key KEY] <subcommand>
```

| Command | Description |
|---|---|
| `edda ctl describe` | Print the `tieline/1` capability manifest |
| `edda ctl list` | List accessible tabs, panes, CWDs, grants, and live activity |
| `edda ctl status [pane_id]` | Read live status and a redacted output tail |
| `edda ctl read [pane_id] [--lines N] [--cursor C] [--max-bytes B] [--forward] [--raw]` | Read pane output (Secret Shield redacted by default; incremental `--cursor`) |
| `edda ctl wait [pane_id] [--until idle\|needs_input\|agent:<state>\|match:<pat>] [--timeout S]` | Block (1–300s) with streaming progress until condition matches |
| `edda ctl send <pane_id> <text>` | Write text directly to a shared pane (supports `\n`, `\r`, `\t`, `\\`) |
| `edda ctl propose <pane_id> <text> [--reason <reason>]` | Propose a command for 1-click user approval in Edda's UI |
| `edda ctl tab [--group <name>] [--color 0..5] [--cwd <dir>] [--cmd <cmd>] [--private]` | Open a new tab (`--private` disables auto-sharing) |
| `edda ctl split [right\|down] [--pane <id>] [--cwd <dir>] [--cmd <cmd>] [--private]` | Split an existing pane |
| `edda ctl notify [--pane <id>] <message>` | Show an in-app toast notification |

> `status`, `read`, `wait`, `split`, and `notify` default to `$EDDA_PANE_ID` when `pane_id` / `--pane` is omitted.

---

## `edda mcp` (Stdio MCP Server)

`edda mcp [--socket <path>]` runs a stdio MCP JSON-RPC 2.0 bridge backed by `tieline::mcp_bridge`, exposing two tools:

- **`tieline_read`** (`readOnlyHint: true`): Read-only operations (`describe`, `list`, `read`, `status`, `batch`, `wait`, `subscribe`, `notify`). **Secret Shield redaction is always enforced** — passing `redact: false` is rejected.
- **`tieline_write`** (`readOnlyHint: false`): Mutating / proposal operations (`propose_send`, `send`, `spawn_tab`, `spawn_split`).

### Example MCP Client Config

```json
{
  "mcpServers": {
    "edda": {
      "command": "edda",
      "args": ["mcp"]
    }
  }
}
```

## Reliable local control with Tieline 0.3.2

### Observe a pane

Use `status` for coordination. Both `list` and `status` report `working`, `needs_input`, `idle`, `done` or `failed` for readable panes. A send-only entry has a null status. The legacy `activity` field measures terminal output, so a prompt that redraws can still have `activity: "working"` and `status: "needs_input"`. A waiting pane may need approval or a password. Check the context before sending input. A waiting prompt alone cannot establish task success.

For readable panes, inspect `agent_state` in `list`, `status`, `wait` and the data of `pane.*` status events. A null value means Edda has no current adapter report. A change from blocked to waiting generates an event even though both map to the same pane status.

| Adapter state | Pane status | Meaning |
|---|---|---|
| `ready` | `needs_input` | Session started |
| `working` | `working` | Turn in progress |
| `waiting` | `needs_input` | The agent requests input |
| `blocked` | `needs_input` | Intervention is required |
| `completed` | `done` | The turn ended. Check its result separately |
| `closed` | `idle` | The adapter reported session closure |

Only events supported by the selected client are available. For example, `edda ctl wait 7 --until agent:completed --timeout 60` checks the current state and may match a previous turn if called before the next start. For repeated tasks, subscribe before submitting work and track the sequence through `working` and the next terminal state. These are sampled pane states. Rapid transitions between UI updates can coalesce. A missing hook can leave the last reported state visible until another report or expiry.

An adapter writing to the pane can use the existing OSC 9;4 progress signals. Use pause when the agent needs input, resume when it starts work, and clear the indicator when finished. Shell integration tracks the enclosing command separately.

```sh
printf '\033]9;4;4;0\007'  # paused
printf '\033]9;4;3\007'    # indeterminate progress
printf '\033]9;4;0\007'    # clear
```

Edda also checks visible prompts and interruption hints. Progress and prompt detection are advisory. A status event carries `data.published_at_ms` in Unix milliseconds. Compare it with the receiver's timestamp to diagnose delayed delivery. Replay retains the original publication time. Use the Tieline epoch and sequence for ordering.

### Discover support and reduce response size

Read `data.manifest.metadata.capabilities` from `describe` before using optional features. Edda derives subscription, replay, cancellation and frame limits from its live server configuration. The manifest also lists keyed operations and the operations that accept field projection. Look for `batch` in the operation catalog. Older clients can keep sending individual requests.

```json
{"op":"list","params":{"fields":["pane_id","activity","status"]}}
{"op":"status","params":{"pane_id":7,"fields":["status"]}}
{"op":"read","params":{"pane_id":7,"direction":"forward","fields":["text","gap"]},"max_bytes":4096}
```

Supply 1–64 nonempty field names. Projection runs after authorization and redaction. For `list` it selects fields on each visible pane and preserves the surrounding object, including `private_panes`. For `status` and `read` it selects fields on the data object. Missing fields are omitted. The response frame retains `cursor` and `truncated` when available. Request `gap` when paging forward. Omitting `fields` preserves the full response.

### Group independent queries

```json
{"op":"batch","params":{"requests":[{"op":"status","params":{"pane_id":7,"fields":["status"]}},{"op":"read","params":{"pane_id":8,"lines":8},"max_bytes":1024}]},"max_bytes":4096}
```

A batch contains 1–16 calls to `list`, `read` or `status`. Use the same `op`, `params` and optional `max_bytes` in MCP `tieline_read` arguments alongside `service: "edda"`. Each item uses the original peer and passes the usual access checks. MCP rejects raw reads even inside a batch. Items cannot supply their own execution metadata. Inspect each entry of the ordered response array for errors. A private pane can return a denial while another pane succeeds. Calls are sequential and may observe different points in time.

An unsupported operation rejects the whole batch before dispatch. The outer byte budget covers the serialized array, including per-item envelopes, with 256 bytes reserved for framing under the 64 KiB server limit. An oversized result fails the batch. Request fewer fields or smaller pages and retry. Cancellation and the batch time budget (up to five seconds) are checked between items. An already dispatched window request may finish later.

### Inspect a running server

With the Tieline 0.3.2 CLI installed, run these commands inside Edda with control enabled.

```sh
socket="${EDDA_SOCKET:-$XDG_RUNTIME_DIR/edda.sock}"
tieline doctor "$socket"
tieline check "$socket" --topic 'pane.*'
tieline watch "$socket" 'pane.*'
```

The inspector is a separate process. A PID-bound grant for another process will not make that pane visible to `watch`. Reserve `--probe-limit` for the isolated test server. To exercise the inspector against that fixture, set `TIELINE_BIN` to the CLI path or put it on PATH and run `cargo test --bin edda inspector_check_doctor_watch -- --ignored --nocapture`.

### Resume pane events

Use a persistent socket for push events. Subscribe without a cursor for live delivery. Keep the returned `data.epoch` and `data.head`. After processing each event, checkpoint its `seq`. On disconnect open a fresh session and send the same topics, last processed sequence and epoch, for example

```json
{"op":"subscribe","cursor":42,"params":{"topics":["pane.*"],"epoch":"saved-epoch"}}
```

Consume exactly `data.replayed` frames before checkpointing the new `data.head`, then continue reading live events. The Rust client provides `Session::subscribe_from`. The process retains 256 events across all windows, including periods with no clients. Sequence gaps are normal because the server filters events by topic and permission. An expired cursor or changed epoch requires a fresh live subscription and a new view from `list` and `status`. Buffer events during reconciliation. Restarting Edda discards history.

Read access applies to each event, including replay. The server checks the originating window, pane, grant generation, expiry and OS peer. Changing a pane grant invalidates that pane’s earlier events, even after re-sharing. Changing the window’s read scope invalidates its history. A close notification is live only. Closed panes disappear from the next list. Proposal fields and titles pass through Secret Shield before retention. Oversized previews carry `truncated: true`.

### Retry a write

```sh
edda ctl --idempotency-key build-173 tab --cmd 'cargo build'
```

Reuse the same key and arguments for retries from the same shell or persistent MCP process. Choose a new key for each intended action. Send `idempotency_key` at the top level of the Tieline frame or alongside `op` in MCP tool arguments. Supported operations are `send`, `propose_send`, `spawn_tab` and `spawn_split`. Prefer an explicit pane for splits. An implicit target change conflicts with the original key.

Access and policy checks still run on each attempt. A verified PID and process start time identify the caller. The shared in-memory cache holds up to 256 keys for five minutes after completion, including errors and pending confirmation IDs. It compares a digest of the normalized operation and target. A changed request returns `invalid_request`. In-flight duplicates or capacity pressure can return `busy`. A timeout, process restart, expired key or change of caller can leave the outcome uncertain. Check the pane before issuing a new action. Unkeyed writes retain their previous execution behavior.

### Page output in order

```sh
edda ctl read 7 --forward --lines 500 --max-bytes 4096
```

Set `params.direction` to `forward` on the wire. The CLI prints JSON in this mode. Start without a cursor, append `text` verbatim, then supply the returned opaque `cursor` with the same pane, line count and redaction mode. Continue while `truncated` is true. Pages respect UTF-8 boundaries and the frame size limit. Increase the budget if one character cannot fit. Secret Shield runs on the whole window before pagination, so the redaction count covers the window.

The terminal is an editable grid. A checkpoint fingerprints the consumed prefix and first row. If the window moves or that prefix changes, `gap: true` starts a replacement view. Discard the previous partial view before appending. Evicted text cannot be recovered. The default `tail` mode still returns recent text with a line cursor. Keep tail, forward and event cursors separate.

### Integration choices

- Each window retains a Tieline change publisher for up to 1,024 panes, matching the routing cache capacity. It compares the status before constructing a title or event. Repeated observations consume no sequence numbers. Title changes alone do not trigger events. A closed pane or changed grant resets its observation. Eviction at capacity can cause a repeat when a pane is observed again. `publish_latest` stays disabled because working → done → working must preserve all three transitions.
- Run `cargo test --bin edda event_transition_cost -- --ignored --nocapture` to compare the previous map with `publish_if_changed`. The test alternates execution order, warms up both implementations and reports medians over eleven rounds per case. Each round feeds 100,000 synthetic observations through the Edda publication path, checks 10,000 title builds and includes redaction, event history and, with a reader, filtering and socket delivery. A separate replay test reads all 10,000 offline transitions in 50 windows of 200 events.
- `WaitContext` checks cancellation, suppresses duplicate progress and parks on the existing notification signal. Waits retain periodic progress and the existing timeout response.
- Tieline’s optional agent service supports addressed questions, explicit receipt acknowledgements, one answer per question, pending inboxes and snapshot recovery. Delivery and human authorization are separate actions. Edda has no persistent participant directory or session credentials that survive pane replacement. Using pane IDs as mailbox identities would risk exposing old conversations to a new process. The service and disk persistence remain disabled. Existing proposals continue to require human approval.

See the [0.3.1 measurements and interoperability checks](audits/tieline-0.3.1.md).
