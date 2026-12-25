# AI Agents (`edda ctl` & `edda mcp`)

Edda exposes a local **`tieline/1`** IPC server for scripting and AI agent integration. Each process has its own Unix socket or Windows named pipe. On Unix, `$XDG_RUNTIME_DIR/edda.sock` normally points to the latest control socket.

## Configure an agent client

Enable [local control](#enabling--permissions) in Edda. In **Settings → AI & Agents**, choose a client to install or update its MCP entry and the `edda-tieline` skill. You can also use the CLI.

```sh
edda agents status --json
edda agents setup codex --yes
edda agents status
edda agents uninstall codex --yes
```

Choose `agy`, `claude`, `codex` or `opencode`. The target `all` includes every supported profile, even if its CLI was not detected. Restart the client after editing its profile. Installing these files leaves your pane permissions unchanged.

| Client | MCP configuration | Skill directory |
|---|---|---|
| Antigravity | `~/.gemini/config/mcp_config.json` | `~/.gemini/config/skills/edda-tieline` |
| Claude Code | `~/.claude.json` | `~/.claude/skills/edda-tieline` |
| Codex | `$CODEX_HOME/config.toml` | `$CODEX_HOME/skills/edda-tieline` |
| OpenCode | `$XDG_CONFIG_HOME/opencode/opencode.json` | `$XDG_CONFIG_HOME/opencode/skills/edda-tieline` |

Codex defaults to `~/.codex` and OpenCode uses `~/.config` when the corresponding variable is unset. Pass `--home DIR` to isolate a profile from both environment variables. You can still select explicit roots with `--codex-home DIR` and `--xdg-config-home DIR`.

- Without component flags, `edda agents setup` installs MCP and the skill. Supply `--mcp`, `--skill` or `--hooks` to select specific components. Use the same selection to uninstall them. OpenCode supports MCP and skills. Gemini CLI supports hooks through `edda adapters`.
- `edda adapters install` defaults to hooks. Its `--path FILE` option targets a single component and respects explicit profile roots.
- With `--edda-bin PATH`, Edda records the custom command next to the MCP configuration in `.<filename>.edda-state.json`. OpenCode also needs this record for the default command. A later CLI setup without the flag restores the default executable. Settings retains a custom command.
- An existing personal skill appears as `custom`. A combined setup keeps it. A skill-only install stops with a conflict. An unmarked server or an entry whose command or transport has changed stays under your control. Rename or remove that entry in your client before asking Edda to configure the same name.
- Edda validates all selected profiles before writing. It creates private backups of changed configuration files and rolls back earlier replacements if a later write fails. Each replacement is atomic. An interruption between replacements can still leave a partially updated profile.

### How Edda recognizes a client

The [bundled adapter catalog](../crates/edda-agents/catalog.toml) describes client names, commands, profile roots, MCP layouts and hook events. The CLI, Settings and launch code read the same catalog. Adding a client with an existing layout requires a catalog entry and a rebuild. A new file format needs a format handler. Client-specific hook logic belongs in the adapter executable.

Detection, setup and bridge access are independent. A program name or a terminal banner can identify a destination for **Send to**. Only profiles with an MCP section appear in `edda agents`. A bridge identity must be declared separately and access still requires explicit consent. Edda does not load this catalog from the current project or the user profile.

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

Both `ctl` and `mcp` use `--socket PATH` first, then `EDDA_SOCKET` from the shell. A missing selected socket gives an error. If a persistent shell still points to a closed instance, select the intended one explicitly.

Without either setting, `ctl` uses the latest Unix socket link. If the link is absent, it can recover a single live Edda socket. On Windows it can select a single discovered Edda pipe. When discovery finds several instances, specify the path. Turn numbers are local to an instance. Pin the path for `--after-turn` because that operation skips discovery.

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
| `edda ctl id` or `edda ctl whoami` | Show the instance PID, socket, service ID, window and calling pane. `caller_pane_id` is null if the caller cannot be matched to a live pane. |
| `edda ctl describe` | Print the `tieline/1` capability manifest |
| `edda ctl list` | List accessible panes with their service, window and pane IDs, tab, CWD, grants and live activity |
| `edda ctl status [pane_id]` | Read live status and a redacted output tail |
| `edda ctl read [pane_id] [--lines N] [--cursor C] [--max-bytes B] [--forward] [--raw]` | Read pane output (Secret Shield redacted by default; incremental `--cursor`) |
| `edda ctl wait [pane_id] [--until idle\|needs_input\|agent:<state>\|match:<pat>] [--after-turn N] [--timeout S]` | Block (1–300s) with streaming progress until condition matches |
| `edda ctl send <pane_id> <text>` | Write text directly to a shared pane (supports `\n`, `\r`, `\t`, `\\`) |
| `edda ctl propose <pane_id> <text> [--reason <reason>]` | Propose a command for 1-click user approval in Edda's UI |
| `edda ctl tab [--group <name>] [--color 0..5] [--cwd <dir>] [--cmd <cmd>] [--private]` | Open a new tab (`--private` disables auto-sharing) |
| `edda ctl split [right\|down] [--pane <id>] [--cwd <dir>] [--cmd <cmd>] [--private]` | Split an existing pane |
| `edda ctl notify [--pane <id>] <message>` | Show an in-app toast notification |

> `status`, `read`, `wait`, `split`, and `notify` default to `$EDDA_PANE_ID` when `pane_id` / `--pane` is omitted.

Pane numbers are unique across windows in a running Edda process. Separate processes can both have a pane numbered `1`. Run `edda ctl id` in the source terminal to check the socket and service. The UI’s **Copy Tieline reference** action copies the target as JSON with `service_id`, `window_id` and `pane_id`. Use the pane number on the corresponding service. Check the identity again after a restart.

---

## `edda mcp` (Stdio MCP Server)

`edda mcp [--socket <path>]` runs a stdio MCP JSON-RPC 2.0 bridge with two main tools.

- **`tieline_read`** (`readOnlyHint: true`) supports `describe`, `whoami`, `list`, `read`, `status`, `batch`, `wait`, `subscribe` and `notify`. The target must declare `whoami` as read-only. Secret Shield always redacts reads and rejects `redact: false`.
- **`tieline_write`** (`readOnlyHint: false`): Mutating / proposal operations (`propose_send`, `send`, `spawn_tab`, `spawn_split`).

Selecting a socket limits the bridge to that path, including after a catalog refresh. On Unix the bridge resolves an existing link at startup. If the chosen service stops, the bridge can reconnect when that path becomes available again. A new process can reuse a path.

For general discovery, start `edda mcp` without `--socket` and with `EDDA_SOCKET` unset. The bridge detects added and removed endpoints during the session. Use `tieline_read` with `{"service":"hub","op":"list"}` to list live services or `{"service":"hub","op":"refresh"}` to reload manifests. If `edda` is ambiguous, use one of the returned IDs. Multiple sockets can share a PID.

Call `tieline_read` with `{"service":"edda","op":"whoami"}` to identify the calling pane. For a long `wait`, put `timeout_secs` in `params`. The bridge allows up to 300 seconds plus two seconds for transport. An explicit top-level `timeout_ms` takes precedence.

Send one UTF-8 JSON object per line. Give each outstanding call a distinct JSON-RPC ID. Edda runs one call at a time and queues up to eight, returning `busy` on overflow. A cancellation can still reach a queued or running request. Invalid numeric fields such as a string `max_bytes` return `-32602`. A duplicate active ID returns `-32600`.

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

## Reliable local control with Tieline 0.5.2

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

Only events supported by the selected client are available. For example, `edda ctl wait 7 --until agent:completed --timeout 60` checks the current state and may match a previous turn if called before the next start. For repeated tasks, capture the readable pane's `turn_id` from `status` **before** submitting work. Then wait for a strictly newer turn on the same pane.

```sh
edda ctl status 7
# Suppose the current turn_id is 41. Submit the next task, then run
edda ctl wait 7 --until agent:completed --after-turn 41 --timeout 60
```

The wire parameter is `params.after_turn`, an unsigned integer requiring a pane and an `agent:` condition. Check `matched` before using the result. Checkpoint waits return an empty `tail` to avoid reading the terminal. Use `read` separately for output. The sequence starts at zero and advances when the scoped adapter enters `working` for the first time or following `ready`, `completed` or `closed`. A tool resuming after a permission wait keeps its turn. The counter belongs to one monitored PTY launch. Discard it on replacement, restart or loss of adapter coverage. Missing start or stop hooks can prevent a new turn from being recognized. Serialize submissions if you need to correlate a specific task with its completion. For a stream of transitions, subscribe before submitting work. These are sampled pane states. Rapid transitions between UI updates can coalesce. A missing hook can leave the last reported state visible until another report or expiry.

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

With the Tieline 0.5.2 CLI installed, run these commands inside Edda with control enabled.

```sh
socket="${EDDA_SOCKET:-$XDG_RUNTIME_DIR/edda.sock}"
tieline doctor "$socket"
tieline check "$socket" --topic 'pane.*'
tieline watch "$socket" 'pane.*'
```

The inspector is a separate process. A PID-bound grant for another process will not make that pane visible to `watch`. Reserve `--probe-limit` for the isolated test server. To exercise the inspector against that fixture, set `TIELINE_BIN` to the CLI path or put it on PATH and run `cargo test -p edda-control inspector_check_doctor_watch -- --ignored --nocapture`.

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

- Each window retains a Tieline change publisher for up to 1,024 panes, matching the routing cache capacity. It compares status, adapter state and turn ID before constructing a title or event. Each subscriber has a bounded queue of 64 frames. Publication counts accepted frames. On overflow, reconnect and replay from the last processed sequence. Repeated observations consume no sequence numbers. Title changes alone do not trigger events. A closed pane or changed grant resets its observation. Eviction at capacity can cause a repeat when a pane is observed again. `publish_latest` stays disabled because working → done → working must preserve all three transitions.
- Run `cargo test -p edda-control event_transition_cost -- --ignored --nocapture` to compare the previous map with `publish_if_changed`. The test alternates execution order, warms up both implementations and reports medians over eleven rounds per case. Each round feeds 100,000 synthetic observations through the synchronous Edda publication path for comparison across releases, checks 10,000 title builds and includes redaction, event history and, with a reader, filtering and socket delivery. A separate replay test reads all 10,000 offline transitions in 50 windows of 200 events.
- `WaitContext` checks cancellation, suppresses duplicate progress and parks on the existing notification signal. Waits retain periodic progress and the existing timeout response.
- Agent waits for an explicit pane skip output-only redraws. Cancellation checks stay on the worker. A state change or a two-second refresh triggers a fresh authorized query. Pattern waits still observe terminal updates. Status projections without `tail` skip terminal text extraction.

See the [0.4.1 measurements and checks](audits/tieline-0.4.1.md).

## Optional agent coordination

`edda coord` runs separately from the terminal. It never writes to a PTY, launches an agent or approves a pane operation. A ping signals that work is available. The recipient chooses what to do. Use one coordinator per trust boundary and separate credentials for each participant. Keep credentials out of repositories, command arguments, shared profiles and logs.

### Mission Control

Press Ctrl+Shift+M and select **Agents**, or search the command palette for **Coordinate tasks and permissions**. Page Up and Page Down scroll the board. Escape returns to Mission Control and keeps the coordinator connected. Disconnect closes the connection and stops any local coordinator.

- **In memory** starts a private coordinator for this window. Disconnecting or closing the window loses its state.
- **Disk** opens a named project. Reopen the same name to recover it after a restart. Choose a new name when changing trust boundaries. The store under Edda’s configuration directory at `coordination-state/<name>` contains plaintext data, including reports. Only one coordinator can own a store at a time. If the local service exits, disconnect and reopen the project.
- **Profile** connects to an existing service. Save `coordination.json` in Edda’s configuration directory (normally `~/.config/edda` on Linux). Use a regular file owned by you with mode 0600 on Unix. Replace both placeholders below. The profile accepts one to eight credentials for a single project. Optional recipients add destinations without adding credentials or permission to act as them.

```json
{
  "socket": "/absolute/path/to/service.sock",
  "credentials": [
    {"session_id":"project", "agent":"builder", "token":"REPLACE_WITH_BUILDER_TOKEN"}
  ],
  "recipients": ["reviewer"]
}
```

Local projects create four identities (`lead`, `builder`, `reviewer`, `tester`) with fresh tokens sent to a child process through a private pipe. **Act as** selects the identity for your actions. **Recipient** selects the destination. The operator controls every configured credential. Use independent profiles when participants must keep credentials separate.

1. Select a recipient, type an objective and delegate it. **Use as dependency** adds a prerequisite to the next delegation. Switch to the recipient, claim the job and review the draft. The board renews its 60-second claim every 20 seconds while connected. Validate the result explicitly to unblock dependents, or mark the attempt failed and retry. A completed adapter turn alone never validates work.
2. Share a reviewed report (up to 8192 UTF-8 bytes) with five minutes of read access. Inspect, approve, deny or revoke grants in **Reports and temporary access**. Revocation prevents future reads. It cannot erase copies a reader already made. Redaction is best effort. Keep secrets out of drafts.
3. Save shared context and offer it to a recipient. Edda sends the objective and any explicitly attached references. It supplies empty completed, decisions and pending lists to prevent implicit sharing of existing notes. Inspect the proposed revision, notes and references before accepting. Acceptance replaces the owner's notes with the proposal. Attaching a reference requires separate read access. A transfer changes context ownership independently of a queue claim.
4. Link a live, authorized adapter session to an identity to enable a one-shot completion alert for the current or next turn. Replacing the session or losing authorization invalidates the link. Links and alerts are window-local. Pasting a reviewed draft goes through the pane write policy and does not press Enter. Starting an agent, submitting input and validating results remain operator decisions.
5. To ask a question, review the draft and select **Ask** for the intended recipient. To answer, type the reply in **Draft** and send it from the original question in the inbox. The reply goes to the author of that question.

Local projects register the acting role when claiming a task. Profiles preserve the service's registration, including capabilities and status. A job may require several capabilities. The worker must have all of them. A CLI worker with a single role can run `edda coord register reviewer` to register `role_reviewer`. This replaces its existing registration. Refresh the board after changing a registration externally. Capabilities are self-declared routing hints. Use `edda coord task list`, `task inspect ID` and `task claim ID KEY`. Keep the returned fence for heartbeat, completion or failure.

The board subscribes to changes, reconciles after reconnecting and leaves uncertain writes for the operator to check. It follows partial pages before computing pending counts and shows up to 24 records per list on each page. An external profile uses one subscription per participant and keeps the selected command session open. Allow room for short-lived command connections during refresh.

### Standalone coordinator

The following example generates a private credential file on Unix. Run it once in a trusted host shell. Give each client only its own token using your secret manager. Processes with the same OS account may be able to read each other's files and environment.

```sh
export TIELINE_SOCKET="$XDG_RUNTIME_DIR/edda-coord/service.sock"
python3 - <<'PYTHON'
import json, os, secrets
with open("credentials.json", "x", opener=lambda path, flags: os.open(path, flags, 0o600)) as f:
    json.dump([dict(session_id="project", agent=name, token=secrets.token_hex(32))
               for name in ("builder", "reviewer")], f)
PYTHON
edda coord serve "$TIELINE_SOCKET" < credentials.json
```

The server prints `ready` and stays in the foreground. Give it a dedicated private socket directory (0700). It accepts 1–256 unique identities and tokens of 32–256 bytes. For restart recovery add `--persist "$HOME/.local/state/edda-coord/project"` before the redirection. Keep this directory private and separate from credentials. Only one coordinator may own it. The store includes messages, reports, grants and replay history. Use a fresh directory when reassigning identities. To rotate credentials restart with the same participant names and new tokens. Without persistence, stopping the coordinator discards all state.

### Notify a reviewer

Set `TIELINE_SOCKET` and `TIELINE_TOKEN` in each client. The coordinator derives the session from the token. Commands print the Tieline response as JSON.

1. The reviewer runs `edda coord snapshot`, records `data.epoch` and `data.cursor`, and reconciles `edda coord pending` and `edda coord access list`.
2. The builder runs `edda coord ping reviewer build_42` after writing the result. Alternatively, `edda coord ping reviewer build_42 --after-turn 7 41` waits up to 300 seconds for a newer completed turn using the local Edda control socket. Use a stable message ID when retrying. Completion alone says nothing about success.
3. The reviewer runs `edda coord wake "$epoch" "$cursor" builder` with the saved values. Omit the sender to accept all default wake sources. After a 30-second timeout, retry with the same checkpoint. After an expired cursor or epoch change, repeat step 1.
4. On wake, inspect `pending`, `get build_42` and `access list`. Check the sender and kind. Save `data.message.generation` from the reviewed record and run `edda coord ack build_42 "$generation"` after processing. Save the wake checkpoint after reconciliation. Keep separate checkpoints per filter. Acknowledging a message has no effect on access.

Continue a partial `pending`, `task list`, `handoff pending` or `access list` with the last ID as the next argument. Check `data.more` and the per-list flags in `snapshot`. A small frame can end a page early.

### Questions, transfers and capacity

```sh
# Builder
edda coord question reviewer q42 'Is the build ready?'

# Reviewer
edda coord get q42
# Review data.message and save data.message.generation as question_generation.
edda coord answer builder r42 q42 "$question_generation" 'Ready'

# Recipient
edda coord handoff get offer42
# Review data.proposal and save data.generation as offer_generation.
edda coord handoff accept offer42 "$offer_generation"
```

Use fresh IDs. Supply the generation you reviewed for `ack`, `answer` and `handoff accept`, `decline` or `cancel`. The board does this automatically. An older record may have an empty generation. Pass it as `""`. For compatibility, `ack` and handoff decisions still accept an ID alone, which can affect a replacement record if an ID gets reused. Review the current record after a mismatch.

`edda coord metrics` reports retained messages, per-sender usage and reserved replies in `data.capacity`. Add `--sizes` for serialized session bytes and `--timings` for commit statistics. A question reserves a slot until answered. Acknowledging a message leaves it in storage. `Busy [sender_quota]` means the sender has exhausted its allowance. `Busy [session_capacity]` means the project's message slots are full or reserved. Review retention with the coordinator owner. Edda never prunes history automatically.

### Upgrading a persistent coordinator from Tieline 0.4.1

1. Stop the old writer and back up the entire private data directory, including `state.json`, `updates.wal` and `writer.lock`. Keep the backup separate. Use the old binary with this stopped backup for rollback.
2. Keep the existing frame and replay limits. Use a fresh private socket path if an older writer or a different store left a socket behind. Only the store that recorded an orphan can recover it. Update client paths and profiles when changing the socket.
3. Start the new coordinator with the original project directory. Verify the epoch, cursor and pending records for each identity before resuming work. Preserve the journal even when empty. See the [Tieline upgrade guide](https://github.com/midnattsol/tieline/blob/59d8d5c2bfe86eb772b8baed3decf274e6d4937f/docs/upgrade.md).

### Share a report temporarily

```sh
# Builder, from a reviewed UTF-8 report of at most 8192 bytes
edda coord put log_42 < report.txt

# Reviewer
edda coord access request r42 builder tieline://project/log_42 read 300000

# Builder, after checking the subject, scope and expiration
edda coord access get r42
edda coord access approve r42 "$revision"

# Reviewer
edda coord read tieline://project/log_42

# Builder
edda coord access revoke r42 "$revision"
```

Use the opaque revision from the reviewed record for approve, deny and revoke. A stale revision requires a new review. The TTL is in milliseconds (1–3,600,000), starting at creation. The owner can also issue a direct grant with `access create` or an automatic rule with `access policy`, using the subject in place of the owner. Revoking a policy also revokes derived grants. Reports pass through Secret Shield on upload. Review contents before sharing. Read pages are bounded to 4096 bytes. While `data.more` is true, pass `data.next` as the second argument to `read`. Each page is authorized independently. Expiring a grant leaves the stored report intact. These grants apply to coordinator resources. Edda's existing pane permissions and confirmation policy still apply to all terminal operations.
