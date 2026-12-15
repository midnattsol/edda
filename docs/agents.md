# AI Agents (`edda ctl` & `edda mcp`)

Edda exposes a local **`tieline/1`** IPC server (`$XDG_RUNTIME_DIR/edda.sock`, `0600` permissions) for scripting and AI agent integration.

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
edda ctl [--socket <path>] <subcommand>
```

| Command | Description |
|---|---|
| `edda ctl describe` | Print the `tieline/1` capability manifest |
| `edda ctl list` | List accessible tabs, panes, CWDs, grants, and live activity |
| `edda ctl read [pane_id] [--lines N] [--cursor C] [--max-bytes B] [--raw]` | Read pane output (Secret Shield redacted by default; incremental `--cursor`) |
| `edda ctl wait [pane_id] [--until idle\|needs_input\|match:<pat>] [--timeout S]` | Block (1–300s) with streaming progress until condition matches |
| `edda ctl send <pane_id> <text>` | Write text directly to a shared pane (supports `\n`, `\r`, `\t`, `\\`) |
| `edda ctl propose <pane_id> <text> [--reason <reason>]` | Propose a command for 1-click user approval in Edda's UI |
| `edda ctl tab [--group <name>] [--color 0..5] [--cwd <dir>] [--cmd <cmd>] [--private]` | Open a new tab (`--private` disables auto-sharing) |
| `edda ctl split [right\|down] [--pane <id>] [--cwd <dir>] [--cmd <cmd>] [--private]` | Split an existing pane |
| `edda ctl notify [--pane <id>] <message>` | Show an in-app toast notification |

> `read`, `wait`, `split`, and `notify` default to `$EDDA_PANE_ID` when `pane_id` / `--pane` is omitted.

---

## `edda mcp` (Stdio MCP Server)

`edda mcp [--socket <path>]` runs a stdio MCP JSON-RPC 2.0 bridge backed by `tieline::mcp_bridge`, exposing two tools:

- **`tieline_read`** (`readOnlyHint: true`): Read-only operations (`describe`, `list`, `read`, `wait`, `subscribe`, `notify`). **Secret Shield redaction is always enforced** — passing `redact: false` is rejected.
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
