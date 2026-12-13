# Edda

Fast, lightweight, GPU-accelerated Rust terminal manager built on **`rio-vt`**, **`portable-pty`**, and **GPUI**.

Edda combines native window chrome, Chrome-style tab groups, unlimited split panes, modern Neovim/TUI rendering, shell integration, a live **Mission Control** grid for parallel workflows & AI agents, SSH `ControlMaster` + `tmux -CC` gateway support, and local `tieline/1` + MCP control.

---

## Key Features

- **GPU-Accelerated GPUI Canvas & Native Titlebar**: Integrated titlebar with connected tabs, Chrome-style tab groups (6 colors), unlimited horizontal/vertical split panes, spatial `Alt+Arrow` navigation, and draggable split dividers.
- **Neovim & Modern TUI Finish**:
  - **DECSCUSR Cursor Shapes**: Supports `\x1b[1 q`–`\x1b[6 q` (Block, Underline, Beam), configurable cursor blinking (`auto` / `on` / `off`), and a hollow block cursor on unfocused panes.
  - **Modern Underlines & `SGR 58`**: Renders `single`, `double`, `curly` (wavy), `dotted`, and `dashed` underlines with true `SGR 58` underline colors for LSP diagnostics.
  - **`Ctrl+Hover` & `Ctrl+Click` Links**: Highlights `http://`/`https://` URLs, `OSC 8` hyperlinks, and `file:line(:col)` references (e.g. `src/main.rs:42:10`). Clicking opens URLs in your browser or opens files at the exact line/column in `$EDITOR` / `$VISUAL`.
- **Modern Shell Integration**:
  - **`OSC 7` Live CWD**: Tracks working directories in real time on Linux, macOS, Windows (`file://host/C:/...`), and remote SSH sessions.
  - **`OSC 9;4` Progress Bars**: Renders live progress micro-bars in tabs and Mission Control cards when tools emit `OSC 9;4` (set, error, indeterminate, pause).
  - **Opt-In Automatic Shell Integration**: Disabled by default (`terminal.shell_integration = false`); when enabled, automatically injects minimal `OSC 133` + `OSC 7` hooks for `zsh`, `bash`, `fish`, and `pwsh`/`powershell`.
- **Aesthetics & Ergonomics**:
  - **Configurable Background Opacity**: `window.opacity` (`0.2`–`1.0`) with live reload.
  - **Bilingual UI (`es` / `en`)**: Switch UI language in `config.toml` or live via the Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`).
  - **Named Workspaces**: Define multi-tab, grouped, split project layouts in `config.toml` and launch them with `edda --workspace <name>`.
  - **7 Built-In Themes + WCAG AA Contrast**: `catppuccin-mocha` (default), `ghostty`, `kanagawa-wave`, `tokyo-night`, `nord`, `rose-pine`, `vesper`, with automatic contrast enforcement (`>= 4.5:1`).
- **Mission Control & Agent Tooling**:
  - Live grid overview with status detection, inline reply, live interactive passthrough, broadcast input, approval proposals, and per-pane MCP grants.
  - **`edda ctl`** (`tieline/1` Unix socket IPC) and **`edda mcp`** (stdio MCP server with Secret Shield redaction).
- **Rich Terminal Protocol Support**: Kitty Graphics Protocol, Sixel, iTerm2 inline images, Kitty Keyboard Protocol (`CSI u`), DEC Mode 2026 synchronized output, bounded scrollback, and Linux hybrid-GPU Vulkan ICD startup optimization.

---

## Installation

### Prebuilt Binaries

Download the archive for your platform from [GitHub Releases](../../releases):

- **Linux (`x86_64`)**: `edda-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz` (includes `edda`, `edda.desktop`, `edda.png`)
- **macOS (`Apple Silicon`)**: `edda-vX.Y.Z-aarch64-apple-darwin.tar.gz`
- **macOS (`Intel`)**: `edda-vX.Y.Z-x86_64-apple-darwin.tar.gz`
- **Windows (`x86_64`)**: `edda-vX.Y.Z-x86_64-pc-windows-msvc.zip`

Verify checksums with `sha256sum -c SHA256SUMS.txt` (Linux/macOS) or `Get-FileHash` (Windows).

### Build from Source

On **Linux (Debian/Ubuntu)**, install the required system libraries first:

```bash
sudo apt-get update
sudo apt-get install -y \
  libxkbcommon-dev libxkbcommon-x11-dev \
  libwayland-dev libvulkan-dev \
  libfontconfig1-dev libfreetype6-dev \
  libxcb1-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev \
  pkg-config
```

Then build and run with Cargo:

```bash
cargo build --release --locked
./target/release/edda
```

### Linux Desktop Entry & Icon

Install the binary, application icon (`assets/edda.png`), and XDG desktop entry (`assets/edda.desktop`):

```bash
install -Dm755 target/release/edda ~/.local/bin/edda
install -Dm644 assets/edda.png ~/.local/share/icons/hicolor/512x512/apps/edda.png
install -Dm644 assets/edda.desktop ~/.local/share/applications/edda.desktop
command -v update-desktop-database >/dev/null && update-desktop-database ~/.local/share/applications || true
```

---

## CLI Usage

```text
edda [OPTIONS]
edda ssh [--no-tmux|--plain] <TARGET>   Connect via SSH (ControlMaster + optional tmux -CC)
edda ctl [--socket <PATH>] <COMMAND>    Control a running Edda window over local Unix socket
edda mcp [--socket <PATH>]              Run stdio MCP server for AI agents
edda bench                              Run terminal throughput & latency micro-benchmarks
```

| Flag | Description |
|---|---|
| `-w, --working-dir <DIR>` / `--working-dir=<DIR>` | Start in the given working directory |
| `--workspace <NAME>` / `--workspace=<NAME>` | Open a named workspace defined in `config.toml` |
| `-e, --command <CMD...>` | Run command instead of the default shell (must be last) |
| `-V, --version` | Print version |
| `-h, --help` | Print help |

---

## Configuration (`config.toml`)

Edda creates its configuration automatically on first launch and supports live reload (`Ctrl+Shift+,` on Linux/Windows, `Cmd+,` on macOS):

- **Linux / macOS**: `~/.config/edda/config.toml` (or `$XDG_CONFIG_HOME/edda/config.toml`)
- **Windows**: `%APPDATA%\edda\config.toml`

Window dimensions, active theme, and UI language changes made from the Command Palette are persisted in `state.toml` in the same directory.

```toml
# Available themes:
# catppuccin-mocha, ghostty, kanagawa-wave, tokyo-night, nord, rose-pine, vesper
theme = "catppuccin-mocha"

# UI language: "es" (default) or "en"
language = "en"

[font]
family = "MesloLGS NF"
size = 14.0          # clamped 8.0..=40.0
line_height = 1.18   # clamped 0.9..=2.0

[window]
width = 1180.0
height = 760.0
padding_x = 12.0
padding_y = 8.0
opacity = 1.0        # 0.2..=1.0 (values < 1.0 enable transparent window background)
confirm_close_running = true
restore_session = true

[terminal]
scrollback_lines = 5000         # clamped 100..=100000
# shell = "/bin/zsh"            # optional; defaults to $SHELL (Unix) or pwsh/powershell/cmd (Windows)
notify_long_command_secs = 0    # desktop notification threshold in seconds (0 = disabled)
cursor_blink = "auto"           # "auto" (respect DECSCUSR), "on" (or true), "off" (or false)
cursor_blink_interval_ms = 530  # clamped 150..=2000
shell_integration = false       # opt-in auto-injection for zsh, bash, fish, and pwsh

[control]
enabled = false                 # enables local tieline/1 socket for `edda ctl` and `edda mcp`
allow_spawn = true              # allow spawning new tabs and splits
allow_read = "shared"           # "none" | "shared" | "all"
allow_send = "shared"           # "none" | "shared" | "all"
```

---

## Keyboard & Mouse Shortcuts

All configurable shortcuts live under `[keybindings]` in `config.toml`.

### Configurable Keybindings

| Config Key | Linux / Windows | macOS | Action |
|---|---|---|---|
| `new_window` | `Ctrl+Shift+N` | `Cmd+N` | Open a new Edda window |
| `new_tab` | `Ctrl+Shift+T` | `Cmd+T` | New tab (inherits current directory) |
| `close_pane` | `Ctrl+Shift+W` | `Cmd+W` | Close active pane / tab |
| `split_right` | `Ctrl+Shift+O` | `Cmd+D` | Split active pane horizontally (right) |
| `split_down` | `Ctrl+Shift+E` | `Cmd+Shift+D` | Split active pane vertically (down) |
| `focus_left` | `Alt+Left` | `Alt+Left` | Move focus to pane on the left |
| `focus_right` | `Alt+Right` | `Alt+Right` | Move focus to pane on the right |
| `focus_up` | `Alt+Up` | `Alt+Up` | Move focus to pane above |
| `focus_down` | `Alt+Down` | `Alt+Down` | Move focus to pane below |
| `next_tab` | `Ctrl+Tab` | `Ctrl+Tab` | Next tab |
| `prev_tab` | `Ctrl+Shift+Tab` | `Ctrl+Shift+Tab` | Previous tab |
| `copy` | `Ctrl+Shift+C` | `Cmd+C` | Copy selection (or visible text if none) |
| `copy_for_llm` | `Ctrl+Shift+Y` | `Cmd+Shift+Y` | Copy pane context for LLM (Secret Shield redacted) |
| `paste` | `Ctrl+Shift+V` | `Cmd+V` | Paste from clipboard |
| `paste_redacted` | `Ctrl+Alt+V` | `Cmd+Alt+V` | Paste with Secret Shield redaction |
| `search` | `Ctrl+Shift+F` | `Cmd+F` | Search scrollback (`Enter` / `Shift+Enter` step) |
| `live_filter` | `Ctrl+Shift+G` | `Cmd+Shift+G` | Live output filter (`Alt+R` toggles regex) |
| `toggle_diff` | `Ctrl+Shift+D` | `Cmd+Alt+D` | Smart Before/After Diff or Split Diff |
| `history_search` | `Ctrl+R` | `Ctrl+R` | Fuzzy shell history search (outside alt-screen) |
| `command_palette` | `Ctrl+Shift+P` | `Cmd+Shift+P` | Open Command Palette (actions, themes, language) |
| `toggle_zoom` | `Ctrl+Shift+Z` | `Cmd+Shift+Enter` | Zoom / restore active split pane |
| `toggle_broadcast` | `Ctrl+Shift+B` | `Cmd+Shift+B` | Toggle input broadcast to tab group / splits |
| `jump_attention` | `Ctrl+Shift+Space` | `Cmd+Shift+Space` | Jump to next pane needing attention (Agent Radar) |
| `mission_control` | `Ctrl+Shift+M` | `Cmd+Shift+M` | Toggle Mission Control live grid |
| `ssh_connect` | `Ctrl+Shift+S` | `Cmd+Shift+S` | Open SSH Quick-Connect (`Alt+T` toggles `tmux -CC`) |
| `rename_tab` | `F2` | `F2` | Rename active tab (outside alt-screen) |
| `reload_config` | `Ctrl+Shift+,` | `Cmd+,` | Reload `config.toml` live |
| `cycle_theme` | `Ctrl+Shift+L` | `Cmd+Shift+L` | Cycle built-in themes live |

### Navigation, Scrollback & Mouse Actions

| Shortcut | Action |
|---|---|
| `Ctrl+Shift+Up` / `Ctrl+Shift+Down` | Jump to previous / next `OSC 133` prompt |
| `Ctrl+Shift+PageUp` / `Ctrl+Shift+PageDown` | Move active tab left / right |
| `Ctrl+PageUp` / `Ctrl+PageDown` | Previous / next tab |
| `Alt+1`–`Alt+9` | Jump directly to tab 1–9 |
| `Ctrl+=` / `Ctrl+-` / `Ctrl+0` | Increase / decrease / reset font size |
| `Shift+PageUp` / `Shift+PageDown` / Mouse Wheel | Scroll terminal history |
| `Shift+Insert` | Paste from primary selection |
| `Ctrl+Hover` / `Ctrl+Click` | Underline & open URL, `OSC 8` link, or `file:line(:col)` in `$EDITOR` |
| Double-click tab | Rename tab inline |
| Drag split divider | Resize split ratio |

---

## Mission Control

Open Mission Control with `Ctrl+Shift+M` (`Cmd+Shift+M` on macOS) or from the titlebar/Command Palette to monitor and control all tabs and panes in a single live grid.

### Card Statuses & Indicators

- **Working**: Active command running with live elapsed timer.
- **Needs Input**: Detected password prompt, confirmation prompt (`[y/N]`), or interactive input wait.
- **Failed**: Command exited with non-zero status (`Exit <code>`).
- **Done / Idle**: Finished command or idle shell.
- **Progress (`OSC 9;4`)**: Active tasks display a top progress micro-bar and percentage badge (`%`).
- **Pending Proposals (`OpEffect::Propose`)**: Commands proposed by agents via `edda ctl propose` or `edda mcp` show an inline 1-click **Run / Discard** bar.

### Mission Control Controls

| Shortcut / Control | Action |
|---|---|
| `Arrows` / `Tab` / `Shift+Tab` | Navigate cards |
| `Enter` / Double-click | Open selected pane full-screen |
| `1`–`9` | Jump directly to card 1–9 |
| `Click` / `i` | Enter **Live Interactive** mode inside the card (`Esc` exits live, `Shift+Esc` sends literal `Esc`) |
| `Ctrl+R` | Quick inline reply to the selected pane |
| `Ctrl+B` | **Broadcast** mode: send one command to all currently visible cards |
| `/` or `Ctrl+F` | Focus text search filter |
| `Alt+0`–`Alt+6` | Quick status filter (`0` All, `1` Working, `2` Needs Input, `3` Failed, `4` Done, `5` MCP Shared, `6` Proposals) |
| Group filter strip | Filter cards by tab group |
| `Space` / `F` | Pin/unpin card / toggle Focus Mode (pinned cards only) |
| `Ctrl+S` | Toggle sort order (Tab Order vs. Urgency) |
| `Ctrl+G` | Toggle grid density (`3×2` Normal vs. `4×3` Compact) |
| `Ctrl+M` | Cycle MCP capability grant on card (`None` → `ReadOnly` → `ReadWrite` → `None`) |
| `Ctrl+Y` / `Ctrl+X` | Approve pending proposal (or send `y ↵`) / Discard proposal |
| `Ctrl+K` / `^C` button | Send `Ctrl+C` (`\x03`) to selected pane (or all active panes from toolbar) |
| `Ctrl+L` / `Ctrl+D` | Copy pane output for LLM / Toggle Before-After Diff baseline |
| `Ctrl+N` / `Ctrl+W` | Create new pane (in active group filter) / Close selected pane |
| `?` | Toggle Mission Control shortcuts drawer |

---

## Named Workspaces

Define reusable multi-tab, grouped, split project setups under `[workspaces.<name>]` in `config.toml` and launch them with:

```bash
edda --workspace api
```

### Schema & Example

```toml
[workspaces.api]
root = "~/projects/my-api"   # optional base directory for relative tab/pane paths

[[workspaces.api.tabs]]
title = "Backend"
group = "API"
color = 1                    # tab group color index 0..=5
split = "horizontal"         # "horizontal" (side-by-side) or "vertical" (top/bottom)
ratio = 0.6                  # split ratio clamped to 0.15..=0.85

  [[workspaces.api.tabs.panes]]
  cwd = "services/auth"      # resolved relative to tab cwd -> workspace root -> launch cwd
  command = "cargo watch -x run"
  focus = true

  [[workspaces.api.tabs.panes]]
  cwd = "services/db"
  command = "docker compose logs -f"

[[workspaces.api.tabs]]
title = "Editor"
group = "API"
command = "nvim ."
```

For nested asymmetric split trees, you can also specify an explicit `layout` tree on any tab:

```toml
[[workspaces.fullstack.tabs]]
title = "Dev"

  [workspaces.fullstack.tabs.layout]
  type = "split"
  axis = "horizontal"
  ratio = 0.65

    [workspaces.fullstack.tabs.layout.first]
    type = "leaf"
    cwd = "~/projects/app"
    command = "nvim ."
    focus = true

    [workspaces.fullstack.tabs.layout.second]
    type = "split"
    axis = "vertical"
    ratio = 0.5

      [workspaces.fullstack.tabs.layout.second.first]
      type = "leaf"
      command = "cargo test"

      [workspaces.fullstack.tabs.layout.second.second]
      type = "leaf"
      command = "git status"
```

---

## SSH & `tmux -CC` Gateway

- Press `Ctrl+Shift+S` (`Cmd+Shift+S` on macOS) or run `edda ssh <user@host>` (pass `--no-tmux` or `--plain` to disable auto `tmux -CC`).
- Reads hosts from `~/.ssh/config`, unhashed `~/.ssh/known_hosts`, and recent targets.
- Automatically configures OpenSSH `ControlMaster=auto` sockets under `~/.cache/edda/ssh` (`%LOCALAPPDATA%\edda\cache\ssh` on Windows) so new tabs and `scp`/`rsync` reuse the authenticated connection.
- When `Auto tmux -CC` is active (`Alt+T` in the SSH overlay), Edda attaches in `tmux -CC` control mode if `tmux` is installed remotely and syncs remote tmux windows and splits as native Edda tabs in a `tmux` tab group (falling back to a standard login shell if `tmux` is absent).

---

## `edda ctl` & `edda mcp`

Both `edda ctl` and `edda mcp` communicate with a running Edda instance over its local `tieline/1` Unix socket (default `$XDG_RUNTIME_DIR/edda.sock` or system temp dir, with `0600` permissions and `tieline` service discovery).

Enable the control server in `config.toml`:

```toml
[control]
enabled = true
allow_spawn = true
allow_read = "shared"   # "none" | "shared" | "all"
allow_send = "shared"   # "none" | "shared" | "all"
```

When `allow_read` / `allow_send` are `"shared"` (default), only panes explicitly shared from Mission Control (`Ctrl+M`) or the pane context menu (or spawned via `ctl`/`mcp` with sharing enabled) are accessible.

### `edda ctl` Subcommands

```bash
edda ctl [--socket <path>] <subcommand>
```

| Command | Description |
|---|---|
| `edda ctl describe` | Print the `tieline/1` capability manifest |
| `edda ctl list` | List accessible tabs, panes, CWDs, grants, and live activity |
| `edda ctl read [pane_id] [--lines N] [--cursor C] [--max-bytes B] [--raw]` | Read pane output (redacted by default; `--raw` disables Secret Shield; supports incremental `--cursor`) |
| `edda ctl wait [pane_id] [--until idle\|needs_input\|match:<pat>] [--timeout S]` | Block (1–300s) with streaming progress until condition matches |
| `edda ctl send <pane_id> <text>` | Write text directly to a shared pane (supports `\n`, `\r`, `\t`, `\\`) |
| `edda ctl propose <pane_id> <text> [--reason <reason>]` | Propose a command for 1-click user approval in Edda's UI |
| `edda ctl tab [--group <name>] [--color 0..5] [--cwd <dir>] [--cmd <cmd>] [--private]` | Open a new tab (`--private` disables auto-sharing) |
| `edda ctl split [right\|down] [--pane <id>] [--cwd <dir>] [--cmd <cmd>] [--private]` | Split an existing pane |
| `edda ctl notify [--pane <id>] <message>` | Show an in-app toast notification |

> `read`, `wait`, `split`, and `notify` default to `$EDDA_PANE_ID` when `pane_id` / `--pane` is omitted.

### `edda mcp` (Stdio MCP Server)

`edda mcp [--socket <path>]` runs a stdio MCP JSON-RPC 2.0 bridge backed by `tieline::mcp_bridge`. It exposes two tools:

- **`tieline_read`** (`readOnlyHint: true`): Invokes read-only `tieline/1` operations (`describe`, `list`, `read`, `wait`, `subscribe`, `notify`) on `service = "edda"` (or `service = "hub"`, `op = "list"` / `"refresh"`). **Secret Shield redaction is always enforced** — requests passing `redact: false` are rejected.
- **`tieline_write`** (`readOnlyHint: false`): Invokes state-mutating or proposal operations (`propose_send`, `send`, `spawn_tab`, `spawn_split`).

Example MCP client configuration:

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

---

## `edda bench`

Edda includes a built-in terminal pipeline micro-benchmark suite (`src/bench.rs`):

```bash
edda bench
# or from source in release mode:
cargo run --release -- bench
```

It measures 4 hot paths in release configuration:

1. **VT ANSI parse (`160×50` colored burst)**: `rio-vt` parser throughput (`MB/s`).
2. **Snapshot extract (`50×160` colored grid)**: Full-frame snapshot extraction latency (`µs/frame` and fps budget).
3. **Canvas `TextRuns` (`50×160` frame)**: Shaped run and highlight coalescing latency (`µs/frame` and fps budget).
4. **Kitty CSI u key encode**: Kitty Keyboard Protocol key encoding latency (`ns/key`).
