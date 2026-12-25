# Edda

A fast, GPU-accelerated Rust terminal manager built on **`rio-vt`**, **`portable-pty`**, and **GPUI**.

Edda pairs native window chrome, Chrome-style tab groups, and unlimited split panes with modern Neovim/TUI rendering, a live **Mission Control** grid for parallel work & AI agents, first-class **WSL** and **SSH / `tmux -CC`** support, and local **`tieline/1` + MCP** control.

---

## Highlights

- **GPU-accelerated canvas** reuses unchanged rows while typing and scrolling. Run [`edda bench`](docs/platforms.md#benchmarks-edda-bench) to measure parser throughput and frame preparation on your machine.
- **Modern Terminal & Neovim Polish**: `DECSCUSR` cursors, curly/dotted/dashed `SGR 58` underlines, `Ctrl+Click` URLs & `file:line(:col)` in `$EDITOR`, Kitty Graphics / Sixel / iTerm2 images, Kitty Keyboard Protocol (`CSI u`), `OSC 7`, `OSC 9;4` progress bars, and `OSC 52` clipboard.
- **Mission Control (`Ctrl+Shift+M`)**: Live grid across all tabs and panes with Agent Radar status detection, inline reply, live interactive passthrough, broadcast input, 1-click agent approval proposals, and a **Detached (`Alt+7`)** view for reattaching background daemon sessions on demand.
- **Persistent Session Daemon**: On Linux and macOS, right-click a tab and choose **Keep alive on window close** (∞) to keep its panes running in the background. Other tabs end when the window closes. Edda starts fresh by default. Enable [workspace recovery](docs/configuration.md#workspace-recovery) to restore the layout on startup. Open Mission Control and press `Alt+7` to see the count and reattach individual sessions.
- **Zero-Bloat External Plugins**: Drop executables into `~/.config/edda/plugins/` to launch from CLI (`edda <plugin>`) or Command Palette — including [edda-arcade](plugins/edda-arcade/README.md) (60 FPS Starfighter, Tetris, and `libretro` cores via Kitty Graphics + Kitty KeyUp).
- **Interactive Settings (`Ctrl+,`)**: Full-screen settings UI backed directly by `config.toml` (7 WCAG AA themes, `en`/`es` UI, font, opacity, unlimited scrollback, and WSL shell profiles).
- **Cross-Platform & WSL-Ready**: Native installers for Linux, macOS, and Windows — including automatic WSL distro discovery, `--cd` CWD inheritance, and `Ctrl+Click` UNC path translation.
- **Agent-Native IPC & MCP**: Control panes from scripts or LLMs via `edda ctl` and `edda mcp` (`tieline/1`) with per-pane capability grants and **Secret Shield** redaction.

---

## Install

### Linux (`x86_64`)

```sh
curl -fsSL https://github.com/midnattsol/edda/releases/latest/download/install.sh | sh
```

### Windows (`x86_64`)

Download and run **`edda-windows-x86_64-setup.exe`** (no admin required, adds `edda` to `PATH`) or the portable `.zip` from [GitHub Releases](../../releases).

### macOS (`Apple Silicon` & `Intel`)

Download **`edda-macos-aarch64.dmg`** (or `edda-macos-x86_64.dmg`) from [GitHub Releases](../../releases) and drag **Edda** into `/Applications`.

### From Source

```sh
cargo build --release --locked
./target/release/edda
```

See [docs/platforms.md](docs/platforms.md) for Linux system dependencies and uninstall instructions.

---

## Cargo and optional adapters

The Cargo package is `edda-terminal`. The command remains `edda`. Install from this checkout with `cargo install --locked --path .`. After the [registry release](docs/publishing.md), use `cargo install --locked edda-terminal`.

Use `edda agents status` to see your client profiles. [Set up MCP and the bundled skill](docs/agents.md#configure-an-agent-client) with `edda agents setup codex --yes`, replacing `codex` with `agy`, `claude` or `opencode` as needed.

Optional hooks for Antigravity, Claude Code, Codex and Gemini CLI use separate executables. Install only the ones you use. For example, from this checkout run

```sh
cargo install --locked --path adapters/claude-code
edda adapters install claude --yes
```

The second command updates the hook configuration with a backup. [Grant bridge access separately](docs/user/protected-mode.md) in Settings → Plugins. Existing Claude users should repair the hook after installing the adapter.

## Quick Start

```sh
edda                          # Launch Edda
edda --workspace api          # Launch a named workspace from config.toml
edda ssh user@host            # Connect via SSH (ControlMaster + optional tmux -CC)
edda daemon status            # Compare client and daemon builds and capabilities
edda daemon ls                # List hosted sessions and attachment status
edda daemon stop              # Stop the daemon and terminate all hosted sessions
edda coord help               # Tasks, handoffs, notifications and temporary access
edda ctl id                   # Identify the instance, window and calling pane
edda ctl list                 # Inspect open panes via tieline/1
edda mcp                      # Run stdio MCP server for AI agents
edda bench                    # Run built-in terminal performance benchmarks
```

Open **Mission Control → Agents** (Ctrl+Shift+M) to [delegate tasks, share reports and transfer context](docs/agents.md#optional-agent-coordination).

Press **`Ctrl+,`** (`Cmd+,` on macOS) for Settings or **`Ctrl+Shift+P`** (`Cmd+Shift+P`) for the Command Palette.

---

## Documentation

- [Workspace architecture](docs/architecture/workspace.md) — Package boundaries and focused test commands.
- [Configuration & Workspaces](docs/configuration.md) — Settings UI, `config.toml` schema, themes, opacity, scrollback, and named workspaces.
- [Shortcuts, Mission Control & SSH](docs/shortcuts.md) — Keybindings, mouse actions, Mission Control grid, and SSH / `tmux -CC` gateway.
- [AI Agents (`edda ctl` & `edda mcp`)](docs/agents.md) — `tieline/1` IPC, MCP server setup, per-pane grants, and Secret Shield.
- [Platforms, WSL & Benchmarks](docs/platforms.md) — Windows + WSL integration, macOS/Linux packaging, building from source, and `edda bench`.
