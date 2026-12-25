# Shortcuts, Mission Control & SSH

## Configurable Keybindings

All shortcuts below can be customized under `[keybindings]` in `config.toml`.

| Config Key | Linux / Windows | macOS | Action |
|---|---|---|---|
| `open_settings` | `Ctrl+,` | `Cmd+,` | Open Settings screen |
| `command_palette` | `Ctrl+Shift+P` | `Cmd+Shift+P` | Open Command Palette |
| `snippets` | `Ctrl+Shift+K` | `Cmd+Shift+K` | Open Snippet Picker (`snippets/*.toml`) |
| `mission_control` | `Ctrl+Shift+M` | `Cmd+Shift+M` | Toggle Mission Control live grid |
| `new_window` | `Ctrl+Shift+N` | `Cmd+N` | Open a new Edda window |
| `new_tab` | `Ctrl+Shift+T` | `Cmd+T` | New tab (inherits current directory) |
| `close_pane` | `Ctrl+Shift+W` | `Cmd+W` | Close active pane / tab |
| `split_right` | `Ctrl+Shift+O` | `Cmd+D` | Split active pane horizontally (right) |
| `split_down` | `Ctrl+Shift+E` | `Cmd+Shift+D` | Split active pane vertically (down) |
| `focus_left` | `Alt+Left` | `Alt+Left` | Focus pane to the left |
| `focus_right` | `Alt+Right` | `Alt+Right` | Focus pane to the right |
| `focus_up` | `Alt+Up` | `Alt+Up` | Focus pane above |
| `focus_down` | `Alt+Down` | `Alt+Down` | Focus pane below |
| `next_tab` | `Ctrl+Tab` | `Ctrl+Tab` | Next tab |
| `prev_tab` | `Ctrl+Shift+Tab` | `Ctrl+Shift+Tab` | Previous tab |
| `copy` | `Ctrl+Shift+C` | `Cmd+C` | Copy selection (or visible text) |
| `copy_for_llm` | `Ctrl+Shift+Y` | `Cmd+Shift+Y` | Copy pane context for LLM (Secret Shield redacted) |
| `paste` | `Ctrl+Shift+V` | `Cmd+V` | Paste from clipboard |
| `paste_redacted` | `Ctrl+Alt+V` | `Cmd+Alt+V` | Paste with Secret Shield redaction |
| `search` | `Ctrl+Shift+F` | `Cmd+F` | Search scrollback (`Enter` / `Shift+Enter` step) |
| `live_filter` | `Ctrl+Shift+G` | `Cmd+Shift+G` | Live output filter (`Alt+R` toggles regex) |
| `toggle_diff` | `Ctrl+Shift+D` | `Cmd+Alt+D` | Smart Before/After Diff or Split Diff |
| `history_search` | `Ctrl+R` | `Ctrl+R` | Fuzzy shell history search (outside alt-screen) |
| `toggle_zoom` | `Ctrl+Shift+Z` | `Cmd+Shift+Enter` | Zoom / restore active split pane |
| `toggle_broadcast` | `Ctrl+Shift+B` | `Cmd+Shift+B` | Broadcast input to tab group / splits |
| `jump_attention` | `Ctrl+Shift+Space` | `Cmd+Shift+Space` | Jump to next pane needing attention (Agent Radar) |
| `ssh_connect` | `Ctrl+Shift+S` | `Cmd+Shift+S` | Open SSH Quick-Connect (`Alt+T` toggles `tmux -CC`) |
| `rename_tab` | `F2` | `F2` | Rename active tab. In alternate screen, click the tab first. Double-click also starts editing. |
| `reload_config` | `Ctrl+Shift+,` | `Cmd+Shift+,` | Reload `config.toml` live |
| `cycle_theme` | `Ctrl+Shift+L` | `Cmd+Shift+L` | Cycle built-in themes live |

### Navigation, Scrollback & Mouse

| Shortcut | Action |
|---|---|
| `Ctrl+Shift+Up` / `Ctrl+Shift+Down` (`Cmd+Shift+Up/Down` on macOS) | Jump to previous / next `OSC 133` prompt |
| `Ctrl+Shift+PageUp` / `Ctrl+Shift+PageDown` (`Cmd+Shift+PageUp/PageDown` on macOS) | Move active tab left / right |
| `Ctrl+PageUp` / `Ctrl+PageDown` | Previous / next tab |
| `Ctrl+Shift+U` (`Cmd+Shift+U` on macOS) | Reopen last closed tab |
| `Alt+Shift+Arrows` | Resize active split |
| `Alt+1`–`Alt+9` (`Cmd+1`–`Cmd+9` on macOS) | Jump directly to tab 1–9 |
| `Ctrl+=` / `Ctrl+-` / `Ctrl+0` (`Cmd+=/-/0` on macOS) | Increase / decrease / reset font size |
| `Shift+PageUp` / `Shift+PageDown` / Wheel | Scroll terminal history |
| Drag with the left button | Select text. Keep holding the button and scroll the wheel to extend the selection. Hold near the top or bottom edge to scroll through terminal history automatically. |
| `Shift` + drag | Select text in an application that handles mouse input, such as Neovim. Edda also handles plain drags in recognized agent terminals such as Antigravity. |
| Double-click / Triple-click | Select a word / a row |
| `Alt` + drag | Select a rectangular block. Add `Shift` if the application handles the mouse. |
| `Shift+Insert` | Paste from primary selection on Linux (falling back to clipboard), or from clipboard on Windows and macOS |
| `Ctrl+Hover` / `Ctrl+Click` (`Cmd+Hover/Click` on macOS) | Highlight and open HTTP(S), `file:///`, or OSC 8 links, or open `file:line(:col)` in `$EDITOR`. Right-click a link to open it or copy its URL. Use Shift + right-click when the TUI captures the mouse. |
| Hover over a tab title | Show the foreground program and full working directory when available |
| Double-click tab | Rename the tab inline. Clear the name and press `Enter` to restore the automatic title. |
| Drag split divider | Resize split ratio |

Use **Copy** in the pane menu or command palette, or press `Ctrl+Shift+C` (`Cmd+C` on macOS), for plain text. With no selection, **Copy visible text** copies the current view of that pane. `Ctrl+C` still goes to the running program. **Copy for LLM** applies Markdown formatting and Secret Shield redaction separately.

Full-screen applications can keep their own history. While you select, the wheel scrolls the application and Edda tracks the text across overlapping views. If the application jumps to a completely different page, Edda cannot recover the skipped text.

Tabs show the focused pane’s working directory. When names match, Edda adds enough of the path to tell them apart, such as `edda/src` and `portfolio/src`. Tabs in the same directory get numbers like `edda #1` and `edda #2`. Custom names take priority. If the directory is unavailable, Edda uses the program name.

### Find a pane or share it

Right-click a pane to see its number next to **Copy pane ID**. Click to copy the number. Hold `Shift` while right-clicking if an application takes the mouse.

Open the command palette with `Ctrl+Shift+P` (`Cmd+Shift+P` on macOS).

| Type | Result |
|---|---|
| `id` | Press `Enter` to copy the active pane number, choose **Copy Tieline reference** for the service, window and pane IDs, or find a pane by window, tab and split position. |
| `#12` | Jump to pane 12 across tabs and windows of this Edda instance. |
| `permissions` | With local control enabled, open [AI Access](configuration.md#right-click-and-pane-access) for this pane. |

In **AI Access**, filter applications and terminals by name, tab, PID or source pane ID. Use `↑` and `↓` to move through results and `Enter` to select one. Use `Tab` and `Shift+Tab` to move between controls, `Ctrl+F` to return to search and `Ctrl+R` to refresh. Press `Ctrl+Enter` to apply or `Esc` to cancel.

---

## Mission Control

Open Mission Control with `Ctrl+Shift+M` (`Cmd+Shift+M` on macOS) to monitor and control all tabs and panes in one live grid.

### Card Statuses
- **Working**: Active command with live elapsed timer.
- **Needs Input**: Detected password, confirmation (`[y/N]`), or interactive prompt.
- **Failed**: Non-zero exit code (`Exit <code>`); also surfaces a 1-click **`✗ Exit <code> · Copy for AI`** pill in the titlebar when shell integration is enabled.
- **Process & RAM Telemetry**: Cards automatically display the active AI agent / child process badge and subtree RSS memory (`MB`/`GB`), searchable from the filter bar.
- **Done / Idle**: Finished command or idle shell.
- **Progress (`OSC 9;4`)**: Live progress micro-bar and percentage badge (`%`).
- **Pending Proposals**: Commands proposed by agents via `edda ctl propose` or `edda mcp` show a 1-click **Run / Discard** bar.

### Mission Control Controls

Closing the last tab or pane leaves the window open in Mission Control. This also happens when the last shell exits with `close_on_exit = true` (the default). Click **New pane** or press `Enter` to start a shell. If sessions are running in the background, click **Detached** to recover them. Use the window close button to close the window.

On smaller windows, open **More** to reach the secondary controls. The grid adjusts to the available space.

Each live card shows an **ID** badge. Click it to copy the pane ID, or filter by an exact ID such as `#12`. The shortcut number on the left follows the card’s position in the grid. The pane ID stays with the pane as you sort and filter.

Before sending with `Ctrl+B`, check the recipient count and hover over it for a list of panes. Scrolling leaves the recipients unchanged. If the matching panes change while you type, the first `Enter` displays a warning. Review the new recipients before pressing `Enter` again. Press `Esc` to cancel.

In **Detached**, bulk actions apply only to the current search results. Termination requires confirmation. A session that has since been reattached is skipped.

| Shortcut / Control | Action |
|---|---|
| `Arrows` / `Tab` / `Shift+Tab` | Navigate cards |
| Wheel / trackpad | Scroll the grid when cards extend off screen. When all cards fit or the card is interactive, scroll the preview under the pointer. |
| `Shift` + wheel / trackpad over a preview | Browse that pane’s history independently of the terminal. Click **↓ Latest** to resume following output. |
| `Page Up` / `Page Down` | Move a page through the grid |
| `Enter` / Double-click | Open selected pane full-screen (or **Reattach** selected session in `Detached` view) |
| `Backspace` / `Delete` | Ask to terminate the selected session in `Detached` (`Alt+7`) view |
| `1`–`9` | Jump directly to card 1–9 |
| `Click` / `i` | Enter **Live Interactive** mode inside the card (`Esc` exits, `Shift+Esc` sends literal `Esc`) |
| `Ctrl+R` | Quick inline reply to the selected pane |
| `Ctrl+B` | **Broadcast** one command to all filtered panes, including those off screen |
| `/` or `Ctrl+F` | Focus text search filter |
| `Alt+0`–`Alt+7` | Quick status filter (`0` All, `1` Working, `2` Needs Input, `3` Failed, `4` Done, `5` MCP Shared, `6` Proposals, `7` Detached daemon sessions) |
| `Space` / `F` | Pin/unpin card / toggle Focus Mode (pinned cards only) |
| `Ctrl+S` | Toggle sort order (Tab Order vs. Urgency) |
| `Ctrl+G` | Toggle grid density (up to `3×2` Normal or `4×3` Compact) |
| `Ctrl+M` | Open **AI Access** for the selected pane to choose a client, review permissions or revoke access |
| `Ctrl+Y` / `Ctrl+X` | Approve pending proposal (or send `y ↵`) / Discard proposal |
| `Ctrl+K` / `^C` | Send `Ctrl+C` (`\x03`) to selected pane (or all active panes from toolbar) |
| `Ctrl+Shift+C` (`Cmd+C` on macOS) | Copy the preview as plain text, including when browsing a card’s history |
| `Ctrl+L` / `Ctrl+D` | Copy pane output for LLM / Toggle Before-After Diff baseline |
| `Ctrl+N` / `Ctrl+W` | Create new pane (in active group filter) / Close selected pane |
| `?` | Toggle shortcuts drawer |

---

## SSH & `tmux -CC` Gateway

- Press `Ctrl+Shift+S` (`Cmd+Shift+S` on macOS) or run `edda ssh <user@host>` (`--no-tmux` / `--plain` disables auto `tmux -CC`).
- Reads hosts from `~/.ssh/config`, unhashed `~/.ssh/known_hosts`, and recent targets.
- Automatically configures OpenSSH `ControlMaster=auto` sockets under `~/.cache/edda/ssh` (`%LOCALAPPDATA%\edda\cache\ssh` on Windows) so additional tabs and `scp`/`rsync` reuse the authenticated connection.
- When **Auto `tmux -CC`** is enabled (`Alt+T` in the SSH overlay), Edda attaches in control mode if `tmux` is installed remotely and syncs remote tmux windows and splits as native Edda tabs in a `tmux` group.
- **Smart SCP Drag-and-Drop:** Dropping local files or folders onto an active SSH pane automatically uploads them via `scp` (reusing the `ControlMaster` socket) into the remote pane's inferred CWD.
- **1-Click SSH Reconnect:** When an SSH pane disconnects or exits, a clickable **`Reconnect ↵`** badge appears in the bottom-right corner to reconnect in place.
