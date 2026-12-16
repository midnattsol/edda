# Platforms, WSL & Benchmarks

## Windows & WSL

Download **`edda-windows-x86_64-setup.exe`** from [GitHub Releases](../../../releases) (per-user install, no Administrator required, adds Start Menu shortcut and `edda` to `PATH`) or the portable `edda-windows-x86_64.zip`.

### First-Class WSL Integration
- **Automatic Distro Discovery**: Edda detects installed WSL distributions (`wsl.exe --list --quiet`, UTF-16LE & UTF-8) and surfaces them in:
  - **Settings → Terminal → Default shell** (`Auto`, `WSL`, `WSL: Ubuntu`, `WSL: Debian`, …)
  - **Command Palette (`Ctrl+Shift+P`)** to open any distro in a new tab or right split on demand.
- **`config.toml` Shorthand**: Set `shell = "wsl:Ubuntu"` or `shell = "wsl.exe -d Ubuntu"` under `[terminal]`.
- **Live CWD Inheritance**: When your WSL shell emits `OSC 7`, splitting or opening a new WSL tab automatically passes `--cd <linux_cwd>` so the new pane opens in the same Linux directory.
- **`Ctrl+Click` to Windows Editors**: Clicking `src/main.rs:42` inside a WSL pane translates the path to `\\wsl.localhost\<distro>\...` so VS Code, Cursor, or Zed on Windows open the exact file and line.

---

## macOS

Download **`edda-macos-aarch64.dmg`** (Apple Silicon) or **`edda-macos-x86_64.dmg`** (Intel) from [GitHub Releases](../../../releases) and drag `Edda.app` to `/Applications`.

> Release builds are ad-hoc signed (`codesign --sign -`). On first launch, right-click `Edda.app` → **Open** (or allow it in Privacy & Security).

---

## Linux

### Prebuilt Installer (`x86_64`)

Linux release binaries are built on **Debian 12** (`glibc 2.36`) for broad distro compatibility:

```sh
curl -fsSL https://github.com/midnattsol/edda/releases/latest/download/install.sh | sh
```

To uninstall (preserving `~/.config/edda`):

```sh
curl -fsSL https://github.com/midnattsol/edda/releases/latest/download/uninstall.sh | sh
```

### Build from Source

On Linux, Edda uses the **Wayland** display backend (set `ZED_HEADLESS=1` for headless testing). On Debian/Ubuntu, install the required development libraries:

```sh
sudo apt-get update
sudo apt-get install -y \
  libxkbcommon-dev \
  libwayland-dev libvulkan-dev \
  libfontconfig1-dev libfreetype6-dev \
  pkg-config
```

Then build and install locally:

```sh
./install.sh
```

---

## Desktop regression checks

Run `cargo test --locked` on each host. The interactive PTY test sends input to
`zsh` on macOS, `cmd.exe` on Windows and `sh` on Linux. It checks the expanded
output so that a terminal echo alone cannot pass the test.

Check the following in a graphical session with the default shortcuts.

1. Open three tabs and rename the last one. Drag it before the first, then
   back to the end using the drop area over `+`. Check the title, focus and
   terminal contents after each drop. Repeat with an inactive tab.
2. Drag the empty title bar to move the window. Double-click it to zoom or
   restore. Confirm that dragging a tab leaves the window in place.
3. On macOS, switch between Edda and another app. Check the
   [system menu bar](https://developer.apple.com/design/human-interface-guidelines/the-menu-bar),
   switch Edda's language and use Window to choose between two windows.
   Open Settings and verify that Edit → Paste cannot send text to a shell.
   With close confirmation enabled, run `sleep 60`, press `⌘Q` and cancel.
   Check the traffic lights in windowed mode and toggle full screen with `⌃⌘F`.
4. On Windows, test minimize, maximize, restore and close at 100% and 150%
   scaling. On Windows 11 with Snap Layouts enabled, hover over maximize.
   Check that a click performs the action once. Try Shift+Insert after copying
   new text from another application.
5. On a Spanish keyboard, type `@` with Option+2 on macOS or AltGr+2 on
   Windows. Verify that only the character reaches the shell. Open a link
   with multiple query parameters and check that the full URL arrives.

The empty area uses [AppKit window dragging](https://developer.apple.com/documentation/appkit/nswindow/performdrag%28with%3A%29)
on macOS and [native window hit testing](https://learn.microsoft.com/en-us/windows/win32/inputdev/wm-nchittest)
on Windows. These checks require the host window manager.

## Benchmarks (`edda bench`)

Run the built-in release micro-benchmarks:

```sh
edda bench
# or from source:
cargo run --release -- bench
```

Measures 4 hot paths:
1. **VT ANSI parse (`160×50` colored burst)** — `rio-vt` throughput (`MB/s`).
2. **Snapshot extract (`50×160` colored grid)** — frame extraction latency (`µs/frame`).
3. **Canvas `TextRuns` (`50×160` frame)** — shaped run & highlight coalescing (`µs/frame`).
4. **Kitty `CSI u` key encode** — key encoding latency (`ns/key`).
