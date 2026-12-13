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

On Debian/Ubuntu, install the required development libraries:

```sh
sudo apt-get update
sudo apt-get install -y \
  libxkbcommon-dev libxkbcommon-x11-dev \
  libwayland-dev libvulkan-dev \
  libfontconfig1-dev libfreetype6-dev \
  libxcb1-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev \
  pkg-config
```

Then build and install locally:

```sh
./install.sh
```

---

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
