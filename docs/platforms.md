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

### Windows Execution Sandbox & WSL Boundary
- **ConPTY & Process Containment**: Sandboxed PTY launches use native Win32 ConPTY (`CreatePseudoConsole` + `InitializeProcThreadAttributeList` with `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE`), `CreateProcessAsUserW(..., CREATE_SUSPENDED, ...)`, `AssignProcessToJobObject`, and `ResumeThread`.
- **Lifecycle vs. Security Isolation**: Windows Job Objects enforce process-tree lifecycle (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) and resource limits, **not** filesystem or network access control. Filesystem and socket isolation in `Restricted`/`Strict` mode is enforced via Restricted Tokens, AppContainer SIDs (`PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`), and explicit DACL grants on workspace paths and ConPTY pipe handles.
- **WSL2 Guest Boundary**: Host Windows Job Objects, Restricted Tokens, and AppContainer ACLs cannot enforce confinement inside a WSL2 Linux VM. Launching `wsl.exe` attaches only host Job Object lifecycle containment to the outer `wsl.exe` process and honestly reports VM-boundary guest isolation as `Unsupported` unless confinement is enforced by the Linux sandbox backend inside the guest.

---

## macOS

Download **`edda-macos-aarch64.dmg`** (Apple Silicon) or **`edda-macos-x86_64.dmg`** (Intel) from [GitHub Releases](../../../releases) and drag `Edda.app` to `/Applications`.

> Release builds are ad-hoc signed (`codesign --sign -`). On first launch, right-click `Edda.app` → **Open** (or allow it in Privacy & Security).

### macOS Sandbox, Code Signing, Hardened Runtime & Entitlements
- **No Deprecated `sandbox-exec` / Seatbelt**: Edda **never** invokes deprecated `sandbox-exec` or private `sandbox_init` Seatbelt APIs as a fallback.
- **Supported POSIX/Darwin Primitives**: Interactive PTYs and background commands use `openpty`, `setsid()` + `ioctl(TIOCSCTTY)`, `setrlimit`, and `kqueue(EVFILT_PROC)` process-tree supervision.
- **Honest Capability & Entitlement Probing**: At runtime, Edda inspects its own code-signature entitlements rather than assuming enforcement:
  - **Ad-hoc / Unsigned / Unentitled Builds** (default source & release DMG builds): `App Sandbox` and `Endpoint Security` probe as `Unavailable`/`Unsupported`, `Observe`/`Restricted` run honestly as `Observed`/`Degraded`, and `SandboxLevel::Strict` refuses launch fail-closed before spawning.
  - **App Sandbox Distribution (`com.apple.security.app-sandbox`)**: Requires signing with a valid Apple Developer certificate, enabling **Hardened Runtime** (`codesign --options runtime`), and passing Apple notarization (`xcrun notarytool`) for Gatekeeper distribution. Child commands must use inherited sandboxed scopes or scoped helper entitlements.
  - **Endpoint Security (`com.apple.developer.endpoint-security.client`)**: Requires an Apple-approved Endpoint Security entitlement embedded in a signed **System Extension** (`OSSystemExtensionRequest`) plus explicit user approval in **System Settings → Privacy & Security**; it cannot be self-granted by an unprivileged desktop binary.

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

### Linux Execution Sandbox
- **Zero-Privilege Kernel Primitives**: Sandboxed PTY launches allocate an OS PTY (`libc::openpty` with `FD_CLOEXEC` and `TIOCSWINSZ`) and apply confinement in `CommandExt::pre_exec` inside the child prior to `exec`: `setsid()`, `TIOCSCTTY`, `setrlimit`, Landlock LSM (ABI v1–v6 for workspace RW/RO/denied paths and ABI v4+ TCP rules), seccomp-bpf socket/syscall filters, and unprivileged `CLONE_NEWUSER`/`CLONE_NEWNET` network namespaces when permitted by the host kernel.
- **Brokered Loopback & Honest Degradation**: `BrokeredEndpoints` starts a loop-backed `LocalBrokerProxy` (`EDDA_NET_BROKER`) scoped to the child lifetime. If the host kernel disables unprivileged user namespaces (e.g. AppArmor/container restrictions) or older kernels lack Landlock ABI v4, `Restricted` degrades honestly in `SandboxAppliedReport` while `Strict` refuses launch pre-spawn when a requested mandatory primitive is unavailable. Edda never requests root or alters host sysctls.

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

Use an optimized build. Run the same command on each revision with the same CPU allocation, alternating the order of the runs.

```sh
cargo run --release -- bench --warmup 2 --runs 15 --json > bench.json
```

Omit `--json` for a table. Compare medians and check the spread before drawing conclusions.

| Measurement | What it covers |
| --- | --- |
| VT ANSI parse | Parser throughput in MiB/s on colored output bursts |
| Snapshot extract | Extracting all 50 rows of a 160-column grid |
| Single-row edit + snapshot | Parsing a cursor move and character, then updating the visible rows |
| Scroll one line + snapshot | Parsing a line of output and updating the scrolled viewport |
| Canvas TextRuns | Building text runs and coalescing highlights for a complete frame |
| Kitty CSI u | Encoding a key event in nanoseconds |

The suite also reports costs for policy checks, plugin dispatch, audit logging, IPC and process supervision. These microbenchmarks exclude the compositor and display. For keyboard dispatch through the GPUI draw call, see the [frame trace instructions](configuration.md#diagnosing-terminal-redraws).
