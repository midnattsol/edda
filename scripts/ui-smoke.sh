#!/usr/bin/env bash
# Linux UI & headless security regression checks. Build with `cargo build --release --locked` first.
# Uses Weston (X11 + kiosk), xvfb-run, xdotool, and ImageMagick when installed, and falls back
# to isolated ZED_HEADLESS=1 + CLI/UI smoke checks when Weston is absent (unless --require-weston).
set -euo pipefail
cd "$(dirname "$0")/.."
bin="${EDDA_UI_BIN:-$PWD/target/release/edda}"
test -x "$bin"

require_weston=0
for arg in "$@"; do
    case "$arg" in
        --require-weston) require_weston=1 ;;
        -h|--help)
            echo "Usage: $0 [--require-weston]"
            exit 0
            ;;
        *)
            echo "Unknown argument: $arg" >&2
            exit 2
            ;;
    esac
done

out=$(mktemp -d "${TMPDIR:-/tmp}/ed-ui.XXXXXXXX")
cleanup_root() {
    if [[ -n "${EDDA_UI_EVIDENCE_DIR:-}" && -d "${out:-}" ]]; then
        mkdir -p "$EDDA_UI_EVIDENCE_DIR"
        cp -f "$out"/*.png "$out"/*.json "$out"/*.log "$EDDA_UI_EVIDENCE_DIR"/ 2>/dev/null || true
    fi
    rm -rf -- "$out"
}
trap cleanup_root EXIT

# ---------------------------------------------------------------------------
# Phase 1: Isolated headless CLI + UI/theme/i18n smoke (always runs, no GUI/display needed)
# ---------------------------------------------------------------------------
run_headless_cli_ui_smoke() {
    local profile
    # The per-run directory is already unique. Leave room for Unix socket names.
    profile="$out/home"
    export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
    export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
    export HOME="$profile"
    export XDG_RUNTIME_DIR="$profile/runtime"
    export XDG_CONFIG_HOME="$profile/.config"
    export XDG_DATA_HOME="$profile/.local/share"
    export XDG_CACHE_HOME="$profile/.cache"
    export APPDATA="$profile/AppData/Roaming"
    export LOCALAPPDATA="$profile/AppData/Local"
    export SHELL=/bin/bash TERM=xterm-256color EDDA_NO_UPDATE_CHECK=1
    unset WAYLAND_DISPLAY WAYLAND_SOCKET DISPLAY DBUS_SESSION_BUS_ADDRESS EDDA_SOCKET EDDA_PANE_ID
    unset CODEX_HOME CLAUDE_CONFIG_DIR OPENCODE_CONFIG OPENCODE_CONFIG_DIR
    mkdir -m 700 -p "$XDG_RUNTIME_DIR" "$XDG_CONFIG_HOME/edda" "$XDG_DATA_HOME" "$XDG_CACHE_HOME"

    # The headless probe should not outlive this temporary profile.
    printf '[window]\npersist_sessions = "never"\nrestore_session = false\n' >"$XDG_CONFIG_HOME/edda/config.toml"

    "$bin" --help >/dev/null
    "$bin" plugins list >"$out/plugins-list.txt"
    "$bin" audit --help >/dev/null
    "$bin" audit stats >"$out/audit-stats.json"
    "$bin" audit list --json >"$out/audit-list.json"
    "$bin" audit export >"$out/audit-export.ndjson"
    "$bin" adapters list --json >"$out/adapters-list.json"

    local claude_cfg="$profile/claude-settings.json"
    if "$bin" adapters install claude --path "$claude_cfg" >/dev/null 2>&1; then
        echo "Expected adapters install without --yes to fail closed" >&2
        return 1
    fi
    if [[ -x "$(dirname "$bin")/edda-adapter-claude-code" ]] || command -v edda-adapter-claude-code >/dev/null; then
        "$bin" adapters install claude --path "$claude_cfg" --yes >"$out/adapter-install.txt"
        grep -q "edda-adapter-claude" "$claude_cfg"
        "$bin" adapters uninstall claude --path "$claude_cfg" --yes >"$out/adapter-uninstall.txt"
        if grep -q "edda-adapter-claude" "$claude_cfg"; then
            echo "Expected adapters uninstall to remove edda-adapter-claude" >&2
            return 1
        fi
    else
        if "$bin" adapters install claude --path "$claude_cfg" --yes >"$out/adapter-install.txt" 2>&1; then
            echo "Registered a missing optional adapter" >&2
            return 1
        fi
        test ! -e "$claude_cfg"
    fi

    "$bin" sandbox probe --json >"$out/sandbox-probe.json"
    grep -q '"retroactive_isolation_possible": false' "$out/sandbox-probe.json"
    "$bin" sandbox eval --level strict --json >"$out/sandbox-eval-strict.json"
    "$bin" sandbox eval --level restricted --json >"$out/sandbox-eval-restricted.json"

    # Verify headless launch env gate allows ZED_HEADLESS=1 without crashing on missing Wayland.
    local rc=0
    ZED_HEADLESS=1 timeout -k 5 3 "$bin" --working-dir "$profile" >"$out/headless-bin.log" 2>&1 || rc=$?
    if (( rc != 0 && rc != 124 )); then
        cat "$out/headless-bin.log" >&2
        return "$rc"
    fi

    if command -v cargo >/dev/null 2>&1; then
        cargo test --locked --offline -p edda-ui --lib -- --test-threads=1 \
            theme:: i18n:: ui::ds::badge:: ui::modals::protection_confirm:: \
            ui::audit_history:: ui::palette:: ui::terminal_view::images:: \
            ui::context_menu:: ui::titlebar::labels:: app::pane_access::
    fi
}

run_headless_cli_ui_smoke

missing=()
for cmd in xvfb-run weston xdotool import; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        missing+=("$cmd")
    fi
done

if (( ${#missing[@]} > 0 )); then
    if (( require_weston == 1 )); then
        echo "Missing required Weston UI smoke dependencies: ${missing[*]}" >&2
        exit 1
    fi
    echo "[SKIPPED weston screenshot capture: ${missing[*]} not installed; headless UI/CLI smoke passed]"
    exit 0
fi

echo "UI screenshots and logs in $out"

# ---------------------------------------------------------------------------
# Phase 2: Full Weston Xvfb/kiosk screenshot & interactive UI smoke
# ---------------------------------------------------------------------------
# The keyboard driver must only ever run on the private X server.
xvfb-run -a -s '-screen 0 1280x900x24 -nolisten tcp' bash -seu -- "$bin" "$out" <<'BASH'
trap 'echo "UI check failed on line $LINENO at $BASH_COMMAND" >&2' ERR
bin=$1
out=$2
profile=$(mktemp -d)
export HOME="$profile"
export XDG_RUNTIME_DIR="$HOME/runtime"
export XDG_CONFIG_HOME="$HOME/.config"
export XDG_DATA_HOME="$HOME/.local/share"
export XDG_CACHE_HOME="$HOME/.cache"
export SHELL=/bin/bash TERM=xterm-256color EDDA_NO_UPDATE_CHECK=1
unset WAYLAND_DISPLAY DBUS_SESSION_BUS_ADDRESS EDDA_SOCKET EDDA_PANE_ID
cd "$HOME"
cleanup() {
    if [[ -n ${app:-} ]]; then kill "$app" 2>/dev/null || true; fi
    if [[ -n ${compositor:-} ]]; then kill "$compositor" 2>/dev/null || true; fi
    rm -rf -- "$profile"
}
trap cleanup EXIT
mkdir -m 700 -p "$XDG_RUNTIME_DIR" "$XDG_CONFIG_HOME/edda"
config="$XDG_CONFIG_HOME/edda/config.toml"
printf 'theme = "catppuccin-mocha"\nlanguage = "es"\n[window]\npersist_sessions = "never"\nconfirm_close_running = true\n' >"$config"
printf '[core]\nshell=kiosk-shell.so\nidle-time=0\n' >weston.ini
weston --config="$HOME/weston.ini" --backend=x11 --renderer=pixman --width=480 --height=320 \
    --socket=edda-test >"$out/weston.log" 2>&1 &
compositor=$!
win=$(timeout 10 xdotool search --sync --onlyvisible --limit 1 --class 'Weston Compositor')
xdotool windowfocus "$win"
printf ': > "$HOME/shell-ready"\n' >"$HOME/.bashrc"
WAYLAND_DISPLAY=edda-test "$bin" -w "$HOME" >"$out/edda.log" 2>&1 &
app=$!
keys() { xdotool key --delay 140 "$@"; sleep .2; }
capture() { sleep .3; kill -0 "$app"; timeout 5 import -window "$win" "$out/$1.png"; }
# The shell can be ready before the first frame on a cold graphics cache.
# A blank Weston surface is a single color and won't receive keystrokes.
colors=0
for _ in {1..100}; do
    kill -0 "$app"
    if [[ -e "$HOME/shell-ready" ]]; then
        colors=$(timeout 5 import -window "$win" -format '%k' info:)
        if (( colors > 1 )); then break; fi
    fi
    sleep .2
done
(( colors > 1 ))
xdotool windowactivate "$win" 2>/dev/null || xdotool windowfocus "$win"
xdotool mousemove --window "$win" 240 160 click 1
sleep .8
xdotool type --delay 55 'touch checked'
sleep .3
capture typed
xdotool mousemove 240 160 click 3
sleep .3
keys Return Up
capture menu
test ! -e checked
keys Escape Return
for _ in {1..20}; do [[ -e checked ]] && break; sleep .1; done
test -e checked

# The wheel moves the pointer end of the range, even if the pointer stays
# still. Compare both drags so the assertion is independent of font metrics.
if command -v wl-paste >/dev/null 2>&1; then
    xdotool type --delay 30 'seq 1 200'
    keys Return
    for gesture in drag scroll; do
        xdotool mousemove --window "$win" 94 204 mousedown 1 sleep .15 \
            mousemove --window "$win" 5 105 sleep .15
        if [[ "$gesture" == scroll ]]; then
            xdotool keydown shift click 4 sleep .3 keyup shift
        fi
        xdotool mouseup 1
        keys ctrl+shift+c
        WAYLAND_DISPLAY=edda-test timeout 5 wl-paste > "$out/$gesture.txt"
    done
    first=$(head -n 1 "$out/scroll.txt")
    last=$(tail -n 1 "$out/drag.txt")
    test "$first" -lt "$(head -n 1 "$out/drag.txt")"
    seq "$first" "$last" | cmp - "$out/scroll.txt"
    keys shift+Page_Down
fi

xdotool type --delay 25 'echo $$ > before-settings'
keys Return
keys ctrl+comma Tab Return Down Escape
grep -q 'theme = "catppuccin-mocha"' "$config"
keys Return Down Return
sleep .5
grep -q 'theme = "ghostty"' "$config"
keys Tab Tab Tab Tab Tab Tab Tab Tab Tab
capture settings
# Navigate Settings sidebar down to Security and Plugins tabs (Appearance=0 -> Terminal=1 -> Profiles=2 -> Agents=3 -> Security=4 -> Plugins=5).
keys Down Down Down Down
capture settings-security
keys Down
capture settings-plugins
xdotool windowsize "$win" 1180 760
capture settings-plugins-wide
# The old plus hit area and the keyboard shortcut must leave the original shell active.
xdotool mousemove --window "$win" 200 22 click 1
keys ctrl+shift+t Escape
xdotool type --delay 25 'echo $$ > after-settings'
keys Return
cmp before-settings after-settings
xdotool windowsize "$win" 480 320
keys ctrl+shift+p End
capture palette
keys Escape ctrl+shift+t ctrl+shift+t ctrl+shift+t ctrl+shift+t ctrl+shift+t ctrl+shift+t
keys ctrl+shift+m ctrl+b
for size in 480x320 640x420 800x520 1180x760; do
    xdotool windowsize "$win" "${size%x*}" "${size#*x}"
    capture "broadcast-$size"
done
xdotool type --delay 60 'echo $$ >> recipients'
keys Return
sleep .4
test "$(wc -l < recipients)" -eq 7
test "$(sort -u recipients | wc -l)" -eq 7
keys Escape
xdotool type --delay 50 'sleep 30'
keys Return
sleep .5
xdotool mousemove 1158 18 click 1
capture confirm
keys Escape
kill -0 "$app"
xdotool mousemove 1158 18 click 1
sleep .45
keys Return
sleep .2
kill -0 "$app"
keys Tab
sleep .45
keys Return
timeout 5 tail --pid="$app" -f /dev/null
wait "$app"
unset app

# Exercise the mouse listener itself. The keyboard shortcut bypasses TitlebarView.
cat >>"$config" <<'CONFIG'

[profiles.demo]
name = "pepe"
[profiles.demo.linux]
shell = "/bin/bash"
startup = 'echo "$EDDA_PROFILE" > "$HOME/initial-profile"'
CONFIG
WAYLAND_DISPLAY=edda-test "$bin" --profile demo >"$out/profile.log" 2>&1 &
app=$!
for _ in {1..50}; do
    [[ -s initial-profile ]] && break
    kill -0 "$app"
    sleep .1
done
grep -qx demo initial-profile
sleep 2
capture profile
xdotool mousemove --window "$win" 265 22 sleep .2 click 1
capture profile-plus
sleep .5
xdotool type --delay 35 'echo "${EDDA_PROFILE:-plain}" > "$HOME/next-profile"'
keys Return
grep -qx plain next-profile
kill -0 "$app"
kill "$app" 2>/dev/null || true
wait "$app" 2>/dev/null || true
unset app

# Protected Mode UI checks: legacy production migration (no "PROD · "), palette & context-menu toggles,
# 8-theme cycling, Settings -> Security/Plugins via palette, Audit History overlay, Shield tooltip,
# and Secure Authorization Modal (Cancel default, Tab+Enter confirm).
rm -rf -- "$XDG_CONFIG_HOME/edda/state.toml" "$XDG_CONFIG_HOME/edda/session.json"
mkdir -p "$XDG_CONFIG_HOME/edda/snippets"
cat >"$config" <<'CONFIG'
theme = "catppuccin-mocha"
language = "en"

[window]
persist_sessions = "never"
confirm_close_running = true

[control]
enabled = true
allow_read = "all"

[[security.policy.rules]]
rule_id = "smoke-policy-reload-confirm"
enforcement = "mandatory"
decision = "confirm"
reason = "Confirm config policy reload in UI smoke"
hooks = ["before_policy_change"]

[profiles.prod_legacy]
name = "LegacyProd"
production = true
[profiles.prod_legacy.linux]
shell = "/bin/bash"
startup = 'echo ok > "$HOME/legacy-started"'
CONFIG
cat >"$XDG_CONFIG_HOME/edda/snippets/smoke.toml" <<'SNIPPET'
name = "multiline-smoke"
text = "touch paste_ran\necho second_line"
run = true
SNIPPET

WAYLAND_DISPLAY=edda-test "$bin" --profile prod_legacy >"$out/protected.log" 2>&1 &
app=$!
for _ in {1..50}; do
    [[ -s "$HOME/legacy-started" ]] && break
    kill -0 "$app"
    sleep .1
done
test -s "$HOME/legacy-started"
sleep 1.5
xdotool windowsize "$win" 800 520
sleep .3

"$bin" ctl describe >"$out/ctl-describe.json"
"$bin" ctl list >"$out/ctl-list.json"
grep -q '"protected_tabs": 1' "$out/ctl-describe.json"
grep -q '"any_protected": true' "$out/ctl-describe.json"
grep -q '"protected": true' "$out/ctl-list.json"
grep -q '"migrated_profile"' "$out/ctl-list.json"
! grep -q 'PROD · ' "$out/ctl-list.json"
! grep -q 'PROD · ' "$out/protected.log"
capture protected-migrated

# The command palette and the control API must agree on the active pane ID.
xdotool mousemove --window "$win" 700 120
keys ctrl+shift+p
sleep .4
xdotool type --delay 35 'id'
capture pane-ids
keys Return
if command -v wl-paste >/dev/null 2>&1; then
    expected=$(awk '/"pane_id":/ {print $2+0; exit}' "$out/ctl-list.json")
    copied=$(WAYLAND_DISPLAY=edda-test timeout 5 wl-paste --no-newline)
    test -n "$expected"
    test "$copied" = "$expected"
fi

# Pick the registered shell, return to search and close the single dialog.
# Selecting a recipient must not install a grant.
keys ctrl+shift+p
sleep .4
xdotool type --delay 35 'permissions'
keys Return
sleep .4
xdotool type --delay 35 "$$"
capture access-clients
keys Return
capture access-selected
keys ctrl+f ctrl+u
capture access-search
keys Escape
"$bin" ctl list >"$out/ctl-after-cancel.json"
grep -q '"access": null' "$out/ctl-after-cancel.json"
grep -q '"scope": "read_only"' "$out/ctl-after-cancel.json"

# Hover the shield on the first tab in both languages.
xdotool mousemove --window "$win" 700 120
sleep .2
xdotool mousemove --window "$win" 113 24
sleep 1.0
capture shield-tooltip-en
keys ctrl+shift+p
sleep .4
xdotool type --delay 35 'idioma: espa'
keys Return
sleep .5
grep -q 'language = "es"' "$config"
xdotool mousemove --window "$win" 700 120
sleep .2
xdotool mousemove --window "$win" 113 24
sleep 1.0
capture shield-tooltip-es
keys ctrl+shift+p
sleep .4
xdotool type --delay 35 'language: english'
keys Return
sleep .5
grep -q 'language = "en"' "$config"
xdotool mousemove --window "$win" 700 120
sleep .2
xdotool mousemove --window "$win" 113 24
sleep 1.0
capture shield-tooltip

# Toggle protection OFF then ON via Tab Context Menu.
xdotool mousemove --window "$win" 162 22 sleep .2 click 3
sleep .3
keys Down Down Down
capture tab-menu-protected
keys Return
sleep .3
"$bin" ctl describe | grep -q '"protected_tabs": 0'
xdotool mousemove --window "$win" 162 22 sleep .2 click 3
sleep .3
keys Down Down Down Return
sleep .3
"$bin" ctl describe | grep -q '"protected_tabs": 1'

# Toggle protection OFF then ON via Command Palette.
keys ctrl+shift+p
sleep .4
xdotool type --delay 35 'toggle on active tab'
keys Return
sleep .3
"$bin" ctl describe | grep -q '"protected_tabs": 0'
keys ctrl+shift+p
sleep .4
xdotool type --delay 35 'toggle on active tab'
keys Return
sleep .3
"$bin" ctl describe | grep -q '"protected_tabs": 1'

# Open Settings -> Security & Plugins via Command Palette.
keys ctrl+shift+p
sleep .4
xdotool type --delay 35 'security'
keys Return
sleep .3
capture palette-security
keys Down
sleep .3
capture palette-plugins
keys Escape
sleep .3

# Open Audit History overlay (Ctrl+Shift+A), export redacted NDJSON outside host_data_dir, and close.
keys ctrl+shift+a
sleep .4
capture audit-history
keys ctrl+e
sleep .4
if ! compgen -G "$HOME/edda-audit-export-*.ndjson" >/dev/null 2>&1; then
    xdotool mousemove --window "$win" 620 91 click 1
fi
for _ in {1..20}; do
    compgen -G "$HOME/edda-audit-export-*.ndjson" >/dev/null && break
    sleep .1
done
capture audit-export
compgen -G "$HOME/edda-audit-export-*.ndjson" >/dev/null
export_file=$(ls -1 "$HOME"/edda-audit-export-*.ndjson | head -n 1)
test -s "$export_file"
keys Escape
sleep .3

# Cycle all 8 themes while Protected Mode shield is visible.
for index in {1..8}; do
    keys ctrl+shift+l
    capture "protected-theme-$index"
    kill -0 "$app"
done
capture protected-themes
# Allow transient theme toast to clear before capturing modal at 800x520 so zero toast bleeds behind dialog.
sleep 3.6

# Trigger Secure Authorization Modal on protected tab:
# 1) Bare Enter is ignored because Cancel is focused by default; Escape cancels.
keys ctrl+shift+k
sleep .4
keys Return
sleep .4
test ! -e "$HOME/paste_ran"
capture paste-confirm
keys Return
sleep .2
test ! -e "$HOME/paste_ran"
keys Escape
sleep .3
test ! -e "$HOME/paste_ran"

# 2) Move focus explicitly with Tab, wait past 300ms cooldown, then confirm with Enter.
keys ctrl+shift+k
sleep .4
keys Return
sleep .4
keys Tab
sleep .4
keys Return
for _ in {1..30}; do
    [[ -e "$HOME/paste_ran" ]] && break
    kill -0 "$app"
    sleep .1
done
test -e "$HOME/paste_ran"

# 3) BeforePolicyChange (PolicyReload) Confirm continuation + Deny paste modal (no allow button):
cat >>"$config" <<'DENYRULE'

[[security.policy.rules]]
rule_id = "smoke-paste-deny"
enforcement = "mandatory"
decision = "deny"
reason = "Paste explicitly denied by smoke policy rule"
hooks = ["before_paste", "before_command"]
DENYRULE
rm -f -- "$HOME/paste_ran"
keys ctrl+shift+p
sleep .4
xdotool type --delay 35 'reload config'
keys Return
sleep .5
capture policy-confirm
# Cancel by default + Escape cancels reload (so paste would still not be under deny yet)
keys Return
sleep .2
keys Escape
sleep .3
# Re-open PolicyReload modal, move focus with Tab, wait >300ms cooldown, and confirm with Enter.
keys ctrl+shift+p
sleep .4
xdotool type --delay 35 'reload config'
keys Return
sleep .5
keys Tab
sleep .45
keys Return
sleep .5
# Trigger snippet on protected tab again -> Deny rule blocks cleanly with NO allow button.
keys ctrl+shift+k
sleep .4
keys Return
sleep .5
capture paste-deny-modal
keys Tab
sleep .45
keys Return
sleep .3
test ! -e "$HOME/paste_ran"
keys Escape
sleep .3

if command -v wl-copy >/dev/null 2>&1; then
    printf 'echo wl1\necho wl2\n' | WAYLAND_DISPLAY=edda-test timeout 5 wl-copy 2>/dev/null || true
    keys ctrl+shift+v
    sleep .3
    keys Escape
fi

# All windows served by one Tieline endpoint must have disjoint pane IDs.
keys ctrl+shift+n
for _ in {1..30}; do
    kill -0 "$app"
    "$bin" ctl list >"$out/ctl-windows.json"
    if [[ $(grep '"window_id":' "$out/ctl-windows.json" | sort -u | wc -l) -ge 2 ]]; then
        break
    fi
    sleep .2
done
awk -v service="edda@$app" '
    /"window_id":/ { windows[$2+0]=1 }
    /"service_id":/ { if (!index($2, "\"" service "\"")) exit 1; services++ }
    /"pane_id":/ { if (panes[$2+0]++) exit 1; count++ }
    END { if (length(windows) < 2 || count != services || count < 2) exit 1 }
' "$out/ctl-windows.json"
keys ctrl+shift+p
sleep .4
xdotool type --delay 35 'id'
capture pane-ids-across-windows
keys Escape

kill -0 "$app"
# Graceful shutdown + zero orphan process verification under this isolated profile.
kill -TERM "$app"
timeout 5 tail --pid="$app" -f /dev/null || true
wait "$app" 2>/dev/null || true
unset app
if command -v pgrep >/dev/null 2>&1; then
    orphans=$(pgrep -af "$profile" | grep -Ev "^(${compositor}|[0-9]+ .*/weston )|pgrep" || true)
    if [[ -n "$orphans" ]]; then
        echo "Orphan processes detected under $profile:" >&2
        echo "$orphans" >&2
        exit 1
    fi
fi
echo "UI smoke checks passed (Weston + headless)"
BASH
