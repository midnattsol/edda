#!/usr/bin/env bash
# Linux UI regression checks. Build with cargo build --release first.
# Requires xvfb-run, xauth, Weston (X11 + kiosk), xdotool and ImageMagick.
set -euo pipefail
cd "$(dirname "$0")/.."
bin="$PWD/target/release/edda"
test -x "$bin"
out=$(mktemp -d "${TMPDIR:-/tmp}/edda-ui-smoke.XXXXXXXX")
trap 'rm -rf -- "$out"' EXIT
echo "UI screenshots and logs in $out"

# The keyboard driver must only ever run on the private X server.
xvfb-run -a -s '-screen 0 1280x900x24 -nolisten tcp' bash -seu -- "$bin" "$out" <<'BASH'
bin=$1
out=$2
profile=$(mktemp -d)
export HOME="$profile"
export XDG_RUNTIME_DIR="$HOME/runtime" XDG_CONFIG_HOME="$HOME/.config" XDG_CACHE_HOME="$HOME/.cache"
export SHELL=/bin/bash EDDA_NO_UPDATE_CHECK=1
unset WAYLAND_DISPLAY DBUS_SESSION_BUS_ADDRESS
cd "$HOME"
cleanup() {
    if [[ -n ${app:-} ]]; then kill "$app" 2>/dev/null || true; fi
    if [[ -n ${compositor:-} ]]; then kill "$compositor" 2>/dev/null || true; fi
    rm -rf -- "$profile"
}
trap cleanup EXIT
mkdir -m 700 -p "$XDG_RUNTIME_DIR" "$XDG_CONFIG_HOME/edda"
config="$XDG_CONFIG_HOME/edda/config.toml"
printf 'theme = "catppuccin-mocha"\nlanguage = "es"\n[window]\npersist_sessions = false\nconfirm_close_running = true\n' >"$config"
printf '[core]\nshell=kiosk-shell.so\nidle-time=0\n' >weston.ini
weston --config="$HOME/weston.ini" --backend=x11 --renderer=pixman --width=480 --height=320 \
    --socket=edda-test >"$out/weston.log" 2>&1 &
compositor=$!
win=$(timeout 10 xdotool search --sync --onlyvisible --limit 1 --class 'Weston Compositor')
xdotool windowfocus "$win"
WAYLAND_DISPLAY=edda-test "$bin" -w "$HOME" >"$out/edda.log" 2>&1 &
app=$!
keys() { xdotool key --delay 140 "$@"; sleep .2; }
capture() { sleep .3; kill -0 "$app"; timeout 5 import -window "$win" "$out/$1.png"; }
sleep 2
xdotool type --delay 45 'touch checked'
xdotool mousemove 240 160 click 3
sleep .3
keys Return Up
capture menu
test ! -e checked
keys Escape Return
test -e checked

keys ctrl+comma Tab Return Down Escape
grep -q 'theme = "catppuccin-mocha"' "$config"
keys Return Down Return
sleep .5
grep -q 'theme = "ghostty"' "$config"
keys Tab Tab Tab Tab Tab Tab Tab Tab Tab
capture settings
keys Escape ctrl+shift+p End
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
echo "UI smoke checks passed"
BASH
