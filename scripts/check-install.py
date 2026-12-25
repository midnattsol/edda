#!/usr/bin/python3
"""Check an unpacked Linux install through the desktop launcher, without a display."""

import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from gi.repository import Gio

ROOT = Path(__file__).resolve().parents[1]


def check(work, name, use_home=False):
    prefix = work / name
    if use_home:
        os.environ["HOME"] = str(prefix)
        os.environ.pop("PREFIX", None)
        prefix = prefix / ".local"
    else:
        os.environ["PREFIX"] = str(prefix)

    subprocess.run(["sh", "install.sh", "--no-build"], cwd=work, check=True)
    desktop = prefix / "share/applications/edda.desktop"
    subprocess.run(["desktop-file-validate", desktop], check=True)

    marker = work / "launched"
    marker.unlink(missing_ok=True)
    os.environ["EDDA_LAUNCH_MARKER"] = str(marker)
    app = Gio.DesktopAppInfo.new_from_filename(str(desktop))
    assert app.launch([], None)
    for _ in range(150):
        if marker.exists() and marker.stat().st_size:
            break
        time.sleep(0.02)
    assert marker.read_text() == f"{prefix}/bin/edda\n0\n", desktop.read_text()
    subprocess.run(["sh", "uninstall.sh"], cwd=work, check=True)
    assert not desktop.exists() and not (prefix / "bin/edda").exists()


def main():
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory).resolve()
        os.environ.update(HOME=str(work), XDG_DATA_HOME=str(work / "data"),
                          XDG_CONFIG_HOME=str(work / "config"), XDG_CACHE_HOME=str(work / "cache"),
                          DBUS_SESSION_BUS_ADDRESS=f"unix:path={work}/unused")
        for script in ("install.sh", "uninstall.sh"):
            shutil.copyfile(ROOT / script, work / script)
        (work / "assets").mkdir()
        for asset in ("edda.desktop", "edda.png"):
            shutil.copyfile(ROOT / "assets" / asset, work / "assets" / asset)
        binary = work / "edda"
        binary.write_text('#!/bin/sh\nprintf "%s\\n" "$0" "$#" > "$EDDA_LAUNCH_MARKER"\n')
        binary.chmod(0o755)
        check(work, "ordinary")
        check(work, "Área de I+D & QA", use_home=True)
        check(work, 'prefix | "$HOME" 50% `x` \\')
        check(work, 'branch=qa 70% $(echo bad) ; & "qa"')
        os.environ["PREFIX"] = str(work / "bad\nprefix")
        result = subprocess.run(["sh", "install.sh", "--no-build"], cwd=work)
        assert result.returncode != 0 and not Path(os.environ["PREFIX"]).exists()


if __name__ == "__main__":
    main()
