"""Check workspace boundaries without compiling or fetching dependencies."""

from pathlib import Path
import json
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
MAX_LINES = 600


def check_dependencies():
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"],
        cwd=ROOT,
    ))
    # Cargo records the original package name even for renamed dependencies.
    # Treat platform-specific edges equally and allow test-only fixtures.
    edges = {
        pkg["name"]: {dep["name"] for dep in pkg["dependencies"] if dep["kind"] != "dev"}
        for pkg in metadata["packages"]
    }
    desktop = {"edda-ui", "edda-terminal", "edda-gpui-linux"}
    required = desktop | {
        "edda-platform", "edda-agents", "edda-app-host", "edda-daemon",
        "edda-terminal-core", "edda-control", "edda-adapter-install",
        "edda-plugin-host", "edda-headless-host", "edda-security-core",
        "edda-exec-runtime", "edda-coordination",
    }
    for missing in sorted(required - edges.keys()):
        yield f"{missing} is missing from the workspace"

    packages = {pkg["id"]: pkg for pkg in metadata["packages"]}
    defaults = [packages[key] for key in metadata["workspace_default_members"]]
    if len({pkg["version"] for pkg in defaults}) != 1:
        yield "The executable and application libraries must use the same release version"
    bins = sorted(target["name"] for pkg in defaults for target in pkg["targets"]
                  if "bin" in target["kind"])
    if bins != ["edda"]:
        yield f"The default build should produce only the edda command, found {bins}"

    for root in sorted(edges.keys() - desktop):
        pending = [(root,)]
        seen = set()
        while pending:
            path = pending.pop()
            name = path[-1]
            if name in seen:
                continue
            seen.add(name)
            if name in desktop or name.startswith("gpui"):
                yield "Desktop dependency in a headless library: " + " -> ".join(path)
                continue
            if name == "edda-agents" and root not in {"edda-agents", "edda-app-host"}:
                yield "Client setup in a runtime library: " + " -> ".join(path)
                continue
            if name == "edda-plugin-host" and root == "edda-daemon":
                yield "Plugin host in the session daemon: " + " -> ".join(path)
                continue
            pending.extend((*path, dep) for dep in sorted(edges.get(name, ())))


def check_lengths():
    # Ignore build outputs, local files excluded by Git and the external GPUI fork.
    files = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard",
         "--", "*.rs", ":(exclude)patches/**"],
        cwd=ROOT,
    )
    for name in files.decode().split("\0"):
        path = ROOT / name
        if not path.is_file():
            continue
        with path.open(encoding="utf-8") as source:
            count = sum(1 for _ in source)
        if count > MAX_LINES:
            yield f"{name} has {count} lines (limit {MAX_LINES})"


if __name__ == "__main__":
    problems = [*check_dependencies(), *check_lengths()]
    for problem in problems:
        print(problem, file=sys.stderr)
    sys.exit(bool(problems))
