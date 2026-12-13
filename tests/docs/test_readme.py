"""Offline test: the README's agent guide stays in step with the code.

    python3 tests/docs/test_readme.py

Every MCP tool the server offers must appear in the README, every `python3 -m dbxxtender <command>`
the README shows must be a real command, and the guide's build table must name the branch CI builds.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + ("" if ok or not detail else f": {detail}"), flush=True)
    if not ok:
        failures.append(name)


def main() -> int:
    readme = (REPO / "README.md").read_text()
    tools = set(re.findall(r'^\s+"(dos_\w+)": \(', (REPO / "dbxxtender" / "mcp_server.py").read_text(), re.M))
    missing = sorted(t for t in tools if f"`{t}`" not in readme)
    check("the MCP server offers tools", len(tools) >= 20, str(len(tools)))
    check("every MCP tool is documented in the README", not missing, ", ".join(missing))

    commands = set(re.findall(r'sub\.add_parser\("([\w-]+)"', (REPO / "dbxxtender" / "__main__.py").read_text()))
    shown = set(re.findall(r"python3? -m dbxxtender ([a-z][\w-]*)", readme))
    unknown = sorted(shown - commands)
    check("every command the README shows exists", not unknown, ", ".join(unknown))

    ci = (REPO / ".github" / "workflows" / "ci.yml").read_text()
    ref = re.search(r"INPUT_REF: (\S+)", ci)
    check("the guide names the branch CI builds", ref is not None and ref.group(1) in readme,
          ref.group(1) if ref else "no INPUT_REF")
    version = re.search(r'__version__ = "([\d.]+)"', (REPO / "dbxxtender" / "__init__.py").read_text())
    shown = subprocess.run([sys.executable, "-m", "dbxxtender", "--version"], cwd=REPO, capture_output=True, text=True)
    check("--version prints the package version", version is not None and
          shown.stdout.strip() == f"dbxxtender {version.group(1)}", shown.stdout + shown.stderr)
    print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
