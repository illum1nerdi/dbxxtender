"""Offline test: the launcher retries session.start only for the agent's intermittent C: mount failure.

    python3 tests/launcher/test_retry.py
"""
from __future__ import annotations

import sys
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from dbxxtender.launcher import HeadlessDosbox  # noqa: E402

failures: list[str] = []


def check(name: str, ok: bool) -> None:
    print(("PASS " if ok else "FAIL ") + name, flush=True)
    if not ok:
        failures.append(name)


def box_with(start) -> HeadlessDosbox:
    box = HeadlessDosbox.__new__(HeadlessDosbox)
    box.client = types.SimpleNamespace(start=start)
    box._retry_start()
    return box


def main() -> int:
    calls: list[str] = []

    def flaky(program: str) -> str:
        calls.append(program)
        if len(calls) < 3:
            raise RuntimeError("Configured C drive mount did not become active")
        return "session"

    check("a failed C: mount is retried until it takes", box_with(flaky).client.start("A.COM") == "session"
          and calls == ["A.COM"] * 3)

    def broken(program: str) -> str:
        raise RuntimeError("Configured C drive mount did not become active")

    try:
        box_with(broken).client.start("A.COM")
        gave_up = False
    except RuntimeError:
        gave_up = True
    check("a mount that never takes still fails in the end", gave_up)

    other: list[str] = []

    def missing(program: str) -> str:
        other.append(program)
        raise RuntimeError("No such file")

    try:
        box_with(missing).client.start("A.COM")
    except RuntimeError:
        pass
    check("other errors are not retried", other == ["A.COM"])
    print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
