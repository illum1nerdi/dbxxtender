"""Offline test: the launcher retries session.start only for the agent's intermittent C: mount failure.

    python3 tests/launcher/test_retry.py
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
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

    # DOSBox-X dies during the first session.start (release builds before the agent's shell-ready fix):
    # the launcher starts a fresh process and starts the program there, at most twice.
    class Dead:
        def wait(self, timeout=None):
            return 134

        def poll(self):
            return 134

    class Alive:
        def wait(self, timeout=None):
            raise subprocess.TimeoutExpired("dosbox-x", timeout)

        def poll(self):
            return None

    def crashing_box(crashes: int) -> tuple[HeadlessDosbox, list[str]]:
        log: list[str] = []
        box = HeadlessDosbox.__new__(HeadlessDosbox)
        box.scratch = Path(tempfile.mkdtemp(prefix="dbxx-retry-"))

        def fake_start() -> HeadlessDosbox:
            log.append("restart")
            box.process = Dead() if log.count("restart") < crashes else Alive()

            def start(program: str) -> str:
                log.append(program)
                if isinstance(box.process, Dead):
                    raise BrokenPipeError("Broken pipe")
                return "session"

            box.client = types.SimpleNamespace(start=start, close=lambda: None)
            box._retry_start()
            return box

        box.start = fake_start
        box.process = Dead()

        def first(program: str) -> str:
            log.append(program)
            raise BrokenPipeError("Broken pipe")

        box.client = types.SimpleNamespace(start=first, close=lambda: None)
        box._retry_start()
        return box, log

    box, log = crashing_box(1)
    check("a DOSBox-X that dies during start is restarted and the program started there",
          box.client.start("A.COM") == "session" and log == ["A.COM", "restart", "A.COM"])
    box, log = crashing_box(5)
    try:
        box.client.start("A.COM")
        gave_up = False
    except BrokenPipeError:
        gave_up = True
    check("restarts stop after two", gave_up and log.count("restart") == 2)
    print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
