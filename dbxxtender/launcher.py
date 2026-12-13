"""Start a stock DOSBox-X headless with its RPC debugger agent, and connect to it.

DOSBox-X is never patched: this writes an agent config and a small .conf, starts the executable
with no window, terminal or audio, and returns an AgentClient from the DOSBox-X tree's own Python
client (client/python/dosbox_agent, GPL-2.0, imported at run time, never copied here).
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

HEADLESS_CONF = """[sdl]
autolock=false
[dosbox]
debugger headless=true
memsize={memsize}
[cpu]
# The dynamic core runs whole basic blocks, so single steps and breakpoints would skip
# instructions in protected mode. The debugger needs the normal core.
core=normal
cycles={cycles}
[dos]
ems={ems}
[video]
# Otherwise each frame's per-scanline draw events exist only when the host renderer takes the frame,
# so the set of pending emulator events, and with it the instruction at which an interrupt raised
# inside a software INT is taken, depends on host timing: runs from one saved state then differ.
scanline render on demand=true
"""


IS_WINDOWS = os.name == "nt"
# Visual Studio configuration that compiles the agent in. The published Windows release builds
# use the Release configurations, which leave it out.
WINDOWS_CONFIGURATION = "Agent Debug SDL2"


def default_executable(dosbox_tree: Path) -> Path:
    tree = Path(dosbox_tree).resolve()
    if IS_WINDOWS:
        return tree / "bin" / "x64" / WINDOWS_CONFIGURATION / "dosbox-x.exe"
    return tree / "src" / "dosbox-x"


def import_agent_client(dosbox_tree: Path) -> Any:
    """Import and return the dosbox_agent package from a DOSBox-X source tree."""
    client_dir = Path(dosbox_tree).resolve() / "client" / "python"
    if not (client_dir / "dosbox_agent").is_dir():
        raise FileNotFoundError(f"no dosbox_agent client under {client_dir}")
    if str(client_dir) not in sys.path:
        sys.path.insert(0, str(client_dir))
    import dosbox_agent  # noqa: PLC0415

    return dosbox_agent


@dataclass
class HeadlessDosbox:
    """A running headless DOSBox-X process with a connected agent client."""

    dosbox_tree: Path
    workdir: Path
    scratch: Path = field(default_factory=lambda: Path(tempfile.mkdtemp(prefix="dbxx-")))
    executable: Path | None = None
    cycles: str = "max"
    ems: bool = False
    memsize_mb: int = 16
    start_timeout_s: float = 30.0
    process: subprocess.Popen | None = None
    client: Any = None
    agent: Any = None  # the dosbox_agent module

    def start(self) -> "HeadlessDosbox":
        self.agent = import_agent_client(self.dosbox_tree)
        exe = Path(self.executable) if self.executable else default_executable(self.dosbox_tree)
        if not exe.exists():
            raise FileNotFoundError(f"no DOSBox-X executable at {exe}")
        self.scratch.mkdir(parents=True, exist_ok=True)
        if IS_WINDOWS:
            transport, endpoint = "named_pipe", rf"\\.\pipe\dbxxtender-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        else:
            transport, endpoint = "unix_socket", str(self.scratch / "agent.sock")
        env_file = self.scratch / "agent.env"
        env_file.write_text(
            f"transport={transport}\n"
            f"endpoint={endpoint}\n"
            f"dosbox_executable={exe}\n"
            f"dosbox_workdir={Path(self.workdir).resolve()}\n"
            "profile=production\n"
            "request_timeout_ms=10000\n"
            "max_message_bytes=1048576\n"
            "max_memory_read_bytes=65536\n"
            "max_trace_events=10000\n",
            newline="\n",
        )
        conf = self.scratch / "dosbox.conf"
        conf.write_text(HEADLESS_CONF.format(cycles=self.cycles, ems="true" if self.ems else "false",
                                       memsize=self.memsize_mb), newline="\n")
        env = dict(os.environ, SDL_VIDEODRIVER="dummy", SDL_AUDIODRIVER="dummy")
        self._log = open(self.scratch / "dosbox.log", "w")
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        self.process = subprocess.Popen(
            [str(exe), "-conf", str(conf), "--agent-config", str(env_file), "-nopromptquit"],
            stdin=subprocess.DEVNULL, stdout=self._log, stderr=subprocess.STDOUT, env=env,
            cwd=str(self.scratch), creationflags=flags)
        self.client = self.agent.AgentClient.from_config(env_file)
        # Wait until the agent answers: that covers the socket file appearing on POSIX and the
        # named pipe being created on Windows, which leaves no file to watch.
        deadline = time.time() + self.start_timeout_s
        while True:
            if self.process.poll() is not None:
                raise RuntimeError(f"DOSBox-X exited with {self.process.returncode}; see {self.scratch}/dosbox.log")
            try:
                self.client.capabilities()
                break
            except Exception as error:  # noqa: BLE001 - not listening yet
                if time.time() > deadline:
                    raise TimeoutError(f"agent at {endpoint} did not answer: {error}; "
                                       f"see {self.scratch}/dosbox.log") from error
                time.sleep(0.2)
        self._retry_start()
        return self

    def _retry_start(self) -> None:
        """Make client.start retry when the agent's one-time MOUNT of C: does not take.

        Now and then (seen on CI runners, not reproduced locally) the first session.start fails with
        "Configured C drive mount did not become active" although the shell is ready; the agent fails
        before it starts anything, so trying again a moment later is safe, and it then succeeds."""
        original = self.client.start

        def start(*args: Any, **kwargs: Any) -> Any:
            for attempt in range(4):
                try:
                    return original(*args, **kwargs)
                except Exception as error:  # noqa: BLE001 - only the two known start failures are retried
                    if self._died_during_start():
                        return self._restart_and_start(error, *args, **kwargs)
                    if "did not become active" not in str(error) or attempt == 3:
                        raise
                    time.sleep(0.5)
            raise AssertionError("unreachable")

        self.client.start = start

    def _died_during_start(self) -> bool:
        process = self.process
        if process is None:
            return False
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            return False
        return True

    def _restart_and_start(self, error: Exception, *args: Any, **kwargs: Any) -> Any:
        """Start a fresh DOSBox-X when the first session.start killed it, then start the program there.

        Release builds before the agent fix in joncampbell123/dosbox-x#6959 now and then run the
        agent's MOUNT of C: while the DOS shell is still starting up, and DOSBox-X aborts ("something
        is messing with the memory"); the client sees a broken connection. A fresh process is
        independent of the dead one, so starting again is safe. Two restarts at most."""
        restarts = getattr(self, "_restarts", 0)
        if restarts >= 2:
            raise error
        self._restarts = restarts + 1
        self.close()
        self.process = None
        self.client = None
        if not IS_WINDOWS:
            (self.scratch / "agent.sock").unlink(missing_ok=True)
        self.start()
        return self.client.start(*args, **kwargs)

    def close(self) -> None:
        if self.client is not None:
            try:
                self.client.close()
            except Exception:  # noqa: BLE001 - best effort on shutdown
                pass
        if self.process is not None and self.process.poll() is None:
            self.process.kill()
            self.process.wait()
        if getattr(self, "_log", None):
            self._log.close()

    def __enter__(self) -> "HeadlessDosbox":
        return self if self.process is not None else self.start()

    def __exit__(self, *exc: object) -> None:
        self.close()
