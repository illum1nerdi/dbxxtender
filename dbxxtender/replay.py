"""Record a run of a DOS program and replay it to the same instruction.

A recording is a folder holding the whole machine at the start point (a DOSBox-X .sav), the
keyboard and mouse input queued from there (in emulated milliseconds), how far the run went (a
number of instructions) and what it ended with (registers, a RAM snapshot and its hash).
Replaying loads the state into a fresh DOSBox-X with the same settings, queues the same input,
runs the same number of instructions and checks that the machine ends the same. Any difference
means something the run depends on was not reproduced (or the program, emulator or settings
changed); `dbxxtender diff` on the two final snapshots shows where.

Needs a DOSBox-X build whose agent has state.save and state.load (plus input.keyboard and
input.mouse for input), and fixed cycles: with `cycles=max` the emulated time an instruction
takes depends on the host, so input and timer interrupts land on different instructions.

Recording loads its own state back before running: a run straight after saving is not quite
the run a load gives (a load does not restore every last timing detail), and replays must
match the recording, so the recording is itself a replay.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import uuid
from pathlib import Path
from typing import Any

from . import snapshot
from .sample import run_instructions

FORMAT = "dbxxtender-recording"
VERSION = 1
STATE_FILE = "state.sav"
FINAL_SNAPSHOT = "final.dbxsnap"
MANIFEST = "recording.json"


def is_fixed(cycles: str) -> bool:
    words = cycles.split()
    return bool(words) and (words[0] == "fixed" or words[0].isdigit())


def _require_states(target: Any) -> None:
    capabilities = target.client.capabilities()
    machine = capabilities.get("machine_state") or {}
    if not (machine.get("save") and machine.get("load")):
        raise RuntimeError("this DOSBox-X build cannot save and load states through the agent "
                           "(agent methods state.save and state.load)")


def _finish(target: Any, memsize_mb: int, instructions: int, timeout_ms: int) -> tuple[dict[str, Any], snapshot.Snapshot]:
    stop = run_instructions(target, instructions, timeout_ms=timeout_ms)
    snap = snapshot.take(target.client, target.session_id, target.memory_address, memsize_mb << 20,
                         source="dbxxtender replay")
    registers = target.registers()
    result = {"stop": {k: v for k, v in stop.items() if k in ("state", "reason", "timed_out")},
              "registers": {k: v for k, v in registers.items() if isinstance(v, int)},
              "ram_sha256": hashlib.sha256(snap.memory).hexdigest()}
    return result, snap


def record(target: Any, workdir: Path, out_dir: Path, program: str, arguments: list[str], cycles: str,
           memsize_mb: int, instructions: int, keys: list[dict[str, Any]] | None = None,
           mouse: list[dict[str, Any]] | None = None, timeout_ms: int = 120000) -> dict[str, Any]:
    """Record from where `target` stands now (stopped). `workdir` is the folder DOSBox-X has as C:
    (the agent keeps state files there). Writes `out_dir` and returns the manifest."""
    if not is_fixed(cycles):
        raise ValueError(f"recording needs fixed cycles (for example 'fixed 20000'), not {cycles!r}")
    _require_states(target)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    name = f"dbxx-{uuid.uuid4().hex[:12]}.sav"
    saved = Path(target.client.save_state(target.session_id, name))
    try:
        target.client.load_state(target.session_id, name)
        shutil.copyfile(saved, out_dir / STATE_FILE)
    finally:
        _remove_state(saved)
    if keys:
        target.send_keys(keys)
    if mouse:
        target.send_mouse(mouse)
    result, snap = _finish(target, memsize_mb, instructions, timeout_ms)
    snap.save(out_dir / FINAL_SNAPSHOT)
    manifest = {"format": FORMAT, "version": VERSION, "program": program, "arguments": list(arguments),
                "settings": {"cycles": cycles, "memsize_mb": memsize_mb}, "state": STATE_FILE,
                "input": {"keyboard": keys or [], "mouse": mouse or []},
                "instructions": instructions, "result": result, "final_snapshot": FINAL_SNAPSHOT}
    (out_dir / MANIFEST).write_text(json.dumps(manifest, indent=1) + "\n")
    return manifest


def load(recording: Path) -> dict[str, Any]:
    manifest = json.loads((Path(recording) / MANIFEST).read_text())
    if manifest.get("format") != FORMAT or manifest.get("version") != VERSION:
        raise ValueError(f"{recording} is not a {FORMAT} version {VERSION} folder")
    return manifest


def replay(target: Any, workdir: Path, recording: Path, timeout_ms: int = 120000,
           snapshot_out: Path | None = None) -> dict[str, Any]:
    """Load the recording's state into `target`'s session (stopped, any program), queue its input,
    run it and compare. Returns {"same": bool, "differences": [...], "result": ...}."""
    _require_states(target)
    recording = Path(recording)
    manifest = load(recording)
    name = f"dbxx-{uuid.uuid4().hex[:12]}.sav"
    copy = Path(workdir) / name
    shutil.copyfile(recording / manifest["state"], copy)
    try:
        target.client.load_state(target.session_id, name)
    finally:
        _remove_state(copy)
    if manifest["input"]["keyboard"]:
        target.send_keys(manifest["input"]["keyboard"])
    if manifest["input"]["mouse"]:
        target.send_mouse(manifest["input"]["mouse"])
    result, snap = _finish(target, manifest["settings"]["memsize_mb"], manifest["instructions"], timeout_ms)
    if snapshot_out is not None:
        snap.save(snapshot_out)
    return {"same": not compare(manifest["result"], result), "differences": compare(manifest["result"], result),
            "result": result}


def compare(expected: dict[str, Any], actual: dict[str, Any]) -> list[str]:
    differences = []
    if expected["stop"] != actual["stop"]:
        differences.append(f"stop: recorded {expected['stop']}, replayed {actual['stop']}")
    for name in sorted(set(expected["registers"]) | set(actual["registers"])):
        a, b = expected["registers"].get(name), actual["registers"].get(name)
        if a != b:
            differences.append(f"register {name}: recorded {_hex(a)}, replayed {_hex(b)}")
    if expected["ram_sha256"] != actual["ram_sha256"]:
        differences.append("RAM differs (compare the final snapshots with dbxxtender diff)")
    return differences


def _hex(value: Any) -> str:
    return f"{value:#x}" if isinstance(value, int) else str(value)


def _remove_state(path: Path) -> None:
    """Remove a state file and the flagged-files companion DOSBox-X writes beside it (.dat)."""
    for each in (path, path.with_suffix(".dat")):
        try:
            each.unlink()
        except OSError:
            pass
