"""Record and replay test: a recorded run replays to the same instruction, registers and RAM.

Usage: python3 tests/replay/test_replay.py <dosbox-x tree>
Needs a DOSBox-X build whose agent has state.save/state.load and input.keyboard/input.mouse.
Assembles tests/programs/replay.asm (its memory depends on when timer ticks, keys and mouse
motion arrive, and on the real-time clock), records it with `dbxxtender record`, replays it with
`dbxxtender replay` in fresh DOSBox-X processes, checks that a changed input is caught, and
saves and loads a state through MCP. Exit code 0 means every check passed.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from dbxxtender import replay, snapshot  # noqa: E402
from dbxxtender.mcp_server import DosDebugServer  # noqa: E402

failures: list[str] = []
CYCLES = "fixed 3000"
INSTRUCTIONS = 1_500_000  # about 500 ms of emulated time at 3000 cycles per ms: several timer ticks


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""), flush=True)
    if not ok:
        failures.append(name)


def cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "dbxxtender", *args], cwd=REPO, capture_output=True,
                          text=True, timeout=600)


def program_data(snap: snapshot.Snapshot) -> dict[str, int]:
    at = snap.memory.find(b"RPLY") + 4
    word = lambda offset: int.from_bytes(snap.memory[at + offset:at + offset + 2], "little")  # noqa: E731
    return {"count": int.from_bytes(snap.memory[at + 4:at + 8], "little"), "ticks": word(10),
            "keys": word(12), "mickeys_x": word(14), "mickeys_y": word(16)}


def main() -> int:
    tree = Path(sys.argv[1]).resolve()
    work = Path(tempfile.mkdtemp(prefix="dbxx-replay-"))
    runtime = work / "runtime"
    runtime.mkdir()
    subprocess.run(["nasm", "-f", "bin", "-o", str(runtime / "REPLAY.COM"),
                    str(REPO / "tests" / "programs" / "replay.asm")], check=True)
    common = ["--dosbox-tree", str(tree), "--dir", str(runtime)]
    recording = work / "run.dbxrec"

    refused = cli("record", *common, "--program", "REPLAY.COM", "--cycles", "auto", "--instructions", "10",
                  "--out", str(work / "bad"))
    check("recording refuses non-fixed cycles", refused.returncode != 0 and "fixed cycles" in refused.stderr,
          refused.stderr[-200:])

    run = cli("record", *common, "--program", "REPLAY.COM", "--cycles", CYCLES,
              "--instructions", str(INSTRUCTIONS), "--keys", "wait:100 a wait:150 b", "--mouse", "wait:200 move:7,-3",
              "--out", str(recording))
    check("record succeeds", run.returncode == 0, (run.stdout + run.stderr)[-400:])
    if run.returncode != 0:
        return finish()
    manifest = replay.load(recording)
    check("the recording keeps the state, input and result",
          (recording / "state.sav").stat().st_size > 0 and len(manifest["input"]["keyboard"]) == 4
          and manifest["instructions"] == INSTRUCTIONS and len(manifest["result"]["ram_sha256"]) == 64,
          json.dumps(manifest)[:300])
    data = program_data(snapshot.load(recording / "final.dbxsnap"))
    check("the run saw timer ticks, both keys and the mouse",
          data["ticks"] >= 3 and data["keys"] == 2 and (data["mickeys_x"], data["mickeys_y"]) == (7, 0xFFFD),
          str(data))
    check("the run stopped after the instructions, not early", manifest["result"]["stop"].get("reason") == "pause",
          str(manifest["result"]["stop"]))
    remains = [p.name for p in runtime.iterdir() if p.suffix in (".sav", ".dat")]
    check("no state files are left in the program's folder", not remains, str(remains))

    for attempt in (1, 2):
        out = work / f"replay{attempt}.dbxsnap"
        again = cli("replay", str(recording), *common, "--snapshot-out", str(out))
        check(f"replay {attempt} ends the same", again.returncode == 0 and again.stdout.strip().endswith("same"),
              (again.stdout + again.stderr)[-400:])
    same = snapshot.load(work / "replay2.dbxsnap").memory == snapshot.load(recording / "final.dbxsnap").memory
    check("the replayed RAM is byte for byte the recorded RAM", same)

    tampered = work / "tampered.dbxrec"
    shutil.copytree(recording, tampered)
    changed = replay.load(tampered)
    changed["input"]["keyboard"][2]["delay_ms"] += 30  # the 'b' arrives 30 ms later
    (tampered / "recording.json").write_text(json.dumps(changed, indent=1))
    differs = cli("replay", str(tampered), *common, "--json")
    try:
        outcome = json.loads(differs.stdout)
    except ValueError:
        outcome = {}
    check("a replay with changed input is caught", differs.returncode == 1 and outcome.get("same") is False
          and any("RAM" in line for line in outcome.get("differences", [])), (differs.stdout + differs.stderr)[-300:])

    mcp_checks(tree, runtime)
    return finish()


def mcp_checks(tree: Path, runtime: Path) -> None:
    server = DosDebugServer(tree)
    next_id = [0]

    def call(tool: str, **arguments) -> tuple[bool, object]:
        next_id[0] += 1
        reply = server.handle({"jsonrpc": "2.0", "id": next_id[0], "method": "tools/call",
                               "params": {"name": tool, "arguments": arguments}})
        result = reply["result"]
        return not result["isError"], (result.get("structuredContent") or result["content"][0]["text"])

    try:
        ok, started = call("dos_start", dir=str(runtime), program="REPLAY.COM")
        check("MCP dos_start", ok, str(started)[:200])
        ok, saved = call("dos_save_state", name="mcp-test.sav")
        check("MCP dos_save_state writes into the program's folder",
              ok and Path(saved["path"]).parent.resolve() == runtime.resolve(), str(saved))
        before = call("dos_registers")[1]
        call("dos_run", timeout_ms=300)  # (not dos_step: stepping into a BIOS callback can hang the agent)
        moved = call("dos_registers")[1]
        ok, loaded = call("dos_load_state", name="mcp-test.sav")
        after = call("dos_registers")[1]
        check("MCP dos_load_state puts the registers back",
              ok and moved["eip"] != before["eip"] and (after["eip"], after["cs"]) == (before["eip"], before["cs"]),
              f"{before.get('eip')} -> {moved.get('eip')} -> {after.get('eip')}")
        ok, refused = call("dos_save_state", name="../escape.sav")
        check("MCP dos_save_state refuses paths", not ok, str(refused)[:200])
    finally:
        call("dos_stop")
        for leftover in ("mcp-test.sav", "mcp-test.dat"):
            (runtime / leftover).unlink(missing_ok=True)


def finish() -> int:
    print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
