"""Call log test: `dbxxtender calls`, `dos_calls` and dbxxtender.calls.

    python3 tests/calls/test_calls.py              # offline: specs, names, a scripted fake target
    python3 tests/calls/test_calls.py <tree>       # also live, with a DOSBox-X build that has
                                                   # agent interrupt breakpoints

Live, a real-mode .COM program (tests/programs/calls.asm) makes five known DOS calls; the log must
list them in order with the right callers and return values, honour AH filters, and work through
the CLI and MCP. If Open Watcom is available (scripts/get_watcom.py), the LE test program is run
under DOS/4GW from its first instruction, and the log must show the extender's DPMI calls and
DOS calls made in protected mode. Exit code 0 means every check passed.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tests" / "programs"))
from dbxxtender import calls  # noqa: E402

failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + ("" if ok or not detail else f": {detail}"), flush=True)
    if not ok:
        failures.append(name)


def raises(function, *args) -> bool:
    try:
        function(*args)
    except ValueError:
        return True
    return False


# ---- offline --------------------------------------------------------------------------------

class FakeTarget:
    """Plays back a script of stops: ("int", bp_index, regs) or ("ret", call_index, regs) or ("exit",)."""

    def __init__(self, script: list[tuple]) -> None:
        self.script = list(script)
        self.int_bps: list[str] = []
        self.ret_bps: list[tuple[str, int, int]] = []   # id, cs, offset
        self.deleted: list[str] = []
        self.regs: dict = {}

    def add_interrupt_breakpoint(self, vector, ah=None, al=None, once=False):
        self.int_bps.append(f"int-{vector:x}-{ah}")
        return self.int_bps[-1]

    def add_breakpoint_at(self, segment, offset, once=False):
        self.ret_bps.append((f"ret-{len(self.ret_bps)}", segment, offset))
        return self.ret_bps[-1][0]

    def delete_breakpoint(self, breakpoint_id):
        self.deleted.append(breakpoint_id)

    def registers(self):
        return self.regs

    def run(self, timeout_ms):
        if not self.script:
            return {"state": "stopped", "reason": "pause", "timed_out": True}
        step = self.script.pop(0)
        if step[0] == "exit":
            return {"state": "exited"}
        base = {name: 0 for name in calls.REGISTERS}
        self.regs = {**base, "cs": 0x800, "eip": 0x100, "eflags": 0, "cpu_mode": "real", "pc": 0x8100,
                     **step[2]}
        if step[0] == "int":
            return {"state": "stopped", "reason": "breakpoint", "breakpoint_id": self.int_bps[step[1]]}
        return {"state": "stopped", "reason": "breakpoint", "breakpoint_id": self.ret_bps[step[1]][0]}


def offline_checks() -> None:
    specs = calls.parse_specs(["21", "21/3d", "31/0501"])
    check("specs parse vectors, AH and AX",
          specs == [calls.Spec(0x21), calls.Spec(0x21, 0x3D), calls.Spec(0x31, 0x05, 0x01)], str(specs))
    for bad in ("", "x", "100", "21/12345", "21/zz"):
        check(f"spec {bad!r} is refused", raises(calls.parse_specs, [bad]))
    check("an empty spec list is refused", raises(calls.parse_specs, []))
    check("DOS and DPMI functions are named",
          calls.function_name(0x21, 0x3D00) == "open file" and calls.function_name(0x31, 0x0501) ==
          "allocate memory block" and calls.function_name(0x10, 0) is None)

    fake = FakeTarget([
        ("int", 0, {"eax": 0x3000, "eip": 0x102, "pc": 0x8102}),
        ("ret", 0, {"eax": 0x0005}),
        ("int", 0, {"eax": 0x3D00, "eip": 0x110, "pc": 0x8110}),
        ("int", 0, {"eax": 0x0100, "cpu_mode": "protected", "cs": 0x1A7, "eip": 0x2000, "pc": 0x12000}),
        ("ret", 2, {"eax": 0x1234}),
        ("ret", 1, {"eax": 0x0002, "eflags": 0x203}),
        ("int", 0, {"eax": 0x4C03, "eip": 0x120, "pc": 0x8120}),
        ("exit",),
    ])
    log = calls.record(fake, [calls.Spec(0x21)])
    summary = [(c.ax, c.mode, c.returned) for c in log.calls]
    check("calls are logged in order with their mode", [s[:2] for s in summary] ==
          [(0x3000, "real"), (0x3D00, "real"), (0x0100, "protected"), (0x4C03, "real")], str(summary))
    check("return breakpoints go after the two-byte INT, with the caller's selector",
          [(cs, off) for _, cs, off in fake.ret_bps] == [(0x800, 0x104), (0x800, 0x112), (0x1A7, 0x2002)],
          str(fake.ret_bps))
    check("nested returns go to the right call", summary[0][2] == {"eax": 5, "carry": 0} and
          summary[1][2] == {"eax": 2, "carry": 1} and summary[2][2] == {"eax": 0x1234, "carry": 0}, str(summary))
    check("exit gets no return breakpoint", len(fake.ret_bps) == 3 and summary[3][2] is None)
    check("the log ends at program exit", log.stop.get("state") == "exited" and not log.truncated)
    check("describe names the function and the result",
          log.calls[1].describe().endswith("open file  -> AX=0002 CF"), log.calls[1].describe())

    fake = FakeTarget([("int", 0, {"eax": 0x3000}), ("int", 0, {"eax": 0x3000, "cpu_mode": "protected"}),
                       ("int", 0, {"eax": 0x3000})])
    log = calls.record(fake, [calls.Spec(0x21)], max_calls=2, returns=False, modes={"real"})
    check("mode filter and max_calls", [c.mode for c in log.calls] == ["real", "real"] and log.truncated)
    check("breakpoints are removed when the log ends", fake.deleted == fake.int_bps, str(fake.deleted))
    check("summary counts per function and mode",
          calls.summary(log) == {"INT 21h AH=30h get DOS version (real)": 2}, str(calls.summary(log)))
    path = Path(tempfile.mkdtemp(prefix="dbxx-calls-")) / "c.json"
    calls.save(log, path)
    check("the JSON log loads back", calls.load(path)["calls"][0]["ax"] == 0x3000)


# ---- live -----------------------------------------------------------------------------------

# Offsets of the INT 21h instructions in CALLS.COM (org 100h) and the AH of each call.
CALL_OFFSETS = [0x102, 0x10C, 0x110, 0x11C, 0x129]
CALL_AHS = [0x30, 0x09, 0x2A, 0x3D, 0x4C]


def program_data(target, cs: int) -> dict[str, int]:
    image = target.read(cs * 16 + 0x100, 0x60)
    at = image.index(b"CALL") + 4

    def word(offset: int) -> int:
        return int.from_bytes(image[at + offset:at + offset + 2], "little")

    return {"version": word(0), "year": word(2), "open_error": word(4), "open_carry": word(6)}


def api_checks(tree: Path, runtime: Path, work: Path) -> None:
    from dbxxtender.launcher import HeadlessDosbox  # noqa: PLC0415
    from dbxxtender.target import Target  # noqa: PLC0415

    box = HeadlessDosbox(tree, runtime, scratch=work / "api")
    with box.start():
        session = box.client.start("CALLS.COM")
        target = Target(box.client, session.id, box.agent.MemoryAddress)
        check("the agent offers interrupt breakpoints", target.interrupt_breakpoints_supported())
        cs = target.registers()["cs"]
        log = calls.record(target, calls.parse_specs(["21"]), timeout_ms=20000)
    lines = "; ".join(c.describe() for c in log.calls)
    check("all five DOS calls are logged, in order", [c.ax >> 8 for c in log.calls] == CALL_AHS, lines)
    check("each call names the INT instruction that made it",
          [c.caller for c in log.calls] == [cs * 16 + o for o in CALL_OFFSETS], lines)
    check("calls in real mode say so", {c.mode for c in log.calls} == {"real"})
    returned = {c.ax >> 8: c.returned for c in log.calls}
    check("the failed open came back with carry set and error 2 (file not found)",
          returned.get(0x3D) == {"eax": returned[0x3D]["eax"], "carry": 1} and
          returned[0x3D]["eax"] & 0xFFFF == 2, str(returned.get(0x3D)))
    check("the version call came back without carry", (returned.get(0x30) or {}).get("carry") == 0)
    check("exit has no return and the log ends with the program",
          returned.get(0x4C) is None and log.stop.get("state") == "exited", str(log.stop))

    # Second run: only AH=4Ch, so the log stops at the exit call with the program's data intact.
    box = HeadlessDosbox(tree, runtime, scratch=work / "api2")
    with box.start():
        session = box.client.start("CALLS.COM")
        target = Target(box.client, session.id, box.agent.MemoryAddress)
        cs = target.registers()["cs"]
        only_exit = calls.record(target, calls.parse_specs(["21/4c"]), max_calls=1, timeout_ms=20000)
        data = program_data(target, cs)
        check("an AH filter logs only that function",
              [c.ax for c in only_exit.calls] == [0x4C03] and only_exit.truncated, str(only_exit.calls))
        check("the int breakpoint stops before the INT runs (the program is still there)",
              target.read(target.registers()["pc_linear"], 2) == b"\xcd\x21")
    check("the logged return values match what the program stored",
          returned.get(0x30, {}).get("eax", -1) & 0xFFFF == data["version"] and
          data["open_error"] == 2 and data["open_carry"] == 0xFFFF, f"{data} vs {returned}")


def cli_checks(tree: Path, runtime: Path, work: Path) -> None:
    out = work / "cli.json"
    done = subprocess.run([sys.executable, "-m", "dbxxtender", "calls", "--dosbox-tree", str(tree),
                           "--dir", str(runtime), "--program", "CALLS.COM", "--int", "21", "--list",
                           "--out", str(out)], cwd=REPO, capture_output=True, text=True, timeout=300)
    data = calls.load(out) if out.exists() else {"calls": []}
    check("CLI calls writes the log", done.returncode == 0 and
          [c["ax"] >> 8 for c in data["calls"]] == CALL_AHS, (done.stdout + done.stderr)[-400:])
    check("CLI calls prints the calls and the counts",
          "write string" in done.stdout and "INT 21h AH=3Dh open file (real)" in done.stdout, done.stdout[-400:])


def mcp_checks(tree: Path, runtime: Path) -> None:
    from dbxxtender.mcp_server import DosDebugServer  # noqa: PLC0415

    server = DosDebugServer(tree)
    next_id = [0]

    def call(tool: str, **arguments) -> tuple[bool, object]:
        next_id[0] += 1
        reply = server.handle({"jsonrpc": "2.0", "id": next_id[0], "method": "tools/call",
                               "params": {"name": tool, "arguments": arguments}})
        result = reply["result"]
        return not result["isError"], (result.get("structuredContent") or result["content"][0]["text"])

    try:
        ok, started = call("dos_start", dir=str(runtime), program="CALLS.COM")
        check("MCP dos_start", ok, str(started)[:200])
        ok, result = call("dos_calls", interrupts=["21/2a", "21/3d"])
        names = [c.get("name") for c in result.get("calls", [])] if ok else []
        check("MCP dos_calls logs the selected calls", names == ["get date", "open file"], str(result)[:300])
        check("MCP dos_calls includes return values",
              ok and result["calls"][1]["returned"]["carry"] == 1, str(result)[:300])
    finally:
        call("dos_stop")


def protected_mode_checks(tree: Path, runtime: Path, work: Path) -> None:
    try:
        from build_le import build  # noqa: PLC0415
        build(runtime)
    except FileNotFoundError as error:
        print(f"SKIP protected-mode checks: {error}")
        return
    from dbxxtender.launcher import HeadlessDosbox  # noqa: PLC0415
    from dbxxtender.target import Target  # noqa: PLC0415

    box = HeadlessDosbox(tree, runtime, scratch=work / "pm")
    with box.start():
        session = box.client.start("LE32.EXE")
        target = Target(box.client, session.id, box.agent.MemoryAddress)
        log = calls.record(target, calls.parse_specs(["21", "31"]), max_calls=300, timeout_ms=120000)
    counts = calls.summary(log)
    top = "; ".join(f"{n} {k}" for k, n in list(counts.items())[:12])
    dpmi = [c for c in log.calls if c.vector == 0x31]
    check("the extender's DPMI calls are logged in protected mode",
          dpmi and all(c.mode == "protected" for c in dpmi), top)
    check("DPMI calls are named", any(c.name == "get segment base" for c in dpmi), top)
    check("DPMI calls come back without carry", all(c.returned and not c.returned["carry"]
                                                    for c in dpmi if c.name == "get segment base"))
    check("DOS calls are logged in both modes (protected, and reflected to real mode)",
          {c.mode for c in log.calls if c.vector == 0x21} == {"real", "protected"}, top)


def main() -> int:
    offline_checks()
    if len(sys.argv) > 1:
        tree = Path(sys.argv[1]).resolve()
        work = Path(tempfile.mkdtemp(prefix="dbxx-calls-"))
        runtime = work / "runtime"
        runtime.mkdir()
        subprocess.run(["nasm", "-f", "bin", "-o", str(runtime / "CALLS.COM"),
                        str(REPO / "tests" / "programs" / "calls.asm")], check=True)
        api_checks(tree, runtime, work)
        cli_checks(tree, runtime, work)
        mcp_checks(tree, runtime)
        protected_mode_checks(tree, runtime, work)
    print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
