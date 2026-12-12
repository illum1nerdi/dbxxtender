"""LE (DOS/4GW-style) program test: object table parsing, object location, gdb speaking the
program's static addresses, symbols (from the linker map) in gdb and the MCP tools, and traces
(coverage and call edges), sampling and run-until, and state dumps compared against a "rebuild"
(tests/programs/rebuild.c, writing through include/dbxx_state.h) from the command line and the MCP
server.

Usage: python3 tests/le/test_le.py <dosbox-x tree>
Needs Open Watcom ($WATCOM or .watcom, see scripts/get_watcom.py) to build the test program, and
gdb (or $GDB). Exit code 0 means every check passed.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tests" / "programs"))
from build_le import HERE, build, compile_dos4g  # noqa: E402
from dbxxtender import le  # noqa: E402

TREE = Path(sys.argv[1]).resolve()
failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""), flush=True)
    if not ok:
        failures.append(name)


def offline_checks(exe: Path) -> None:
    image = le.parse(exe)
    check("two objects", len(image.objects) == 2, str(len(image.objects)))
    code, data = image.objects
    check("object 1 is code at 0x10000", code.executable and code.base == 0x10000, hex(code.base))
    check("object 2 is data at 0x20000", not data.executable and data.base == 0x20000, hex(data.base))
    check("code object has fixups", sum(map(sum, code.fixup_mask)) > 0)

    # Synthetic RAM: each object placed at its own delta, fixup sites scribbled over, a couple
    # of bytes the program "wrote", and an unrelocated copy of the code elsewhere as a decoy.
    ram = bytearray(4 << 20)
    where = {1: 0x15E000, 2: 0x160000}
    for obj in image.objects:
        img = bytearray(obj.image()[:obj.virtual_size])
        for n, mask in enumerate(obj.fixup_mask):
            for i, masked in enumerate(mask):
                if masked and n * image.page_size + i < len(img):
                    img[n * image.page_size + i] ^= 0x5A
        img[len(img) // 2] ^= 0xFF
        ram[where[obj.index]:where[obj.index] + len(img)] = img
    ram[0x300000:0x300000 + code.virtual_size] = code.image()[:code.virtual_size]
    found = le.locate(image, bytes(ram))
    check("locate finds each object at its own delta",
          [(p.object, p.runtime) for p in found.placements] == [(1, 0x15E000), (2, 0x160000)],
          found.describe().replace("\n", "; "))
    check("static -> runtime -> static round trip",
          found.to_static(found.to_runtime(0x20080)) == 0x20080 and found.to_runtime(0x20080) == 0x160080)
    check("addresses outside the objects stay linear", found.to_runtime(0x500) == 0x500)


GDB_SCRIPT = """set pagination off
set confirm off
target remote 127.0.0.1:{port}
printf "ENTRY pc=%x\\n", $pc
break *{tick:#x}
continue
printf "TICK pc=%x\\n", $pc
printf "MARKER %x\\n", *(unsigned int *){marker:#x}
x/i $pc
delete
watch *(unsigned int *){counter:#x}
continue
printf "WATCH pc=%x counter=%x\\n", $pc, *(unsigned int *){counter:#x}
delete
monitor objects
monitor sym tick_
monitor sym {counter_plus:#x}
kill
"""


def gdb_checks(runtime: Path, scratch: Path, symbols: dict[str, int]) -> None:
    proc = subprocess.Popen(
        [sys.executable, "-m", "dbxxtender", "gdb", "--dosbox-tree", str(TREE), "--dir", str(runtime),
         "--program", "LE32.EXE", "--le", "--symbols", str(runtime / "LE32.MAP"), "--port", "0"],
        cwd=str(REPO), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        env=dict(os.environ, PYTHONPATH=str(REPO)))
    adapter_lines, port = [], None
    deadline = time.time() + 120
    while time.time() < deadline:
        line = proc.stdout.readline()
        if not line:
            break
        print("adapter:", line.rstrip(), flush=True)
        adapter_lines.append(line)
        match = re.search(r"gdb remote on [\d.]+:(\d+)", line)
        if match:
            port = int(match.group(1))
            break
    check("adapter runs the program to its LE entry point", port is not None)
    if port is None:
        proc.kill()
        print("".join(proc.stdout.readlines()))
        return
    deltas = re.findall(r"delta ([+-]0x[0-9a-f]+)", "".join(adapter_lines))
    check("adapter reports both objects with different deltas", len(deltas) == 2 and deltas[0] != deltas[1],
          str(deltas))

    script = scratch / "commands.gdb"
    script.write_text(GDB_SCRIPT.format(port=port, tick=symbols["tick_"], marker=symbols["_marker"],
                                        counter=symbols["_counter"], counter_plus=symbols["_counter"] + 2))
    result = subprocess.run([os.environ.get("GDB", "gdb"), "-batch", "-nx", "-x", str(script)],
                            capture_output=True, text=True, timeout=180)
    output = result.stdout + result.stderr
    print(output, flush=True)
    try:
        rest, _ = proc.communicate(timeout=30)
        print(rest, flush=True)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        check("adapter exits after gdb kills the target", False)

    def value(pattern: str) -> int | None:
        match = re.search(pattern, output)
        return int(match.group(1), 16) if match else None

    entry = value(r"ENTRY pc=(\w+)")
    check("gdb sees the entry point at its static address", entry == symbols["entry"],
          f"{entry and hex(entry)} vs {symbols['entry']:#x}")
    tick = value(r"TICK pc=(\w+)")
    check("breakpoint on a function's static address hits", tick == symbols["tick_"],
          f"{tick and hex(tick)} vs {symbols['tick_']:#x}")
    check("data read through the static address", value(r"MARKER (\w+)") == 0xC0DE0032)
    watch_pc, counter = value(r"WATCH pc=(\w+)"), value(r"WATCH pc=\w+ counter=(\w+)")
    check("watchpoint on a static data address fires inside tick()",
          watch_pc is not None and symbols["tick_"] <= watch_pc < symbols["main_"],
          watch_pc and hex(watch_pc))
    check("counter changed", counter is not None and counter >= 1, str(counter))
    check("monitor objects lists the map", "object 2: static 0x00020000" in output)
    check("stop reports name the function", f"stopped at {symbols['tick_']:#x} <tick_>" in output)
    check("watch stop names the watched variable", "<_counter> changed" in output)
    check("monitor sym looks up a name", f"{symbols['tick_']:#x} <tick_>" in output)
    check("monitor sym names an address", "<_counter+0x2>" in output)


def trace_checks(runtime: Path, work: Path, symbols: dict[str, int]) -> None:
    from dbxxtender import trace  # noqa: PLC0415

    code = le.parse(runtime / "LE32.EXE").objects[0]
    out = work / "trace.json"
    # 25000 instructions in chunks of 10000: three agent traces stitched together.
    result = subprocess.run(
        [sys.executable, "-m", "dbxxtender", "trace", "--dosbox-tree", str(TREE), "--dir", str(runtime),
         "--program", "LE32.EXE", "--le", "--symbols", str(runtime / "LE32.MAP"), "--start", "tick_",
         "--instructions", "25000", "--chunk", "10000",
         "--range", f"{code.base:#x}+{code.virtual_size:#x}", "--out", str(out)],
        cwd=str(REPO), capture_output=True, text=True, timeout=600, env=dict(os.environ, PYTHONPATH=str(REPO)))
    print(result.stdout + result.stderr, flush=True)
    check("trace command succeeds", result.returncode == 0 and out.exists())
    if not out.exists():
        return
    data = trace.load(out)
    check("trace records every requested instruction across chunks", data["instructions"] == 25000,
          str(data["instructions"]))
    counts = {e["address"]: e["count"] for e in data["addresses"]}
    check("trace starts at the --start address", symbols["tick_"] in counts)
    check("every kept address is inside the range",
          all(code.base <= a < code.base + code.virtual_size for a in counts), str(len(counts)))
    functions = {f["name"]: f for f in data.get("functions", [])}
    check("tick_ and main_ are covered", functions.get("tick_", {}).get("executions", 0) > 0
          and functions.get("main_", {}).get("executions", 0) > 0, str(sorted(functions)))
    check("the never-called function is not covered", "never_" not in functions)
    calls = {(c.get("from_symbol", "").split("+")[0], c.get("to_symbol")): c["count"] for c in data["calls"]}
    tick_calls = calls.get(("main_", "tick_"), 0)
    check("call edge main_ -> tick_ is recorded", tick_calls > 0, str(list(calls)[:8]))
    check("calls into tick_ match executions of its first instruction",
          abs(tick_calls - counts.get(symbols["tick_"], 0)) <= 1,
          f"{tick_calls} calls, {counts.get(symbols['tick_'], 0)} entries")


def sample_checks(runtime: Path, work: Path) -> None:
    common = ["--dosbox-tree", str(TREE), "--dir", str(runtime), "--program", "LE32.EXE", "--le",
              "--symbols", str(runtime / "LE32.MAP"), "--watch", "_counter", "--watch", "m=_marker:u16:2"]
    env = dict(os.environ, PYTHONPATH=str(REPO))
    out = work / "samples.tsv"
    result = subprocess.run([sys.executable, "-m", "dbxxtender", "sample", *common, "--at", "tick_",
                             "--count", "50", "--until", "_counter == 6", "--out", str(out)],
                            cwd=str(REPO), capture_output=True, text=True, timeout=600, env=env)
    print(result.stdout + result.stderr, flush=True)
    rows = [line.split("\t") for line in out.read_text().splitlines()] if out.exists() else []
    check("sample writes a TSV with a column per value", bool(rows) and rows[0] == [
        "sample", "pc", "pc_symbol", "_counter", "m[0]", "m[1]"], str(rows[:1]))
    counters = [int(r[3]) for r in rows[2:]]
    check("sampling at tick_ sees the counter go up by one per call", counters == list(range(len(counters)))
          and all(r[2] == "tick_" for r in rows[2:]), str(counters))
    check("--until stops at the first sample where it holds", counters[-1:] == [6], str(counters))
    check("array watch decodes the marker", bool(rows[1:]) and rows[1][4:6] == [str(0x32), str(0xC0DE)],
          str(rows[1:2]))

    result = subprocess.run([sys.executable, "-m", "dbxxtender", "until", *common, "--until", "_counter >= 300"],
                            cwd=str(REPO), capture_output=True, text=True, timeout=600, env=env)
    print(result.stdout[-1500:] + result.stderr[-1500:], flush=True)
    try:
        data = json.loads(result.stdout)
    except ValueError:
        data = {}
    check("until stops when the condition first holds", result.returncode == 0 and data.get("condition_met")
          and data.get("values", {}).get("_counter") == 300, str(data.get("values")))
    check("until stops at the instruction that made it true (inside tick_)",
          str(data.get("registers", {}).get("pc_symbol", "")).startswith("tick_"),
          str(data.get("registers", {}).get("pc_symbol")))


def run_rebuild(runtime: Path, ticks: int, name: str) -> Path | None:
    from dbxxtender.launcher import HeadlessDosbox  # noqa: PLC0415

    with HeadlessDosbox(TREE, runtime) as box:
        session = box.client.start("REBUILD.EXE", [str(ticks), name])
        op = box.client.continue_(session.id)
        result = box.client.wait(session.id, op.id, timeout_ms=60000)
        exited = not result.running and result.session.state == "exited"
    path = next((p for p in runtime.iterdir() if p.name.upper() == name.upper()), None)
    return path if exited else None


def state_checks(runtime: Path, work: Path) -> None:
    from dbxxtender import state  # noqa: PLC0415

    compile_dos4g(HERE / "rebuild.c", runtime, "REBUILD")
    (work / "globals.layout").write_text("lo 0 u16\nhi 2 u16\n")
    spec = work / "le32.spec"
    spec.write_text("value counter _counter u32\nvalue marker _marker u16 2\nstruct globals _marker globals.layout\n")
    env = dict(os.environ, PYTHONPATH=str(REPO))
    original = work / "original.state"
    result = subprocess.run(
        [sys.executable, "-m", "dbxxtender", "dump", "--dosbox-tree", str(TREE), "--dir", str(runtime),
         "--program", "LE32.EXE", "--le", "--symbols", str(runtime / "LE32.MAP"), "--spec", str(spec),
         "--at", "tick_", "--hit", "7", "--out", str(original)],
        cwd=str(REPO), capture_output=True, text=True, timeout=600, env=env)
    print(result.stdout + result.stderr, flush=True)
    dumped = state.load(original) if original.exists() else state.State()
    check("dump at the 7th arrival at tick_ sees counter 6", dumped.values.get("counter") == [6]
          and dumped.values.get("globals.hi") == [0xC0DE], str(dumped.values))

    rebuilt = run_rebuild(runtime, 6, "STATE6.TXT")
    check("the rebuild runs in DOSBox-X and writes its state", rebuilt is not None)
    if rebuilt is None:
        return
    mine = state.load(rebuilt)
    check("dbxx_state.h writes floats, bytes and 64-bit ints the parser reads back",
          mine.values.get("rebuild.half") == [1.5] and mine.values.get("rebuild.whole") == [3.0]
          and isinstance(mine.values["rebuild.whole"][0], float) and mine.values.get("rebuild.name") == ["4c4500"]
          and mine.values.get("rebuild.negative") == [-12345678901], str(mine.values))
    same = subprocess.run([sys.executable, "-m", "dbxxtender", "compare", str(original), str(rebuilt),
                           "--ignore", "rebuild.*"], cwd=str(REPO), capture_output=True, text=True, env=env)
    check("original and rebuild agree at the same moment", same.returncode == 0, same.stdout)
    behind = run_rebuild(runtime, 5, "STATE5.TXT")
    differ = subprocess.run([sys.executable, "-m", "dbxxtender", "compare", str(original), str(behind),
                             "--ignore", "rebuild.*", "--json"], cwd=str(REPO), capture_output=True, text=True, env=env)
    names = [d["name"] for d in json.loads(differ.stdout)["differences"]] if differ.stdout.strip() else []
    check("a rebuild one tick behind differs in exactly the counter", differ.returncode == 1 and names == ["counter"],
          str(names))


def mcp_checks(runtime: Path, work: Path, symbols: dict[str, int]) -> None:
    sys.path.insert(0, str(REPO / "tests" / "mcp"))
    saved = sys.argv
    sys.argv = [saved[0], str(TREE)]
    try:
        from test_mcp import McpClient  # noqa: PLC0415
    finally:
        sys.argv = saved
    client = McpClient()
    try:
        client.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                      "clientInfo": {"name": "test", "version": "0"}})
        client.notify("notifications/initialized")
        ok, started = client.call("dos_start", dir=str(runtime), program="LE32.EXE", le=True,
                                  symbols=str(runtime / "LE32.MAP"))
        check("MCP: dos_start with le and symbols", ok and started["registers"]["pc"] == symbols["entry"],
              str(started)[:300])
        if not ok:
            return
        check("MCP: entry is named from the map", bool(started["registers"].get("pc_symbol")))
        ok, found = client.call("dos_symbol", query="tick_")
        check("MCP: dos_symbol resolves a name", ok and found["address"] == symbols["tick_"], str(found))
        ok, _ = client.call("dos_break", address="tick_")
        ok, stop = client.call("dos_run", timeout_ms=10000)
        check("MCP: breakpoint by name stops in tick_", ok and stop["registers"].get("pc_symbol") == "tick_",
              str(stop)[:300])
        ok, mem = client.call("dos_read_memory", address="_marker", length=4)
        check("MCP: read memory by name", ok and int.from_bytes(bytes.fromhex(mem["hex"]), "little") == 0xC0DE0032,
              str(mem))
        for bp in client.call("dos_breakpoints")[1]:
            client.call("dos_delete_breakpoint", id=bp["id"])
        first = work / "a.dbxsnap"
        client.call("dos_snapshot", path=str(first))
        ok, _ = client.call("dos_watch", address="_counter", length=1)
        ok, stop = client.call("dos_run", timeout_ms=10000)
        check("MCP: watch by name reports the variable", ok and stop.get("watch_symbol") == "_counter",
              str(stop)[:300])
        second = work / "b.dbxsnap"
        client.call("dos_snapshot", path=str(second))
        ok, diff = client.call("dos_diff", a=str(first), b=str(second))
        named = [r.get("symbol") for r in diff.get("ranges", [])] if ok else []
        check("MCP: diff names the changed counter", any(n and n.startswith("_counter") for n in named), str(named))
        for bp in client.call("dos_breakpoints")[1]:
            client.call("dos_delete_breakpoint", id=bp["id"])
        ok, traced = client.call("dos_trace", instructions=2000, ranges=["tick_:main_+0x40"],
                                 path=str(work / "mcp-trace.json"))
        names = {f["name"] for f in traced.get("functions", [])} if ok else set()
        check("MCP: dos_trace reports covered functions by name", ok and traced["instructions"] == 2000
              and "tick_" in names and "never_" not in names, str(traced)[:300])
        check("MCP: dos_trace writes the JSON file", (work / "mcp-trace.json").exists())
        ok, sampled = client.call("dos_sample", watch=["_counter"], every=500, count=4)
        values = [r["_counter"] for r in sampled.get("rows", [])] if ok else []
        check("MCP: dos_sample every N instructions", ok and len(values) == 5
              and all(b > a for a, b in zip(values, values[1:])), str(values))
        target = values[-1] + 25 if values else 0
        ok, until = client.call("dos_run_until", watch=["_counter"], condition=f"_counter == {target}")
        check("MCP: dos_run_until stops on the condition", ok and until.get("condition_met")
              and until["values"]["_counter"] == target, str(until)[:300])
        spec = work / "le32.spec"
        if spec.exists():
            ok, dumped = client.call("dos_dump_state", spec=str(spec), path=str(work / "mcp.state"),
                                     meta={"moment": "after run_until"})
            check("MCP: dos_dump_state writes the spec's values", ok and dumped["values"]["counter"] == [target],
                  str(dumped)[:300])
            ok, compared = client.call("dos_compare_state", a=str(work / "mcp.state"), b=str(work / "original.state"))
            check("MCP: dos_compare_state names the counter", ok and not compared["same"]
                  and [d["name"] for d in compared["differences"]] == ["counter"], str(compared)[:300])
        client.call("dos_stop")
    finally:
        client.close()


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="dbxx-le-"))
    runtime = work / "runtime"
    symbols = build(runtime)
    print("symbols:", {k: hex(v) for k, v in symbols.items() if k in ("entry", "tick_", "main_", "_counter")})
    offline_checks(runtime / "LE32.EXE")
    gdb_checks(runtime, work, symbols)
    trace_checks(runtime, work, symbols)
    sample_checks(runtime, work)
    state_checks(runtime, work)
    mcp_checks(runtime, work, symbols)
    print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
