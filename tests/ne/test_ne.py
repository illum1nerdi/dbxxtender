"""NE programs under a 286 DOS extender, live: segment map, run to entry, Target, gdb, MCP, CLI.

    python3 tests/ne/test_ne.py <dosbox-x tree>

Needs a DOSBox-X build with agent interrupt breakpoints (the `input` CI job's build), nasm, Open
Watcom (scripts/get_watcom.py), gdb (or $GDB) and the HX runtime (scripts/get_hx.py into .hx, or
$HX). NE16.EXE and NEDLL.DLL are built from source and run by HX's NE loader DPMILD16 (under its
DPMI host HDPMI16, which it starts by itself). Checks:

* the program stops at its NE entry point, with every segment of the program and of the DLL mapped;
* the map agrees with RAM byte for byte: outside relocation sites every byte equals the file, and
  at each site the loader wrote the selector (or offset) of the segment or DLL export it names;
* selectors were handed out in segment-table order;
* breakpoints by segN:OOOO, by Watcom map symbol and in the DLL (MODULE!segN:OOOO) stop where
  expected, and data reads by NE address see the program's results;
* a trace maps every executed instruction to a static address;
* gdb through `gdb --ne`, MCP `dos_start` with `ne`, and `dump --ne` with a spec file of NE
  addresses.
Exit code 0 means every check passed.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tests" / "programs"))
from build_ne import build  # noqa: E402
from dbxxtender import ne, symbols, trace  # noqa: E402
from dbxxtender.launcher import HeadlessDosbox  # noqa: E402
from dbxxtender.neload import run_to_entry  # noqa: E402
from dbxxtender.target import Target  # noqa: E402

TREE = Path(sys.argv[1]).resolve()
HX = Path(os.environ.get("HX") or REPO / ".hx")
failures: list[str] = []
LOADER = ["DPMILD16.EXE", "NE16.EXE"]   # program, argument


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + ("" if ok or not detail else f": {detail}"), flush=True)
    if not ok:
        failures.append(name)


def expected_site_values(files: dict[str, ne.NeFile], ne_map: ne.NeMap, module: str,
                         seg: ne.NeSegment) -> dict[int, bytes]:
    """What the loader must have written at each relocation site of `seg`, from the map."""
    selector_of = {(m, n): sel for sel, (m, n, _) in ne_map.selectors.items()}
    out: dict[int, bytes] = {}
    for reloc in seg.relocations:
        if reloc.kind == ne.TARGET_INTERNAL:
            target_module = module
            if reloc.target[0] == "entry":
                entry = files[module].export(reloc.target[1])
                number, offset = entry.segment, entry.offset
            else:
                number, offset = reloc.target
        elif reloc.kind in (ne.TARGET_ORDINAL, ne.TARGET_NAME):
            target_module = files[module].modules[reloc.target[0] - 1].upper()
            entry = files[target_module].export(reloc.target[1])
            number, offset = entry.segment, entry.offset
        else:
            continue
        selector = selector_of.get((target_module, number))
        if selector is None:
            continue
        for site in reloc.offsets:
            if reloc.source == 2:
                out[site] = ("selector", selector)
            elif reloc.source == 5:
                out[site] = ("offset", offset)
            elif reloc.source == 3:
                out[site] = ("far", offset, selector)
    return out


def target_checks(runtime: Path, exe: Path, table: symbols.SymbolTable) -> None:
    files = {f.module_name.upper(): f for f in ne.find_modules(exe)}
    with HeadlessDosbox(TREE, runtime) as box:
        started = time.time()
        stop = run_to_entry(box, *LOADER[:1], LOADER[1:], exe)
        print(stop.ne_map.describe(), flush=True)
        print(f"(entry reached in {time.time() - started:.1f}s)", flush=True)
        ne_map = stop.ne_map
        located = {(m, p.object) for m, ps in ne_map.modules.items() for p in ps}
        check("every segment of NE16 and NEDLL is mapped",
              located == {("NE16", n) for n in (1, 2, 3, 4)} | {("NEDLL", n) for n in (1, 2)}, str(sorted(located)))
        t = Target(box.client, stop.session.id, box.agent.MemoryAddress, 0, object_map=ne_map, symbols=table)
        regs = t.registers()
        check("stopped at the NE entry point (static 0x10000000, seg1:0000)",
              regs["pc"] == 0x10000000 and regs.get("pc_segment") == "NE16!seg1:0000"
              and regs["cpu_mode"] == "protected", str(regs))

        mismatches, sites, wrong_sites = 0, 0, []
        for module, f in files.items():
            for seg in f.segments:
                base = ne_map.segment_base(module, seg.number)
                live = box.client.read_memory(stop.session.id, box.agent.MemoryAddress.linear(base),
                                              len(seg.data)).data
                expected = expected_site_values(files, ne_map, module, seg)
                for i, value in enumerate(seg.data):
                    if not seg.fixup_mask[i] and live[i] != value:
                        mismatches += 1
                for site, want in expected.items():
                    sites += 1
                    if want[0] == "selector":
                        ok = struct.unpack_from("<H", live, site)[0] & 0xFFFC == want[1]
                    elif want[0] == "offset":
                        ok = struct.unpack_from("<H", live, site)[0] == want[1]
                    else:
                        off, sel = struct.unpack_from("<HH", live, site)
                        ok = off == want[1] and sel & 0xFFFC == want[2]
                    if not ok:
                        wrong_sites.append(f"{module} seg{seg.number}:{site:04X} {want} got "
                                           f"{live[site:site + 4].hex()}")
        check("RAM equals the file outside relocation sites, byte for byte", mismatches == 0, str(mismatches))
        check("every relocation site holds the selector or offset the map predicts",
              sites >= 8 and not wrong_sites, f"{sites} sites; " + "; ".join(wrong_sites))
        program_selectors = sorted((n, sel) for sel, (m, n, _) in ne_map.selectors.items() if m == "NE16")
        check("selectors handed out in segment-table order",
              [sel for _, sel in program_selectors] == sorted(sel for _, sel in program_selectors), str(program_selectors))

        dll_bp = t.add_breakpoint("NEDLL!seg1:0004")
        stop_info = t.run(10000)
        regs = t.registers()
        check("breakpoint in the DLL by MODULE!segN:OOOO (ADDONE, AX=41)",
              stop_info.get("breakpoint_id") == dll_bp and regs.get("pc_segment") == "NEDLL!seg1:0004"
              and regs["eax"] & 0xFFFF == 41, f"{stop_info} {regs.get('pc_segment')} eax={regs['eax']:#x}")
        t.delete_breakpoint(dll_bp)
        bump = t.add_breakpoint("seg2:0000")
        # bump runs before ADDONE, so its hit is in the past; the far pointer call reaches marker.
        marker = t.add_breakpoint("marker")
        stop_info = t.run(10000)
        regs = t.registers()
        check("breakpoint by Watcom map symbol (marker, through the far pointer the loader patched)",
              stop_info.get("breakpoint_id") == marker and regs.get("pc_symbol") == "marker"
              and regs["pc"] == 0x10080005, f"{stop_info} {regs}")
        for bp in (bump, marker):
            t.delete_breakpoint(bp)
        counter = int.from_bytes(t.read("seg4:000E", 2), "little")
        result = int.from_bytes(t.read("1018:0010", 2), "little")
        check("data by NE address: counter 0x1235 and result 84 (two DLL calls)",
              (counter, result) == (0x1235, 84), f"{counter:#x} {result}")
        calls = int.from_bytes(t.read("NEDLL!seg2:0002", 2), "little")
        check("DLL data by MODULE!segN:OOOO (ADDONE ran once)", calls == 1, str(calls))
        recorded = trace.record(t, 5)
        addresses = sorted(recorded.counts)
        check("trace maps executed instructions to static addresses",
              not recorded.unresolved and any(0x10080000 <= a < 0x10090000 for a in addresses),
              f"unresolved {dict(recorded.unresolved)} addresses {[hex(a) for a in addresses]}")


def gdb_checks(runtime: Path, work: Path) -> None:
    proc = subprocess.Popen(
        [sys.executable, "-m", "dbxxtender", "gdb", "--dosbox-tree", str(TREE), "--dir", str(runtime),
         "--program", "DPMILD16.EXE", "--ne", "NE16.EXE", "--symbols", str(runtime / "NE16.MAP"), "--port", "0",
         "NE16.EXE"],
        cwd=str(REPO), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        env=dict(os.environ, PYTHONPATH=str(REPO)))
    port, deadline = None, time.time() + 120
    while time.time() < deadline and port is None:
        line = proc.stdout.readline()
        if not line:
            break
        print("adapter:", line.rstrip(), flush=True)
        match = re.search(r"gdb remote on [\d.]+:(\d+)", line)
        port = int(match.group(1)) if match else None
    check("gdb --ne: adapter starts at the entry point", port is not None)
    if port is None:
        proc.kill()
        return
    script = work / "ne.gdb"
    script.write_text(f"set pagination off\nset confirm off\ntarget remote 127.0.0.1:{port}\n"
                      "printf \"ENTRY %x\\n\", $pc\nbreak *0x10080005\ncontinue\nprintf \"MARKER %x\\n\", $pc\n"
                      "printf \"COUNTER %x\\n\", *(unsigned short *)0x1018000e\nmonitor objects\nkill\n")
    result = subprocess.run([os.environ.get("GDB", "gdb"), "-batch", "-nx", "-x", str(script)],
                            capture_output=True, text=True, timeout=180)
    out = result.stdout + result.stderr
    print(out, flush=True)
    try:
        proc.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
    check("gdb --ne: pc is the static entry point", "ENTRY 10000000" in out)
    check("gdb --ne: breakpoint on a static NE address", "MARKER 10080005" in out)
    check("gdb --ne: memory read at a static NE address", "COUNTER 1235" in out)
    check("gdb --ne: monitor objects shows the segment map", "NEDLL seg1" in out)


class Mcp:
    def __init__(self) -> None:
        self.proc = subprocess.Popen([sys.executable, "-m", "dbxxtender", "mcp", "--dosbox-tree", str(TREE)],
                                     cwd=str(REPO), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                     env=dict(os.environ, PYTHONPATH=str(REPO)))
        self.next_id = 0
        self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "test", "version": "0"}})

    def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self.next_id += 1
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.next_id, "method": method,
                                          "params": params}) + "\n")
        self.proc.stdin.flush()
        return json.loads(self.proc.stdout.readline())

    def call(self, tool: str, **arguments: Any) -> tuple[bool, Any]:
        result = self.request("tools/call", {"name": tool, "arguments": arguments})["result"]
        text = result["content"][0]["text"]
        return (False, text) if result.get("isError") else (True, json.loads(text))

    def close(self) -> None:
        self.proc.stdin.close()
        try:
            self.proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def mcp_checks(runtime: Path) -> None:
    mcp = Mcp()
    try:
        ok, started = mcp.call("dos_start", dir=str(runtime), program="DPMILD16.EXE", arguments=["NE16.EXE"],
                               ne=True, ne_file="NE16.EXE", symbols=str(runtime / "NE16.MAP"))
        segments = started.get("segments", []) if ok else []
        check("MCP dos_start with ne: stopped at the entry point, segments listed",
              ok and started["registers"]["pc"] == 0x10000000 and len(segments) == 6
              and {s["static"] for s in segments if s["module"] == "NE16"} == {"1000:0000", "1008:0000",
                                                                                  "1010:0000", "1018:0000"},
              str(started)[:600])
        ok, _ = mcp.call("dos_break", address="seg2:0005")
        ok2, stopped = mcp.call("dos_run", timeout_ms=10000)
        ok3, regs = mcp.call("dos_registers")
        check("MCP: dos_break at segN:OOOO stops there", ok and ok2 and ok3 and regs.get("pc") == 0x10080005
              and regs.get("pc_symbol") == "marker", f"{stopped} {regs}")
        ok, memory = mcp.call("dos_read_memory", address="NE16!seg4:000E", length=2)
        check("MCP: dos_read_memory at MODULE!segN:OOOO", ok and "3512" in json.dumps(memory), str(memory))
        mcp.call("dos_stop")
    finally:
        mcp.close()


def dump_checks(runtime: Path, work: Path) -> None:
    spec = work / "ne.spec"
    spec.write_text("value counter seg4:000E u16\nvalue result 1018:0010 u16\nvalue dll_one NEDLL!seg2:0000 u16\n")
    out = work / "ne.state"
    result = subprocess.run(
        [sys.executable, "-m", "dbxxtender", "dump", "--dosbox-tree", str(TREE), "--dir", str(runtime),
         "--program", "DPMILD16.EXE", "--ne", "NE16.EXE", "--symbols", str(runtime / "NE16.MAP"),
         "--spec", str(spec), "--at", "marker", "--out", str(out), "NE16.EXE"],
        cwd=str(REPO), capture_output=True, text=True, timeout=300, env=dict(os.environ, PYTHONPATH=str(REPO)))
    print(result.stdout + result.stderr, flush=True)
    text = out.read_text() if out.exists() else ""
    check("dump --ne: a spec of NE addresses (segN, SSSS and DLL) at a symbol",
          result.returncode == 0 and re.search(r"^counter\s.*4661", text, re.M) is not None
          and re.search(r"^result\s.*84", text, re.M) is not None
          and re.search(r"^dll_one\s.*\b1\b", text, re.M) is not None, text)


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="dbxx-ne-live-"))
    runtime = work / "runtime"
    exe, _ = build(runtime)
    for name in ("DPMILD16.EXE", "HDPMI16.EXE"):
        if not (HX / name).exists():
            raise SystemExit(f"no {name} in {HX}; run scripts/get_hx.py")
        shutil.copy(HX / name, runtime / name)
    table = symbols.load(runtime / "NE16.MAP", exe)
    target_checks(runtime, exe, table)
    gdb_checks(runtime, work)
    mcp_checks(runtime)
    dump_checks(runtime, work)
    print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
