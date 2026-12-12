"""Program types beyond the LE/DOS4GW program: a real-mode MZ executable with segment relocations,
and the same LE program bound to a second extender (DOS/32A).

Usage: python3 tests/formats/test_formats.py <dosbox-x tree>
Needs Open Watcom with its 16-bit libraries (scripts/get_watcom.py) and gdb (or $GDB).
Exit code 0 means every check passed.

MZ: header parsing and relocations, the static map (Ghidra's MZ loader puts the image at
1000:0000), symbols from the 16-bit linker map, then a live run through the Target API (break on
a function by name, read data by name, watch a variable, trace), and gdb through `gdb --mz`.
DOS/32A: run to the LE entry point, break and read by name.
"""
from __future__ import annotations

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
from build_le import HERE, compile_dos4g  # noqa: E402
from dbxxtender import le, mz, symbols, trace  # noqa: E402
from dbxxtender.launcher import HeadlessDosbox  # noqa: E402
from dbxxtender.target import Target  # noqa: E402

TREE = Path(sys.argv[1]).resolve()
failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""), flush=True)
    if not ok:
        failures.append(name)


def mz_checks(work: Path) -> None:
    runtime = work / "mz"
    exe = compile_dos4g(HERE / "mz16.c", runtime, "MZ16", system="dos")
    image = mz.parse(exe)
    check("MZ: large model image has segment relocations", len(image.relocations) > 0, str(len(image.relocations)))
    table = symbols.load(runtime / "MZ16.MAP", exe)
    tick, main, counter, marker = (table.resolve(n) for n in ("tick_", "main_", "_counter", "_marker"))
    check("MZ: 16-bit map symbols at 0x10000 + seg*16 + off", tick == 0x10000 and main > tick and counter > marker,
          f"tick {tick:#x} main {main:#x}")

    with HeadlessDosbox(TREE, runtime) as box:
        session, object_map = mz.start(box, "MZ16.EXE", [], exe)
        placement = object_map.placements[0]
        check("MZ: the image loads at a paragraph after the PSP", placement.runtime % 16 == 0
              and placement.runtime > 0x700, object_map.describe())
        t = Target(box.client, session.id, box.agent.MemoryAddress, 0, object_map=object_map, symbols=table)
        regs = t.registers()
        check("MZ: entry pc is the static entry point", regs["pc"] == image.entry_static() and regs["cpu_mode"] == "real",
              f"{regs['pc']:#x} vs {image.entry_static():#x}")
        bp = t.add_breakpoint("tick_")
        stop = t.run(10000)
        regs = t.registers()
        check("MZ: breakpoint by name hits tick_", stop.get("breakpoint_id") == bp and regs.get("pc_symbol") == "tick_",
              f"{stop} {regs.get('pc_symbol')}")
        t.delete_breakpoint(bp)
        check("MZ: read data by name through the relocated data segment",
              int.from_bytes(t.read("_marker", 4), "little") == 0xC0DE0016)
        ids = t.add_watch("_counter", 1)
        stop = t.run(10000)
        check("MZ: watch on a variable names it", stop.get("watch_symbol") == "_counter", str(stop))
        for i in ids:
            t.delete_breakpoint(i)
        recorded = trace.record(t, 300)
        names = {f["name"] for f in recorded.functions(table)}
        check("MZ: a real-mode trace maps to static addresses and names functions",
              {"tick_", "main_"} <= names and not recorded.unresolved, str(sorted(names)))

    # gdb through the adapter
    proc = subprocess.Popen(
        [sys.executable, "-m", "dbxxtender", "gdb", "--dosbox-tree", str(TREE), "--dir", str(runtime),
         "--program", "MZ16.EXE", "--mz", "--symbols", str(runtime / "MZ16.MAP"), "--port", "0"],
        cwd=str(REPO), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        env=dict(os.environ, PYTHONPATH=str(REPO)))
    port, deadline = None, time.time() + 60
    while time.time() < deadline and port is None:
        line = proc.stdout.readline()
        if not line:
            break
        print("adapter:", line.rstrip(), flush=True)
        match = re.search(r"gdb remote on [\d.]+:(\d+)", line)
        port = int(match.group(1)) if match else None
    check("MZ: gdb adapter starts", port is not None)
    if port is None:
        proc.kill()
        return
    script = work / "mz.gdb"
    script.write_text(f"set pagination off\nset confirm off\ntarget remote 127.0.0.1:{port}\n"
                      f"printf \"ENTRY %x\\n\", $pc\nbreak *{tick:#x}\ncontinue\nprintf \"TICK %x\\n\", $pc\n"
                      f"printf \"MARKER %x\\n\", *(unsigned int *){marker:#x}\nkill\n")
    result = subprocess.run([os.environ.get("GDB", "gdb"), "-batch", "-nx", "-x", str(script)],
                            capture_output=True, text=True, timeout=120)
    out = result.stdout + result.stderr
    print(out, flush=True)
    try:
        proc.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
    check("MZ: gdb sees the static entry point", f"ENTRY {image.entry_static():x}" in out)
    check("MZ: gdb breakpoint on a static address", f"TICK {tick:x}" in out)
    check("MZ: gdb reads data at a static address", "MARKER c0de0016" in out)


def dos32a_checks(work: Path) -> None:
    from dbxxtender.leload import run_to_entry  # noqa: PLC0415

    runtime = work / "dos32a"
    exe = compile_dos4g(HERE / "le32.c", runtime, "LE32", system="dos32a")
    table = symbols.load(runtime / "LE32.MAP", exe)
    box, stop = run_to_entry(lambda: HeadlessDosbox(TREE, runtime), "LE32.EXE", [], str(exe))
    with box:
        check("DOS/32A: objects located", len(stop.object_map.placements) == len(le.parse(exe).objects),
              stop.object_map.describe().replace("\n", "; "))
        t = Target(box.client, stop.session.id, box.agent.MemoryAddress, stop.code_base,
                   object_map=stop.object_map, symbols=table)
        check("DOS/32A: stopped at the LE entry point", t.registers()["pc"] == le.parse(exe).entry_static)
        bp = t.add_breakpoint("tick_")
        result = t.run(10000)
        check("DOS/32A: breakpoint by name hits tick_", result.get("breakpoint_id") == bp
              and t.registers().get("pc_symbol") == "tick_", str(result))
        check("DOS/32A: read data by name", int.from_bytes(t.read("_marker", 4), "little") == 0xC0DE0032)


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="dbxx-formats-"))
    mz_checks(work)
    dos32a_checks(work)
    print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
