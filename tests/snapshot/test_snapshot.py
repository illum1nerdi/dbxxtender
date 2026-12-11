"""Snapshot and diff test: take RAM snapshots of PM32.COM at two loop iterations through the agent,
diff them with a layout, round-trip the file format, and parse a synthetic DOSBox-X .sav.

Usage: python3 tests/snapshot/test_snapshot.py <dosbox-x tree>
Needs nasm. Exit code 0 means every check passed.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from dbxxtender import snapshot  # noqa: E402
from dbxxtender.launcher import HeadlessDosbox  # noqa: E402

TREE = Path(sys.argv[1]).resolve()
failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""), flush=True)
    if not ok:
        failures.append(name)


LAYOUT = """# PM32.COM fields, relative to the COM image base (CS*16 at load)
counter 0x500 u32
marker  0x504 u32
"""


def live(work: Path) -> None:
    runtime = work / "runtime"
    runtime.mkdir()
    subprocess.run(["nasm", "-f", "bin", "-o", str(runtime / "PM32.COM"),
                    str(REPO / "tests" / "programs" / "pm32.asm")], check=True)
    layout_path = work / "pm32.layout"
    layout_path.write_text(LAYOUT)
    with HeadlessDosbox(TREE, runtime, scratch=work / "dosbox", memsize_mb=4) as box:
        c, MA = box.client, box.agent.MemoryAddress
        session = c.start("PM32.COM")
        regs = c.get_registers(session.id)
        base = int(regs.segments["cs"], 16) * 16
        loop = base + 0x310  # still in real mode: the breakpoint location is resolved as seg*16+off now
        c.create_execution_breakpoint(session.id, loop >> 4, loop & 0xF)
        for _ in range(2):  # first hit enters the loop; the second is one iteration later
            op = c.continue_(session.id)
            c.wait(session.id, op.id, timeout_ms=10000)
        a = snapshot.take(c, session.id, MA, 4 * 1024 * 1024)
        op = c.continue_(session.id)
        c.wait(session.id, op.id, timeout_ms=10000)
        b = snapshot.take(c, session.id, MA, 4 * 1024 * 1024)

    check("snapshot covers 4 MB", len(a.memory) == 4 * 1024 * 1024, str(len(a.memory)))
    check("video memory and ROM are excluded", a.excluded == [(0xA0000, 0x100000)], str(a.excluded))
    check("registers captured in protected mode", a.cpu_mode == "protected" and a.registers.get("cs") == "0x0008",
          f"{a.cpu_mode} cs={a.registers.get('cs')}")
    counter_a = int.from_bytes(a.read(base + 0x500, 4), "little")
    counter_b = int.from_bytes(b.read(base + 0x500, 4), "little")
    check("counter advanced by one iteration", counter_b == counter_a + 1, f"{counter_a} -> {counter_b}")
    check("marker read from RAM", a.read(base + 0x504, 4) == bytes.fromhex("3200dec0"))

    layout = snapshot.load_layout(layout_path)
    result = snapshot.diff(a, b, layout, base)
    names = [f.name for f in result.fields]
    check("diff names the changed field", names == ["counter"], str(names))
    check("diff shows old and new counter values",
          result.fields and result.fields[0].old.startswith(str(counter_a)) and
          result.fields[0].new.startswith(str(counter_b)))
    in_image = [r for r in result.ranges if base <= r[0] < base + 0x700]
    check("no unexplained changes inside the program image", not in_image, str(in_image))
    check("register diff includes eax", "eax" in result.registers, str(result.registers))

    path_a = a.save(work / "a.dbxsnap")
    path_b = b.save(work / "b.dbxsnap")
    loaded = snapshot.load(path_a)
    check("save/load round trip keeps RAM, registers and exclusions",
          loaded.memory == a.memory and loaded.registers == a.registers and loaded.excluded == a.excluded)

    cli = subprocess.run([sys.executable, "-m", "dbxxtender", "diff", str(path_a), str(path_b),
                          "--layout", str(layout_path), "--base", hex(base)],
                         cwd=str(REPO), capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=str(REPO)))
    print(cli.stdout + cli.stderr, flush=True)
    check("CLI diff reports the counter", cli.returncode == 0 and "counter @0x" in cli.stdout)


def synthetic_sav(work: Path) -> None:
    pages = 16
    ram = bytes((i * 7) & 0xFF for i in range(pages * 4096))
    header = b"H" * 0x88
    blob = header + ram + b"\0" * (pages * 4) + b"\0" * 0x40000
    path = work / "synthetic.sav"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("Memory", blob)
        zf.writestr("Memory_Size", str(pages))
        zf.writestr("Machine_Type", "VGA")
    snap = snapshot.load(path)
    check("DOSBox-X .sav: RAM located after the 0x88-byte header", snap.memory == ram, f"{len(snap.memory)} bytes")


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="dbxx-snap-"))
    synthetic_sav(work)
    live(work)
    print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
