"""Single-instance LE entry test: dbxxtender.leload.single_run under three extenders.

    python3 tests/le/test_single_run.py <tree>

Needs a DOSBox-X build with agent interrupt breakpoints (the `input` CI job's build) and Open
Watcom (scripts/get_watcom.py). The LE test program is linked for DOS/4GW, DOS/32A and PMODE/W
(PMODE/W places the program at a different address from one run to the next, so the two-run
strategy cannot find it again). Each must stop at its entry point in one DOSBox-X instance with
the right object map, then hit a breakpoint by symbol and read data by symbol. The CLI must start
the PMODE/W program with --le and log its own DOS calls. Exit code 0 means every check passed.
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tests" / "programs"))
from build_le import compile_dos4g  # noqa: E402
from dbxxtender import le, symbols  # noqa: E402
from dbxxtender.launcher import HeadlessDosbox  # noqa: E402
from dbxxtender.leload import run_to_entry, single_run, supports_single_run  # noqa: E402
from dbxxtender.target import Target  # noqa: E402

failures: list[str] = []
EXTENDERS = [("DOS/4GW", "dos4g", "D4G32"), ("DOS/32A", "dos32a", "D32A"), ("PMODE/W", "pmodew", "PMW32")]


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + ("" if ok or not detail else f": {detail}"), flush=True)
    if not ok:
        failures.append(name)


def main() -> int:
    tree = Path(sys.argv[1]).resolve()
    runtime = Path(tempfile.mkdtemp(prefix="dbxx-single-")) / "runtime"
    source = (REPO / "tests" / "programs" / "le32.c").resolve()
    for label, system, name in EXTENDERS:
        exe = compile_dos4g(source, runtime, name, system=system)
        image = le.parse(exe)
        table = symbols.load(runtime / f"{name}.MAP", exe)
        box = HeadlessDosbox(tree, runtime).start()
        try:
            if label == "DOS/4GW":
                check("this build supports single-instance runs", supports_single_run(box))
            stop = single_run(box, exe.name, [], str(exe))
            check(f"{label}: all objects located", len(stop.object_map.placements) == len(image.objects),
                  stop.object_map.describe().replace("\n", "; "))
            t = Target(box.client, stop.session.id, box.agent.MemoryAddress, stop.code_base,
                       object_map=stop.object_map, symbols=table)
            check(f"{label}: stopped at the LE entry point", t.registers()["pc"] == image.entry_static,
                  f"{t.registers()['pc']:#x} vs {image.entry_static:#x}")
            bp = t.add_breakpoint("tick_")
            result = t.run(10000)
            check(f"{label}: breakpoint by name hits tick_", result.get("breakpoint_id") == bp
                  and t.registers().get("pc_symbol") == "tick_", str(result))
            check(f"{label}: read data by name", int.from_bytes(t.read("_marker", 4), "little") == 0xC0DE0032)
        except Exception as error:  # noqa: BLE001
            check(f"{label}: single-instance run", False, repr(error))
        finally:
            box.close()

    # run_to_entry picks the single-instance strategy by itself on this build.
    exe = runtime / "PMW32.EXE"
    box, stop = run_to_entry(lambda: HeadlessDosbox(tree, runtime), exe.name, [], str(exe))
    with box:
        t = Target(box.client, stop.session.id, box.agent.MemoryAddress, stop.code_base, object_map=stop.object_map)
        check("run_to_entry (auto) reaches the PMODE/W entry point", t.registers()["pc"] == le.parse(exe).entry_static)

    done = subprocess.run([sys.executable, "-m", "dbxxtender", "calls", "--dosbox-tree", str(tree), "--dir",
                           str(runtime), "--program", "PMW32.EXE", "--le", "--int", "21", "--mode", "protected",
                           "--max", "2", "--list"], cwd=REPO, capture_output=True, text=True, timeout=300)
    check("CLI --le starts the PMODE/W program and logs its own DOS calls",
          done.returncode == 0 and "get DOS version" in done.stdout, (done.stdout + done.stderr)[-400:])

    print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
