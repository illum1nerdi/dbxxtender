"""Ghidra test: Ghidra's static view of an LE program and the adapter's `--le` view agree.

Usage: python3 tests/ghidra/test_ghidra.py <dosbox-x tree> <ghidra install dir>
Needs Open Watcom (see tests/le/test_le.py), gdb (or $GDB), Java 21, and a Ghidra with the LE
loader (scripts/get_ghidra.py prints the install dir). Exit code 0 means every check passed.

Ghidra imports the test program headless with `-loader LeLoader` and a script (DumpLayout.java)
reports its memory blocks, the functions it found and the bytes at a few addresses. The adapter
runs the same program to its entry point, and gdb reads the same addresses through it. Every
byte must match, except fixup sites, where Ghidra holds the value relocated to the static bases
and the guest holds it relocated to the runtime bases: there the adapter's object map must turn
one into the other.

Real mode: Ghidra's MZ loader imports a 16-bit large-model program at 1000:0000; it must find
functions where the 16-bit linker map and `--mz` put them, and agree with live memory byte for
byte, except at relocation sites, where Ghidra adds 0x1000 and DOS adds the real load segment.

NE: Ghidra's NE loader imports the 16-bit NE test program and its DLL into its protected-mode
address space (segment N at selector 0x1000 + 8*(N-1)); its segments, functions and bytes must be
where dbxxtender.ne puts them, and ExportSymbols.java's flat addresses must be the ones dbxxtender
uses. (The live NE checks need interrupt breakpoints: tests/ne/test_ne.py in the input job.)

Coverage: the adapter records a trace (`dbxxtender trace --le`) and MarkCoverage.java, run in the
same Ghidra pass, must report the functions the trace ran as covered and an uncalled one as not.
"""
from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tests" / "programs"))
from build_le import build  # noqa: E402
from dbxxtender import le, symbols  # noqa: E402

TREE = Path(sys.argv[1]).resolve()
GHIDRA = Path(sys.argv[2]).resolve()
failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""), flush=True)
    if not ok:
        failures.append(name)


def run_trace(runtime: Path, work: Path) -> Path:
    out = work / "trace.json"
    result = subprocess.run(
        [sys.executable, "-m", "dbxxtender", "trace", "--dosbox-tree", str(TREE), "--dir", str(runtime),
         "--program", "LE32.EXE", "--le", "--symbols", str(runtime / "LE32.MAP"), "--start", "tick_",
         "--instructions", "500", "--out", str(out)],
        cwd=str(REPO), capture_output=True, text=True, timeout=600, env=dict(os.environ, PYTHONPATH=str(REPO)))
    print(result.stdout + result.stderr, flush=True)
    return out


def run_ghidra(exe: Path, work: Path, addresses: list[int], symbol_file: Path, trace_file: Path,
               coverage_file: Path) -> str:
    project = work / "ghidra-project"
    project.mkdir()
    headless = GHIDRA / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
    # One script folder: analyzeHeadless.bat splits arguments at ';', so "a;b" can't be passed.
    scripts = work / "scripts"
    scripts.mkdir()
    for source in [*Path(__file__).parent.glob("*.java"), *(REPO / "ghidra_scripts").glob("*.java")]:
        shutil.copy(source, scripts / source.name)
    result = subprocess.run(
        [str(headless), str(project), "dbxx", "-import", str(exe), "-loader", "LeLoader",
         "-scriptPath", str(scripts),
         "-postScript", "DumpLayout.java", *[f"{a:x}" for a in addresses],
         "-postScript", "ExportSymbols.java", str(symbol_file),
         "-postScript", "MarkCoverage.java", str(trace_file), str(coverage_file), "-deleteProject"],
        capture_output=True, text=True, timeout=900)
    output = result.stdout + result.stderr
    lines = [line for line in output.splitlines() if "DBXX " in line]
    print("\n".join(lines), flush=True)
    if result.returncode != 0 or not lines:
        print(output[-4000:], flush=True)
    return "\n".join(lines)


def mz_checks(work: Path) -> None:
    from build_le import HERE, compile_dos4g  # noqa: PLC0415
    from dbxxtender import mz  # noqa: PLC0415
    from dbxxtender.launcher import HeadlessDosbox  # noqa: PLC0415

    runtime = work / "mz"
    exe = compile_dos4g(HERE / "mz16.c", runtime, "MZ16", system="dos")
    image = mz.parse(exe)
    table = symbols.load(runtime / "MZ16.MAP", exe)
    first_reloc = mz.GHIDRA_BASE + image.relocations[0][1] * 16 + image.relocations[0][0]
    addresses = [image.entry_static(), table.resolve("tick_"), table.resolve("main_"), first_reloc - 4]
    project = work / "ghidra-mz"
    project.mkdir()
    headless = GHIDRA / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
    result = subprocess.run(
        [str(headless), str(project), "mz", "-import", str(exe), "-loader", "MzLoader",
         "-scriptPath", str(Path(__file__).parent), "-postScript", "DumpLayout.java",
         *[f"{a:x}" for a in addresses], "-deleteProject"], capture_output=True, text=True, timeout=900)
    output = result.stdout + result.stderr
    lines = "\n".join(line for line in output.splitlines() if "DBXX " in line)
    print(lines or output[-3000:], flush=True)
    funcs = dict(re.findall(r"DBXX FUNC ([0-9a-f]+) (\S+)", lines))
    for address, name in zip(addresses[:3], ("entry", "tick_", "main_")):
        check(f"Ghidra (MZ) finds {name} at {address:#x}", funcs.get(f"{address:x}", "-") != "-")
    ghidra_bytes = {int(a, 16): bytes.fromhex(h) for a, h in re.findall(r"DBXX BYTES ([0-9a-f]+) ([0-9a-f]{32})", lines)}

    reloc_sites = {seg * 16 + off for off, seg in image.relocations}
    with HeadlessDosbox(TREE, runtime) as box:
        session, object_map = mz.start(box, "MZ16.EXE", [], exe)
        load_segment = object_map.placements[0].runtime // 16
        relocated = 0
        for address in addresses:
            live = box.client.read_memory(session.id, box.agent.MemoryAddress.linear(object_map.to_runtime(address)),
                                          16).data
            static = ghidra_bytes.get(address)
            if static is None:
                check(f"Ghidra (MZ) bytes at {address:#x}", False)
                continue
            ok, i, start = True, 0, address - mz.GHIDRA_BASE
            while i < 16:
                if start + i in reloc_sites and i + 2 <= 16:
                    g, v = int.from_bytes(static[i:i + 2], "little"), int.from_bytes(live[i:i + 2], "little")
                    ok &= (g - 0x1000) & 0xFFFF == (v - load_segment) & 0xFFFF
                    relocated += 1
                    i += 2
                else:
                    ok &= static[i] == live[i]
                    i += 1
            check(f"Ghidra (MZ) and live memory agree at {address:#x}", ok, f"ghidra {static.hex()} / live {live.hex()}")
        check("Ghidra (MZ): a relocated segment was compared", relocated > 0, str(relocated))


def ne_checks(work: Path) -> None:
    """Ghidra's NE loader and dbxxtender.ne agree on where every segment, function and byte is."""
    from build_ne import build as build_ne  # noqa: PLC0415
    from dbxxtender import ne  # noqa: PLC0415

    runtime = work / "ne"
    exe, syms = build_ne(runtime)
    headless = GHIDRA / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
    scripts = work / "ne-scripts"
    scripts.mkdir()
    for source in [Path(__file__).parent / "DumpLayout.java", REPO / "ghidra_scripts" / "ExportSymbols.java"]:
        shutil.copy(source, scripts / source.name)
    for path in (exe, runtime / "NEDLL.DLL"):
        image = ne.parse(path)
        addresses = [seg.static_base for seg in image.segments]
        if not image.is_dll:
            addresses.append(syms["marker"])
        else:
            addone = image.export("ADDONE")
            addresses.append(image.static_address(addone.segment, addone.offset))
        project = work / f"ghidra-{image.module_name}"
        project.mkdir()
        symbol_file = work / f"{image.module_name}.sym"
        result = subprocess.run(
            [str(headless), str(project), "ne", "-import", str(path), "-loader", "NeLoader",
             "-scriptPath", str(scripts), "-postScript", "DumpLayout.java", *[f"{a:x}" for a in addresses],
             "-postScript", "ExportSymbols.java", str(symbol_file), "-deleteProject"],
            capture_output=True, text=True, timeout=900)
        output = result.stdout + result.stderr
        lines = "\n".join(line for line in output.splitlines() if "DBXX " in line)
        print(lines or output[-3000:], flush=True)
        name = image.module_name
        blocks = re.findall(r"DBXX BLOCK \S+ ([0-9a-f]{4}):0000 \S+ true", lines)
        starts = sorted(int(b, 16) for b in blocks)
        check(f"Ghidra (NE {name}) gives each segment the selector dbxxtender.ne computes",
              starts == [seg.static_segment for seg in image.segments],
              f"{[hex(x) for x in starts]} vs {[hex(seg.static_segment) for seg in image.segments]}")
        funcs = dict(re.findall(r"DBXX FUNC ([0-9a-f]+) (\S+)", lines))
        wanted = [image.entry_static] if not image.is_dll else addresses[len(image.segments):]
        if not image.is_dll:
            wanted.append(syms["marker"])
        for address in wanted:
            check(f"Ghidra (NE {name}) finds a function at {address:#x}", funcs.get(f"{address:x}", "-") != "-")
        ghidra_bytes = {int(a, 16): bytes.fromhex(h) for a, h in re.findall(r"DBXX BYTES ([0-9a-f]+) ([0-9a-f]{32})", lines)}
        for seg in image.segments:
            static = ghidra_bytes.get(seg.static_base)
            if static is None:
                check(f"Ghidra (NE {name}) bytes of seg{seg.number}", False)
                continue
            n = min(16, len(seg.data))
            plain = all(static[i] == seg.data[i] for i in range(n) if not seg.fixup_mask[i])
            # Ghidra relocates selector fixups to its own selector for the target segment.
            selectors_ok = all(struct.unpack_from("<H", static, site)[0] == image.segment(r.target[0]).static_segment
                               for r in seg.relocations if r.source == 2 and r.kind == ne.TARGET_INTERNAL
                               and r.target[0] != "entry" for site in r.offsets if site + 2 <= n)
            check(f"Ghidra (NE {name}) seg{seg.number} bytes equal the file; selector fixups name Ghidra's selectors",
                  plain and selectors_ok, f"ghidra {static.hex()} / file {seg.data[:16].hex()}")
        exported = symbols.load(symbol_file) if symbol_file.exists() else symbols.SymbolTable()
        check(f"ExportSymbols.java (NE {name}) writes flat selector:offset addresses dbxxtender uses",
              len(exported) > 0 and exported.describe(image.entry_static if not image.is_dll else wanted[0]) is not None,
              str(len(exported)))


def run_gdb(runtime: Path, work: Path, addresses: list[int]) -> tuple[str, le.ObjectMap]:
    proc = subprocess.Popen(
        [sys.executable, "-m", "dbxxtender", "gdb", "--dosbox-tree", str(TREE), "--dir", str(runtime),
         "--program", "LE32.EXE", "--le", "--port", "0"],
        cwd=str(REPO), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        env=dict(os.environ, PYTHONPATH=str(REPO)))
    object_map, port = le.ObjectMap(), None
    deadline = time.time() + 120
    while time.time() < deadline:
        line = proc.stdout.readline()
        if not line:
            break
        print("adapter:", line.rstrip(), flush=True)
        match = re.search(r"object (\d+): static (0x[0-9a-f]+) size (0x[0-9a-f]+) -> runtime (0x[0-9a-f]+)", line)
        if match:
            n, static, size, runtime_base = (int(x, 0) for x in match.groups())
            object_map.placements.append(le.Placement(n, static, runtime_base, size))
        match = re.search(r"gdb remote on [\d.]+:(\d+)", line)
        if match:
            port = int(match.group(1))
            break
    if port is None:
        proc.kill()
        return "", object_map
    script = work / "read.gdb"
    script.write_text("set pagination off\nset confirm off\n"
                      f"target remote 127.0.0.1:{port}\n"
                      + "".join(f"x/16xb {a:#x}\n" for a in addresses) + "kill\n")
    result = subprocess.run([os.environ.get("GDB", "gdb"), "-batch", "-nx", "-x", str(script)],
                            capture_output=True, text=True, timeout=180)
    try:
        proc.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
    print(result.stdout + result.stderr, flush=True)
    return result.stdout, object_map


def gdb_bytes(output: str, address: int) -> bytes | None:
    values = []
    for line in output.splitlines():
        match = re.match(r"\s*0x([0-9a-f]+)[^:]*:\s*(.*)", line)
        if match:
            start = int(match.group(1), 16)
            if address <= start < address + 16:
                values.extend(int(v, 16) for v in re.findall(r"0x([0-9a-f]{2})\b", match.group(2)))
    return bytes(values) if len(values) == 16 else None


def mask_window(image: le.LeFile, address: int) -> bytearray:
    for obj in image.objects:
        offset = address - obj.base
        if 0 <= offset < len(obj.pages) * image.page_size:
            flat = bytearray().join(obj.fixup_mask)
            return flat[offset:offset + 16]
    return bytearray(16)


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="dbxx-ghidra-"))
    runtime = work / "runtime"
    syms = build(runtime)
    exe = runtime / "LE32.EXE"
    image = le.parse(exe)
    addresses = [syms["entry"], syms["tick_"], syms["main_"], syms["_marker"]]

    symbol_file, coverage_file = work / "ghidra.sym", work / "coverage.txt"
    trace_file = run_trace(runtime, work)
    check("trace for the coverage check", trace_file.exists())
    ghidra = run_ghidra(exe, work, addresses, symbol_file, trace_file, coverage_file)
    blocks = {m.group(1): int(m.group(2), 16) for m in re.finditer(r"DBXX BLOCK (\S+) ([0-9a-f]+) ", ghidra)}
    for obj in image.objects:
        name = f".object{obj.index}"
        check(f"Ghidra places {name} at its relocation base", blocks.get(name) == obj.base,
              f"{blocks.get(name, 0):#x} vs {obj.base:#x}")
    funcs = dict(re.findall(r"DBXX FUNC ([0-9a-f]+) (\S+)", ghidra))
    check("Ghidra finds a function at the LE entry point", funcs.get(f"{syms['entry']:x}", "-") != "-")
    check("Ghidra finds tick() at its static address", funcs.get(f"{syms['tick_']:x}", "-") != "-")
    ghidra_bytes = {int(a, 16): bytes.fromhex(h) for a, h in re.findall(r"DBXX BYTES ([0-9a-f]+) ([0-9a-f]{32})", ghidra)}

    exported = symbols.load(symbol_file) if symbol_file.exists() else symbols.SymbolTable()
    check("ExportSymbols.java writes a symbol file dbxxtender loads", len(exported) > 0, str(len(exported)))
    if len(exported):
        check("exported symbols name the entry point", exported.describe(addr_entry := addresses[0]) is not None,
              str(exported.describe(addr_entry)))
        tick_name = exported.describe(addresses[1])
        check("exported symbols name tick() and resolve back", tick_name is not None
              and exported.resolve(tick_name) == addresses[1], str(tick_name))

    coverage = {}
    if coverage_file.exists():
        for line in coverage_file.read_text().splitlines():
            address, _name, hit, total, executions = line.split()
            coverage[int(address, 16)] = (int(hit), int(total), int(executions))
    for name in ("tick_", "main_"):
        hit, total, executions = coverage.get(syms[name], (0, 0, 0))
        check(f"MarkCoverage.java marks {name} covered", hit > 0 and executions > 0,
              f"{hit}/{total} instructions, {executions} executions")
    # The trace starts at tick_, after the entry function ran: it must stay uncovered.
    check("MarkCoverage.java leaves a function the trace did not run uncovered",
          syms["entry"] in coverage and coverage[syms["entry"]][0] == 0, str(coverage.get(syms["entry"])))
    check("MarkCoverage.java's summary counts executed functions",
          re.search(r"DBXX COVERAGE [1-9]\d* of \d+ functions", ghidra) is not None)

    mz_checks(work)
    ne_checks(work)

    gdb_out, object_map = run_gdb(runtime, work, addresses)
    check("adapter reports the object map", len(object_map.placements) == len(image.objects))
    for address in addresses:
        static, live = ghidra_bytes.get(address), gdb_bytes(gdb_out, address)
        if static is None or live is None:
            check(f"bytes at {address:#x} from both sides", False, f"ghidra={static} gdb={live}")
            continue
        mask = mask_window(image, address)
        plain = all(static[i] == live[i] for i in range(16) if not mask[i])
        relocated, i = True, 0
        while i < 16:
            if mask[i] and i + 4 <= 16 and all(mask[i:i + 4]):
                ghidra_value = struct.unpack_from("<I", static, i)[0]
                live_value = struct.unpack_from("<I", live, i)[0]
                relocated &= object_map.to_runtime(ghidra_value) == live_value
                i += 4
            else:
                i += 1
        check(f"Ghidra and the adapter agree at {address:#x}", plain and relocated,
              f"ghidra {static.hex()} / live {live.hex()}")

    print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
