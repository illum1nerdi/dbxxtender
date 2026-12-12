"""Symbol table test (no emulator): parsing, lookup, name resolution, Watcom maps, and naming
snapshot diff ranges through a saved LE object map.

Usage: python3 tests/symbols/test_symbols.py
Exit code 0 means every check passed.
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from dbxxtender import snapshot, symbols  # noqa: E402

failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""), flush=True)
    if not ok:
        failures.append(name)


PLAIN = """# exported symbols
00010000 start 16
00010010 tick 22
0x10026 main
00020000 table 0x100
00020080 counter 4
"""

WATCOM_MAP = """Open Watcom Linker Version 2.0 beta
                        +------------+
                        | Memory Map |
                        +------------+

Address        Symbol
=======        ======

Module: le32.o(le32.c)
0001:00000010+ tick_
0001:00000026  main_
0002:00000080+ _counter
"""


def main() -> int:
    table = symbols.SymbolTable(symbols.parse_plain(PLAIN))
    check("plain format parses five symbols", len(table) == 5, str(len(table)))
    check("exact address names the symbol", table.describe(0x10010) == "tick")
    check("inside a sized symbol gives name+offset", table.describe(0x10015) == "tick+0x5")
    check("unsized symbol covers what follows it", table.describe(0x10030) == "main+0xa")
    check("nested symbols: the innermost one wins", table.describe(0x20082) == "counter+0x2",
          str(table.describe(0x20082)))
    check("past a sized symbol falls back to its container", table.describe(0x20090) == "table+0x90",
          str(table.describe(0x20090)))
    check("nothing before the first symbol", table.describe(0x500) is None)
    check("resolve a name", table.resolve("tick") == 0x10010)
    check("resolve name+offset", table.resolve("tick+0x4") == 0x10014 and table.resolve("tick + 4") == 0x10014)
    check("resolve a number", table.resolve("0x1234") == 0x1234 and table.resolve(77) == 77)
    try:
        table.resolve("nope")
        check("unknown names are an error", False)
    except KeyError:
        check("unknown names are an error", True)

    watcom = symbols.SymbolTable(symbols.parse_watcom_map(WATCOM_MAP, [0x10000, 0x20000]))
    check("Watcom map: object:offset becomes base + offset",
          watcom.resolve("tick_") == 0x10010 and watcom.resolve("_counter") == 0x20080)

    map16 = "Open Watcom Linker\n                        +------------+\n                        |   Memory Map   |\n" \
            "0000:0000+     tick_\n0000:001d      main_\n004b:0066+     _counter\n"
    real = symbols.SymbolTable(symbols.parse_watcom_map16(map16, 0x10000))
    check("16-bit Watcom map: seg:off becomes 0x10000 + seg*16 + off",
          real.resolve("tick_") == 0x10000 and real.resolve("main_") == 0x1001D
          and real.resolve("_counter") == 0x10516)

    with tempfile.TemporaryDirectory() as tmp:
        mz_exe = Path(tmp) / "PROG.EXE"
        mz_exe.write_bytes(b"MZ" + bytes(62))
        mz_map = Path(tmp) / "prog16.map"
        mz_map.write_text(map16)
        check("load() reads a 16-bit map given a real-mode MZ executable",
              symbols.load(mz_map, mz_exe).resolve("_counter") == 0x10516)
        path = Path(tmp) / "syms.txt"
        path.write_text(PLAIN)
        check("load() picks the plain format", len(symbols.load(path)) == 5)
        mapped = Path(tmp) / "prog.map"
        mapped.write_text(WATCOM_MAP)
        try:
            symbols.load(mapped)
            check("load() wants the LE file for a Watcom map", False)
        except ValueError:
            check("load() wants the LE file for a Watcom map", True)

    # A diff of two snapshots of an LE program: the data object sits at 0x160000 at run time.
    ram_a = bytearray(0x200000)
    ram_b = bytearray(ram_a)
    ram_b[0x160080] = 1  # counter
    objects = [[1, 0x10000, 0x15E000, 0x1000], [2, 0x20000, 0x160000, 0x10100]]
    a = snapshot.Snapshot(bytes(ram_a), objects=objects)
    b = snapshot.Snapshot(bytes(ram_b), objects=objects)
    with tempfile.TemporaryDirectory() as tmp:
        b = snapshot.load(b.save(Path(tmp) / "b.dbxsnap"))
    check("snapshots keep the object map", b.objects == objects)
    result = snapshot.diff(a, b, symbols=table)
    ranges = result.to_json()["ranges"]
    check("diff names a changed range through the object map",
          len(ranges) == 1 and ranges[0]["start"] == "0x160080" and ranges[0].get("symbol") == "counter",
          str(ranges))
    check("text diff shows the name", "[counter]" in result.to_text(a, b))

    print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
