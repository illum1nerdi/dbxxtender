"""Offline test of dbxxtender.sample: conditions (and what they refuse), watch parsing and
decoding, TSV output, and exact instruction counts against the fake agent of the trace test.

Usage: python3 tests/sample/test_sample.py      (no emulator needed; exit code 0 means every check passed)
"""
from __future__ import annotations

import struct
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tests" / "trace"))
from dbxxtender import sample  # noqa: E402
from dbxxtender.snapshot import Field  # noqa: E402
from dbxxtender.symbols import Symbol, SymbolTable  # noqa: E402
from dbxxtender.target import Target  # noqa: E402
from test_trace import PROGRAM, FakeAddress, FakeAgent  # noqa: E402

failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""), flush=True)
    if not ok:
        failures.append(name)


def refused(text: str) -> bool:
    try:
        sample.Condition(text)
    except (ValueError, SyntaxError):
        return True
    return False


def main() -> int:
    values = {"health": 40, "player.ammo": 3, "pos": [10, 20, 30], "flags": 0b1010}
    cases = [("health < 50", True), ("health < 50 and player.ammo == 0", False),
             ("not player.ammo or pos[1] == 20", True), ("pos[2] - pos[0] >= 20", True),
             ("flags & 2 and flags >> 3 == 1", True), ("0 < health <= 40", True), ("-health == -40", True)]
    for text, expected in cases:
        check(f"condition {text!r}", sample.Condition(text).evaluate(values) is expected)
    check("condition lists the names it reads",
          sample.Condition("health < 50 and player.ammo == 0").names == {"health", "player.ammo"})
    for text in ("__import__('os')", "open('x')", "'a' == 'a'", "[1][0]", "lambda: 1", "health if 1 else 2"):
        check(f"condition refuses {text!r}", refused(text))
    try:
        sample.Condition("health.__class__").evaluate(values)
        check("attribute access is only a (missing) field name", False)
    except KeyError:
        check("attribute access is only a (missing) field name", True)
    try:
        sample.Condition("mana > 1").evaluate(values)
        check("unknown watch name is an error", False)
    except KeyError:
        check("unknown watch name is an error", True)

    table = SymbolTable([Symbol(0x20000, "counter", 4), Symbol(0x20010, "table", 16)])
    w = sample.parse_watch("counter", table.resolve)
    check("SYMBOL watch defaults to u32", (w.name, w.address, w.type, w.count) == ("counter", 0x20000, "u32", 1))
    w = sample.parse_watch("t=table+0x4:s16:3", table.resolve)
    check("NAME=ADDR:TYPE:COUNT watch", (w.name, w.address, w.type, w.count) == ("t", 0x20014, "s16", 3))
    check("array decode", w.decode(struct.pack("<3h", -1, 2, -3)) == [-1, 2, -3])
    check("bytes decode", sample.Watch("b", 0, "bytes:2", 2).decode(b"\x01\x02\x03\x04") == ["0102", "0304"])
    try:
        sample.parse_watch("x=0x10:u64", table.resolve)
        check("unknown type is refused", False)
    except ValueError:
        check("unknown type is refused", True)
    layout = sample.from_layout([Field("hp", 0x10, "s16"), Field("xy", 0x20, "s32", 2)], 0x1000)
    check("layout fields become watches at base + offset",
          [(x.name, x.address, x.count) for x in layout] == [("hp", 0x1010, 1), ("xy", 0x1020, 2)])

    path = Path(tempfile.mkdtemp()) / "s.tsv"
    sample.write_tsv(path, [{"sample": 0, "pc": 0x10010, "pc_symbol": "tick", "hp": 5, "xy": [1, 2]},
                            {"sample": 1, "pc": 0x10020, "hp": 4, "xy": [1, 3]}], layout)
    lines = path.read_text().splitlines()
    check("TSV header expands arrays", lines[0].split("\t") == ["sample", "pc", "pc_symbol", "hp", "xy[0]", "xy[1]"],
          lines[0])
    check("TSV rows", lines[2].split("\t") == ["1", "0x10020", "", "4", "1", "3"], lines[2])

    # Exact instruction counts across the agent's trace limit (8 here, so 7 instructions per trace).
    agent = FakeAgent(PROGRAM, limit=8)
    target = Target(agent, "s", FakeAddress, pm_cs_base=0x100000)
    stop = sample.run_instructions(target, 23)
    check("run_instructions runs exactly N instructions across trace chunks", agent.pc == 23, f"pc={agent.pc} {stop}")
    sample.run_instructions(target, 1)
    check("run_instructions(1) runs one instruction", agent.pc == 24, str(agent.pc))
    agent.breakpoint = 30
    stop = sample.run_instructions(target, 100)
    check("a breakpoint ends run_instructions early", stop.get("reason") == "breakpoint" and agent.pc == 30,
          f"pc={agent.pc} {stop}")

    print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
