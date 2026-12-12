"""Offline test of dbxxtender.state: the dbxx-state text format, spec files (values, structs,
struct arrays), capture from memory and from a snapshot through the `dump` command, and
`compare` (tolerances, ignore patterns, missing values, exit codes).

Usage: python3 tests/state/test_state.py      (no emulator needed; exit code 0 means every check passed)
"""
from __future__ import annotations

import json
import math
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from dbxxtender import state  # noqa: E402
from dbxxtender.snapshot import Snapshot  # noqa: E402
from dbxxtender.symbols import Symbol, SymbolTable  # noqa: E402

failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""), flush=True)
    if not ok:
        failures.append(name)


def raises(text: str) -> bool:
    try:
        state.parse(text)
    except ValueError:
        return True
    return False


def cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "dbxxtender", *args], cwd=str(REPO), capture_output=True,
                          text=True, env=dict(os.environ, PYTHONPATH=str(REPO)))


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="dbxx-state-"))

    # ---- format ----
    text = ("dbxx-state 1\n@moment frame 120\n; a comment\n\nplayer.health 87\nplayer.pos 1024 -200 33\n"
            "camera.zoom 1.5\nbig 3.0e10\nodd nan\nname #474f00\n")
    parsed = state.parse(text)
    check("metadata lines", parsed.meta == {"moment": "frame 120"})
    check("ints, arrays, floats, bytes", parsed.values["player.pos"] == [1024, -200, 33]
          and parsed.values["camera.zoom"] == [1.5] and parsed.values["name"] == ["474f00"]
          and isinstance(parsed.values["big"][0], float) and math.isnan(parsed.values["odd"][0]))
    again = state.parse(parsed.to_text())
    check("text round trip", list(again.values) == list(parsed.values) and again.values["player.pos"] == [1024, -200, 33]
          and again.values["big"] == [3.0e10] and again.meta == parsed.meta)
    check("whole floats keep a decimal point", state.State({"x": [3.0]}).to_text().splitlines()[1] == "x 3.0")
    for bad in ("nope\nx 1\n", "dbxx-state 1\nx\n", "dbxx-state 1\nx 1\nx 2\n", "dbxx-state 1\nx #abc\n",
                "dbxx-state 1\nx one\n"):
        check(f"rejects {bad.splitlines()[-1]!r}" if bad.startswith("dbxx") else "rejects a missing header",
              raises(bad))

    # ---- spec + capture ----
    ram = bytearray(0x3000)
    struct.pack_into("<I", ram, 0x1000, 77)                       # score
    for i in range(3):                                            # monsters[3], 16 bytes apart
        struct.pack_into("<hhf", ram, 0x2000 + 16 * i, 100 - i, -i, 0.5 * i)
        ram[0x2000 + 16 * i + 8:0x2000 + 16 * i + 12] = bytes([65 + i, 0, 0, 0])
    (work / "monster.layout").write_text("hp 0 s16\nx 2 s16\nspeed 4 f32\nname 8 bytes:4\n")
    spec = work / "game.spec"
    spec.write_text("# where things live\nvalue score score u32\nvalue pair 0x1000 u16 2\n"
                    "struct monsters monsters monster.layout 3 16\nstruct boss 0x2000 monster.layout\n")
    table = SymbolTable([Symbol(0x1000, "score", 4), Symbol(0x2000, "monsters", 48)])
    watches = state.load_spec(spec, table.resolve)
    captured = state.capture(lambda a, n: bytes(ram[a:a + n]), watches, {"moment": "test"})
    v = captured.values
    check("value lines by symbol and address", v["score"] == [77] and v["pair"] == [77, 0])
    check("struct arrays give NAME[i].field", v["monsters[2].hp"] == [98] and v["monsters[1].x"] == [-1]
          and v["monsters[2].speed"] == [1.0] and v["monsters[1].name"] == ["42000000"], str(sorted(v))[:200])
    check("a single struct gives NAME.field", v["boss.hp"] == [100])
    try:
        bad = work / "bad.spec"
        bad.write_text("thing x y\n")
        state.load_spec(bad, table.resolve)
        check("bad spec lines are refused", False)
    except ValueError:
        check("bad spec lines are refused", True)

    # ---- compare ----
    a = state.parse("dbxx-state 1\nhp 10\npos 1 2\nzoom 1.0\nonly_a 1\ndebug.t 5\nn nan\nname #41\n")
    b = state.parse("dbxx-state 1\nhp 10\npos 1 3\nzoom 1.0004\nonly_b 2\ndebug.t 9\nn nan\nname #41\n")
    names = {d.name for d in state.compare(a, b)}
    check("compare finds changed, missing and extra values",
          names == {"pos", "zoom", "only_a", "only_b", "debug.t"}, str(names))
    names = {d.name for d in state.compare(a, b, {"zo*": 0.001}, ["debug.*", "only_*"])}
    check("tolerance and ignore patterns", names == {"pos"}, str(names))
    check("int and float compare by value", not state.compare(state.parse("dbxx-state 1\nx 3\n"),
                                                               state.parse("dbxx-state 1\nx 3.0\n")))
    check("array length mismatch is a difference",
          len(state.compare(state.parse("dbxx-state 1\nx 1 2\n"), state.parse("dbxx-state 1\nx 1\n"))) == 1)

    # ---- CLI: dump from a snapshot, then compare ----
    snap = work / "s.dbxsnap"
    Snapshot(bytes(ram)).save(snap)
    plain_spec = work / "plain.spec"
    plain_spec.write_text("value score 0x1000 u32\nstruct monsters 0x2000 monster.layout 3 16\n")
    out = work / "from_snapshot.state"
    result = cli("dump", "--snapshot", str(snap), "--spec", str(plain_spec), "--meta", "moment=test", "--out", str(out))
    check("dump --snapshot writes a state", result.returncode == 0 and out.exists(), result.stderr[-500:])
    if out.exists():
        dumped = state.load(out)
        check("dumped values match memory", dumped.values["score"] == [77] and dumped.values["monsters[2].hp"] == [98]
              and dumped.meta.get("moment") == "test" and dumped.meta.get("source") == "s.dbxsnap")
        rebuild = work / "rebuild.state"
        changed = state.load(out)
        changed.values["monsters[1].hp"] = [5]
        changed.save(rebuild)
        same = cli("compare", str(out), str(out))
        check("compare: identical states exit 0", same.returncode == 0 and "same" in same.stdout, same.stdout)
        diff = cli("compare", str(out), str(rebuild), "--json")
        data = json.loads(diff.stdout) if diff.stdout.strip().startswith("{") else {}
        check("compare: a difference exits 1 and is named", diff.returncode == 1
              and [d["name"] for d in data.get("differences", [])] == ["monsters[1].hp"], diff.stdout[-300:])
        ignored = cli("compare", str(out), str(rebuild), "--ignore", "monsters[[]1].*")
        check("compare: --ignore", ignored.returncode == 0, ignored.stdout)

    print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
