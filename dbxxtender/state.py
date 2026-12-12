"""State dumps: one text format that the original program (through the emulator) and a rebuild or
decompiled port (natively, with include/dbxx_state.h) both write, so the two can be compared at
matching moments.

The format (`dbxx-state 1`) is line based, so a C program can write it with fprintf:

    dbxx-state 1
    @moment frame 120
    @program original
    player.health 87
    player.pos 1024 -200 33
    monsters[2].name #474f424c494e00
    camera.zoom 1.5

The first line names the format and version. `@key value` lines are metadata (free text,
not compared). Every other line is a name and one or more values: decimal integers, floats
(with `.`, `e`, `inf` or `nan`), or raw bytes written as `#` and hex. Names are free-form tokens
without spaces; by convention `struct.field` and `array[i].field`. Lines starting with `;` are
comments. Order doesn't matter to `compare`.

A spec file says where the values live in the original's memory, one entry per line:

    value  NAME  ADDRESS  TYPE  [COUNT]              # a single value or array
    struct NAME  BASE     LAYOUT [COUNT STRIDE]      # layout fields at BASE, optionally an array

ADDRESS and BASE are numbers or symbol names (static addresses, as everywhere else); LAYOUT is a
layout file (`name offset type [count]`, as for snapshot diffs) relative to the spec file. A
struct array of COUNT entries STRIDE bytes apart gives names `NAME[i].field`.
"""
from __future__ import annotations

import fnmatch
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

from .sample import Watch
from .snapshot import load_layout

HEADER = "dbxx-state 1"


@dataclass
class State:
    values: dict[str, list[Any]] = field(default_factory=dict)   # bytes values are hex strings
    meta: dict[str, str] = field(default_factory=dict)

    def to_text(self) -> str:
        lines = [HEADER] + [f"@{k} {v}" for k, v in self.meta.items()]
        for name, values in self.values.items():
            lines.append(name + " " + " ".join(_format(v) for v in values))
        return "\n".join(lines) + "\n"

    def save(self, path: str | Path) -> None:
        Path(path).write_text(self.to_text())


def _format(value: Any) -> str:
    if isinstance(value, bytes):
        return "#" + value.hex()
    if isinstance(value, str):
        return "#" + value
    if isinstance(value, float):
        text = repr(value)
        return text if any(c in text for c in ".eni") else text + ".0"
    return str(int(value))


def _parse_value(token: str, where: str) -> Any:
    if token.startswith("#"):
        if not re.fullmatch(r"#(?:[0-9a-fA-F]{2})*", token):
            raise ValueError(f"{where}: bad bytes value {token!r}")
        return token[1:].lower()
    try:
        return int(token, 10)
    except ValueError:
        pass
    try:
        return float(token)
    except ValueError:
        raise ValueError(f"{where}: bad value {token!r}") from None


def parse(text: str, source: str = "<state>") -> State:
    lines = text.splitlines()
    if not lines or lines[0].strip() != HEADER:
        raise ValueError(f"{source}: not a state dump (first line must be {HEADER!r})")
    state = State()
    for number, line in enumerate(lines[1:], 2):
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        where = f"{source}:{number}"
        if line.startswith("@"):
            key, _, value = line[1:].partition(" ")
            state.meta[key] = value.strip()
            continue
        parts = line.split()
        if len(parts) < 2:
            raise ValueError(f"{where}: expected a name and at least one value")
        if parts[0] in state.values:
            raise ValueError(f"{where}: {parts[0]!r} appears twice")
        state.values[parts[0]] = [_parse_value(t, where) for t in parts[1:]]
    return state


def load(path: str | Path) -> State:
    return parse(Path(path).read_text(), str(path))


# ---- spec: where the values live in memory ----------------------------------------------------

def load_spec(path: str | Path, resolve: Callable[[str], int]) -> list[Watch]:
    """Expand a spec file into watches (one per state line)."""
    path = Path(path)
    watches: list[Watch] = []
    for number, line in enumerate(path.read_text().splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        where = f"{path}:{number}"
        if parts[0] == "value" and len(parts) in (4, 5):
            watch = Watch(parts[1], resolve(parts[2]), parts[3], int(parts[4], 0) if len(parts) == 5 else 1)
            watch.size  # noqa: B018 - validates the type
            watches.append(watch)
        elif parts[0] == "struct" and len(parts) in (4, 6):
            base, fields = resolve(parts[2]), load_layout(path.parent / parts[3])
            count, stride = (int(parts[4], 0), int(parts[5], 0)) if len(parts) == 6 else (1, 0)
            for i in range(count):
                prefix = parts[1] if len(parts) == 4 else f"{parts[1]}[{i}]"
                watches += [Watch(f"{prefix}.{f.name}", base + i * stride + f.offset, f.type, f.count)
                            for f in fields]
        else:
            raise ValueError(f"{where}: expected 'value NAME ADDRESS TYPE [COUNT]' or "
                             "'struct NAME BASE LAYOUT [COUNT STRIDE]'")
    return watches


def capture(read: Callable[[int, int], bytes], watches: Iterable[Watch], meta: dict[str, str] | None = None) -> State:
    """Read every watch through `read(static_address, length)` into a State."""
    state = State(meta=dict(meta or {}))
    for w in watches:
        value = w.decode(read(w.address, w.size))
        state.values[w.name] = value if isinstance(value, list) else [value]
    return state


# ---- compare ----------------------------------------------------------------------------------

@dataclass
class Difference:
    name: str
    a: list[Any] | None      # None: missing on that side
    b: list[Any] | None

    def to_json(self) -> dict[str, Any]:
        return {"name": self.name, "a": self.a, "b": self.b}

    def __str__(self) -> str:
        def show(v: list[Any] | None) -> str:
            return "(missing)" if v is None else " ".join(_format(x) for x in v)
        return f"{self.name}: {show(self.a)} -> {show(self.b)}"


def _equal(x: Any, y: Any, tolerance: float) -> bool:
    if isinstance(x, str) or isinstance(y, str):
        return x == y
    if isinstance(x, float) and isinstance(y, float) and math.isnan(x) and math.isnan(y):
        return True
    return abs(x - y) <= tolerance if tolerance else x == y


def compare(a: State, b: State, tolerances: dict[str, float] | None = None,
            ignore: Iterable[str] = ()) -> list[Difference]:
    """Values that differ between two states. `tolerances` maps a name pattern (fnmatch) to an
    allowed absolute difference; names matching an `ignore` pattern are skipped."""
    tolerances, ignore = tolerances or {}, list(ignore)
    differences = []
    for name in list(a.values) + [n for n in b.values if n not in a.values]:
        if any(fnmatch.fnmatchcase(name, p) for p in ignore):
            continue
        va, vb = a.values.get(name), b.values.get(name)
        if va is None or vb is None or len(va) != len(vb):
            differences.append(Difference(name, va, vb))
            continue
        tolerance = next((t for p, t in tolerances.items() if fnmatch.fnmatchcase(name, p)), 0.0)
        if not all(_equal(x, y, tolerance) for x, y in zip(va, vb)):
            differences.append(Difference(name, va, vb))
    return differences
