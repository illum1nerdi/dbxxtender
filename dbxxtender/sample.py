"""Sample a watch list while a program runs, and run until a condition over it holds.

A watch is a named value in memory: a layout field (see dbxxtender.snapshot.load_layout) at an
offset from a base address, or a symbol or address given directly as `NAME=ADDRESS:TYPE[:COUNT]`
or `SYMBOL[:TYPE[:COUNT]]` (type defaults to u32). Addresses are static, like everywhere else.

`sample()` records the watch list at chosen moments: every N instructions, each time execution
reaches an address (a per-frame function, say), or every so many milliseconds of wall time.
Rows go to TSV with the program counter.

`run_until()` runs until a condition such as `player.health < 50` holds. It sets value-change
watchpoints on every byte the condition reads and re-evaluates it at each change, so the program
runs at full speed in between and stops at the instruction that made the condition true.

Conditions are expressions over watch names: numbers, comparisons, `and`/`or`/`not`, arithmetic
and bitwise operators, and `name[i]` for arrays. Dotted names (`player.health`) are field names.
Nothing else is allowed (no calls, no attribute access on values).
"""
from __future__ import annotations

import ast
import operator
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

from .snapshot import TYPES, Field


@dataclass
class Watch:
    name: str
    address: int          # static address
    type: str = "u32"
    count: int = 1

    @property
    def item_size(self) -> int:
        return Field(self.name, 0, self.type, 1).item_size

    @property
    def size(self) -> int:
        return self.item_size * self.count

    def decode(self, data: bytes) -> Any:
        size = self.item_size
        items = [data[i * size:(i + 1) * size] for i in range(self.count)]
        if self.type in TYPES:
            values = [struct.unpack(TYPES[self.type], item)[0] for item in items]
        else:
            values = [item.hex() for item in items]
        return values[0] if self.count == 1 else values

    def columns(self) -> list[str]:
        return [self.name] if self.count == 1 else [f"{self.name}[{i}]" for i in range(self.count)]


def from_layout(fields: Iterable[Field], base: int) -> list[Watch]:
    return [Watch(f.name, base + f.offset, f.type, f.count) for f in fields]


def parse_watch(text: str, resolve: Callable[[str], int]) -> Watch:
    """`NAME=ADDRESS[:TYPE[:COUNT]]` or `SYMBOL[:TYPE[:COUNT]]`; ADDRESS may be a symbol."""
    name, _, rest = text.partition("=")
    if not rest:
        rest, name = text, text.split(":", 1)[0]
    parts = rest.split(":")
    watch = Watch(name.strip(), resolve(parts[0].strip()), parts[1] if len(parts) > 1 else "u32",
                  int(parts[2], 0) if len(parts) > 2 else 1)
    watch.size  # noqa: B018 - validates the type
    return watch


def read_values(target: Any, watches: list[Watch]) -> dict[str, Any]:
    return {w.name: w.decode(target.read(w.address, w.size)) for w in watches}


# ---- conditions -------------------------------------------------------------------------------

_BINARY = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
           ast.FloorDiv: operator.floordiv, ast.Div: operator.truediv, ast.Mod: operator.mod,
           ast.BitAnd: operator.and_, ast.BitOr: operator.or_, ast.BitXor: operator.xor,
           ast.LShift: operator.lshift, ast.RShift: operator.rshift}
_COMPARE = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le,
            ast.Gt: operator.gt, ast.GtE: operator.ge}
_UNARY = {ast.Not: operator.not_, ast.USub: operator.neg, ast.UAdd: operator.pos, ast.Invert: operator.invert}


def _dotted(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        head = _dotted(node.value)
        return f"{head}.{node.attr}" if head else None
    return None


class Condition:
    def __init__(self, text: str) -> None:
        self.text = text
        self.tree = ast.parse(text, mode="eval").body
        self.names: set[str] = set()
        self._check(self.tree)

    def _check(self, node: ast.AST) -> None:
        name = _dotted(node)
        if name is not None:
            self.names.add(name)
        elif isinstance(node, ast.Constant):
            if not isinstance(node.value, (int, float)) or isinstance(node.value, bool):
                raise ValueError(f"condition {self.text!r}: only numbers are allowed as constants")
        elif isinstance(node, ast.BoolOp):
            for value in node.values:
                self._check(value)
        elif isinstance(node, ast.BinOp) and type(node.op) in _BINARY:
            self._check(node.left)
            self._check(node.right)
        elif isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY:
            self._check(node.operand)
        elif isinstance(node, ast.Compare) and all(type(op) in _COMPARE for op in node.ops):
            self._check(node.left)
            for comparator in node.comparators:
                self._check(comparator)
        elif isinstance(node, ast.Subscript):
            self._check(node.value)
            self._check(node.slice)
        else:
            raise ValueError(f"condition {self.text!r}: {type(node).__name__} is not allowed")

    def evaluate(self, values: dict[str, Any]) -> bool:
        return bool(self._eval(self.tree, values))

    def _eval(self, node: ast.AST, values: dict[str, Any]) -> Any:
        name = _dotted(node)
        if name is not None:
            if name not in values:
                raise KeyError(f"condition {self.text!r}: no watch named {name!r}")
            return values[name]
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.BoolOp):
            results = (self._eval(v, values) for v in node.values)
            return all(results) if isinstance(node.op, ast.And) else any(results)
        if isinstance(node, ast.BinOp):
            return _BINARY[type(node.op)](self._eval(node.left, values), self._eval(node.right, values))
        if isinstance(node, ast.UnaryOp):
            return _UNARY[type(node.op)](self._eval(node.operand, values))
        if isinstance(node, ast.Compare):
            left = self._eval(node.left, values)
            for op, comparator in zip(node.ops, node.comparators):
                right = self._eval(comparator, values)
                if not _COMPARE[type(op)](left, right):
                    return False
                left = right
            return True
        if isinstance(node, ast.Subscript):
            return self._eval(node.value, values)[int(self._eval(node.slice, values))]
        raise ValueError(type(node).__name__)


# ---- running ----------------------------------------------------------------------------------

def run_instructions(target: Any, count: int, timeout_ms: int = 60000) -> dict[str, Any]:
    """Execute exactly `count` instructions (fewer if a breakpoint or exit comes first). Uses
    the agent's CPU trace as an instruction counter: a trace of n events stops the CPU at the
    n-th instruction before running it, so n - 1 instructions run."""
    client, sid = target.client, target.session_id
    limit = int(client.capabilities().get("limits", {}).get("max_trace_events", 10000))
    left, stop = count, {"state": "stopped"}
    while left > 0:
        n = min(left, limit - 1)
        client.start_trace(sid, "csip", n + 1)
        op = client.continue_(sid)
        result = client.wait(sid, op.id, timeout_ms=timeout_ms)
        if result.running:
            result = client.wait(sid, client.pause(sid).id, timeout_ms=5000)
            client.stop_trace(sid)
            return {**target.describe_stop(result.session), "timed_out": True}
        events = client.stop_trace(sid)
        stop = target.describe_stop(result.session)
        if stop.get("reason") not in (None, "pause") or events < n + 1:
            return stop
        left -= n
    return stop


def _row(target: Any, watches: list[Watch], index: int) -> dict[str, Any]:
    regs = target.registers()
    row: dict[str, Any] = {"sample": index, "pc": regs["pc"]}
    if regs.get("pc_symbol"):
        row["pc_symbol"] = regs["pc_symbol"]
    row.update(read_values(target, watches))
    return row


def sample(target: Any, watches: list[Watch], count: int, every: int | None = None, at: Any = None,
           interval_ms: int | None = None, until: Condition | None = None,
           timeout_ms: int = 60000) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Up to `count` rows after the first (taken where the target stands), one per step: `every`
    instructions, each arrival at address `at`, or every `interval_ms`. Stops early when `until`
    holds after a row, or at a breakpoint, watchpoint or exit. Returns (rows, last stop)."""
    if sum(x is not None for x in (every, at, interval_ms)) != 1:
        raise ValueError("give exactly one of every, at, interval_ms")
    rows = [_row(target, watches, 0)]
    stop: dict[str, Any] = {"state": "stopped", "reason": "start"}
    if until is not None and until.evaluate(rows[0]):
        return rows, {**stop, "condition_met": True}
    breakpoint_id = target.add_breakpoint(at) if at is not None else None
    try:
        for index in range(1, count + 1):
            if every is not None:
                stop = run_instructions(target, every, timeout_ms)
                if stop.get("reason") not in (None, "pause") or stop.get("timed_out"):
                    break
            elif at is not None:
                stop = target.run(timeout_ms)
                if stop.get("breakpoint_id") != breakpoint_id:
                    break
            else:
                op = target.client.continue_(target.session_id)
                time.sleep(interval_ms / 1000)
                result = target.client.wait(target.session_id, op.id, timeout_ms=1)
                if not result.running:
                    stop = target.describe_stop(result.session)
                    break
                pause = target.client.pause(target.session_id)
                result = target.client.wait(target.session_id, pause.id, timeout_ms=5000)
                stop = target.describe_stop(result.session)
            rows.append(_row(target, watches, index))
            if until is not None and until.evaluate(rows[-1]):
                stop = {**stop, "condition_met": True}
                break
    finally:
        if breakpoint_id is not None:
            target.delete_breakpoint(breakpoint_id)
    return rows, stop


def run_until(target: Any, condition: Condition, watches: list[Watch], timeout_ms: int = 60000,
              max_watch_bytes: int = 64) -> dict[str, Any]:
    """Run until `condition` holds, re-checking it whenever a byte it reads changes. Returns the
    stop (with `condition_met`), the watch values and the registers."""
    used = [w for w in watches if w.name in condition.names]
    missing = condition.names - {w.name for w in used}
    if missing:
        raise KeyError(f"condition {condition.text!r}: no watch named {', '.join(sorted(missing))}")
    if sum(w.size for w in used) > max_watch_bytes:
        raise ValueError(f"the condition reads more than {max_watch_bytes} bytes; watch fewer or smaller fields")
    values = read_values(target, used)
    if condition.evaluate(values):
        return {"state": "stopped", "condition_met": True, "checks": 0, "values": values,
                "registers": target.registers()}
    ids: set[str] = set()
    for w in used:
        ids.update(target.add_watch(w.address, w.size))
    deadline = time.monotonic() + timeout_ms / 1000
    checks, stop = 0, {}
    try:
        while True:
            left = int((deadline - time.monotonic()) * 1000)
            if left <= 0:
                stop = {**stop, "timed_out": True}
                break
            stop = target.run(left)
            if stop.get("timed_out") or stop.get("breakpoint_id") not in ids:
                break  # timeout, exit, or someone else's breakpoint
            checks += 1
            values = read_values(target, used)
            if condition.evaluate(values):
                stop["condition_met"] = True
                break
    finally:
        for breakpoint_id in ids:
            target.delete_breakpoint(breakpoint_id)
    stop.setdefault("condition_met", False)
    return {**stop, "checks": checks, "values": read_values(target, used), "registers": target.registers()}


def write_tsv(path: str | Path, rows: list[dict[str, Any]], watches: list[Watch]) -> None:
    columns = ["sample", "pc", "pc_symbol"] + [c for w in watches for c in w.columns()]
    lines = ["\t".join(columns)]
    for row in rows:
        cells = [str(row["sample"]), f"0x{row['pc']:x}", row.get("pc_symbol", "")]
        for w in watches:
            value = row[w.name]
            cells.extend(str(v) for v in (value if w.count > 1 else [value]))
        lines.append("\t".join(cells))
    Path(path).write_text("\n".join(lines) + "\n")
