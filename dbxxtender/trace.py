"""Execution traces and code coverage from the agent's CPU trace (`trace.start/read/stop`).

The agent records up to `max_trace_events` instructions per trace, so a long window is recorded
in chunks: start a trace, continue until the CPU stops (the agent pauses the target when the
count runs out), read the events, repeat. The agent also records the instruction the CPU stops
at, which has not run yet; that event is dropped, so every recorded instruction executed once. Only addresses are kept, so a window of millions of
instructions costs a few megabytes rather than the gigabytes of a full CPU log.

Each event names CS:EIP. The linear address needs the base of CS at that moment: the real-mode
base (CS*16), the protected-mode code base the target was set up with, or 0. A base is chosen per
selector by reading the instruction bytes through the selector and comparing them with linear
memory (and, failing those, searching the first megabyte for those bytes); an event whose base
can't be found is counted under `unresolved` as SEL:OFFSET.

Addresses in the output are static (the object map is applied, as everywhere else) and can be
limited to address ranges. A `call` and the instruction it reaches give a call edge. For a direct call
(`call 00101100`) that is the next instruction at the target, so a hardware interrupt that arrives
between the call and its target (its handler's instructions come in between) does not break the
edge; for an indirect call it is simply the next instruction.
"""
from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

FORMAT = "dbxxtender-trace"
VERSION = 1


def as_int(value: str | int) -> int:
    return value if isinstance(value, int) else int(value, 16)


# How many instructions an interrupt handler may run between a direct call and its target before
# the call is given up on (its target then never showed up, e.g. the disassembly's number is not
# an address this trace can match).
CALL_WINDOW = 4096


def call_target(instruction: str) -> int | None:
    """The target of a direct call ('call 00101100', 'call 0x1100'), or None for other instructions
    and indirect calls."""
    parts = instruction.split()
    if len(parts) != 2 or parts[0] != "call":
        return None
    text = parts[1].lower()
    text = text[2:] if text.startswith("0x") else text
    try:
        return int(text, 16)
    except ValueError:
        return None


def parse_ranges(texts: Iterable[str], resolve: Any = None) -> list[tuple[int, int]]:
    """'START:END' (end exclusive), 'START+LENGTH' or a symbol name (with a sized symbol table)."""
    resolve = resolve or (lambda v: int(v, 0))
    ranges = []
    for text in texts:
        if ":" in text:
            first, last = text.split(":", 1)
            ranges.append((resolve(first), resolve(last)))
        elif "+" in text and not text.startswith("+"):
            first, length = text.rsplit("+", 1)
            start = resolve(first)
            ranges.append((start, start + int(length, 0)))
        else:
            raise ValueError(f"range {text!r}: use START:END or START+LENGTH")
    return ranges


@dataclass
class Trace:
    instructions: int = 0                                    # events recorded (before filtering)
    counts: Counter = field(default_factory=Counter)         # static address -> executions
    calls: Counter = field(default_factory=Counter)          # (call site, target) -> times taken
    unresolved: Counter = field(default_factory=Counter)     # "SEL:OFFSET" -> executions
    outside: int = 0                                         # events outside the ranges
    ranges: list[tuple[int, int]] = field(default_factory=list)
    stop: dict[str, Any] = field(default_factory=dict)
    events: list[int] | None = None                          # every kept address, in order

    def inside(self, address: int) -> bool:
        return not self.ranges or any(lo <= address < hi for lo, hi in self.ranges)

    def functions(self, symbols: Any) -> list[dict[str, Any]]:
        """Executions and distinct instructions per symbol (the symbol containing each address)."""
        per: dict[str, dict[str, Any]] = {}
        for address, hits in self.counts.items():
            found = symbols.lookup(address)
            if found is None:
                continue
            sym = found[0]
            entry = per.setdefault(sym.name, {"name": sym.name, "address": sym.address, "size": sym.size,
                                              "executions": 0, "instructions": 0})
            entry["executions"] += hits
            entry["instructions"] += 1
        return sorted(per.values(), key=lambda e: e["address"])

    def to_json(self, symbols: Any = None) -> dict[str, Any]:
        name = (lambda a: symbols.describe(a)) if symbols is not None else (lambda a: None)
        result: dict[str, Any] = {
            "format": FORMAT, "version": VERSION,
            "instructions": self.instructions,
            "outside_ranges": self.outside,
            "ranges": [{"start": lo, "end": hi} for lo, hi in self.ranges],
            "stop": self.stop,
            "addresses": [{"address": a, "count": n, **({"symbol": name(a)} if name(a) else {})}
                          for a, n in sorted(self.counts.items())],
            "calls": [{"from": f, "to": t, "count": n,
                       **({"from_symbol": name(f)} if name(f) else {}),
                       **({"to_symbol": name(t)} if name(t) else {})}
                      for (f, t), n in sorted(self.calls.items())],
            "unresolved": dict(sorted(self.unresolved.items())),
        }
        if symbols is not None:
            result["functions"] = self.functions(symbols)
        if self.events is not None:
            result["events"] = self.events
        return result

    def save(self, path: str | Path, symbols: Any = None) -> None:
        Path(path).write_text(json.dumps(self.to_json(symbols), indent=1) + "\n")


def load(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text())
    if data.get("format") != FORMAT:
        raise ValueError(f"{path}: not a {FORMAT} file")
    return data


class _Bases:
    """Linear base of each code selector seen in a trace, found by comparing memory."""

    def __init__(self, target: Any) -> None:
        self.target = target
        self.known: dict[int, int | None] = {}

    def base(self, selector: int, offset: int) -> int | None:
        if selector in self.known:
            return self.known[selector]
        t = self.target
        mapped = t.object_map.cs_base(selector) if getattr(t, "object_map", None) is not None else None
        if mapped is not None:      # a segmented program's map (NE) knows its selectors
            self.known[selector] = mapped
            return mapped
        try:
            through = t.client.read_memory(t.session_id, t.memory_address.segmented(selector, offset), 8).data
        except Exception:  # noqa: BLE001 - not a valid selector now: a real-mode segment
            through = None
        found = None
        for candidate in dict.fromkeys((t.pm_cs_base, selector * 16, 0)):
            try:
                linear = t.client.read_memory(t.session_id, t.memory_address.linear(candidate + offset), 8).data
            except Exception:  # noqa: BLE001
                continue
            if through is None and candidate == selector * 16:
                found = candidate
                break
            if through is not None and linear == through:
                found = candidate
                break
        if found is None and through is not None:
            found = self._search(selector, offset)
        self.known[selector] = found
        return found

    def _search(self, selector: int, offset: int) -> int | None:
        """Find the bytes at selector:offset in the first megabyte and a bit (where extenders
        keep their own 16-bit code); a unique hit gives the base."""
        t = self.target
        try:
            probe = t.client.read_memory(t.session_id, t.memory_address.segmented(selector, offset), 16).data
            low = b"".join(t.client.read_memory(t.session_id, t.memory_address.linear(start), 0x10000).data
                           for start in range(0, 0x110000, 0x10000))
        except Exception:  # noqa: BLE001
            return None
        first = low.find(probe)
        if first < 0 or low.find(probe, first + 1) >= 0:
            return None
        return first - offset


def record(target: Any, instructions: int, ranges: list[tuple[int, int]] | None = None,
           chunk: int | None = None, keep_events: bool = False, timeout_ms: int = 60000) -> Trace:
    """Run the stopped target for up to `instructions` instructions, recording each one. Stops
    early at a breakpoint, a watchpoint or program exit. The target is stopped afterwards."""
    client, sid = target.client, target.session_id
    limit = int(client.capabilities().get("limits", {}).get("max_trace_events", 10000))
    chunk = min(chunk or limit, limit)
    trace = Trace(ranges=list(ranges or []), events=[] if keep_events else None)
    bases = _Bases(target)
    pending_call: int | None = None      # call site waiting for the instruction it reaches
    pending_target: int | None = None    # a direct call's target (offset or linear), if known
    pending_age = 0
    while trace.instructions < instructions:
        # The agent records the instruction the CPU stops at without executing it, so ask for
        # one more than wanted and drop that last event (the next chunk records it again).
        want = min(max(chunk - 1, 1), instructions - trace.instructions)
        client.start_trace(sid, "normal", want + 1)
        op = client.continue_(sid)
        result = client.wait(sid, op.id, timeout_ms=timeout_ms)
        if result.running:
            pause = client.pause(sid)
            result = client.wait(sid, pause.id, timeout_ms=5000)
            trace.stop = {**target.describe_stop(result.session), "timed_out": True}
        else:
            trace.stop = target.describe_stop(result.session)
        events, cursor = [], None
        while True:
            page = client.read_trace(sid, cursor, 1000)
            events.extend(page.events)
            cursor = page.next_cursor
            if not page.events or cursor is None:
                break
        client.stop_trace(sid)
        regs = client.get_registers(sid)
        here = (as_int(regs.segments["cs"]), as_int(regs.instruction_pointer))
        if len(events) > want:
            # The window ran out: its last event is the instruction the CPU stopped at, not yet run.
            # Decided by the count, not by comparing with CS:EIP, because a DOSBox-X whose stopped
            # debugger takes a pending interrupt has already moved CS:EIP into the handler.
            events.pop()
        elif events and (as_int(events[-1].address.segment), as_int(events[-1].address.offset)) == here:
            events.pop()
        for event in events:
            selector, offset = as_int(event.address.segment), as_int(event.address.offset)
            base = bases.base(selector, offset)
            if base is None:
                trace.unresolved[f"{selector:04X}:{offset:08X}"] += 1
                if pending_target is None:
                    pending_call = None
                continue
            linear = (base + offset) & 0xFFFFFFFF
            address = target.static(linear)
            if pending_call is not None:
                if pending_target is None or pending_target in (offset, linear):
                    if trace.inside(pending_call) or trace.inside(address):
                        trace.calls[(pending_call, address)] += 1
                    pending_call = None
                else:
                    pending_age += 1           # an interrupt handler running before the target
                    if pending_age > CALL_WINDOW:
                        pending_call = None
            if event.instruction.lstrip().startswith("call"):
                pending_call, pending_target, pending_age = address, call_target(event.instruction.strip()), 0
            if trace.inside(address):
                trace.counts[address] += 1
                if trace.events is not None:
                    trace.events.append(address)
            else:
                trace.outside += 1
        trace.instructions += len(events)
        if len(events) < want or trace.stop.get("reason") not in (None, "pause") or trace.stop.get("timed_out"):
            break  # a breakpoint, exit or timeout ended the window early
    return trace
