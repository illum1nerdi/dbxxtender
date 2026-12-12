"""Offline test of dbxxtender.trace against a fake agent: chunking, the dropped stop event,
selector bases, address ranges, call edges, symbols and the JSON round trip.

Usage: python3 tests/trace/test_trace.py      (no emulator needed; exit code 0 means every check passed)
"""
from __future__ import annotations

import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from dbxxtender import trace  # noqa: E402
from dbxxtender.symbols import Symbol, SymbolTable  # noqa: E402
from dbxxtender.target import Target  # noqa: E402

failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""), flush=True)
    if not ok:
        failures.append(name)


@dataclass
class Addr:
    space: str
    offset: int
    segment: int | None = None


class FakeAddress:
    @staticmethod
    def segmented(segment: int, offset: int) -> Addr:
        return Addr("segmented", offset, segment)

    @staticmethod
    def linear(offset: int) -> Addr:
        return Addr("linear", offset)


FLAT, REAL, ODD = 0x1A0, 0x0070, 0x0080      # flat pmode selector, real-mode segment, selector with base 0x9000
BASES = {FLAT: 0x100000, ODD: 0x9000}         # pm_cs_base of the target is 0x100000


class FakeAgent:
    """Runs a scripted list of (cs, eip, instruction) forever. Like the real agent, a trace of n
    events records the n-th instruction but stops before executing it."""

    def __init__(self, program: list[tuple[int, int, str]], limit: int) -> None:
        self.program, self.limit, self.pc = program, limit, 0
        self.ram = bytearray(0x200000)
        for i in range(0, len(self.ram), 4):
            self.ram[i:i + 4] = i.to_bytes(4, "little")   # every address holds distinct bytes
        self.pending, self.events, self.breakpoint = 0, [], None
        self.irq_while_stopped = False   # registers read while stopped show an interrupt handler

    def _linear(self, cs: int, eip: int) -> int:
        return (BASES[cs] if cs in BASES else cs * 16) + eip

    # ---- agent client surface ---------------------------------------------------------
    def capabilities(self) -> dict:
        return {"limits": {"max_trace_events": self.limit}}

    def read_memory(self, sid: str, where: Addr, length: int) -> SimpleNamespace:
        if where.space == "segmented":
            if where.segment not in BASES:
                raise RuntimeError("invalid selector")   # the CPU is in protected mode
            start = BASES[where.segment] + where.offset
        else:
            start = where.offset
        return SimpleNamespace(data=bytes(self.ram[start:start + length]))

    def start_trace(self, sid: str, detail: str, count: int) -> bool:
        assert count <= self.limit, count
        self.pending, self.events = count, []
        return True

    def continue_(self, sid: str) -> SimpleNamespace:
        while True:
            cs, eip, text = self.program[self.pc % len(self.program)]
            if self.pending:
                self.events.append(SimpleNamespace(
                    sequence=len(self.events) + 1, address=SimpleNamespace(segment=f"0x{cs:04X}", offset=f"0x{eip:08X}"),
                    instruction=text, register_changes={}))
                self.pending -= 1
                if self.pending == 0:
                    self.reason = "pause"
                    break
            if self.breakpoint is not None and self.pc == self.breakpoint and self.events:
                self.reason = "breakpoint"
                break
            self.pc += 1
        return SimpleNamespace(id="op")

    def wait(self, sid: str, op: str, timeout_ms: int) -> SimpleNamespace:
        session = SimpleNamespace(state="stopped", stop_reason=SimpleNamespace(kind=self.reason, breakpoint_id=None))
        return SimpleNamespace(running=False, session=session)

    def read_trace(self, sid: str, cursor: str | None, limit: int) -> SimpleNamespace:
        start = int(cursor or 0)
        page = self.events[start:start + limit]
        nxt = str(start + limit) if start + limit < len(self.events) else None
        return SimpleNamespace(active=False, events=tuple(page), next_cursor=nxt)

    def stop_trace(self, sid: str) -> int:
        return len(self.events)

    def get_registers(self, sid: str) -> SimpleNamespace:
        cs, eip, _ = self.program[self.pc % len(self.program)]
        if self.irq_while_stopped:   # as DOSBox-X releases whose stopped debugger takes a pending IRQ
            cs, eip = UNKNOWN, 0x0010
        return SimpleNamespace(segments={"cs": f"0x{cs:04X}"}, instruction_pointer=f"0x{eip:08X}")


# A loop: main calls func (flat pmode), an interrupt runs a real-mode handler and a handler in a
# selector whose base none of the usual guesses match.
PROGRAM = [
    (FLAT, 0x1000, "push 4"),
    (FLAT, 0x1002, "call 00101100"),
    (FLAT, 0x1100, "inc dword [counter]"),
    (FLAT, 0x1106, "ret"),
    (FLAT, 0x1007, "jmp 00101000"),
    (REAL, 0x0010, "iret"),
    (ODD, 0x0020, "iret"),
]


# A hardware interrupt arrives between a call and the first instruction of the function it calls,
# so its handler's instructions come in between: the edge must still go to the function.
UNKNOWN = 0x0099
INTERRUPTED = [
    (FLAT, 0x1000, "push 4"),
    (FLAT, 0x1002, "call 00101100"),
    (UNKNOWN, 0x0010, "push ax"),
    (UNKNOWN, 0x0011, "iret"),
    (FLAT, 0x1100, "inc dword [counter]"),
    (FLAT, 0x1106, "ret"),
    (FLAT, 0x1007, "jmp 00101000"),
]


def run(chunk: int, total: int, ranges=None, symbols=None, breakpoint=None,
        program=None, irq_while_stopped=False) -> tuple[trace.Trace, FakeAgent]:
    agent = FakeAgent(program or PROGRAM, limit=8)
    agent.breakpoint = breakpoint
    agent.irq_while_stopped = irq_while_stopped
    target = Target(agent, "s", FakeAddress, pm_cs_base=0x100000, symbols=symbols)
    return trace.record(target, total, ranges, chunk=chunk, keep_events=True), agent


def main() -> int:
    loops = 10
    result, agent = run(chunk=8, total=len(PROGRAM) * loops)
    check("records exactly the requested instructions", result.instructions == len(PROGRAM) * loops,
          str(result.instructions))
    check("chunk boundaries neither drop nor repeat an instruction",
          agent.pc == len(PROGRAM) * loops and result.counts[0x101000] == loops, f"pc={agent.pc} {dict(result.counts)}")
    check("the CPU is left at the next instruction", agent.pc % len(PROGRAM) == 0)
    check("flat selector uses pm_cs_base", 0x101100 in result.counts)
    check("real-mode segment uses CS*16", result.counts.get(REAL * 16 + 0x10) == loops)
    check("a selector with another base is found by searching memory",
          result.counts.get(0x9020) == loops, str(sorted(result.counts)))
    check("nothing unresolved", not result.unresolved, str(result.unresolved))
    check("call edge recorded once per call", result.calls[(0x101002, 0x101100)] == loops, str(dict(result.calls)))
    interrupted, _ = run(chunk=8, total=len(INTERRUPTED) * loops, program=INTERRUPTED)
    check("the interrupt handler runs between the call and its target",
          interrupted.counts.get(UNKNOWN * 16 + 0x10) == loops, str(dict(interrupted.counts)))
    check("a call edge survives an interrupt between the call and its target",
          interrupted.calls == {(0x101002, 0x101100): loops}, str(dict(interrupted.calls)))

    moved, agent = run(chunk=8, total=len(PROGRAM) * loops, irq_while_stopped=True)
    check("chunk ends are found by count when CS:EIP moved into a handler while stopped",
          agent.pc == len(PROGRAM) * loops and moved.counts[0x101100] == loops
          and moved.calls[(0x101002, 0x101100)] == loops, f"pc={agent.pc} {dict(moved.counts)}")

    result, _ = run(chunk=8, total=70, ranges=[(0x101100, 0x101200)])
    check("ranges keep only addresses inside them", set(result.counts) == {0x101100, 0x101106},
          str(sorted(result.counts)))
    check("events outside the ranges are counted", result.outside == 70 - 20, str(result.outside))
    check("a call into the range is kept", result.calls[(0x101002, 0x101100)] == 10)

    table = SymbolTable([Symbol(0x101000, "main", 0x100), Symbol(0x101100, "func", 0x10)])
    result, _ = run(chunk=5, total=70, symbols=table)
    data = result.to_json(table)
    functions = {f["name"]: f for f in data["functions"]}
    check("functions: executions and distinct instructions", functions["func"]["executions"] == 20
          and functions["func"]["instructions"] == 2 and functions["main"]["instructions"] == 3, str(functions))
    check("calls carry symbol names", any(c.get("to_symbol") == "func" and c.get("from_symbol") == "main+0x2"
                                          for c in data["calls"]), str(data["calls"]))
    path = Path(tempfile.mkdtemp()) / "t.json"
    result.save(path, table)
    loaded = trace.load(path)
    check("JSON round trip", loaded["instructions"] == 70 and loaded["format"] == "dbxxtender-trace"
          and len(loaded["events"]) == 70)

    result, agent = run(chunk=8, total=1000, breakpoint=len(PROGRAM) * 3 + 2)
    check("a breakpoint ends the window early", result.stop.get("reason") == "breakpoint"
          and result.instructions == len(PROGRAM) * 3 + 2, f"{result.instructions} {result.stop}")

    check("ranges parse START:END and START+LENGTH",
          trace.parse_ranges(["0x10:0x20", "0x100+0x8"]) == [(0x10, 0x20), (0x100, 0x108)])
    check("ranges accept symbol names",
          trace.parse_ranges(["main:func+0x10"], table.resolve) == [(0x101000, 0x101110)])
    print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
