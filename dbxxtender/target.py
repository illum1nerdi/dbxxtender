"""One debugged DOS program, addressed in linear addresses.

Wraps an agent client and session with the conversions every front end needs: the agent's
execution breakpoints take CS:offset and its stop reports name breakpoint ids, while agents and
debuggers want flat linear addresses. Conventions match the GDB adapter: in real and V86 mode
the code base is CS*16; in protected mode it is `pm_cs_base` (0 for flat-model programs).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


def as_int(value: str | int) -> int:
    return value if isinstance(value, int) else int(value, 16)


@dataclass
class Target:
    client: Any
    session_id: str
    memory_address: Any
    pm_cs_base: int = 0
    watches: dict[str, int] = field(default_factory=dict)  # agent bp id -> watched linear address

    def registers(self) -> dict[str, Any]:
        regs = self.client.get_registers(self.session_id)
        cs = as_int(regs.segments["cs"])
        base = self.pm_cs_base if regs.cpu_mode == "protected" else cs * 16
        values = {name: as_int(v) for name, v in {**regs.general, **regs.segments}.items()}
        values["eip"] = as_int(regs.instruction_pointer)
        values["eflags"] = as_int(regs.flags)
        values["pc_linear"] = (base + values["eip"]) & 0xFFFFFFFF
        values["cpu_mode"] = regs.cpu_mode
        return values

    def linear_to_segmented(self, address: int) -> tuple[int, int]:
        regs = self.client.get_registers(self.session_id)
        cs = as_int(regs.segments["cs"])
        if regs.cpu_mode == "protected":
            return cs, (address - self.pm_cs_base) & 0xFFFFFFFF
        offset = address - cs * 16
        if 0 <= offset <= 0xFFFF:
            return cs, offset
        return (address >> 4) & 0xFFFF, address & 0xF

    def read(self, address: int, length: int, space: str = "linear") -> bytes:
        maker = getattr(self.memory_address, space)
        return self.client.read_memory(self.session_id, maker(address), length).data

    def write(self, address: int, data: bytes, space: str = "linear") -> None:
        maker = getattr(self.memory_address, space)
        self.client.write_memory(self.session_id, maker(address), data)

    def add_breakpoint(self, address: int, once: bool = False) -> str:
        seg, off = self.linear_to_segmented(address)
        return self.client.create_execution_breakpoint(self.session_id, seg, off, once=once).id

    def add_watch(self, address: int, length: int = 1) -> list[str]:
        ids = []
        for i in range(max(1, length)):
            bp = self.client.create_breakpoint(self.session_id, "memory_change",
                                               self.memory_address.linear(address + i))
            self.watches[bp.id] = address + i
            ids.append(bp.id)
        return ids

    def delete_breakpoint(self, breakpoint_id: str) -> None:
        self.client.delete_breakpoint(self.session_id, breakpoint_id)
        self.watches.pop(breakpoint_id, None)

    def breakpoints(self) -> list[dict[str, Any]]:
        return [{"id": bp.id, "kind": bp.kind, "address": vars(bp.address), "once": bp.once}
                for bp in self.client.list_breakpoints(self.session_id)]

    def describe_stop(self, session: Any) -> dict[str, Any]:
        reason = session.stop_reason
        result: dict[str, Any] = {"state": session.state}
        if reason is not None:
            result["reason"] = reason.kind
            if reason.breakpoint_id:
                result["breakpoint_id"] = reason.breakpoint_id
                if reason.breakpoint_id in self.watches:
                    result["watch_address"] = self.watches[reason.breakpoint_id]
        return result

    def step(self, count: int = 1) -> dict[str, Any]:
        session = None
        for _ in range(count):
            session, _ = self.client.step(self.session_id, "into")
            if session.stop_reason is not None and session.stop_reason.kind not in ("step",):
                break
        return self.describe_stop(session)

    def run(self, timeout_ms: int) -> dict[str, Any]:
        """Continue until a breakpoint or exit, or pause after timeout_ms."""
        op = self.client.continue_(self.session_id)
        result = self.client.wait(self.session_id, op.id, timeout_ms=timeout_ms)
        if result.running:
            pause = self.client.pause(self.session_id)
            result = self.client.wait(self.session_id, pause.id, timeout_ms=5000)
            stop = self.describe_stop(result.session)
            stop["timed_out"] = True
            return stop
        return self.describe_stop(result.session)
