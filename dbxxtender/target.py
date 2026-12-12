"""One debugged DOS program, in the addresses the user's static tools show.

Wraps an agent client and session with the conversions every front end needs: the agent's
execution breakpoints take CS:offset and its stop reports name breakpoint ids, while agents and
debuggers want flat addresses. Conventions match the GDB adapter: in real and V86 mode the code
base is CS*16; in protected mode it is `pm_cs_base` (0 for flat-model programs).

With an object map (an LE program started through dbxxtender.leload), addresses inside the
program's objects are their static addresses, as Ghidra shows them; everything else is linear.
With a symbol table, any address argument may also be a symbol name or `name+offset`, and
register and stop reports name the symbol at the program counter.
"""
from __future__ import annotations

import time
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
    object_map: Any = None      # dbxxtender.le.ObjectMap
    symbols: Any = None         # dbxxtender.symbols.SymbolTable
    watches: dict[str, int] = field(default_factory=dict)  # agent bp id -> watched address (static)

    # ---- address conversion --------------------------------------------------------------

    def runtime(self, address: int) -> int:
        return self.object_map.to_runtime(address) if self.object_map else address

    def static(self, address: int) -> int:
        return self.object_map.to_static(address) if self.object_map else address

    def resolve(self, address: Any) -> int:
        """An integer, hex string or (with symbols loaded) symbol name to a static address."""
        if self.symbols is not None:
            return self.symbols.resolve(address)
        if isinstance(address, int) and not isinstance(address, bool):
            return address
        return int(str(address), 0)

    def name(self, address: int) -> str | None:
        return self.symbols.describe(address) if self.symbols is not None else None

    # ---- state ---------------------------------------------------------------------------

    def registers(self) -> dict[str, Any]:
        regs = self.client.get_registers(self.session_id)
        cs = as_int(regs.segments["cs"])
        base = self.pm_cs_base if regs.cpu_mode == "protected" else cs * 16
        values = {name: as_int(v) for name, v in {**regs.general, **regs.segments}.items()}
        values["eip"] = as_int(regs.instruction_pointer)
        values["eflags"] = as_int(regs.flags)
        values["pc_linear"] = (base + values["eip"]) & 0xFFFFFFFF
        values["pc"] = self.static(values["pc_linear"])
        symbol = self.name(values["pc"])
        if symbol:
            values["pc_symbol"] = symbol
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

    def read(self, address: Any, length: int, space: str = "linear") -> bytes:
        maker = getattr(self.memory_address, space)
        where = self.runtime(self.resolve(address)) if space == "linear" else self.resolve(address)
        return self.client.read_memory(self.session_id, maker(where), length).data

    def write(self, address: Any, data: bytes, space: str = "linear") -> None:
        maker = getattr(self.memory_address, space)
        where = self.runtime(self.resolve(address)) if space == "linear" else self.resolve(address)
        self.client.write_memory(self.session_id, maker(where), data)

    # ---- input ---------------------------------------------------------------------------

    def keyboard_supported(self) -> bool:
        """Whether this DOSBox-X build has the agent's input.keyboard method."""
        capabilities = self.client.capabilities()
        return bool((capabilities.get("input") or {}).get("keyboard"))

    def send_keys(self, events: list[dict[str, Any]]) -> int:
        """Queue keyboard events (see dbxxtender.keys); returns the emulated ms of the last one.

        The keys arrive in emulated time once the program runs, counted from this call.
        """
        from . import keys  # noqa: PLC0415

        if len(events) > keys.MAX_EVENTS:
            raise ValueError(f"at most {keys.MAX_EVENTS} key events per call")
        if not self.keyboard_supported():
            raise RuntimeError("this DOSBox-X build has no keyboard input (agent method input.keyboard)")
        result = self.client.call("input.keyboard", {"session_id": self.session_id, "events": list(events)})
        return int(result["scheduled_ms"])

    def mouse_supported(self) -> bool:
        """Whether this DOSBox-X build has the agent's input.mouse method."""
        capabilities = self.client.capabilities()
        return bool((capabilities.get("input") or {}).get("mouse"))

    def send_mouse(self, events: list[dict[str, Any]]) -> int:
        """Queue mouse events (see dbxxtender.mouse); returns the emulated ms of the last one."""
        from . import keys  # noqa: PLC0415

        if len(events) > keys.MAX_EVENTS:
            raise ValueError(f"at most {keys.MAX_EVENTS} mouse events per call")
        if not self.mouse_supported():
            raise RuntimeError("this DOSBox-X build has no mouse input (agent method input.mouse)")
        result = self.client.call("input.mouse", {"session_id": self.session_id, "events": list(events)})
        return int(result["scheduled_ms"])

    # ---- machine state ---------------------------------------------------------------------

    def save_state(self, name: str) -> str:
        """Save the whole machine to NAME.sav in DOSBox-X's C: folder (agent state.save); returns the path."""
        return self.client.call("state.save", {"session_id": self.session_id, "name": name})["path"]

    def load_state(self, name: str) -> str:
        """Replace the machine with NAME.sav from DOSBox-X's C: folder (agent state.load)."""
        return self.client.call("state.load", {"session_id": self.session_id, "name": name})["path"]

    # ---- breakpoints ---------------------------------------------------------------------

    def add_breakpoint(self, address: Any, once: bool = False) -> str:
        seg, off = self.linear_to_segmented(self.runtime(self.resolve(address)))
        return self.client.create_execution_breakpoint(self.session_id, seg, off, once=once).id

    def add_watch(self, address: Any, length: int = 1) -> list[str]:
        start = self.resolve(address)
        ids = []
        for i in range(max(1, length)):
            bp = self.client.create_breakpoint(self.session_id, "memory_change",
                                               self.memory_address.linear(self.runtime(start + i)))
            self.watches[bp.id] = start + i
            ids.append(bp.id)
        return ids

    def interrupt_breakpoints_supported(self) -> bool:
        """Whether this DOSBox-X build has the agent's interrupt breakpoints (kind interrupt)."""
        capabilities = self.client.capabilities()
        return bool((capabilities.get("breakpoints") or {}).get("interrupt"))

    def add_interrupt_breakpoint(self, vector: int, ah: int | None = None, al: int | None = None,
                                 once: bool = False) -> str:
        """Stop before a software INT `vector` runs (only when AH/AL match, if given)."""
        if not self.interrupt_breakpoints_supported():
            raise RuntimeError("this DOSBox-X build has no interrupt breakpoints (breakpoints.create kind interrupt)")
        params: dict[str, Any] = {"session_id": self.session_id, "kind": "interrupt", "interrupt": vector,
                                  "once": once}
        if ah is not None:
            params["ah"] = ah
        if al is not None:
            params["al"] = al
        return self.client.call("breakpoints.create", params)["breakpoint_id"]

    def add_breakpoint_at(self, segment: int, offset: int, once: bool = False) -> str:
        """An execution breakpoint at SEGMENT:OFFSET as the CPU sees it (a selector in protected mode)."""
        return self.client.create_execution_breakpoint(self.session_id, segment, offset, once=once).id

    def delete_breakpoint(self, breakpoint_id: str) -> None:
        self.client.delete_breakpoint(self.session_id, breakpoint_id)
        self.watches.pop(breakpoint_id, None)

    def breakpoints(self) -> list[dict[str, Any]]:
        return [{"id": bp.id, "kind": bp.kind, "address": vars(bp.address), "once": bp.once}
                for bp in self.client.list_breakpoints(self.session_id)]

    # ---- execution -----------------------------------------------------------------------

    def describe_stop(self, session: Any) -> dict[str, Any]:
        reason = session.stop_reason
        result: dict[str, Any] = {"state": session.state}
        if reason is not None:
            result["reason"] = reason.kind
            if reason.breakpoint_id:
                result["breakpoint_id"] = reason.breakpoint_id
                if reason.breakpoint_id in self.watches:
                    watched = self.watches[reason.breakpoint_id]
                    result["watch_address"] = watched
                    symbol = self.name(watched)
                    if symbol:
                        result["watch_symbol"] = symbol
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
        # Wait in slices: one agent wait longer than the client's request timeout drops the connection.
        deadline = time.monotonic() + timeout_ms / 1000
        while True:
            left = max(0, int((deadline - time.monotonic()) * 1000))
            result = self.client.wait(self.session_id, op.id, timeout_ms=min(left, 2000))
            if not result.running or left <= 2000:
                break
        if result.running:
            pause = self.client.pause(self.session_id)
            result = self.client.wait(self.session_id, pause.id, timeout_ms=5000)
            stop = self.describe_stop(result.session)
            stop["timed_out"] = True
            return stop
        return self.describe_stop(result.session)
