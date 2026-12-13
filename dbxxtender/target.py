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


# Registers the agent's state.set_registers takes, and the 16- and 8-bit parts Target.set_registers
# also accepts (written as a read-modify-write of the 32-bit register).
FULL_REGISTERS = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip", "eflags",
                  "cs", "ds", "es", "fs", "gs", "ss")
SEGMENT_REGISTERS = ("cs", "ds", "es", "fs", "gs", "ss")
PART_REGISTERS = {
    **{r + "x": ("e" + r + "x", 0, 16) for r in "abcd"},
    **{r + "l": ("e" + r + "x", 0, 8) for r in "abcd"},
    **{r + "h": ("e" + r + "x", 8, 8) for r in "abcd"},
    **{r: ("e" + r, 0, 16) for r in ("si", "di", "bp", "sp", "ip")},
}


def eip_for_linear(linear: int, cpu_mode: str, cs: int, pm_cs_base: int = 0) -> int:
    """The EIP that puts the next instruction at a linear address, given the CS it will run with.

    Real and V86 mode: CS*16 + IP, so the address must lie in CS's 64 KB. Protected mode: the
    adapters' convention, `pm_cs_base` + EIP.
    """
    if cpu_mode == "protected":
        return (linear - pm_cs_base) & 0xFFFFFFFF
    offset = linear - cs * 16
    if not 0 <= offset <= 0xFFFF:
        raise ValueError(f"linear address {linear:#x} is outside code segment {cs:#06x}; set cs as well")
    return offset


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
        """An integer, hex string, an address in the object map's own syntax (NE `segN:OOOO`) or
        (with symbols loaded) symbol name to a static address."""
        if isinstance(address, str) and self.object_map is not None:
            parsed = self.object_map.parse_address(address)
            if parsed is not None:
                return parsed
        if self.symbols is not None:
            return self.symbols.resolve(address)
        if isinstance(address, int) and not isinstance(address, bool):
            return address
        return int(str(address), 0)

    def name(self, address: int) -> str | None:
        return self.symbols.describe(address) if self.symbols is not None else None

    # ---- state ---------------------------------------------------------------------------

    def code_base(self, cs: int, cpu_mode: str) -> int:
        """Linear base of code segment `cs`: CS*16 in real and V86 mode; in protected mode the
        selector's base when the object map knows it (NE programs), else `pm_cs_base`."""
        if cpu_mode != "protected":
            return cs * 16
        base = self.object_map.cs_base(cs) if self.object_map is not None else None
        return self.pm_cs_base if base is None else base

    def registers(self) -> dict[str, Any]:
        regs = self.client.get_registers(self.session_id)
        cs = as_int(regs.segments["cs"])
        base = self.code_base(cs, regs.cpu_mode)
        values = {name: as_int(v) for name, v in {**regs.general, **regs.segments}.items()}
        values["eip"] = as_int(regs.instruction_pointer)
        values["eflags"] = as_int(regs.flags)
        values["pc_linear"] = (base + values["eip"]) & 0xFFFFFFFF
        values["pc"] = self.static(values["pc_linear"])
        symbol = self.name(values["pc"])
        if symbol:
            values["pc_symbol"] = symbol
        where = self.object_map.describe_address(values["pc_linear"]) if self.object_map is not None else None
        if where:
            values["pc_segment"] = where
        values["cpu_mode"] = regs.cpu_mode
        return values

    def registers_writable(self) -> bool:
        """Whether this DOSBox-X build has the agent's state.set_registers method."""
        capabilities = self.client.capabilities()
        return bool((capabilities.get("registers") or {}).get("write"))

    def set_registers(self, values: dict[str, Any]) -> dict[str, Any]:
        """Write registers while stopped; returns registers() as they are afterwards.

        Names: eax-esp, eip, eflags, cs, ds, es, fs, gs, ss; the parts ax-dx, al-dl, ah-dh, si, di,
        bp, sp and ip; and `pc`, an address in the same form as breakpoints take (static with an
        object map, or a symbol), turned into EIP for the new or current CS. Values are ints or
        strings (hex with 0x, or decimal). All or nothing: in protected mode a selector that does not
        load (or any bad value) changes no register.
        """
        if not values:
            raise ValueError("no registers given")
        if not self.registers_writable():
            raise RuntimeError("this DOSBox-X build has no register writes (agent method state.set_registers)")
        writes: dict[str, int] = {}
        parts: dict[str, list[tuple[int, int, int]]] = {}
        pc = None
        for raw_name, raw_value in values.items():
            name = raw_name.lower()
            if name == "pc":
                pc = raw_value
                continue
            value = raw_value if isinstance(raw_value, int) and not isinstance(raw_value, bool) \
                else int(str(raw_value), 0)
            if name in FULL_REGISTERS:
                limit = 0xFFFF if name in SEGMENT_REGISTERS else 0xFFFFFFFF
                if not 0 <= value <= limit:
                    raise ValueError(f"{raw_name}={value:#x} does not fit the register")
                writes[name] = value
            elif name in PART_REGISTERS:
                full, shift, bits = PART_REGISTERS[name]
                if not 0 <= value < (1 << bits):
                    raise ValueError(f"{raw_name}={value:#x} does not fit the register")
                parts.setdefault(full, []).append((shift, bits, value))
            else:
                raise ValueError(f"unknown register {raw_name!r}")
        if parts or pc is not None:
            current = self.registers()
            for full, pieces in parts.items():
                if full in writes:
                    raise ValueError(f"{full} is given with one of its parts")
                merged = current[full]
                for shift, bits, value in pieces:
                    mask = ((1 << bits) - 1) << shift
                    merged = (merged & ~mask) | (value << shift)
                writes[full] = merged
            if pc is not None:
                if "eip" in writes:
                    raise ValueError("give pc or eip/ip, not both")
                new_cs = writes.get("cs", current["cs"])
                writes["eip"] = eip_for_linear(self.runtime(self.resolve(pc)), current["cpu_mode"], new_cs,
                                               self.code_base(new_cs, current["cpu_mode"]))
        self.client.call("state.set_registers", {"session_id": self.session_id, "registers": writes})
        return self.registers()

    def linear_to_segmented(self, address: int) -> tuple[int, int]:
        regs = self.client.get_registers(self.session_id)
        cs = as_int(regs.segments["cs"])
        if regs.cpu_mode == "protected":
            known = self.object_map.selector_for(address) if self.object_map is not None else None
            if known is not None:
                return known
            return cs, (address - self.code_base(cs, regs.cpu_mode)) & 0xFFFFFFFF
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
