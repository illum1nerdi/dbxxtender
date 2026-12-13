"""Start an NE program stopped at its entry point, with its segment map known.

A 286 DOS extender (or NE loader) reads the program's segments into memory one by one, gives each
a selector, applies the relocations, loads the DLLs the program imports, and only then jumps to the
entry point. Where the segments go is decided during that, and some loaders put them somewhere
different on each run, so the map is worked out in the one DOSBox-X instance that then keeps
running:

1. an interrupt breakpoint on INT 21h (the loader's file reads, opens and closes) stops the CPU
   again and again while the program loads. At each stop in protected mode the descriptor tables
   are read (GDT and LDT bases from the debugger's CPU command, the descriptors from memory) and
   the entry segment is looked for among the code descriptors, by its file bytes outside the
   relocation sites;
2. once found, an execution breakpoint goes on entry selector:IP, and the program runs to it;
3. at the entry point every segment of the program and of the DLLs found next to it is located
   (dbxxtender.ne.locate), and the map is checked against CS.

This needs the agent's interrupt breakpoints (proposed upstream; the `input` CI job builds them).
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import ne as nemod
from .leload import _h, _wait_stop, supports_single_run


@dataclass
class NeEntryStop:
    session: Any
    ne_map: nemod.NeMap
    files: list[nemod.NeFile]
    code_selector: int
    code_base: int


def descriptors(client: Any, memory_address: Any, session_id: str) -> list[nemod.Descriptor]:
    """Every present code and data descriptor of the current LDT and GDT."""
    tables = nemod.read_tables(client, session_id)

    def read(linear: int, size: int) -> bytes:
        return client.read_memory(session_id, memory_address.linear(linear), size).data

    found = tables.descriptors(read, local=True)
    try:
        found += tables.descriptors(read, local=False)
    except Exception:  # noqa: BLE001 - an unreadable GDT still leaves the LDT
        pass
    return found


def build_map(client: Any, memory_address: Any, session_id: str, files: list[nemod.NeFile]) -> nemod.NeMap:
    """Locate every segment of `files` (the program first) in the stopped session."""

    def read(linear: int, size: int) -> bytes:
        out = b""
        while len(out) < size:
            chunk = min(0x10000, size - len(out))
            out += client.read_memory(session_id, memory_address.linear(linear + len(out)), chunk).data
        return out

    ne_map = nemod.locate(files, descriptors(client, memory_address, session_id), read)
    ne_map.files = {f.module_name.upper(): f for f in files}

    def lookup(selector: int) -> int | None:
        try:
            for d in descriptors(client, memory_address, session_id):
                if d.selector == selector & 0xFFFC:
                    return d.base
        except Exception:  # noqa: BLE001 - not stopped, or no tables readable
            return None
        return None

    ne_map.lookup_selector = lookup
    return ne_map


def run_to_entry(box: Any, program: str, arguments: list[str], ne_path: str | Path,
                 search: list[str | Path] | None = None, timeout_s: float = 60) -> NeEntryStop:
    """Start `program` (the NE file itself when its stub starts the extender, or a loader such as
    DPMILD16.EXE with the NE file as an argument) in a started HeadlessDosbox and stop at the NE
    program's entry point. DLLs are looked for next to `ne_path` and in `search`."""
    client, memory_address = box.client, box.agent.MemoryAddress
    if not supports_single_run(box):
        raise RuntimeError("NE programs need a DOSBox-X build with interrupt breakpoints (agent "
                           "breakpoints.create kind interrupt); see scripts/build_dosbox.sh and the input CI job")
    files = nemod.find_modules(ne_path, search)
    program_file = files[0]
    if program_file.is_dll or not program_file.entry_cs:
        raise ValueError(f"{ne_path} is a DLL or has no entry point")
    entry_segment = program_file.segment(program_file.entry_cs)
    session = client.start(program, arguments)
    int_bp = client.call("breakpoints.create", {"session_id": session.id, "kind": "interrupt",
                                                "interrupt": 0x21})["breakpoint_id"]
    deadline = time.time() + timeout_s
    entry_selector = None
    while entry_selector is None:
        left = deadline - time.time()
        if left <= 0:
            raise TimeoutError(f"the entry segment of {program_file.module_name} never appeared in the LDT/GDT")
        op = client.continue_(session.id)
        session = _wait_stop(client, session.id, op.id, left, "an INT 21h call")
        if session.state == "exited":
            raise RuntimeError("the program exited before it reached its entry point")
        if client.get_registers(session.id).cpu_mode != "protected":
            continue
        try:
            found = descriptors(client, memory_address, session.id)
        except Exception:  # noqa: BLE001 - tables not set up yet
            continue
        only_entry = nemod.NeFile(**{**vars(program_file), "segments": [entry_segment]})
        located = nemod.locate([only_entry], found,
                               lambda a, n: client.read_memory(session.id, memory_address.linear(a), n).data)
        for selector, (_, number, _) in located.selectors.items():
            if number == entry_segment.number:
                entry_selector = selector
    client.delete_breakpoint(session.id, int_bp)

    bp = client.create_execution_breakpoint(session.id, entry_selector, program_file.entry_ip)
    stops = []
    for _ in range(8):
        op = client.continue_(session.id)
        session = _wait_stop(client, session.id, op.id, max(1.0, deadline - time.time()), "the NE entry point")
        if session.stop_reason is not None and session.stop_reason.breakpoint_id == bp.id:
            break
        regs = client.get_registers(session.id)
        reason = session.stop_reason.kind if session.stop_reason is not None else "?"
        stops.append(f"{_h(regs.segments['cs']):#x}:{_h(regs.instruction_pointer):#x} ({reason})")
    else:
        raise RuntimeError(f"never stopped at the entry point; stops: {', '.join(stops)}")
    client.delete_breakpoint(session.id, bp.id)

    ne_map = build_map(client, memory_address, session.id, files)
    regs = client.get_registers(session.id)
    cs, ip = _h(regs.segments["cs"]), _h(regs.instruction_pointer)
    base = ne_map.cs_base(cs)
    if base is None or ne_map.to_static(base + ip) != program_file.entry_static:
        raise RuntimeError(f"stopped at {cs:#x}:{ip:#x}, which the segment map does not put at the entry point")
    return NeEntryStop(session, ne_map, files, cs, base)
