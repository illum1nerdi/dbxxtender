"""Start an LE program stopped at its entry point, with its object map known.

With a DOSBox-X build that has interrupt breakpoints, `single_run` does this in one instance (see
its docstring). Otherwise, the two-run strategy below is used:

The DOS extender decides where the objects go only while it loads the program, so the map
cannot be read up front. This runs the program twice, each time in a fresh DOSBox-X instance
from the same configuration (stopping a session in the middle of an extender's protected-mode
code can take the emulator down, so the scout's instance is simply discarded):

1. a scouting run: let the program go, pause now and then, and locate its objects in RAM
   (dbxxtender.le.locate). The scout also learns the program's code selector and its base;
2. the real run: watch one byte that a fixup changes, which stops the CPU inside the extender
   right after it relocated the code, while it is in protected mode and the program's selector
   exists; put an execution breakpoint on the entry point there and run to it.

Loading is deterministic for a given DOSBox-X configuration and program, so the second run puts
the objects where the first one found them. The map is checked again at the entry point.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable

from . import le as lemod
from .snapshot import take


@dataclass
class EntryStop:
    session: Any
    object_map: lemod.ObjectMap
    code_selector: int
    code_base: int       # linear base of code_selector


def _h(value: Any) -> int:
    return value if isinstance(value, int) else int(str(value), 16)


def _pause(client: Any, session_id: str) -> Any:
    op = client.pause(session_id)
    while True:
        result = client.wait(session_id, op.id, timeout_ms=2000)
        if not result.running:
            return result.session


def _wait_stop(client: Any, session_id: str, op_id: str, timeout_s: float, what: str) -> Any:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        result = client.wait(session_id, op_id, timeout_ms=500)
        if not result.running:
            return result.session
    _pause(client, session_id)
    regs = client.get_registers(session_id)
    raise TimeoutError(f"no stop at {what} within {timeout_s:.0f}s (paused at {regs.segments['cs']}:"
                       f"{regs.instruction_pointer}, {regs.cpu_mode} mode)")


def _flat_selector(client: Any, memory_address: Any, session_id: str, linear: int,
                   preferred: list[int]) -> int | None:
    """A selector whose base is 0 and whose limit covers `linear`, found by reading through it.

    Matching the bytes at `linear` alone is not enough: an extender keeps other copies of the
    program's code (its file buffer), and a selector based so that the copy lands at offset
    `linear` would match too, leaving the breakpoint on the copy. So the interrupt vector table
    and BIOS data area (offsets 0 and 0x400) must read the same as well."""
    probes = [(0, 64), (0x400, 64), (linear, 16)]
    want = [client.read_memory(session_id, memory_address.linear(at), size).data for at, size in probes]
    regs = client.get_registers(session_id)
    current = [_h(regs.segments[name]) for name in ("cs", "ds", "es", "ss", "fs", "gs")]
    seen: set[int] = set()
    for selector in [*preferred, *current, *range(8, 0x1000, 8)]:
        if selector in seen or selector < 8:
            continue
        seen.add(selector)
        try:
            got = [client.read_memory(session_id, memory_address.segmented(selector, at), size).data
                   for at, size in probes]
        except Exception:  # noqa: BLE001 - invalid selector or beyond its limit
            continue
        if got == want:
            return selector
    return None


def _selector_base(client: Any, memory_address: Any, session_id: str, memory: bytes) -> tuple[int, int] | None:
    """(cs, linear base of cs) for the current instruction, found by locating the bytes at cs:eip
    in a RAM image. None when they are not unique."""
    regs = client.get_registers(session_id)
    cs, eip = _h(regs.segments["cs"]), _h(regs.instruction_pointer)
    code = client.read_memory(session_id, memory_address.segmented(cs, eip), 32).data
    hits, pos = [], memory.find(code)
    while pos >= 0 and len(hits) < 2:
        hits.append(pos)
        pos = memory.find(code, pos + 1)
    return (cs, hits[0] - eip) if len(hits) == 1 else None


def _watch_site(le_file: lemod.LeFile, object_map: lemod.ObjectMap, ram: bytes) -> tuple[int, int] | None:
    """A fixup site in the entry object whose byte in RAM differs from the file's: proof that the
    located copy is the relocated program, and the byte the real run waits on. None when the
    copy found is still unrelocated (for example the extender's load buffer)."""
    obj = le_file.objects[le_file.entry_object - 1]
    placement = object_map.placements[le_file.entry_object - 1]
    for n, (page, mask) in enumerate(zip(obj.pages, obj.fixup_mask)):
        for i, masked in enumerate(mask):
            linear = placement.runtime + n * le_file.page_size + i
            if masked and ram[linear] != page[i]:
                return linear, ram[linear]
    return None


def _scout(box: Any, program: str, arguments: list[str], le_file: lemod.LeFile,
           memory_size: int, timeout_s: float) -> tuple[lemod.ObjectMap, int, int, bytes]:
    client, memory_address = box.client, box.agent.MemoryAddress
    session = client.start(program, arguments)
    deadline = time.time() + timeout_s
    last_error: Exception | None = None
    try:
        while time.time() < deadline:
            client.continue_(session.id)
            time.sleep(0.5)
            _pause(client, session.id)
            snap = take(client, session.id, memory_address, memory_size)
            try:
                object_map = lemod.locate(le_file, snap.memory)
            except LookupError as error:
                last_error = error
                continue
            if _watch_site(le_file, object_map, snap.memory) is None:
                last_error = LookupError("only an unrelocated copy of the entry object is in memory")
                continue
            if client.get_registers(session.id).cpu_mode != "protected":
                continue
            found = _selector_base(client, memory_address, session.id, snap.memory)
            if found is None:
                continue
            return object_map, found[0], found[1], snap.memory
        raise TimeoutError(f"could not locate the program's objects within {timeout_s:.0f}s: {last_error}")
    finally:
        box.close()


def supports_single_run(box: Any) -> bool:
    """Whether this DOSBox-X build has the agent's interrupt breakpoints, which single_run needs."""
    return bool((box.client.capabilities().get("breakpoints") or {}).get("interrupt"))


def run_to_entry(make_box: Callable[[], Any], program: str, arguments: list[str], le_path: str,
                 memory_size: int = 16 << 20, timeout_s: float = 60,
                 strategy: str = "auto") -> tuple[Any, EntryStop]:
    """make_box() must return a new, unstarted HeadlessDosbox (dbxxtender.launcher) each time it is
    called, always with the same settings. Returns the started box of the real run, with the
    program stopped at its entry point; the caller closes it.

    strategy "two-run" scouts in one instance and stops in a second (any agent build, but the
    program must load at the same address every time); "single" stops in one instance at the
    extender's file close (needs interrupt breakpoints; copes with extenders such as PMODE/W that
    load the program somewhere different on each run); "auto" picks single when the build has
    interrupt breakpoints."""
    if strategy not in ("auto", "single", "two-run"):
        raise ValueError(f"unknown strategy {strategy!r}")
    if strategy != "two-run":
        box = make_box().start()
        try:
            if strategy == "single" or supports_single_run(box):
                return box, single_run(box, program, arguments, le_path, memory_size, timeout_s)
        except BaseException:
            box.close()
            raise
        box.close()
    le_file = lemod.parse(le_path)
    object_map, cs, cs_base, scout_ram = _scout(make_box().start(), program, arguments, le_file,
                                                memory_size, timeout_s)
    entry = object_map.to_runtime(le_file.entry_static)

    site = _watch_site(le_file, object_map, scout_ram)
    if site is None:
        raise LookupError("the entry object has no relocated byte to watch")

    box = make_box().start()
    try:
        return box, _real_run(box, program, arguments, le_file, object_map, cs, cs_base, entry, site,
                              memory_size, timeout_s)
    except BaseException:
        box.close()
        raise


def _real_run(box: Any, program: str, arguments: list[str], le_file: lemod.LeFile, object_map: lemod.ObjectMap,
              cs: int, cs_base: int, entry: int, site: tuple[int, int], memory_size: int,
              timeout_s: float) -> EntryStop:
    client, memory_address = box.client, box.agent.MemoryAddress
    session = client.start(program, arguments)
    watch = client.create_breakpoint(session.id, "memory_change", memory_address.linear(site[0]))
    for _ in range(16):
        op = client.continue_(session.id)
        _wait_stop(client, session.id, op.id, timeout_s, "the relocated byte")
        value = client.read_memory(session.id, memory_address.linear(site[0]), 1).data[0]
        regs = client.get_registers(session.id)
        if value == site[1] and regs.cpu_mode == "protected":
            break
    else:
        raise TimeoutError("never saw the extender relocate the program")
    client.delete_breakpoint(session.id, watch.id)

    # The agent turns an execution breakpoint into a physical address when it is created, through
    # the selector's descriptor at that moment (and it refuses offsets beyond the limit). The
    # program's own selector may not exist yet, so pick a selector that maps the entry point
    # 1:1 right now; any will do, since only the resulting address is kept.
    selector = _flat_selector(client, memory_address, session.id, entry, [cs])
    if selector is None:
        raise RuntimeError("no protected-mode selector maps the entry point yet")
    bp = client.create_execution_breakpoint(session.id, selector, entry)
    # A stop that is not the breakpoint (the emulator can pause for its own reasons) is resumed.
    stops = []
    for _ in range(8):
        op = client.continue_(session.id)
        session = _wait_stop(client, session.id, op.id, timeout_s, "the LE entry point")
        regs = client.get_registers(session.id)
        pc = (cs_base + _h(regs.instruction_pointer)) & 0xFFFFFFFF
        if _h(regs.segments["cs"]) == cs and pc == entry:
            break
        reason = session.stop_reason.kind if session.stop_reason is not None else "?"
        stops.append(f"{_h(regs.segments['cs']):#x}:{pc:#x} ({reason})")
    else:
        raise RuntimeError(f"never stopped at the entry point {entry:#x}; stops: {', '.join(stops)}")
    client.delete_breakpoint(session.id, bp.id)
    snap = take(client, session.id, memory_address, memory_size)
    if lemod.locate(le_file, snap.memory).placements != object_map.placements:
        raise RuntimeError("the objects loaded somewhere else on the second run")
    return EntryStop(session, object_map, cs, cs_base)


# INT 21h AH=3Eh: close a file handle. Extenders close the program file once they have read it.
CLOSE_FILE = 0x3E


def single_run(box: Any, program: str, arguments: list[str], le_path: str,
               memory_size: int = 16 << 20, timeout_s: float = 60) -> EntryStop:
    """Run to the LE entry point in one DOSBox-X instance (box already started).

    The extender reads the program file, relocates the objects and closes the file before it jumps
    to the entry point. An interrupt breakpoint on INT 21h AH=3Eh stops the CPU at each close; at
    the first one where the objects are in memory and relocated (and the CPU is in protected mode,
    so selectors exist), an execution breakpoint goes on the entry point. Nothing has to load at
    the same address twice, so this also works for extenders that place the program differently
    on each run."""
    client, memory_address = box.client, box.agent.MemoryAddress
    if not supports_single_run(box):
        raise RuntimeError("this DOSBox-X build has no interrupt breakpoints; use the two-run strategy")
    le_file = lemod.parse(le_path)
    session = client.start(program, arguments)
    close_bp = client.call("breakpoints.create", {"session_id": session.id, "kind": "interrupt",
                                                  "interrupt": 0x21, "ah": CLOSE_FILE})["breakpoint_id"]
    deadline = time.time() + timeout_s
    object_map = None
    last_error: Exception | None = None
    while object_map is None:
        left = deadline - time.time()
        if left <= 0:
            raise TimeoutError(f"never found the relocated program at a file close: {last_error}")
        op = client.continue_(session.id)
        session = _wait_stop(client, session.id, op.id, left, "a file close")
        if session.state == "exited":
            raise RuntimeError("the program exited before it reached its entry point")
        if client.get_registers(session.id).cpu_mode != "protected":
            continue
        snap = take(client, session.id, memory_address, memory_size)
        try:
            candidate = lemod.locate(le_file, snap.memory)
        except LookupError as error:
            last_error = error
            continue
        if _watch_site(le_file, candidate, snap.memory) is None:
            last_error = LookupError("only an unrelocated copy of the entry object is in memory")
            continue
        object_map = candidate
    client.delete_breakpoint(session.id, close_bp)

    entry = object_map.to_runtime(le_file.entry_static)
    selector = _flat_selector(client, memory_address, session.id, entry, [])
    if selector is None:
        raise RuntimeError("no protected-mode selector maps the entry point")
    bp = client.create_execution_breakpoint(session.id, selector, entry)
    stops = []
    for _ in range(8):
        op = client.continue_(session.id)
        session = _wait_stop(client, session.id, op.id, max(1.0, deadline - time.time()), "the LE entry point")
        if session.stop_reason is not None and session.stop_reason.breakpoint_id == bp.id:
            break
        regs = client.get_registers(session.id)
        reason = session.stop_reason.kind if session.stop_reason is not None else "?"
        stops.append(f"{_h(regs.segments['cs']):#x}:{_h(regs.instruction_pointer):#x} ({reason})")
    else:
        raise RuntimeError(f"never stopped at the entry point {entry:#x}; stops: {', '.join(stops)}")
    client.delete_breakpoint(session.id, bp.id)
    snap = take(client, session.id, memory_address, memory_size)
    found = _selector_base(client, memory_address, session.id, snap.memory)
    if found is None:
        raise RuntimeError("could not work out the code selector's base at the entry point")
    cs, cs_base = found
    if (cs_base + _h(client.get_registers(session.id).instruction_pointer)) & 0xFFFFFFFF != entry:
        raise RuntimeError("stopped, but not at the entry point")
    return EntryStop(session, object_map, cs, cs_base)
