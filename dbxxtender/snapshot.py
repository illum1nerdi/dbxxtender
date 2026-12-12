"""RAM snapshots of a DOS program, and diffs between them.

A snapshot is guest physical RAM from address 0 plus the CPU registers at one moment. Two sources:

* `take()` reads it live through DOSBox-X's agent (physical-address reads in 64 KB chunks).
* `load()` also reads DOSBox-X's own save states (`.sav`, a zip whose `Memory` entry holds the
  memory bookkeeping struct, then all of RAM), so existing hand-made save states can be diffed.

Snapshots are saved as `.dbxsnap` files: a zip with `meta.json` (registers, CPU mode, source,
excluded ranges) and `ram.bin`.

`diff()` compares two snapshots. With a layout (named fields at offsets from a base address, see
`load_layout`), changes are reported per field with old and new values; other changed bytes are
reported as address ranges.
"""
from __future__ import annotations

import json
import re
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

DEFAULT_SKIP = ((0xA0000, 0x100000),)  # video memory and ROM: reading VGA memory moves its latches
CHUNK = 0x10000


@dataclass
class Snapshot:
    memory: bytes
    registers: dict[str, Any] = field(default_factory=dict)
    cpu_mode: str | None = None
    source: str = ""
    excluded: list[tuple[int, int]] = field(default_factory=list)  # [start, end) not captured
    objects: list[list[int]] = field(default_factory=list)  # LE object map: [object, static, runtime, size]

    def read(self, address: int, length: int) -> bytes:
        return self.memory[address:address + length]

    def to_static(self, address: int) -> int:
        for _obj, static, runtime, size in self.objects:
            if runtime <= address < runtime + size:
                return address - runtime + static
        return address

    def to_runtime(self, address: int) -> int:
        for _obj, static, runtime, size in self.objects:
            if static <= address < static + size:
                return address - static + runtime
        return address

    def captured(self, address: int) -> bool:
        return address < len(self.memory) and not any(s <= address < e for s, e in self.excluded)

    def save(self, path: str | Path) -> Path:
        path = Path(path)
        meta = {"format": "dbxsnap", "version": 1, "registers": self.registers, "cpu_mode": self.cpu_mode,
                "source": self.source, "memory_size": len(self.memory),
                "excluded": [list(r) for r in self.excluded], "objects": self.objects}
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=1) as zf:
            zf.writestr("meta.json", json.dumps(meta, indent=1))
            zf.writestr("ram.bin", self.memory)
        return path


def take(client: Any, session_id: str, memory_address: Any, size: int,
         skip: Iterable[tuple[int, int]] = DEFAULT_SKIP, source: str = "") -> Snapshot:
    """Read `size` bytes of physical RAM and the registers from a stopped agent session."""
    skip = [tuple(r) for r in skip]
    ram = bytearray(size)
    excluded: list[tuple[int, int]] = []
    address = 0
    while address < size:
        end = min(address + CHUNK, size)
        cut = next((s for s, e in skip if address < s < end), None)
        if cut is not None:
            end = cut
        skipped = next(((s, e) for s, e in skip if s <= address < e), None)
        if skipped is not None:
            stop = min(skipped[1], size)
            excluded.append((address, stop))
            address = stop
            continue
        try:
            data = client.read_memory(session_id, memory_address.physical(address), end - address).data
            ram[address:address + len(data)] = data
        except Exception:  # noqa: BLE001 - an unreadable chunk is recorded, not fatal
            excluded.append((address, end))
        address = end
    regs = client.get_registers(session_id)
    registers = {**regs.general, **regs.segments, "eip": regs.instruction_pointer, "eflags": regs.flags}
    return Snapshot(bytes(ram), registers, regs.cpu_mode, source or f"agent session {session_id}",
                    _merge(excluded))


def _merge(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return merged


def load(path: str | Path) -> Snapshot:
    """Load a .dbxsnap file or a DOSBox-X .sav save state."""
    path = Path(path)
    with zipfile.ZipFile(path) as zf:
        names = set(zf.namelist())
        if "meta.json" in names and "ram.bin" in names:
            meta = json.loads(zf.read("meta.json"))
            return Snapshot(zf.read("ram.bin"), meta.get("registers", {}), meta.get("cpu_mode"),
                            meta.get("source", str(path)), [tuple(r) for r in meta.get("excluded", [])],
                            [list(o) for o in meta.get("objects", [])])
        if "Memory" in names and "Memory_Size" in names:
            return _load_dosbox_sav(zf, path)
    raise ValueError(f"{path} is neither a .dbxsnap snapshot nor a DOSBox-X save state")


def _load_dosbox_sav(zf: zipfile.ZipFile, path: Path) -> Snapshot:
    # The Memory entry is: the memory bookkeeping struct (its size depends on the build: 0x88
    # bytes on a 32-bit Windows build), then pages*4096 bytes of RAM, then one int32 memory
    # handle per page, then a 0x40000-byte page-handler index table.
    pages = int(zf.read("Memory_Size").decode().strip())
    blob = zf.read("Memory")
    ram_size = pages * 4096
    header = len(blob) - ram_size - pages * 4 - 0x40000
    if header < 0:
        raise ValueError(f"{path}: Memory entry is {len(blob)} bytes, too small for {pages} pages")
    return Snapshot(blob[header:header + ram_size], {}, None, f"DOSBox-X save state {path.name}", [])


# ---- layouts ------------------------------------------------------------------------------

TYPES = {"u8": "<B", "s8": "<b", "u16": "<H", "s16": "<h", "u32": "<I", "s32": "<i", "f32": "<f"}


@dataclass
class Field:
    name: str
    offset: int
    type: str
    count: int = 1

    @property
    def item_size(self) -> int:
        if self.type in TYPES:
            return struct.calcsize(TYPES[self.type])
        match = re.fullmatch(r"bytes:(\d+)", self.type)
        if match:
            return int(match.group(1))
        raise ValueError(f"unknown field type {self.type!r}")

    @property
    def size(self) -> int:
        return self.item_size * self.count


def load_layout(path: str | Path) -> list[Field]:
    """Read a layout file: one field per line, `name offset type [count]`, `#` comments.

    `offset` is relative to the base address given to diff() (hex with 0x, or decimal).
    `type` is u8, s8, u16, s16, u32, s32, f32 or bytes:N. `count` makes an array.
    """
    fields = []
    for number, line in enumerate(Path(path).read_text().splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) not in (3, 4):
            raise ValueError(f"{path}:{number}: expected 'name offset type [count]'")
        fld = Field(parts[0], int(parts[1], 0), parts[2], int(parts[3], 0) if len(parts) == 4 else 1)
        fld.size  # noqa: B018 - validates the type
        fields.append(fld)
    return fields


def _decode(fld: Field, data: bytes) -> str:
    if fld.type in TYPES:
        value = struct.unpack(TYPES[fld.type], data)[0]
        if fld.type == "f32":
            return repr(value)
        return f"{value} (0x{value & ((1 << (8 * len(data))) - 1):0{2 * len(data)}x})"
    return data.hex()


# ---- diff ---------------------------------------------------------------------------------

@dataclass
class FieldChange:
    name: str
    address: int
    old: str
    new: str


@dataclass
class Diff:
    registers: dict[str, tuple[Any, Any]]
    fields: list[FieldChange]
    ranges: list[tuple[int, int]]  # changed [start, end) not covered by a layout field
    changed_bytes: int
    range_symbols: list[str | None] = field(default_factory=list)  # symbol at each range start

    def to_json(self) -> dict[str, Any]:
        return {
            "registers": {k: list(v) for k, v in self.registers.items()},
            "fields": [vars(c) for c in self.fields],
            "ranges": [{"start": f"0x{s:x}", "end": f"0x{e:x}", "length": e - s,
                        **({"symbol": self.range_symbols[i]} if i < len(self.range_symbols)
                           and self.range_symbols[i] else {})}
                       for i, (s, e) in enumerate(self.ranges)],
            "changed_bytes": self.changed_bytes,
        }

    def to_text(self, a: Snapshot, b: Snapshot, max_ranges: int = 50) -> str:
        lines = [f"{self.changed_bytes} bytes changed"]
        for name, (old, new) in self.registers.items():
            lines.append(f"reg {name}: {old} -> {new}")
        for change in self.fields:
            lines.append(f"{change.name} @0x{change.address:x}: {change.old} -> {change.new}")
        for i, (start, end) in enumerate(self.ranges[:max_ranges]):
            span = min(end - start, 16)
            name = self.range_symbols[i] if i < len(self.range_symbols) else None
            lines.append(f"0x{start:08x}..0x{end:08x} ({end - start} bytes)"
                         + (f" [{name}]" if name else "") + ": "
                         f"{a.read(start, span).hex()} -> {b.read(start, span).hex()}"
                         + (" ..." if end - start > span else ""))
        if len(self.ranges) > max_ranges:
            lines.append(f"... {len(self.ranges) - max_ranges} more changed ranges")
        return "\n".join(lines)


def changed_ranges(a: bytes, b: bytes, start: int = 0, end: int | None = None,
                   merge_gap: int = 4) -> list[tuple[int, int]]:
    end = min(len(a), len(b)) if end is None else min(end, len(a), len(b))
    ranges: list[tuple[int, int]] = []
    position = start
    block = 4096
    while position < end:
        stop = min(position + block, end)
        if a[position:stop] != b[position:stop]:
            for i in range(position, stop):
                if a[i] != b[i]:
                    if ranges and i - ranges[-1][1] <= merge_gap:
                        ranges[-1] = (ranges[-1][0], i + 1)
                    else:
                        ranges.append((i, i + 1))
        position = stop
    return ranges


def diff(a: Snapshot, b: Snapshot, layout: list[Field] | None = None, base: int = 0,
         start: int = 0, end: int | None = None, symbols: Any = None) -> Diff:
    """Memory addresses in the result are linear. With `symbols` (dbxxtender.symbols.SymbolTable,
    in static addresses), each changed range is named; an LE object map saved in snapshot `b`
    translates linear to static first."""
    registers = {k: (a.registers.get(k), b.registers.get(k))
                 for k in sorted(set(a.registers) | set(b.registers))
                 if a.registers.get(k) != b.registers.get(k)}
    ranges = [(s, e) for s, e in changed_ranges(a.memory, b.memory, start, end)
              if a.captured(s) and b.captured(s)]
    changed = sum(1 for s, e in ranges for i in range(s, e) if a.memory[i] != b.memory[i])
    fields: list[FieldChange] = []
    covered: list[tuple[int, int]] = []
    for fld in layout or []:
        for index in range(fld.count):
            address = base + fld.offset + index * fld.item_size
            old, new = a.read(address, fld.item_size), b.read(address, fld.item_size)
            covered.append((address, address + fld.item_size))
            if old != new and len(old) == fld.item_size:
                name = fld.name if fld.count == 1 else f"{fld.name}[{index}]"
                fields.append(FieldChange(name, address, _decode(fld, old), _decode(fld, new)))
    uncovered = []
    for s, e in ranges:
        if not any(cs <= s and e <= ce for cs, ce in covered):
            uncovered.append((s, e))
    names: list[str | None] = []
    if symbols is not None:
        names = [symbols.describe(b.to_static(s)) for s, _ in uncovered]
    return Diff(registers, fields, uncovered, changed, names)
