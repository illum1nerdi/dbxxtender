"""16-bit NE ("New Executable") programs and DLLs: parsing, the static <-> runtime map, and locating
the segments in a running session.

An NE file is an MZ stub followed by an "NE" header (at e_lfanew) that describes up to a few hundred
16-bit segments, each with its own relocation records, plus tables of resources, exported entry
points (the entry table, resident and non-resident names) and imported modules. 286 DOS extenders
(Phar Lap 286|DOS-Extender, HX's DPMILD16, Borland's RTM) and 16-bit Windows and OS/2 load them
the same way: every segment gets a selector of its own, usually in the LDT, whose descriptor base
is the segment's linear address.

Static addresses are the ones Ghidra's NE loader shows. It imports NE files into a 16-bit
protected-mode address space where each segment has a selector of its own: segment 1 at 1000:0000,
segment 2 at 1008:0000, and so on in steps of 8 (one descriptor), and an address's flat value is
selector << 16 | offset (what ghidra_scripts/ExportSymbols.java writes: 1008:0005 is 0x10080005).
Those flat values are the static addresses here; `SSSS:OOOO` (Ghidra's selector) and `segN:OOOO`
(segment number) are accepted too. Each module (the program and every DLL) is loaded into Ghidra on
its own, so DLL static addresses overlap the program's; they are written with the module name in
front (`NEDLL!seg1:0004`) and stand for the DLL's runtime address.

At run time, NeMap (an dbxxtender.le.ObjectMap) holds one Placement per loaded segment with the
selector the extender gave it, so a protected-mode CS:IP can be turned into a static address and a
static address into the selector:offset an execution breakpoint needs. Segments are found in RAM
by their file bytes outside fixup sites (as LE objects are), and selectors by reading the
descriptor tables (GDT and LDT bases from the debugger's CPU command).
"""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .le import ObjectMap, Placement

GHIDRA_BASE_SEGMENT = 0x1000   # Ghidra's selector for segment 1; segment N is 0x1000 + 8 * (N - 1)

# Segment flags (segment table entry, word at +4).
SEG_DATA = 0x0001          # else code
SEG_ITERATED = 0x0008
SEG_MOVEABLE = 0x0010
SEG_SHARED = 0x0020
SEG_PRELOAD = 0x0040
SEG_READONLY = 0x0080      # execute-only for code, read-only for data
SEG_RELOCINFO = 0x0100
SEG_DISCARDABLE = 0x1000
SEG_32BIT = 0x2000         # OS/2 and HX: the descriptor gets the D (big) bit

# Relocation source types and how many bytes each rewrites.
SOURCE_SIZES = {0: 1, 2: 2, 3: 4, 5: 2, 11: 6, 13: 4}
SOURCE_NAMES = {0: "lobyte", 2: "selector", 3: "far16", 5: "offset16", 11: "far32", 13: "offset32"}
TARGET_INTERNAL, TARGET_ORDINAL, TARGET_NAME, TARGET_OSFIXUP = 0, 1, 2, 3
RELOC_ADDITIVE = 0x04

TARGET_OS = {0: "unknown", 1: "OS/2", 2: "Windows", 3: "European MS-DOS 4", 4: "Windows 386", 5: "DPMI16 (Borland)",
             6: "DPMI32 (HX)", 0x81: "Phar Lap 286|DOS-Extender, OS/2", 0x82: "Phar Lap 286|DOS-Extender, Windows"}


class NeFormatError(ValueError):
    pass


@dataclass
class Relocation:
    source: int              # source type (SOURCE_SIZES)
    flags: int               # target type in bits 0-1, RELOC_ADDITIVE
    offsets: list[int]       # every site in the segment (the chain followed when not additive)
    target: tuple            # internal: (segment, offset) or ("entry", ordinal); import: (module, ordinal or name); os: (type,)

    @property
    def kind(self) -> int:
        return self.flags & 3

    def describe(self, ne: "NeFile") -> str:
        source = SOURCE_NAMES.get(self.source, f"type {self.source}")
        if self.kind == TARGET_INTERNAL:
            if self.target[0] == "entry":
                where = f"entry {self.target[1]}"
            else:
                where = f"seg{self.target[0]}:{self.target[1]:04X}"
        elif self.kind in (TARGET_ORDINAL, TARGET_NAME):
            where = f"{ne.modules[self.target[0] - 1]}.{self.target[1]}"
        else:
            where = f"os fixup {self.target[0]}"
        return f"{source} -> {where}" + (" (additive)" if self.flags & RELOC_ADDITIVE else "")


@dataclass
class NeSegment:
    number: int              # 1-based, as in the segment table
    file_offset: int         # 0 when the segment has no file data
    file_length: int
    flags: int
    min_alloc: int           # allocation size in bytes (0 in the file means 64 KB)
    static_segment: int      # Ghidra's selector for the segment
    data: bytes              # contents as loaded (iterated data expanded), file_length or fewer bytes
    relocations: list[Relocation] = field(default_factory=list)
    fixup_mask: bytearray = field(default_factory=bytearray)  # 1 where a relocation rewrites the byte

    @property
    def is_code(self) -> bool:
        return not self.flags & SEG_DATA

    @property
    def size(self) -> int:
        return max(self.min_alloc, len(self.data))

    @property
    def static_base(self) -> int:
        return self.static_segment << 16

    def describe_flags(self) -> str:
        names = ["DATA" if self.flags & SEG_DATA else "CODE"]
        for bit, name in ((SEG_ITERATED, "ITERATED"), (SEG_MOVEABLE, "MOVEABLE"), (SEG_SHARED, "SHARED"),
                          (SEG_PRELOAD, "PRELOAD"), (SEG_READONLY, "READONLY"), (SEG_RELOCINFO, "RELOCS"),
                          (SEG_DISCARDABLE, "DISCARDABLE"), (SEG_32BIT, "32BIT")):
            if self.flags & bit:
                names.append(name)
        return "|".join(names)


@dataclass
class Entry:
    ordinal: int
    segment: int             # 0 for an unused ordinal, 0xFE for a constant
    offset: int
    flags: int               # bit 0 exported, bit 1 uses the shared data segment
    moveable: bool
    name: str | None = None


@dataclass
class Resource:
    type_id: int | str
    name_id: int | str
    file_offset: int
    length: int
    flags: int


@dataclass
class NeFile:
    path: Path
    module_name: str
    description: str
    target_os: int
    program_flags: int
    app_flags: int
    auto_data_segment: int
    heap_size: int
    stack_size: int
    entry_cs: int            # segment number
    entry_ip: int
    entry_ss: int
    entry_sp: int
    alignment_shift: int
    segments: list[NeSegment]
    modules: list[str]               # imported module names, 1-based in relocations
    entries: list[Entry]
    resources: list[Resource]
    imported_names: dict[int, str]   # offset in the imported-names table -> name

    @property
    def is_dll(self) -> bool:
        return bool(self.app_flags & 0x80)

    @property
    def os_name(self) -> str:
        return TARGET_OS.get(self.target_os, f"{self.target_os:#x}")

    def segment(self, number: int) -> NeSegment:
        if not 1 <= number <= len(self.segments):
            raise ValueError(f"{self.module_name} has no segment {number} (it has {len(self.segments)})")
        return self.segments[number - 1]

    @property
    def entry_static(self) -> int:
        return self.segment(self.entry_cs).static_base + self.entry_ip if self.entry_cs else 0

    def static_address(self, segment: int, offset: int) -> int:
        """seg N : offset -> Ghidra's flat static address (selector << 16 | offset)."""
        return self.segment(segment).static_base + offset

    def static_segment_of(self, address: int) -> tuple[NeSegment, int] | None:
        for seg in self.segments:
            if seg.static_base <= address < seg.static_base + max(seg.size, 1):
                return seg, address - seg.static_base
        return None

    def export(self, name_or_ordinal: str | int) -> Entry:
        for entry in self.entries:
            if entry.ordinal == name_or_ordinal or (entry.name and isinstance(name_or_ordinal, str)
                                                     and entry.name.upper() == name_or_ordinal.upper()):
                return entry
        raise KeyError(f"{self.module_name} exports no {name_or_ordinal!r}")

    def describe(self) -> str:
        lines = [f"module {self.module_name} ({'DLL' if self.is_dll else 'program'}, target OS {self.os_name}), "
                 f"{len(self.segments)} segments, entry seg{self.entry_cs}:{self.entry_ip:04X}"]
        for seg in self.segments:
            lines.append(f"  seg{seg.number}: {seg.static_segment:04X}:0000 size {seg.size:#x} "
                         f"(file {seg.file_length:#x}) {seg.describe_flags()}, {len(seg.relocations)} relocations")
        if self.modules:
            lines.append("  imports: " + ", ".join(self.modules))
        exported = [e for e in self.entries if e.segment]
        if exported:
            lines.append("  exports: " + ", ".join(f"{e.name or '#'}@{e.ordinal}=seg{e.segment}:{e.offset:04X}"
                                                   for e in exported))
        return "\n".join(lines)


def _u8(data: bytes, offset: int) -> int:
    return data[offset]


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _pascal_strings(data: bytes, start: int, end: int | None = None, with_ordinal: bool = True) -> list[tuple[str, int]]:
    out, pos = [], start
    while pos < len(data) and (end is None or pos < end):
        length = data[pos]
        if length == 0:
            break
        text = data[pos + 1:pos + 1 + length].decode("latin-1")
        pos += 1 + length
        ordinal = 0
        if with_ordinal:
            ordinal = _u16(data, pos)
            pos += 2
        out.append((text, ordinal))
    return out


def _expand_iterated(raw: bytes) -> bytes:
    out, pos = bytearray(), 0
    while pos + 4 <= len(raw):
        count, size = struct.unpack_from("<HH", raw, pos)
        pos += 4
        if count == 0 and size == 0:
            break
        out += raw[pos:pos + size] * count
        pos += size
    return bytes(out)


def parse(path: str | Path) -> NeFile:
    data = Path(path).read_bytes()
    if data[:2] != b"MZ":
        raise NeFormatError(f"{path}: not an MZ executable")
    ne = struct.unpack_from("<I", data, 0x3C)[0]
    if data[ne:ne + 2] != b"NE":
        raise NeFormatError(f"{path}: no NE header at {ne:#x}")
    h = lambda off: _u16(data, ne + off)  # noqa: E731
    entry_table, entry_length = ne + h(0x04), h(0x06)
    program_flags, app_flags = data[ne + 0x0C], data[ne + 0x0D]
    segment_count, module_count = h(0x1C), h(0x1E)
    nonresident_size = h(0x20)
    segment_table, resource_table = ne + h(0x22), ne + h(0x24)
    resident_names, module_table, imported_table = ne + h(0x26), ne + h(0x28), ne + h(0x2A)
    nonresident_names = struct.unpack_from("<I", data, ne + 0x2C)[0]
    shift = h(0x32) or 9
    target_os = data[ne + 0x36]

    resident = _pascal_strings(data, resident_names, module_table)
    nonresident = _pascal_strings(data, nonresident_names, nonresident_names + nonresident_size) \
        if nonresident_names else []
    module_name = resident[0][0] if resident else Path(path).stem.upper()
    description = nonresident[0][0] if nonresident else ""
    names = {ordinal: name for name, ordinal in resident[1:] + nonresident[1:]}

    modules = []
    for i in range(module_count):
        at = imported_table + _u16(data, module_table + 2 * i)
        modules.append(data[at + 1:at + 1 + data[at]].decode("latin-1"))

    def imported_name(offset: int) -> str:
        at = imported_table + offset
        return data[at + 1:at + 1 + data[at]].decode("latin-1")

    entries = _parse_entries(data, entry_table, entry_length, names)
    imported_names: dict[int, str] = {}
    segments = []
    next_segment = GHIDRA_BASE_SEGMENT
    for i in range(segment_count):
        sector, length, flags, min_alloc = struct.unpack_from("<4H", data, segment_table + 8 * i)
        file_offset = sector << shift
        file_length = length or (0x10000 if sector else 0)
        alloc = min_alloc or 0x10000
        raw = data[file_offset:file_offset + file_length] if sector else b""
        contents = _expand_iterated(raw) if flags & SEG_ITERATED else raw
        seg = NeSegment(i + 1, file_offset, file_length, flags, alloc, next_segment, contents)
        seg.fixup_mask = bytearray(max(seg.size, len(contents)))
        if sector and flags & SEG_RELOCINFO:
            seg.relocations = _parse_relocations(data, file_offset + file_length, contents, seg.fixup_mask)
            for reloc in seg.relocations:
                if reloc.kind == TARGET_NAME:
                    name = imported_name(reloc.target[1])
                    imported_names[reloc.target[1]] = name
                    reloc.target = (reloc.target[0], name)
        segments.append(seg)
        # Ghidra (ProtectedAddressSpace.getNextOpenSegment): the next descriptor, whatever the size
        next_segment = (next_segment + 8) & 0xFFF8

    resources = _parse_resources(data, resource_table, resident_names) if resource_table != resident_names else []
    return NeFile(Path(path), module_name, description, target_os, program_flags, app_flags, h(0x0E), h(0x10),
                  h(0x12), h(0x16), h(0x14), h(0x1A), h(0x18), shift, segments, modules, entries, resources,
                  imported_names)


def _parse_entries(data: bytes, start: int, length: int, names: dict[int, str]) -> list[Entry]:
    entries, pos, ordinal, end = [], start, 1, start + length
    while pos < end:
        count = data[pos]
        if count == 0:
            break
        kind = data[pos + 1]
        pos += 2
        for _ in range(count):
            if kind == 0:                       # unused ordinals
                pass
            elif kind == 0xFF:                  # moveable: flags, INT 3Fh, segment, offset
                flags, segment, offset = data[pos], data[pos + 3], _u16(data, pos + 4)
                entries.append(Entry(ordinal, segment, offset, flags, True, names.get(ordinal)))
                pos += 6
            else:                               # fixed, in segment `kind` (0xFE: constant)
                flags, offset = data[pos], _u16(data, pos + 1)
                entries.append(Entry(ordinal, kind, offset, flags, False, names.get(ordinal)))
                pos += 3
            ordinal += 1
    return entries


def _parse_relocations(data: bytes, at: int, contents: bytes, mask: bytearray) -> list[Relocation]:
    count = _u16(data, at)
    relocations = []
    for i in range(count):
        source, flags, offset, a, b = struct.unpack_from("<BBHHH", data, at + 2 + 8 * i)
        kind = flags & 3
        if kind == TARGET_INTERNAL:
            segment = a & 0xFF
            target: tuple = ("entry", b) if segment == 0xFF else (segment, b)
        elif kind in (TARGET_ORDINAL, TARGET_NAME):
            target = (a, b)
        else:
            target = (a,)
        size = SOURCE_SIZES.get(source & 0x0F)
        if size is None:
            raise NeFormatError(f"relocation source type {source:#x} not handled")
        offsets = [offset]
        if not flags & RELOC_ADDITIVE:
            # The word at each site holds the offset of the next site of the same target, up to 0xFFFF.
            seen = {offset}
            while offset + 2 <= len(contents):
                nxt = _u16(contents, offset)
                if nxt == 0xFFFF or nxt in seen or nxt >= len(contents):
                    break
                offsets.append(nxt)
                seen.add(nxt)
                offset = nxt
        for site in offsets:
            for b_ in range(site, min(site + size, len(mask))):
                mask[b_] = 1
        relocations.append(Relocation(source & 0x0F, flags, offsets, target))
    return relocations


def _parse_resources(data: bytes, start: int, end: int) -> list[Resource]:
    shift = _u16(data, start)

    def name(value: int) -> int | str:
        if value & 0x8000:
            return value & 0x7FFF
        at = start + value
        return data[at + 1:at + 1 + data[at]].decode("latin-1")

    out, pos = [], start + 2
    while pos + 2 <= end:
        type_id = _u16(data, pos)
        if type_id == 0:
            break
        count = _u16(data, pos + 2)
        pos += 8
        for _ in range(count):
            offset, length, flags, rid = struct.unpack_from("<4H", data, pos)
            out.append(Resource(name(type_id), name(rid), offset << shift, length << shift, flags))
            pos += 12
    return out


# ---- runtime map ------------------------------------------------------------------------------

@dataclass
class NeMap(ObjectMap):
    """Placements of the segments of an NE program and its DLLs (Placement.object = segment number).

    `modules` maps an upper-case module name to its placements; `placements` (what plain
    ObjectMap users see) are the program's. `selectors` maps each segment selector to its linear
    base, so protected-mode CS:IP converts both ways."""
    program: str = ""
    modules: dict[str, list[Placement]] = field(default_factory=dict)
    selectors: dict[int, tuple[str, int, int]] = field(default_factory=dict)  # sel -> (module, segment, base)
    files: dict[str, NeFile] = field(default_factory=dict, compare=False, repr=False)
    # Reads the base of a selector that is not one of the segments (the extender's own, a segment
    # loaded later) from the descriptor tables; set by dbxxtender.neload.
    lookup_selector: Callable[[int], int | None] | None = field(default=None, compare=False, repr=False)

    def module_placements(self, module: str | None = None) -> list[Placement]:
        return self.modules.get((module or self.program).upper(), [])

    def segment_base(self, module: str | None, segment: int) -> int:
        for p in self.module_placements(module):
            if p.object == segment:
                return p.runtime
        raise LookupError(f"segment {segment} of {module or self.program} is not loaded")

    def cs_base(self, selector: int) -> int | None:
        entry = self.selectors.get(selector & 0xFFFC)
        if entry:
            return entry[2]
        return self.lookup_selector(selector) if self.lookup_selector else None

    def parse_address(self, text: str) -> int | None:
        """`segN:OOOO`, `SSSS:OOOO` or `MODULE!...` (see parse_address) to the address Target and the
        other front ends use: static for the program, linear (runtime) for a DLL. None when `text`
        is not in one of those forms."""
        if not self.files:
            return None
        hit = parse_address(text, self.files, self.program)
        if hit is None:
            return None
        module, static = hit
        if module == self.program:
            return static
        for p in self.module_placements(module):
            if p.static <= static < p.static + p.size:
                return static + p.delta
        raise LookupError(f"{text}: that segment of {module} is not loaded")

    def describe_address(self, linear: int) -> str | None:
        """`MODULE!segN:OOOO` for a runtime address inside any loaded segment."""
        for module, placements in self.modules.items():
            for p in placements:
                if p.runtime <= linear < p.runtime + p.size:
                    return f"{module}!seg{p.object}:{linear - p.runtime:04X}"
        return None

    def selector_for(self, linear: int) -> tuple[int, int] | None:
        """(selector, offset) of a loaded segment that holds `linear`, code segments first."""
        best = None
        for selector, (module, segment, base) in sorted(self.selectors.items()):
            size = next((p.size for p in self.module_placements(module) if p.object == segment), 0x10000)
            if base <= linear < base + size:
                if best is None:
                    best = (selector, linear - base)
        return best

    def to_static_module(self, address: int) -> tuple[str, int] | None:
        for module, placements in self.modules.items():
            for p in placements:
                if p.runtime <= address < p.runtime + p.size:
                    return module, address - p.delta
        return None

    def describe(self) -> str:
        lines = []
        for module, placements in self.modules.items():
            for p in placements:
                sel = next((s for s, (m, n, _) in self.selectors.items() if m == module and n == p.object), None)
                lines.append(f"{module} seg{p.object}: static {p.static >> 16:04X}:0000 size {p.size:#x} -> "
                             f"runtime {p.runtime:#010x}" + (f" selector {sel:#06x}" if sel is not None else ""))
        return "\n".join(lines)


_ADDRESS = re.compile(r"^(?:(?P<module>[A-Za-z0-9_$.\-]+)!)?(?:seg(?P<segno>\d+)|(?P<seg>[0-9A-Fa-f]{1,4})):"
                      r"(?:0x)?(?P<off>[0-9A-Fa-f]{1,8})$")


def parse_address(text: str, files: dict[str, NeFile], program: str) -> tuple[str, int] | None:
    """`segN:OOOO`, `SSSS:OOOO` (Ghidra's selector) or either with `MODULE!` in front, to
    (module, static flat address). None when `text` is not in one of those forms."""
    match = _ADDRESS.match(text.strip())
    if not match:
        return None
    module = (match.group("module") or program).upper()
    if module not in files:
        raise ValueError(f"unknown NE module {module!r} (known: {', '.join(files)})")
    offset = int(match.group("off"), 16)
    if match.group("segno"):
        return module, files[module].static_address(int(match.group("segno")), offset)
    return module, (int(match.group("seg"), 16) << 16) + offset


def format_address(ne: NeFile, address: int) -> str:
    """A static flat address as `segN:OOOO` (or hex if it is outside every segment)."""
    found = ne.static_segment_of(address)
    if found is None:
        return f"{address:#x}"
    seg, offset = found
    return f"seg{seg.number}:{offset:04X}"


# ---- descriptor tables -------------------------------------------------------------------------

@dataclass
class Descriptor:
    selector: int
    base: int
    limit: int
    access: int              # access byte: present, DPL, type
    flags: int               # high nibble of byte 6: G, D/B

    @property
    def present(self) -> bool:
        return bool(self.access & 0x80)

    @property
    def is_code(self) -> bool:
        return bool(self.access & 0x18 == 0x18)

    @property
    def is_data(self) -> bool:
        return bool(self.access & 0x18 == 0x10)

    @property
    def big(self) -> bool:
        return bool(self.flags & 0x4)


def decode_descriptor(selector: int, raw: bytes) -> Descriptor:
    limit_low, base_low, base_mid, access, flags_limit, base_high = struct.unpack("<HHBBBB", raw[:8])
    limit = limit_low | ((flags_limit & 0x0F) << 16)
    flags = flags_limit >> 4
    if flags & 0x8:
        limit = (limit << 12) | 0xFFF
    return Descriptor(selector, base_low | (base_mid << 16) | (base_high << 24), limit, access, flags)


_TABLES = re.compile(r"GDT base=([0-9A-Fa-f]+) limit=([0-9A-Fa-f]+)")
_LDT = re.compile(r"LDT selector=([0-9A-Fa-f]+), base=([0-9A-Fa-f]+) limit=([0-9A-Fa-f]+)")


@dataclass
class DescriptorTables:
    gdt_base: int
    gdt_limit: int
    ldt_selector: int
    ldt_base: int
    ldt_limit: int

    @classmethod
    def from_cpu_output(cls, text: str) -> "DescriptorTables":
        """Parse the DOSBox-X debugger's CPU command output (GDT and LDT lines)."""
        gdt = _TABLES.search(text)
        if not gdt:
            raise ValueError("no GDT line in the CPU command output")
        ldt = _LDT.search(text)
        ldt_values = (int(ldt.group(1), 16), int(ldt.group(2), 16), int(ldt.group(3), 16)) if ldt else (0, 0, 0)
        return cls(int(gdt.group(1), 16), int(gdt.group(2), 16), *ldt_values)

    def descriptors(self, read: Callable[[int, int], bytes], local: bool = True) -> list[Descriptor]:
        """Every present descriptor of the LDT (local) or GDT, read through `read(linear, size)`."""
        if local and not self.ldt_selector:
            return []
        base, limit, ti = (self.ldt_base, self.ldt_limit, 4) if local else (self.gdt_base, self.gdt_limit, 0)
        size = min(limit + 1, 0x10000)
        raw = b"".join(read(base + at, min(0x1000, size - at)) for at in range(0, size, 0x1000))
        out = []
        for index in range(len(raw) // 8):
            d = decode_descriptor((index << 3) | ti, raw[8 * index:8 * index + 8])
            if d.present and d.access & 0x10:   # code or data, not system descriptors
                out.append(d)
        return out


def read_tables(client: Any, session_id: str) -> DescriptorTables:
    output = client.call("debugger.execute_command", {"session_id": session_id, "command": "CPU"})
    return DescriptorTables.from_cpu_output(output.get("raw_output", ""))


def _segment_matches(seg: NeSegment, window: bytes, tolerance: float) -> tuple[int, int, int] | None:
    """(mismatched fixup-free bytes, compared bytes, patched fixup bytes) or None if over tolerance."""
    mismatched = compared = patched = 0
    for i, value in enumerate(seg.data[:len(window)]):
        if seg.fixup_mask[i]:
            patched += window[i] != value
        else:
            compared += 1
            mismatched += window[i] != value
    if len(window) < len(seg.data):
        return None
    if mismatched > max(tolerance * compared, 2):
        return None
    return mismatched, compared, patched


def locate(files: list[NeFile], descriptors: list[Descriptor], read: Callable[[int, int], bytes],
           tolerance: float = 0.02) -> NeMap:
    """Map each segment of each module (files[0] is the program) to a selector and linear base.

    Every candidate descriptor whose limit fits the segment is compared with the segment's file
    contents, ignoring relocation sites; a small fraction of other differences is allowed, since a
    program writes to its own data. Code segments must land on a code descriptor and data on data.
    A copy whose relocation sites were patched beats one whose were not (that rules out the
    loader's file buffer); then fewer differences win; then the nearest selector after the module's
    previous segment (extenders hand selectors out in segment-table order); then the lowest. Segments with no file data, or not
    loaded yet (load on call), are skipped: they appear in no placement."""
    result = NeMap(program=files[0].module_name.upper())
    cache: dict[int, bytes] = {}

    def window(base: int, length: int) -> bytes:
        key = (base << 20) | length
        if key not in cache:
            try:
                cache[key] = read(base, length)
            except Exception:  # noqa: BLE001 - unreadable (not present, beyond RAM)
                cache[key] = b""
        return cache[key]

    used: set[int] = set()
    for ne in files:
        module = ne.module_name.upper()
        placements: list[Placement] = []
        previous = None
        for seg in ne.segments:
            if not seg.data or not any(seg.data):
                continue
            scored = []
            for d in descriptors:
                if d.selector in used or d.limit + 1 < len(seg.data) or d.is_code != seg.is_code:
                    continue
                score = _segment_matches(seg, window(d.base, len(seg.data)), tolerance)
                if score is None:
                    continue
                mismatched, compared, patched = score
                unrelocated = bool(seg.relocations) and patched == 0
                after = d.selector - previous if previous is not None and d.selector > previous else 1 << 16
                scored.append((unrelocated, mismatched, after, d.selector, d))
            if not scored:
                continue
            scored.sort(key=lambda s: s[:4])
            d = scored[0][4]
            used.add(d.selector)
            previous = d.selector
            placements.append(Placement(seg.number, seg.static_base, d.base, seg.size))
            result.selectors[d.selector] = (module, seg.number, d.base)
        result.modules[module] = placements
    result.placements = result.modules[result.program]
    return result


def find_modules(exe: str | Path, search: list[str | Path] | None = None) -> list[NeFile]:
    """The program and every NE DLL it imports (recursively) that can be found next to it or in
    `search`; modules that are not found (KERNEL, DOSCALLS, an extender's own) are left out."""
    program = parse(exe)
    folders = [Path(exe).parent, *(Path(p) for p in (search or []))]
    out, seen = [program], {program.module_name.upper()}
    queue = list(program.modules)
    while queue:
        name = queue.pop(0).upper()
        if name in seen:
            continue
        seen.add(name)
        for folder in folders:
            hits = [p for p in folder.iterdir() if p.is_file() and p.stem.upper() == name
                    and p.suffix.upper() in (".DLL", ".EXE", "")] if folder.is_dir() else []
            if hits:
                try:
                    module = parse(hits[0])
                except NeFormatError:
                    continue
                out.append(module)
                queue.extend(module.modules)
                break
    return out
