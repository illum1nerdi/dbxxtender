"""Linear Executable (LE, as written by DOS extender linkers such as wlink) parsing and object
location.

Static tools (Ghidra's LE loaders, disassemblers) place each object of an LE program at the
relocation base address its object table records. A DOS extender loads the objects somewhere else
at run time and patches the fixups, and it can move each object by a different amount. This
module reads the object table, page map and fixups from the file, and finds where every object
sits in guest memory by matching the file's pages against RAM while ignoring the bytes the
fixups rewrite. The result is an ObjectMap that translates between static and runtime (linear)
addresses.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable


class LeFormatError(ValueError):
    pass


# Fixup source types (low nibble of the source byte) and how many bytes each one rewrites.
_SOURCE_SIZES = {0x00: 1, 0x02: 2, 0x03: 4, 0x05: 2, 0x06: 6, 0x07: 4, 0x08: 4}


@dataclass
class LeObject:
    index: int               # 1-based, as in the object table
    virtual_size: int
    base: int                # relocation base address: where static tools place the object
    flags: int
    pages: list[bytes]       # file contents of each page, already zero-padded to the page size
    fixup_mask: list[bytearray]  # per page: 1 where a fixup rewrites the byte at load time

    @property
    def executable(self) -> bool:
        return bool(self.flags & 0x0004)

    def image(self) -> bytes:
        return b"".join(self.pages)


@dataclass
class LeFile:
    path: Path
    page_size: int
    entry_object: int
    entry_offset: int
    objects: list[LeObject]

    @property
    def entry_static(self) -> int:
        return self.objects[self.entry_object - 1].base + self.entry_offset


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def parse(path: str | Path) -> LeFile:
    data = Path(path).read_bytes()
    if data[:2] != b"MZ":
        raise LeFormatError("not an MZ executable")
    le = _u32(data, 0x3C)
    if data[le:le + 2] != b"LE":
        raise LeFormatError(f"no LE header at {le:#x} (LX and other formats are not handled)")
    if data[le + 2] or data[le + 3]:
        raise LeFormatError("big-endian LE files are not handled")
    page_count = _u32(data, le + 0x14)
    entry_object = _u32(data, le + 0x18)
    entry_offset = _u32(data, le + 0x1C)
    page_size = _u32(data, le + 0x28)
    last_page_bytes = _u32(data, le + 0x2C)
    object_table = le + _u32(data, le + 0x40)
    object_count = _u32(data, le + 0x44)
    page_map = le + _u32(data, le + 0x48)
    fixup_pages = le + _u32(data, le + 0x68)
    fixup_records = le + _u32(data, le + 0x6C)
    data_pages = _u32(data, le + 0x80)  # from the start of the file, not the LE header

    def page_bytes(page_number: int) -> bytes:
        start = data_pages + (page_number - 1) * page_size
        length = last_page_bytes if page_number == page_count else page_size
        chunk = data[start:start + length]
        return chunk + bytes(page_size - len(chunk))

    objects = []
    for i in range(object_count):
        entry = object_table + 24 * i
        vsize, base, flags, first, count = struct.unpack_from("<IIIII", data, entry)
        pages, masks = [], []
        for page_index in range(first, first + count):
            raw = data[page_map + 4 * (page_index - 1):page_map + 4 * page_index]
            number = (raw[0] << 16) | (raw[1] << 8) | raw[2]
            page_flags = raw[3]
            if page_flags in (0x00,):           # legal, file-backed page
                pages.append(page_bytes(number))
            elif page_flags in (0x02, 0x03):    # invalid or zero-filled
                pages.append(bytes(page_size))
            else:
                raise LeFormatError(f"object {i + 1} page {page_index}: page type {page_flags:#x} not handled")
            masks.append(_fixup_mask(data, fixup_pages, fixup_records, page_index, page_size))
        objects.append(LeObject(i + 1, vsize, base, flags, pages, masks))
    return LeFile(Path(path), page_size, entry_object, entry_offset, objects)


def _fixup_mask(data: bytes, fixup_pages: int, fixup_records: int, page_index: int,
                page_size: int) -> bytearray:
    """Mark the bytes of one page (1-based page_index) that fixups rewrite at load time."""
    mask = bytearray(page_size)
    start = fixup_records + _u32(data, fixup_pages + 4 * (page_index - 1))
    end = fixup_records + _u32(data, fixup_pages + 4 * page_index)
    pos = start
    while pos < end:
        source, flags = data[pos], data[pos + 1]
        pos += 2
        kind = source & 0x0F
        size = _SOURCE_SIZES.get(kind)
        if size is None:
            raise LeFormatError(f"fixup source type {kind:#x} not handled")
        if source & 0x20:                       # a list of source offsets follows the target
            count = data[pos]
            pos += 1
            offsets = None
        else:
            offsets = [struct.unpack_from("<h", data, pos)[0]]
            pos += 2
        target = flags & 0x03
        if target == 0:                         # internal reference: object, then offset
            pos += 2 if flags & 0x40 else 1
            if kind != 0x02:                    # a selector fixup has no target offset
                pos += 4 if flags & 0x10 else 2
        elif target == 1:                       # import by ordinal
            pos += 2 if flags & 0x40 else 1
            pos += 1 if flags & 0x80 else (4 if flags & 0x10 else 2)
        elif target == 2:                       # import by name
            pos += 2 if flags & 0x40 else 1
            pos += 4 if flags & 0x10 else 2
        else:                                   # internal entry table reference
            pos += 2 if flags & 0x40 else 1
        if flags & 0x04:                        # additive value
            pos += 4 if flags & 0x20 else 2
        if offsets is None:
            offsets = [struct.unpack_from("<h", data, pos + 2 * k)[0] for k in range(count)]
            pos += 2 * count
        for offset in offsets:
            for b in range(max(offset, 0), min(offset + size, page_size)):
                mask[b] = 1
    return mask


@dataclass
class Placement:
    object: int        # 1-based object number
    static: int        # relocation base (static address)
    runtime: int       # linear address it was found at
    size: int          # virtual size

    @property
    def delta(self) -> int:
        return self.runtime - self.static


@dataclass
class ObjectMap:
    """Static <-> runtime translation for the objects of one loaded LE program."""
    placements: list[Placement] = field(default_factory=list)

    def to_runtime(self, address: int) -> int:
        for p in self.placements:
            if p.static <= address < p.static + p.size:
                return address + p.delta
        return address

    def to_static(self, address: int) -> int:
        for p in self.placements:
            if p.runtime <= address < p.runtime + p.size:
                return address - p.delta
        return address

    # Segmented protected-mode programs (dbxxtender.ne.NeMap) override these four; a flat LE or MZ
    # map knows no selectors and no address syntax of its own.
    def cs_base(self, selector: int) -> int | None:
        """Linear base of a protected-mode selector, when the map knows it."""
        return None

    def selector_for(self, linear: int) -> tuple[int, int] | None:
        """(selector, offset) that reaches a runtime address, when the map knows one."""
        return None

    def parse_address(self, text: str) -> int | None:
        """An address in the map's own syntax (NE: `segN:OOOO`), or None."""
        return None

    def describe_address(self, linear: int) -> str | None:
        """A runtime address in the map's own syntax, or None."""
        return None

    def describe(self) -> str:
        return "\n".join(f"object {p.object}: static {p.static:#010x} size {p.size:#x} -> "
                         f"runtime {p.runtime:#010x} (delta {p.delta:+#x})" for p in self.placements)


def _anchors(page: bytes, mask: bytearray, length: int = 12, wanted: int = 16) -> list[int]:
    """Offsets of up to `wanted` non-overlapping runs of `length` fixup-free bytes with at least
    three distinct values. Several are used because the program may have written to a few bytes
    of its own image since it was loaded."""
    found, run, i = [], 0, 0
    while i < len(page) and len(found) < wanted:
        run = run + 1 if not mask[i] else 0
        if run >= length:
            start = i - length + 1
            if len(set(page[start:i + 1])) > 2:
                found.append(start)
                run = 0
        i += 1
    return found


def _score(memory: bytes, start: int, obj: LeObject, page_size: int) -> tuple[int, int, int]:
    """(mismatched fixup-free bytes, compared bytes, fixed-up bytes that differ from the file)
    for `obj` placed at linear `start`."""
    mismatched = compared = patched = 0
    for n, (page, mask) in enumerate(zip(obj.pages, obj.fixup_mask)):
        at = start + n * page_size
        length = min(page_size, obj.virtual_size - n * page_size)
        if at < 0 or at + length > len(memory):
            return (1 << 30, 1, 0)
        window = memory[at:at + length]
        for i in range(length):
            if mask[i]:
                patched += window[i] != page[i]
            else:
                compared += 1
                mismatched += window[i] != page[i]
    return mismatched, compared, patched


def locate(le: LeFile, memory: bytes, tolerance: float = 0.02) -> ObjectMap:
    """Find every object of `le` in a linear RAM image.

    Candidate positions come from short fixup-free byte runs of each object's file pages; each
    candidate is then scored over the whole object, ignoring the bytes fixups rewrite. A few
    other differences are allowed (`tolerance`, as a fraction of the compared bytes), since a
    program writes to its own data. A candidate whose fixup sites were actually patched beats
    one whose were not, which rules out an unrelocated copy of the file (a disk buffer, say);
    after that, fewer differences win. Raises LookupError if an object is missing or still ambiguous."""
    result = ObjectMap()
    for obj in le.objects:
        candidates: set[int] = set()
        for n, (page, mask) in enumerate(zip(obj.pages, obj.fixup_mask)):
            if not any(page):
                continue
            for anchor in _anchors(page, mask):
                needle = page[anchor:anchor + 12]
                pos = memory.find(needle)
                while pos >= 0 and len(candidates) < 4096:
                    candidates.add(pos - anchor - n * le.page_size)
                    pos = memory.find(needle, pos + 1)
            if candidates:
                break
        scored = []
        for start in candidates:
            mismatched, compared, patched = _score(memory, start, obj, le.page_size)
            if compared and mismatched <= tolerance * compared:
                scored.append((patched == 0, mismatched, -patched, start))
        if not scored:
            raise LookupError(f"object {obj.index} (static {obj.base:#x}) not found in memory")
        scored.sort()
        if len(scored) > 1 and scored[0][:3] == scored[1][:3]:
            raise LookupError(f"object {obj.index} matches equally at "
                              + ", ".join(hex(s[3]) for s in scored[:8]))
        result.placements.append(Placement(obj.index, obj.base, scored[0][3], obj.virtual_size))
    return result


def read_ram(read: Callable[[int, int], bytes], size: int, chunk: int = 0x10000) -> bytes:
    """Collect a linear RAM image through a reader such as Target.read."""
    return b"".join(read(addr, min(chunk, size - addr)) for addr in range(0, size, chunk))
