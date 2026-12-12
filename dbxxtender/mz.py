"""Real-mode MZ executables: header parsing and the static <-> runtime map.

DOS loads an MZ program's image at a segment it picks (just after the PSP) and adds that segment
to every relocation. Ghidra's MZ loader puts the image at segment 0x1000 instead, so a static
address there is 0x10000 + segment * 16 + offset, with segments relative to the image start (the
way Open Watcom maps write them, `SSSS:OOOO`). Once the program is stopped at its entry point,
the load segment is CS minus the header's initial CS, and the whole image (plus the memory the
header asks for beyond it: BSS, stack) moves by one delta. That is expressed as a one-object
dbxxtender.le.ObjectMap, so everything that understands LE object maps understands MZ programs.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path

from .le import ObjectMap, Placement

GHIDRA_BASE = 0x10000   # Ghidra's MZ loader loads the image at 1000:0000


@dataclass
class MzFile:
    header_paragraphs: int
    min_alloc: int          # extra paragraphs the program needs beyond the image
    init_ss: int
    init_sp: int
    init_ip: int
    init_cs: int
    relocations: list[tuple[int, int]] = field(default_factory=list)   # (offset, segment) pairs
    image: bytes = b""

    @property
    def image_size(self) -> int:
        return len(self.image)

    def entry_static(self, base: int = GHIDRA_BASE) -> int:
        return base + self.init_cs * 16 + self.init_ip


def parse(path: str | Path) -> MzFile:
    data = Path(path).read_bytes()
    if data[:2] not in (b"MZ", b"ZM"):
        raise ValueError(f"{path}: not an MZ executable")
    (last_page, pages, reloc_count, header_paragraphs, min_alloc, _max_alloc, ss, sp, _checksum, ip, cs,
     reloc_offset) = struct.unpack_from("<12H", data, 2)
    size = pages * 512 - ((512 - last_page) if last_page else 0)
    relocations = [struct.unpack_from("<HH", data, reloc_offset + 4 * i) for i in range(reloc_count)]
    return MzFile(header_paragraphs, min_alloc, ss, sp, ip, cs, relocations,
                  data[header_paragraphs * 16:size])


def object_map(mz: MzFile, entry_cs: int, base: int = GHIDRA_BASE) -> ObjectMap:
    """The map for a program stopped at its entry point with CS = entry_cs."""
    load_segment = (entry_cs - mz.init_cs) & 0xFFFF
    return ObjectMap([Placement(1, base, load_segment * 16, mz.image_size + mz.min_alloc * 16)])


def start(box: object, program: str, arguments: list[str], exe_path: str | Path) -> tuple[object, ObjectMap]:
    """Start an MZ program in a started HeadlessDosbox; it stops at its entry point. Returns the
    session and the program's object map."""
    image = parse(exe_path)
    session = box.client.start(program, arguments)
    regs = box.client.get_registers(session.id)
    entry_cs, entry_ip = int(regs.segments["cs"], 16), int(regs.instruction_pointer, 16)
    if entry_ip != image.init_ip:
        raise RuntimeError(f"stopped at IP {entry_ip:#x}, expected the MZ entry point {image.init_ip:#x}")
    return session, object_map(image, entry_cs)
