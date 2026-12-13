"""NE parser and segment locator, without an emulator.

    python3 tests/ne/test_ne_offline.py

Needs nasm and Open Watcom (scripts/get_watcom.py) to build NE16.EXE and NEDLL.DLL from
tests/programs/ne16.asm and nedll.asm. Checks the header, segment table, Ghidra's static addresses,
relocations and the bytes they rewrite, imports, exports, the Watcom map, the address syntax, and
the locator against a self-built descriptor table: an LDT with one descriptor per segment, the
segments placed in a RAM image with their relocations applied, plus the traps a real extender
leaves (an unrelocated copy of the file in a data buffer, data aliases of code segments). A
hand-built NE file covers what wlink does not write: iterated data, chained relocations, an additive
relocation, moveable entries and a resource table. Exit code 0 means every check passed.
"""
from __future__ import annotations

import struct
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tests" / "programs"))
from build_ne import build  # noqa: E402
from dbxxtender import ne, symbols  # noqa: E402
from dbxxtender.target import Target  # noqa: E402

failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + ("" if ok or not detail else f": {detail}"), flush=True)
    if not ok:
        failures.append(name)


def descriptor(base: int, limit: int, code: bool) -> bytes:
    access = 0xFA if code else 0xF2          # present, DPL 3, code read/exec or data read/write
    return struct.pack("<HHBBBB", limit & 0xFFFF, base & 0xFFFF, (base >> 16) & 0xFF, access,
                       (limit >> 16) & 0x0F, base >> 24)


def apply_relocations(seg: ne.NeSegment, selectors: dict[tuple[str, int], int], module: str,
                      files: dict[str, ne.NeFile]) -> bytearray:
    """What an extender does to a segment: write selectors (and offsets) at every fixup site."""
    out = bytearray(seg.data)
    for reloc in seg.relocations:
        if reloc.kind == ne.TARGET_INTERNAL and reloc.target[0] == "entry":   # moveable: via the entry table
            entry = files[module].export(reloc.target[1])
            sel, offset = selectors[(module, entry.segment)], entry.offset
        elif reloc.kind == ne.TARGET_INTERNAL:
            sel, offset = selectors[(module, reloc.target[0])], reloc.target[1]
        else:
            dll = files[seg_module_name(files, module, reloc.target[0])]
            entry = dll.export(reloc.target[1])
            sel, offset = selectors[(dll.module_name, entry.segment)], entry.offset
        for site in reloc.offsets:
            if reloc.source == 2:
                out[site:site + 2] = struct.pack("<H", sel | 3)
            elif reloc.source == 5:
                out[site:site + 2] = struct.pack("<H", offset)
            elif reloc.source == 3:
                out[site:site + 4] = struct.pack("<HH", offset, sel | 3)
    return out


def seg_module_name(files: dict[str, ne.NeFile], module: str, index: int) -> str:
    return files[module].modules[index - 1].upper()


def wlink_checks(work: Path) -> None:
    exe, syms = build(work)
    image = ne.parse(exe)
    dll = ne.parse(work / "NEDLL.DLL")
    check("program: NE header read (module, target OS, not a DLL)",
          image.module_name == "NE16" and image.target_os == 5 and not image.is_dll, image.describe())
    check("program: four segments, code code data data",
          [s.is_code for s in image.segments] == [True, True, False, False])
    check("program: Ghidra's selectors 1000, 1008, 1010, 1018",
          [s.static_segment for s in image.segments] == [0x1000, 0x1008, 0x1010, 0x1018])
    check("program: entry point is seg1:0000, static 0x10000000",
          (image.entry_cs, image.entry_ip, image.entry_static) == (1, 0, 0x10000000))
    check("program: auto data segment is DGROUP (seg4), stack size from the header",
          image.auto_data_segment == 4 and image.stack_size == 2048)
    check("program: imports module NEDLL", image.modules == ["NEDLL"], str(image.modules))
    kinds = {(r.source, r.kind) for s in image.segments for r in s.relocations}
    check("program: selector, import-by-ordinal and import-by-name relocations",
          {(2, ne.TARGET_INTERNAL), (5, ne.TARGET_ORDINAL), (2, ne.TARGET_ORDINAL), (5, ne.TARGET_NAME)} <= kinds,
          str(kinds))
    by_name = [r for r in image.segments[0].relocations if r.kind == ne.TARGET_NAME]
    check("program: import by name resolves to TWICE", {r.target for r in by_name} == {(1, "TWICE")},
          str([r.target for r in by_name]))
    data_relocs = image.segments[3].relocations
    check("program: the far pointer in DGROUP has a selector fixup to seg2",
          len(data_relocs) == 1 and data_relocs[0].target == (2, 0) and data_relocs[0].offsets == [0x0C],
          str([r.describe(image) for r in data_relocs]))
    seg1 = image.segments[0]
    masked = [i for i, m in enumerate(seg1.fixup_mask) if m]
    check("program: fixup mask covers every relocated byte of seg1 and nothing else",
          len(masked) == 2 * len(seg1.relocations) and seg1.fixup_mask[1] and seg1.fixup_mask[2]
          and not seg1.fixup_mask[0], str(masked))

    check("DLL: NE header read", dll.is_dll and dll.module_name == "NEDLL" and len(dll.segments) == 2, dll.describe())
    addone, twice = dll.export("ADDONE"), dll.export(2)
    check("DLL: exports by name and ordinal", (addone.ordinal, addone.segment, addone.offset) == (1, 1, 4)
          and twice.name == "TWICE" and twice.segment == 1, dll.describe())

    table = symbols.load(work / "NE16.MAP", exe)
    check("Watcom map symbols at Ghidra's NE addresses", table.resolve("marker") == 0x10080005
          and table.resolve("bump") == 0x10080000 and syms["marker"] == 0x10080005)
    files = {"NE16": image, "NEDLL": dll}
    check("address syntax: segN:OOOO and Ghidra's SSSS:OOOO",
          ne.parse_address("seg2:0005", files, "NE16") == ("NE16", 0x10080005)
          and ne.parse_address("1008:0005", files, "NE16") == ("NE16", 0x10080005)
          and ne.parse_address("nedll!seg1:4", files, "NE16") == ("NEDLL", 0x10000004)
          and ne.parse_address("marker", files, "NE16") is None)
    check("address formatting", ne.format_address(image, 0x10180012) == "seg4:0012")
    found = ne.find_modules(exe)
    check("find_modules: the program and its DLL", [f.module_name for f in found] == ["NE16", "NEDLL"])

    # A self-built LDT: decoys first (lower selectors win ties, so they must lose on merit).
    ram = bytearray(0x40000)
    ldt = bytearray()
    selectors: dict[tuple[str, int], int] = {}

    def add(base: int, limit: int, code: bool) -> int:
        ldt.extend(descriptor(base, limit, code))
        return ((len(ldt) // 8 - 1) << 3) | 4

    raw = exe.read_bytes()
    ram[0x1000:0x1000 + len(raw)] = raw                       # the loader's file buffer
    for seg in image.segments:                                 # data descriptors over the unrelocated copy
        add(0x1000 + seg.file_offset, max(len(seg.data), 1) - 1, False)
    bases = {}
    at = 0x8000
    for f in (image, dll):
        for seg in f.segments:
            bases[(f.module_name, seg.number)] = at
            selectors[(f.module_name, seg.number)] = add(at, seg.size - 1, seg.is_code)
            if seg.is_code:
                add(at, seg.size - 1, False)                   # a data alias of each code segment
            at += 0x100
    for f in (image, dll):
        for seg in f.segments:
            body = apply_relocations(seg, selectors, f.module_name, files)
            base = bases[(f.module_name, seg.number)]
            ram[base:base + len(body)] = body
    ldt_base = 0x30000
    ram[ldt_base:ldt_base + len(ldt)] = ldt
    cpu = (f"cr0:00000011 cr2:00000000 cr3:00000000  cpl=3\nGDT base=00020000 limit=000000FF\n"
           f"IDT base=00000000 limit=000003FF\nLDT selector=0028, base={ldt_base:08X} limit={len(ldt) - 1:08X}*1")
    tables = ne.DescriptorTables.from_cpu_output(cpu)
    check("CPU command output: GDT and LDT bases", (tables.gdt_base, tables.ldt_selector, tables.ldt_base,
                                                    tables.ldt_limit) == (0x20000, 0x28, ldt_base, len(ldt) - 1))

    def read(linear: int, size: int) -> bytes:
        return bytes(ram[linear:linear + size])

    found_descriptors = tables.descriptors(read)
    check("LDT decoded: every descriptor, with bases and code/data types",
          len(found_descriptors) == len(ldt) // 8
          and all(d.selector & 4 for d in found_descriptors)
          and found_descriptors[4].base == 0x8000 and found_descriptors[4].is_code)
    ne_map = ne.locate([image, dll], found_descriptors, read)
    ne_map.files = files
    expected = {(m, n): b for (m, n), b in bases.items()}
    got = {(m, p.object): p.runtime for m, ps in ne_map.modules.items() for p in ps}
    check("locate: every segment of the program and the DLL at its relocated copy", got == expected,
          ne_map.describe())
    sel_ok = all(ne_map.selectors.get(selectors[key]) == (key[0], key[1], base) for key, base in expected.items())
    check("locate: each segment's own selector (not a data alias, not the file buffer)", sel_ok, ne_map.describe())
    code1 = selectors[("NE16", 2)]
    check("map: CS base and static <-> runtime", ne_map.cs_base(code1 | 3) == bases[("NE16", 2)]
          and ne_map.to_static(bases[("NE16", 2)] + 5) == 0x10080005
          and ne_map.to_runtime(0x10080005) == bases[("NE16", 2)] + 5)
    check("map: a static address gets its segment's selector for breakpoints",
          ne_map.selector_for(ne_map.to_runtime(0x10080005)) == (code1, 5))
    check("map: DLL addresses resolve to runtime, and are named back",
          ne_map.parse_address("NEDLL!seg1:0004") == bases[("NEDLL", 1)] + 4
          and ne_map.describe_address(bases[("NEDLL", 1)] + 4) == "NEDLL!seg1:0004"
          and ne_map.parse_address("seg4:000E") == 0x1018000E)

    class FakeRegs:
        segments = {"cs": f"{code1 | 3:#06x}", "ds": "0x0", "es": "0x0", "fs": "0x0", "gs": "0x0", "ss": "0x0"}
        general = {"eax": "0x0"}
        instruction_pointer = "0x00000005"
        flags = "0x00000202"
        cpu_mode = "protected"

    class FakeClient:
        def get_registers(self, session_id: str) -> FakeRegs:
            return FakeRegs()

    t = Target(FakeClient(), "s", None, 0, object_map=ne_map, symbols=table)
    regs = t.registers()
    check("Target: protected-mode pc through the segment's selector base",
          regs["pc"] == 0x10080005 and regs.get("pc_symbol") == "marker" and regs.get("pc_segment") == "NE16!seg2:0005",
          str(regs))
    check("Target: resolve takes segN:OOOO, SSSS:OOOO and symbols",
          t.resolve("seg2:0005") == t.resolve("1008:0005") == t.resolve("marker") == 0x10080005)
    check("Target: breakpoint location uses the segment's selector",
          t.linear_to_segmented(t.runtime(t.resolve("marker"))) == (code1, 5))


def handmade_ne() -> bytes:
    """An NE file with one code segment (chained and additive relocations), one iterated data
    segment, a moveable entry, a resource and a non-resident description."""
    code = bytearray(b"\x90" * 0x20)
    code[0x04:0x06] = struct.pack("<H", 0x0010)     # chain: site 4 -> site 0x10 -> end
    code[0x10:0x12] = struct.pack("<H", 0xFFFF)
    code[0x18:0x1A] = struct.pack("<H", 0x0003)     # additive site keeps its addend
    iterated = struct.pack("<HH", 3, 2) + b"AB" + struct.pack("<HH", 1, 3) + b"xyz"
    shift = 4
    mz = bytearray(0x40)
    mz[0:2] = b"MZ"
    header_at = 0x40
    seg_table = 0x40
    # layout after the 0x40-byte NE header: segment table (2 x 8), resource table, resident names,
    # module refs, imported names, entry table
    resource_table = seg_table + 16
    resources = struct.pack("<H", shift) + struct.pack("<HHI", 0x8006, 1, 0) \
        + struct.pack("<HHHHI", 0x30, 1, 0x30, 0x8007, 0) + struct.pack("<H", 0)
    resident_table = resource_table + len(resources)
    resident = bytes([4]) + b"HAND" + struct.pack("<H", 0) + bytes([5]) + b"ENTRY" + struct.pack("<H", 1) + b"\x00"
    module_table = resident_table + len(resident)
    imported_table = module_table
    entry_table = imported_table + 1
    entries = bytes([1, 0xFF]) + bytes([3, 0xCD, 0x3F, 1]) + struct.pack("<H", 0x0008) + b"\x00"
    nonres_at = header_at + entry_table + len(entries)
    nonres = bytes([9]) + b"hand made" + struct.pack("<H", 0) + b"\x00"
    code_at = ((nonres_at + len(nonres) + 15) // 16) * 16
    code_relocs = struct.pack("<H", 2) + struct.pack("<BBHHH", 2, 0, 0x04, 2, 0) \
        + struct.pack("<BBHHH", 5, ne.RELOC_ADDITIVE, 0x18, 2, 0x10)
    data_at = ((code_at + len(code) + len(code_relocs) + 15) // 16) * 16
    segs = struct.pack("<4H", code_at >> shift, len(code), ne.SEG_RELOCINFO | ne.SEG_PRELOAD, 0x40) \
        + struct.pack("<4H", data_at >> shift, len(iterated), ne.SEG_DATA | ne.SEG_ITERATED, 0)
    header = bytearray(0x40)
    header[0:2] = b"NE"
    struct.pack_into("<HH", header, 0x04, entry_table, len(entries))
    header[0x0C], header[0x0D] = 0x02, 0x00
    struct.pack_into("<HHHHHHHH", header, 0x0E, 2, 0, 0x100, 0x0000, 1, 0x200, 2, 2)
    struct.pack_into("<HHH", header, 0x1C, 2, 0, len(nonres))
    struct.pack_into("<HHHHH", header, 0x22, seg_table, resource_table, resident_table, module_table, imported_table)
    struct.pack_into("<I", header, 0x2C, nonres_at)
    struct.pack_into("<HHH", header, 0x30, 1, shift, 1)
    header[0x36] = 0x81
    tables = bytes(header) + segs + resources + resident + b"\x00" + entries   # empty imported-names table
    struct.pack_into("<I", mz, 0x3C, header_at)
    out = bytearray(mz + tables)
    out += bytes(nonres_at - len(out)) + nonres
    out += bytes(code_at - len(out)) + code + code_relocs
    out += bytes(data_at - len(out)) + iterated
    return bytes(out)


def handmade_checks(work: Path) -> None:
    path = work / "HAND.EXE"
    path.write_bytes(handmade_ne())
    image = ne.parse(path)
    check("hand-made NE: names, description, target OS 0x81 (Phar Lap)",
          image.module_name == "HAND" and image.description == "hand made" and "Phar Lap" in image.os_name,
          image.describe())
    code, data = image.segments
    chained = code.relocations[0]
    check("chained relocation: every site of the chain", chained.offsets == [0x04, 0x10], str(chained.offsets))
    additive = code.relocations[1]
    check("additive relocation: one site, no chain", additive.offsets == [0x18]
          and additive.flags & ne.RELOC_ADDITIVE and code.fixup_mask[0x18] and not code.fixup_mask[0x03])
    check("iterated data expanded", data.data == b"ABABABxyz" and data.min_alloc == 0x10000, data.data.hex())
    entry = image.export("ENTRY")
    check("moveable entry by name", entry.moveable and (entry.segment, entry.offset, entry.ordinal) == (1, 8, 1))
    check("resource table", len(image.resources) == 1 and image.resources[0].type_id == 6
          and image.resources[0].name_id == 7 and image.resources[0].file_offset == 0x300)
    try:
        ne.parse(REPO / "README.md")
        check("non-MZ file refused", False)
    except ne.NeFormatError:
        check("non-MZ file refused", True)


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="dbxx-ne-"))
    wlink_checks(work / "wlink")
    handmade_checks(work)
    print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
