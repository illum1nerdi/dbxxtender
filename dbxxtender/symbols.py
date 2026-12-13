"""Symbol tables: names for addresses, so breakpoints, stop reports and diffs can say `tick+0x5`
instead of `0x10015`.

Addresses are the ones the user's static tools show: for an LE program run with an object map,
the static addresses inside its objects (dbxxtender.le); otherwise linear addresses.

Formats, picked by content:

* plain text, one symbol per line: `<address> <name> [size]` (hex address with or without 0x,
  optional decimal or 0x size). `#` starts a comment. `ghidra_scripts/ExportSymbols.java` writes
  this from a Ghidra program, with sizes for functions and defined data.
* Open Watcom linker map (`wlink ... option map`), for LE programs: `OOOO:XXXXXXXX name` lines
  under "Memory Map", where OOOO is the object number. Needs the LE file for the object bases.
"""
from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Symbol:
    address: int
    name: str
    size: int = 0


@dataclass
class SymbolTable:
    symbols: list[Symbol] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._index()

    def _index(self) -> None:
        self.symbols.sort(key=lambda s: (s.address, s.name))
        self._starts = [s.address for s in self.symbols]
        self._by_name = {}
        for s in self.symbols:
            self._by_name.setdefault(s.name, s)

    def add(self, symbols: list[Symbol]) -> None:
        self.symbols.extend(symbols)
        self._index()

    def __len__(self) -> int:
        return len(self.symbols)

    def lookup(self, address: int, max_distance: int = 0x10000) -> tuple[Symbol, int] | None:
        """The symbol containing `address` (or the nearest one before it, within max_distance
        when its size is unknown) and the offset into it."""
        i = bisect.bisect_right(self._starts, address) - 1
        while i >= 0:
            sym = self.symbols[i]
            offset = address - sym.address
            if sym.size:
                if offset < sym.size:
                    return sym, offset
                # a sized symbol that ends before `address`: a smaller enclosing one may follow
                i -= 1
                if offset >= max_distance:
                    return None
                continue
            return (sym, offset) if offset <= max_distance else None
        return None

    def describe(self, address: int) -> str | None:
        found = self.lookup(address)
        if found is None:
            return None
        sym, offset = found
        return sym.name if offset == 0 else f"{sym.name}+{offset:#x}"

    def resolve(self, text: str | int) -> int:
        """An integer, a hex/decimal string, `name` or `name+offset` to an address."""
        if isinstance(text, int) and not isinstance(text, bool):
            return text
        text = str(text).strip()
        try:
            return int(text, 0)
        except ValueError:
            pass
        match = re.fullmatch(r"(.+?)\s*([+-])\s*((?:0x)?[0-9a-fA-F]+)", text)
        if match and match.group(1) in self._by_name:
            offset = int(match.group(3), 0)
            base = self._by_name[match.group(1)].address
            return base + offset if match.group(2) == "+" else base - offset
        if text in self._by_name:
            return self._by_name[text].address
        raise KeyError(f"unknown symbol {text!r}")


def parse_plain(text: str) -> list[Symbol]:
    symbols = []
    for number, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            raise ValueError(f"line {number}: expected '<address> <name> [size]'")
        address = int(parts[0], 16)
        size = int(parts[2], 0) if len(parts) > 2 else 0
        symbols.append(Symbol(address, parts[1], size))
    return symbols


def parse_watcom_map(text: str, object_bases: list[int]) -> list[Symbol]:
    """Symbols from an Open Watcom map. object_bases[i] is object i+1's relocation base."""
    symbols = []
    in_memory_map = False
    for line in text.splitlines():
        if "Memory Map" in line:
            in_memory_map = True
            continue
        if not in_memory_map:
            continue
        match = re.match(r"([0-9a-fA-F]{4}):([0-9a-fA-F]{8})[ +*]+(\S+)\s*$", line)
        if match:
            obj, offset = int(match.group(1), 16), int(match.group(2), 16)
            if 1 <= obj <= len(object_bases):
                symbols.append(Symbol(object_bases[obj - 1] + offset, match.group(3)))
    return symbols


def parse_watcom_map16(text: str, base: int) -> list[Symbol]:
    """Symbols from a 16-bit Open Watcom map (`SSSS:OOOO name`, segments relative to the image):
    address = base + segment * 16 + offset (base 0x10000 matches Ghidra's MZ loader)."""
    symbols = []
    in_memory_map = False
    for line in text.splitlines():
        if "Memory Map" in line:
            in_memory_map = True
            continue
        if not in_memory_map:
            continue
        match = re.match(r"([0-9a-fA-F]{4}):([0-9a-fA-F]{4})[ +*]+(\S+)\s*$", line)
        if match:
            symbols.append(Symbol(base + int(match.group(1), 16) * 16 + int(match.group(2), 16), match.group(3)))
    return symbols


def parse_watcom_map_ne(text: str, image: Any) -> list[Symbol]:
    """Symbols from an Open Watcom map of an NE program (`NNNN:OOOO name`, NNNN = segment number),
    at Ghidra's static addresses for that segment (dbxxtender.ne.NeFile.static_address)."""
    symbols = []
    in_memory_map = False
    for line in text.splitlines():
        if "Memory Map" in line:
            in_memory_map = True
            continue
        if not in_memory_map:
            continue
        match = re.match(r"([0-9a-fA-F]{4}):([0-9a-fA-F]{4})[ +*]+(\S+)\s*$", line)
        if match and 1 <= int(match.group(1), 16) <= len(image.segments):
            symbols.append(Symbol(image.static_address(int(match.group(1), 16), int(match.group(2), 16)),
                                  match.group(3)))
    return symbols


def load(path: str | Path, exe_path: str | Path | None = None) -> SymbolTable:
    """A plain symbol file, or an Open Watcom map of `exe_path` (an LE, NE or real-mode MZ program;
    the executable gives the object bases)."""
    text = Path(path).read_text(errors="replace")
    if "Open Watcom Linker" in text[:2000] or re.search(r"^[0-9a-fA-F]{4}:[0-9a-fA-F]{4,8}[ +*]", text, re.M):
        if exe_path is None:
            raise ValueError(f"{path} is a Watcom map: the executable is needed for its object bases")
        from . import le, ne  # noqa: PLC0415

        try:
            return SymbolTable(parse_watcom_map_ne(text, ne.parse(exe_path)))
        except ValueError:
            pass
        try:
            bases = [obj.base for obj in le.parse(exe_path).objects]
        except ValueError:
            from .mz import GHIDRA_BASE  # noqa: PLC0415

            return SymbolTable(parse_watcom_map16(text, GHIDRA_BASE))
        return SymbolTable(parse_watcom_map(text, bases))
    return SymbolTable(parse_plain(text))
