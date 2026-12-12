"""Offline check of leload's flat-selector probe (no emulator).

An extender keeps a second copy of a program's code (its file buffer). A selector whose base puts
that copy at the entry point's offset reads the same entry bytes as a flat selector; the probe must
still pick the flat one, or the entry breakpoint lands on the copy and never fires.
Usage: python3 tests/le/test_selector.py
"""
from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from dbxxtender.leload import _flat_selector  # noqa: E402

failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""), flush=True)
    if not ok:
        failures.append(name)


@dataclass
class Address:
    space: str
    value: int
    selector: int = 0

    @classmethod
    def linear(cls, value: int) -> "Address":
        return cls("linear", value)

    @classmethod
    def segmented(cls, selector: int, offset: int) -> "Address":
        return cls("segmented", offset, selector)


class Registers:
    segments = {"cs": "0x0010", "ds": "0x0018", "es": "0x0018", "ss": "0x0018", "fs": "0x0000", "gs": "0x0000"}


class Read:
    def __init__(self, data: bytes) -> None:
        self.data = data


ENTRY, COPY = 0x15E090, 0x27F2E0


class FakeClient:
    """RAM with the IVT, BIOS data, the program's code at ENTRY and a copy of it at COPY.
    Selector 0x10 is based so that offset ENTRY reads the copy; 0x28 is flat (base 0)."""

    def __init__(self) -> None:
        self.ram = bytearray(0x300000)
        self.ram[0:64] = bytes(range(64))
        self.ram[0x400:0x440] = bytes(range(100, 164))
        code = bytes(range(200, 216))
        self.ram[ENTRY:ENTRY + 16] = code
        self.ram[COPY:COPY + 16] = code
        self.bases = {0x10: COPY - ENTRY, 0x18: 0x1000, 0x28: 0}

    def get_registers(self, session_id: str) -> Registers:
        return Registers()

    def read_memory(self, session_id: str, address: Address, length: int) -> Read:
        if address.space == "linear":
            start = address.value
        elif address.selector in self.bases:
            start = self.bases[address.selector] + address.value
        else:
            raise ValueError("invalid selector")
        if start + length > len(self.ram):
            raise ValueError("beyond the limit")
        return Read(bytes(self.ram[start:start + length]))


client = FakeClient()
chosen = _flat_selector(client, Address, "ses-1", ENTRY, [0x10])
check("the flat selector wins over one that maps a code copy", chosen == 0x28, f"{chosen}")
client.bases.pop(0x28)
check("no flat selector: none is chosen", _flat_selector(client, Address, "ses-1", ENTRY, [0x10]) is None)

print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
sys.exit(1 if failures else 0)
