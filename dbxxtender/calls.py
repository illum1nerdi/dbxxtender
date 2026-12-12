"""DOS and DPMI call logs: every INT 21h, INT 31h (or any other software interrupt) a program makes.

Built on the agent's interrupt breakpoints (`breakpoints.create` with kind `interrupt`, in
DOSBox-X builds that have it), which stop before the INT instruction runs, with the caller's
registers. That works in real, V86 and protected mode, so a protected-mode program's calls under
a DOS extender are logged too. An extender passes most of them on to real-mode DOS, and those
show up a second time with mode `real`: filter on `mode` to keep one side.

With returns on (the default), a one-shot breakpoint after each INT instruction records what the
call gave back (AX and the carry flag). Calls that don't come back (INT 21h AH=00h, 31h, 4Ch;
INT 20h, 27h) get no return breakpoint.

    log = calls.record(target, calls.parse_specs(["21", "31"]), max_calls=1000, timeout_ms=60000)
    calls.save(log, "calls.json")
"""
from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

FORMAT = "dbxxtender-calls"
VERSION = 1

# INT 21h functions by AH (MS-DOS Programmer's Reference).
DOS_FUNCTIONS = {
    0x00: "terminate", 0x01: "read char with echo", 0x02: "write char", 0x06: "direct console I/O",
    0x07: "read char raw", 0x08: "read char", 0x09: "write string", 0x0A: "buffered input",
    0x0B: "input status", 0x0C: "flush input and read", 0x0D: "disk reset", 0x0E: "select drive",
    0x0F: "FCB open", 0x10: "FCB close", 0x11: "FCB find first", 0x12: "FCB find next",
    0x13: "FCB delete", 0x14: "FCB sequential read", 0x15: "FCB sequential write",
    0x16: "FCB create", 0x17: "FCB rename", 0x19: "get current drive", 0x1A: "set DTA",
    0x1B: "default drive info", 0x1C: "drive info", 0x21: "FCB random read",
    0x22: "FCB random write", 0x25: "set interrupt vector", 0x26: "create PSP",
    0x27: "FCB random block read", 0x28: "FCB random block write", 0x29: "parse filename",
    0x2A: "get date", 0x2B: "set date", 0x2C: "get time", 0x2D: "set time",
    0x2E: "set verify flag", 0x2F: "get DTA", 0x30: "get DOS version", 0x31: "terminate and stay resident",
    0x33: "Ctrl-Break and boot drive", 0x34: "InDOS flag address", 0x35: "get interrupt vector",
    0x36: "free disk space", 0x37: "switch character", 0x38: "country information",
    0x39: "make directory", 0x3A: "remove directory", 0x3B: "change directory", 0x3C: "create file",
    0x3D: "open file", 0x3E: "close file", 0x3F: "read", 0x40: "write", 0x41: "delete file",
    0x42: "seek", 0x43: "file attributes", 0x44: "IOCTL", 0x45: "duplicate handle",
    0x46: "force duplicate handle", 0x47: "get current directory", 0x48: "allocate memory",
    0x49: "free memory", 0x4A: "resize memory", 0x4B: "exec", 0x4C: "exit", 0x4D: "get return code",
    0x4E: "find first", 0x4F: "find next", 0x50: "set PSP", 0x51: "get PSP", 0x52: "list of lists",
    0x54: "get verify flag", 0x56: "rename file", 0x57: "file date and time",
    0x58: "allocation strategy", 0x59: "extended error", 0x5A: "create temporary file",
    0x5B: "create new file", 0x5C: "lock or unlock region", 0x5D: "network and sharing",
    0x5E: "network machine name", 0x5F: "network redirection", 0x60: "canonical filename",
    0x62: "get PSP", 0x65: "extended country information", 0x66: "code page", 0x67: "set handle count",
    0x68: "commit file", 0x6C: "extended open or create", 0x71: "long filename functions",
}

# INT 31h functions by AX (DPMI 0.9 and 1.0).
DPMI_FUNCTIONS = {
    0x0000: "allocate descriptors", 0x0001: "free descriptor", 0x0002: "segment to descriptor",
    0x0003: "selector increment", 0x0006: "get segment base", 0x0007: "set segment base",
    0x0008: "set segment limit", 0x0009: "set access rights", 0x000A: "create alias descriptor",
    0x000B: "get descriptor", 0x000C: "set descriptor", 0x000D: "allocate specific descriptor",
    0x0100: "allocate DOS memory", 0x0101: "free DOS memory", 0x0102: "resize DOS memory",
    0x0200: "get real-mode interrupt vector", 0x0201: "set real-mode interrupt vector",
    0x0202: "get exception handler", 0x0203: "set exception handler",
    0x0204: "get protected-mode interrupt vector", 0x0205: "set protected-mode interrupt vector",
    0x0300: "simulate real-mode interrupt", 0x0301: "call real-mode far procedure",
    0x0302: "call real-mode interrupt procedure", 0x0303: "allocate real-mode callback",
    0x0304: "free real-mode callback", 0x0305: "get state save/restore addresses",
    0x0306: "get raw mode switch addresses", 0x0400: "get DPMI version",
    0x0500: "get free memory information", 0x0501: "allocate memory block", 0x0502: "free memory block",
    0x0503: "resize memory block", 0x0600: "lock linear region", 0x0601: "unlock linear region",
    0x0602: "mark real-mode region pageable", 0x0603: "relock real-mode region",
    0x0604: "get page size", 0x0702: "mark page demand-paging candidate",
    0x0703: "discard page contents", 0x0800: "physical address mapping",
    0x0801: "free physical address mapping", 0x0900: "disable virtual interrupts",
    0x0901: "enable virtual interrupts", 0x0902: "get virtual interrupt state",
    0x0A00: "vendor API entry point", 0x0B00: "set debug watchpoint", 0x0B01: "clear debug watchpoint",
    0x0B02: "get watchpoint state", 0x0B03: "reset watchpoint",
}

# (vector, AH) pairs that end the program or never return to the instruction after the INT.
NO_RETURN = {(0x21, 0x00), (0x21, 0x31), (0x21, 0x4C), (0x20, None), (0x27, None)}


def function_name(vector: int, ax: int) -> str | None:
    if vector == 0x21:
        return DOS_FUNCTIONS.get(ax >> 8)
    if vector == 0x31:
        return DPMI_FUNCTIONS.get(ax)
    return None


@dataclass(frozen=True)
class Spec:
    """Which calls to log: one interrupt vector, optionally only one AH (and AL)."""
    vector: int
    ah: int | None = None
    al: int | None = None


def parse_specs(texts: list[str]) -> list[Spec]:
    """'21' (all INT 21h), '21/3d' (AH=3Dh only), '31/0501' (AX=0501h only); numbers are hex."""
    specs = []
    for text in texts:
        vector_text, _, function = text.partition("/")
        try:
            vector = int(vector_text, 16)
            ah = al = None
            if function:
                value = int(function, 16)
                if len(function) <= 2:
                    ah = value
                elif len(function) <= 4:
                    ah, al = value >> 8, value & 0xFF
                else:
                    raise ValueError
        except ValueError:
            raise ValueError(f"call spec {text!r}: use VECTOR, VECTOR/AH or VECTOR/AX in hex, e.g. 21, 21/3d, 31/0501")
        if not 0 <= vector <= 0xFF:
            raise ValueError(f"call spec {text!r}: the vector must be 00 to ff")
        specs.append(Spec(vector, ah, al))
    if not specs:
        raise ValueError("no interrupts to log")
    return specs


@dataclass
class Call:
    index: int
    vector: int
    mode: str                       # "real" (also V86) or "protected"
    cs: int
    eip: int
    caller: int                     # static address of the INT instruction (linear outside the program)
    registers: dict[str, int]       # eax ebx ecx edx esi edi ebp ds es (32-bit, as the agent reports)
    name: str | None = None
    caller_symbol: str | None = None
    returned: dict[str, int] | None = None  # {"eax": ..., "carry": 0|1} once the call came back

    @property
    def ax(self) -> int:
        return self.registers["eax"] & 0xFFFF

    def describe(self) -> str:
        where = self.caller_symbol or f"{self.caller:#010x}"
        ax = self.ax
        head = f"#{self.index:<5} INT {self.vector:02X}h AX={ax:04X} {self.mode[:4]:4} {where}"
        if self.name:
            head += f"  {self.name}"
        if self.returned is not None:
            head += f"  -> AX={self.returned['eax'] & 0xFFFF:04X}{' CF' if self.returned['carry'] else ''}"
        return head


@dataclass
class CallLog:
    calls: list[Call] = field(default_factory=list)
    specs: list[Spec] = field(default_factory=list)
    stop: dict[str, Any] = field(default_factory=dict)
    truncated: bool = False         # stopped at max_calls

    def to_json(self) -> dict[str, Any]:
        return {"format": FORMAT, "version": VERSION, "specs": [asdict(s) for s in self.specs],
                "stop": self.stop, "truncated": self.truncated,
                "calls": [{**asdict(c), "ax": c.ax} for c in self.calls]}


def save(log: CallLog, path: str | Path) -> None:
    Path(path).write_text(json.dumps(log.to_json(), indent=1) + "\n")


def load(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text())
    if data.get("format") != FORMAT or data.get("version") != VERSION:
        raise ValueError(f"{path}: not a {FORMAT} v{VERSION} file")
    return data


REGISTERS = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "ds", "es")
CARRY = 0x1


def record(target: Any, specs: list[Spec], max_calls: int = 1000, timeout_ms: int = 60000,
           returns: bool = True, modes: set[str] | None = None) -> CallLog:
    """Run the program, logging the calls `specs` select, until max_calls, timeout_ms or exit.

    Leaves the program stopped (or exited); the breakpoints this sets are removed again.
    """
    log = CallLog(specs=list(specs))
    vectors: dict[str, int] = {}
    for spec in specs:
        vectors[target.add_interrupt_breakpoint(spec.vector, spec.ah, spec.al)] = spec.vector
    pending: dict[str, int] = {}    # return breakpoint id -> index into log.calls
    deadline = time.monotonic() + timeout_ms / 1000
    try:
        while True:
            left = int((deadline - time.monotonic()) * 1000)
            if left <= 0:
                log.stop = {"reason": "timeout"}
                break
            stop = target.run(left)
            log.stop = stop
            if stop.get("timed_out") or stop.get("state") == "exited" or stop.get("reason") != "breakpoint":
                break
            breakpoint_id = stop.get("breakpoint_id")
            if breakpoint_id in pending:
                regs = target.registers()
                log.calls[pending.pop(breakpoint_id)].returned = {"eax": regs["eax"],
                                                                   "carry": regs["eflags"] & CARRY}
                continue
            if breakpoint_id not in vectors:
                break                   # someone else's breakpoint: hand control back
            vector = vectors[breakpoint_id]
            regs = target.registers()
            mode = "protected" if regs["cpu_mode"] == "protected" else "real"
            if modes and mode not in modes:
                continue
            call = Call(index=len(log.calls), vector=vector, mode=mode, cs=regs["cs"], eip=regs["eip"],
                        caller=regs["pc"], registers={name: regs[name] for name in REGISTERS},
                        caller_symbol=regs.get("pc_symbol"))
            call.name = function_name(vector, call.ax)
            log.calls.append(call)
            if returns and (vector, call.ax >> 8) not in NO_RETURN and (vector, None) not in NO_RETURN:
                # INT imm8 is two bytes; the CPU comes back to CS:EIP+2 with the same selector.
                pending[target.add_breakpoint_at(regs["cs"], regs["eip"] + 2, once=True)] = call.index
            if len(log.calls) >= max_calls:
                log.truncated = True
                break
    finally:
        if log.stop.get("state") != "exited":
            for breakpoint_id in list(vectors) + list(pending):
                try:
                    target.delete_breakpoint(breakpoint_id)
                except Exception:  # noqa: BLE001 - a once breakpoint may already be gone
                    pass
    return log


def summary(log: CallLog | dict[str, Any]) -> dict[str, int]:
    """Counts per 'INT 21h AH=3Dh open file' style key, most frequent first."""
    calls = log.to_json()["calls"] if isinstance(log, CallLog) else log["calls"]
    counts: dict[str, int] = {}
    for call in calls:
        vector, ax = call["vector"], call["ax"]
        key = f"INT {vector:02X}h " + (f"AH={ax >> 8:02X}h" if vector != 0x31 else f"AX={ax:04X}h")
        if call.get("name"):
            key += f" {call['name']}"
        key += f" ({call['mode']})"
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))
