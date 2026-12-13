"""GDB remote serial protocol server in front of DOSBox-X's RPC debugger agent.

gdb (and Ghidra's GDB debugger connector) talk to this server over TCP; it translates each
request into agent calls. It presents the guest as a 32-bit i386 target with a FLAT LINEAR
address space:

* memory addresses in `m`/`M` packets are linear addresses;
* `eip` is reported as a linear address: CS*16 + IP in real and V86 mode, and
  `pm_cs_base` + EIP in protected mode (0 by default, which is right for flat-model
  programs such as DOS/4GW executables);
* software breakpoints (`Z0`/`Z1`) are converted to the agent's CS:offset execution
  breakpoints using the CPU mode and CS at the time they are inserted;
* with an object map (`object_map`, see dbxxtender.le), addresses inside the program's LE
  objects are the STATIC addresses its object table records, which is where Ghidra and other
  static tools place them; the server translates to and from the runtime addresses the DOS
  extender chose, object by object. Addresses outside the objects stay linear;
* with an NE segment map (dbxxtender.ne.NeMap), eip in protected mode is computed through the
  base of CS's own selector, and breakpoints go through the selector of the segment they fall in;
* write watchpoints (`Z2`) become one agent memory-change breakpoint per byte. They fire when a
  byte's VALUE changes, so a write of the same value is not reported.

Register writes (`P`, `G`, and `c ADDR`/`s ADDR`) use the agent's state.set_registers, where the
DOSBox-X build has it (otherwise they answer an error). gdb's `set $eax = 1`, `set $pc = ADDR` and
`jump ADDR` work: a new eip is a gdb address, converted back to EIP for the current (or newly
written) CS, so in real mode it must lie inside that code segment. Segment registers take 16-bit
selectors; in protected mode one that does not load is refused and nothing changes. The x87
registers cannot be written.
"""
from __future__ import annotations

import logging
import select
import shlex
import socket
from dataclasses import dataclass, field
from typing import Any, Callable

log = logging.getLogger("dbxxtender.gdb")

# gdb's i386 register numbering: 16 core registers, then the x87 state.
CORE_REGS = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
             "eip", "eflags", "cs", "ss", "ds", "es", "fs", "gs"]
X87_REGS = [(f"st{i}", 10) for i in range(8)] + [
    (name, 4) for name in ("fctrl", "fstat", "ftag", "fiseg", "fioff", "foseg", "fooff", "fop")]

TARGET_XML = """<?xml version="1.0"?>
<!DOCTYPE target SYSTEM "gdb-target.dtd">
<target version="1.0">
  <architecture>i386</architecture>
  <feature name="org.gnu.gdb.i386.core">
    <reg name="eax" bitsize="32" type="int32" regnum="0"/>
    <reg name="ecx" bitsize="32" type="int32"/>
    <reg name="edx" bitsize="32" type="int32"/>
    <reg name="ebx" bitsize="32" type="int32"/>
    <reg name="esp" bitsize="32" type="data_ptr"/>
    <reg name="ebp" bitsize="32" type="data_ptr"/>
    <reg name="esi" bitsize="32" type="int32"/>
    <reg name="edi" bitsize="32" type="int32"/>
    <reg name="eip" bitsize="32" type="code_ptr"/>
    <reg name="eflags" bitsize="32" type="int32"/>
    <reg name="cs" bitsize="32" type="int32"/>
    <reg name="ss" bitsize="32" type="int32"/>
    <reg name="ds" bitsize="32" type="int32"/>
    <reg name="es" bitsize="32" type="int32"/>
    <reg name="fs" bitsize="32" type="int32"/>
    <reg name="gs" bitsize="32" type="int32"/>
    <reg name="st0" bitsize="80" type="i387_ext"/>
    <reg name="st1" bitsize="80" type="i387_ext"/>
    <reg name="st2" bitsize="80" type="i387_ext"/>
    <reg name="st3" bitsize="80" type="i387_ext"/>
    <reg name="st4" bitsize="80" type="i387_ext"/>
    <reg name="st5" bitsize="80" type="i387_ext"/>
    <reg name="st6" bitsize="80" type="i387_ext"/>
    <reg name="st7" bitsize="80" type="i387_ext"/>
    <reg name="fctrl" bitsize="32" type="int" group="float"/>
    <reg name="fstat" bitsize="32" type="int" group="float"/>
    <reg name="ftag" bitsize="32" type="int" group="float"/>
    <reg name="fiseg" bitsize="32" type="int" group="float"/>
    <reg name="fioff" bitsize="32" type="int" group="float"/>
    <reg name="foseg" bitsize="32" type="int" group="float"/>
    <reg name="fooff" bitsize="32" type="int" group="float"/>
    <reg name="fop" bitsize="32" type="int" group="float"/>
  </feature>
</target>
"""

SIGINT = 2
SIGTRAP = 5
WAIT_SLICE_MS = 100


def checksum(data: bytes) -> int:
    return sum(data) & 0xFF


def escape_binary(data: bytes) -> bytes:
    out = bytearray()
    for b in data:
        if b in (0x23, 0x24, 0x7D, 0x2A):  # # $ } *
            out += bytes((0x7D, b ^ 0x20))
        else:
            out.append(b)
    return bytes(out)


def le_hex(value: int, size: int) -> str:
    return value.to_bytes(size, "little").hex()


def _hex(value: str | int) -> int:
    return value if isinstance(value, int) else int(value, 16)


@dataclass
class GdbServer:
    """Serves one gdb connection against one agent session."""

    client: Any                 # dosbox_agent.AgentClient
    session_id: str
    memory_address: Any         # dosbox_agent.MemoryAddress
    pm_cs_base: int = 0
    on_kill: Callable[[], None] | None = None
    memory_size: int = 16 * 1024 * 1024  # bytes of guest RAM, for `monitor snapshot`
    breakpoints: dict[tuple[str, int, int], list[str]] = field(default_factory=dict)
    watch_ids: dict[str, int] = field(default_factory=dict)  # agent bp id -> watched gdb address
    object_map: Any = None      # dbxxtender.le.ObjectMap: gdb then speaks the program's static addresses
    symbols: Any = None         # dbxxtender.symbols.SymbolTable, in the addresses gdb uses
    no_ack: bool = False
    _conn: socket.socket | None = None
    _buffer: bytes = b""

    # ---- guest state helpers -------------------------------------------------------------

    def _registers(self) -> Any:
        return self.client.get_registers(self.session_id)

    def _cs_base(self, regs: Any, cs: int | None = None) -> int:
        cs = _hex(regs.segments["cs"]) if cs is None else cs
        if regs.cpu_mode == "protected":
            # A segmented program's map (NE) knows each selector's base; flat programs use pm_cs_base.
            base = self.object_map.cs_base(cs) if self.object_map is not None else None
            return self.pm_cs_base if base is None else base
        return cs * 16

    def _linear_pc(self, regs: Any) -> int:
        return (self._cs_base(regs) + _hex(regs.instruction_pointer)) & 0xFFFFFFFF

    def _runtime(self, address: int) -> int:
        """gdb address -> guest linear address (the same unless an object map is loaded)."""
        return self.object_map.to_runtime(address) if self.object_map else address

    def _static(self, address: int) -> int:
        """Guest linear address -> the address gdb and static tools use for it."""
        return self.object_map.to_static(address) if self.object_map else address

    def _register_values(self, regs: Any) -> list[int]:
        values = []
        for name in CORE_REGS:
            if name == "eip":
                values.append(self._static(self._linear_pc(regs)))
            elif name == "eflags":
                values.append(_hex(regs.flags))
            elif name in regs.segments:
                values.append(_hex(regs.segments[name]))
            else:
                values.append(_hex(regs.general[name]))
        return values

    def _linear_to_segmented(self, address: int) -> tuple[int, int]:
        regs = self._registers()
        cs = _hex(regs.segments["cs"])
        if regs.cpu_mode == "protected":
            known = self.object_map.selector_for(address) if self.object_map is not None else None
            if known is not None:
                return known
            return cs, (address - self._cs_base(regs)) & 0xFFFFFFFF
        offset = address - cs * 16
        if 0 <= offset <= 0xFFFF:
            return cs, offset
        return (address >> 4) & 0xFFFF, address & 0xF

    def _write_registers(self, changes: dict[str, int]) -> str:
        """Write core registers given as gdb values (eip as a gdb address); "OK" or an error."""
        if not changes:
            return "OK"
        from .target import eip_for_linear  # noqa: PLC0415

        writes = dict(changes)
        try:
            if any(writes.get(name, 0) > 0xFFFF for name in ("cs", "ss", "ds", "es", "fs", "gs")):
                return "E01"
            if "eip" in writes:
                regs = self._registers()
                cs = writes.get("cs", _hex(regs.segments["cs"]))
                writes["eip"] = eip_for_linear(self._runtime(writes["eip"]), regs.cpu_mode, cs,
                                               self._cs_base(regs, cs))
            self.client.call("state.set_registers", {"session_id": self.session_id, "registers": writes})
        except Exception as error:  # noqa: BLE001 - no register writes in this build, or a refused selector
            log.debug("register write %s failed: %s", changes, error)
            return "E01"
        return "OK"

    # ---- packet I/O ----------------------------------------------------------------------

    def _read_byte(self) -> int | None:
        if not self._buffer:
            data = self._conn.recv(4096)
            if not data:
                return None
            self._buffer = data
        b, self._buffer = self._buffer[0], self._buffer[1:]
        return b

    def _read_packet(self) -> str | None:
        """Return the next packet body, or "\\x03" for an interrupt, or None at EOF."""
        while True:
            b = self._read_byte()
            if b is None:
                return None
            if b == 0x03:
                return "\x03"
            if b == ord("$"):
                break
        body = bytearray()
        while True:
            b = self._read_byte()
            if b is None:
                return None
            if b == ord("#"):
                break
            body.append(b)
        c1, c2 = self._read_byte(), self._read_byte()
        if c1 is None or c2 is None:
            return None
        if not self.no_ack:
            ok = int(bytes((c1, c2)), 16) == checksum(bytes(body))
            self._conn.sendall(b"+" if ok else b"-")
            if not ok:
                return self._read_packet()
        return body.decode("latin-1")

    def _send(self, body: str | bytes) -> None:
        data = body.encode("latin-1") if isinstance(body, str) else body
        packet = b"$" + data + b"#" + f"{checksum(data):02x}".encode()
        while True:
            self._conn.sendall(packet)
            if self.no_ack:
                return
            ack = self._read_byte()
            if ack is None or ack == ord("+"):
                return
            if ack == 0x03:      # interrupt while waiting for an ack: nothing is running
                continue
            if ack != ord("-"):
                self._buffer = bytes((ack,)) + self._buffer
                return

    def _interrupt_pending(self) -> bool:
        if self._buffer:
            if self._buffer[0] == 0x03:
                self._buffer = self._buffer[1:]
                return True
            return False
        readable, _, _ = select.select([self._conn], [], [], 0)
        if not readable:
            return False
        data = self._conn.recv(4096)
        if not data:
            raise ConnectionError("gdb disconnected while the target was running")
        if data[0] == 0x03:
            self._buffer = data[1:]
            return True
        self._buffer = data
        return False

    # ---- execution -----------------------------------------------------------------------

    def _stop_reply(self, session: Any, signal: int = SIGTRAP) -> str:
        if session.state not in ("stopped", "running"):
            return "W00"
        reason = session.stop_reason
        if reason is not None and reason.breakpoint_id in self.watch_ids:
            return f"T{signal:02x}watch:{self.watch_ids[reason.breakpoint_id]:x};thread:1;"
        return f"T{signal:02x}thread:1;"

    def _announce_stop(self, session: Any) -> None:
        """With symbols loaded, tell gdb's console where the program stopped."""
        if self.symbols is None or session.state != "stopped":
            return
        pc = self._static(self._linear_pc(self._registers()))
        where = self.symbols.describe(pc)
        text = f"stopped at 0x{pc:x}" + (f" <{where}>" if where else "")
        reason = session.stop_reason
        if reason is not None and reason.breakpoint_id in self.watch_ids:
            watched = self.watch_ids[reason.breakpoint_id]
            name = self.symbols.describe(watched)
            text += f", watched 0x{watched:x}" + (f" <{name}>" if name else "") + " changed"
        self._console(text + "\n")

    def _continue(self) -> str:
        op = self.client.continue_(self.session_id)
        while True:
            result = self.client.wait(self.session_id, op.id, timeout_ms=WAIT_SLICE_MS)
            if not result.running:
                self._announce_stop(result.session)
                return self._stop_reply(result.session)
            if self._interrupt_pending():
                pause = self.client.pause(self.session_id)
                while True:
                    result = self.client.wait(self.session_id, pause.id, timeout_ms=1000)
                    if not result.running:
                        self._announce_stop(result.session)
                        return self._stop_reply(result.session, SIGINT)

    def _step(self) -> str:
        session, _ = self.client.step(self.session_id, "into")
        return self._stop_reply(session)

    # ---- breakpoints ---------------------------------------------------------------------

    def _insert(self, kind: str, address: int, length: int) -> str:
        key = (kind, address, length)
        if key in self.breakpoints:
            return "OK"
        if kind in ("0", "1"):
            seg, off = self._linear_to_segmented(self._runtime(address))
            bp = self.client.create_execution_breakpoint(self.session_id, seg, off)
            self.breakpoints[key] = [bp.id]
            return "OK"
        if kind == "2":
            ids = []
            for i in range(max(1, length)):
                bp = self.client.create_breakpoint(
                    self.session_id, "memory_change", self.memory_address.linear(self._runtime(address + i)))
                ids.append(bp.id)
                self.watch_ids[bp.id] = address
            self.breakpoints[key] = ids
            return "OK"
        return ""  # read/access watchpoints: not supported by the agent

    def _remove(self, kind: str, address: int, length: int) -> str:
        ids = self.breakpoints.pop((kind, address, length), None)
        if ids is None:
            return "OK" if kind in ("0", "1", "2") else ""
        for bp_id in ids:
            self.client.delete_breakpoint(self.session_id, bp_id)
            self.watch_ids.pop(bp_id, None)
        return "OK"

    # ---- monitor commands ------------------------------------------------------------------

    def _console(self, text: str) -> None:
        self._send("O" + text.encode("latin-1").hex())

    def _monitor(self, command: str) -> str:
        words = shlex.split(command)
        if not words or words[0] == "help":
            self._console("monitor snapshot <path>   save guest RAM and registers to a .dbxsnap file\n"
                          "monitor objects           show the static -> runtime object map, if any\n"
                          "monitor sym <name|addr>   look up a symbol, or the symbol at an address\n")
            return "OK"
        if words[0] == "sym" and len(words) >= 2:
            if self.symbols is None:
                self._console("no symbols loaded (start the adapter with --symbols)\n")
                return "E01"
            query = " ".join(words[1:])
            try:
                address = self.symbols.resolve(query)
            except KeyError as error:
                self._console(f"{error.args[0]}\n")
                return "E01"
            self._console(f"0x{address:x} <{self.symbols.describe(address) or '?'}>\n")
            return "OK"
        if words[0] == "objects":
            self._console((self.object_map.describe() if self.object_map else "no object map loaded") + "\n")
            return "OK"
        if words[0] == "snapshot" and len(words) == 2:
            from .snapshot import take  # noqa: PLC0415

            try:
                snap = take(self.client, self.session_id, self.memory_address, self.memory_size,
                            source=f"gdb monitor snapshot at eip 0x{self._linear_pc(self._registers()):x}")
                path = snap.save(words[1])
            except Exception as error:  # noqa: BLE001
                self._console(f"snapshot failed: {error}\n")
                return "E01"
            self._console(f"saved {len(snap.memory)} bytes of RAM to {path}\n")
            return "OK"
        self._console(f"unknown monitor command: {command}\n")
        return "E01"

    # ---- request dispatch ----------------------------------------------------------------

    def handle(self, packet: str) -> str | None:  # noqa: C901 - flat protocol dispatch
        if packet == "\x03":
            return None  # interrupt while already stopped: nothing to do
        cmd = packet[:1]
        if packet.startswith("qSupported"):
            return "PacketSize=4000;qXfer:features:read+;QStartNoAckMode+;swbreak-;hwbreak+"
        if packet == "QStartNoAckMode":
            self._send("OK")
            self.no_ack = True
            return None
        if packet.startswith("qXfer:features:read:target.xml:"):
            offset, length = (int(x, 16) for x in packet.rsplit(":", 1)[1].split(","))
            chunk = TARGET_XML.encode()[offset:offset + length]
            more = offset + length < len(TARGET_XML.encode())
            return (b"m" if more else b"l") + escape_binary(chunk)
        if packet == "?":
            return self._stop_reply(self.client.status(self.session_id))
        if packet == "qAttached":
            return "1"
        if packet == "qC":
            return "QC1"
        if packet == "qfThreadInfo":
            return "m1"
        if packet == "qsThreadInfo":
            return "l"
        if cmd in ("H", "T"):
            return "OK"
        if packet == "g":
            values = self._register_values(self._registers())
            return "".join(le_hex(v, 4) for v in values) + "".join("xx" * size for _, size in X87_REGS)
        if cmd == "p":
            number = int(packet[1:], 16)
            if number < len(CORE_REGS):
                return le_hex(self._register_values(self._registers())[number], 4)
            index = number - len(CORE_REGS)
            if index < len(X87_REGS):
                return "xx" * X87_REGS[index][1]
            return "E45"
        if cmd == "P":
            number_text, value_text = packet[1:].split("=", 1)
            number = int(number_text, 16)
            if number >= len(CORE_REGS) or len(value_text) != 8:
                return "E01"
            return self._write_registers({CORE_REGS[number]: int.from_bytes(bytes.fromhex(value_text), "little")})
        if cmd == "G":
            body = packet[1:]
            if len(body) < 8 * len(CORE_REGS):
                return "E01"
            new = [int.from_bytes(bytes.fromhex(body[8 * i:8 * i + 8]), "little") for i in range(len(CORE_REGS))]
            old = self._register_values(self._registers())
            return self._write_registers({CORE_REGS[i]: new[i] for i in range(len(CORE_REGS)) if new[i] != old[i]})
        if cmd == "m":
            address, length = (int(x, 16) for x in packet[1:].split(","))
            try:
                data = self.client.read_memory(self.session_id, self.memory_address.linear(self._runtime(address)),
                                               length).data
            except Exception as error:  # noqa: BLE001 - any agent refusal is an unreadable range
                log.debug("m %x,%x failed: %s", address, length, error)
                return "E14"
            return data.hex()
        if cmd == "M":
            spec, payload = packet[1:].split(":", 1)
            address, length = (int(x, 16) for x in spec.split(","))
            data = bytes.fromhex(payload)
            if len(data) != length:
                return "E01"
            if length == 0:
                return "OK"
            try:
                self.client.write_memory(self.session_id, self.memory_address.linear(self._runtime(address)), data)
            except Exception as error:  # noqa: BLE001
                log.debug("M %x,%x failed: %s", address, length, error)
                return "E14"
            return "OK"
        if cmd in ("c", "s"):
            if len(packet) > 1:
                reply = self._write_registers({"eip": int(packet[1:], 16)})
                if reply != "OK":
                    return reply
            return self._continue() if cmd == "c" else self._step()
        if cmd in ("Z", "z"):
            kind, address, length = packet[1:].split(",")[:3]
            address_i, length_i = int(address, 16), int(length.split(";")[0], 16)
            try:
                if cmd == "Z":
                    return self._insert(kind, address_i, length_i)
                return self._remove(kind, address_i, length_i)
            except Exception as error:  # noqa: BLE001
                log.debug("%s failed: %s", packet, error)
                return "E0e"
        if packet.startswith("qRcmd,"):
            return self._monitor(bytes.fromhex(packet[6:]).decode("latin-1"))
        if cmd == "k":
            if self.on_kill:
                self.on_kill()
            return None
        if cmd == "D":
            self._send("OK")
            try:
                self.client.continue_(self.session_id)
            except Exception:  # noqa: BLE001 - detaching from an exited target is fine
                pass
            raise ConnectionAbortedError("detached")
        return ""  # unsupported packet

    def serve(self, conn: socket.socket) -> None:
        self._conn = conn
        while True:
            packet = self._read_packet()
            if packet is None:
                return
            log.debug("<- %r", packet)
            try:
                reply = self.handle(packet)
            except ConnectionAbortedError:
                return
            if packet.startswith("k"):
                return
            if reply is not None:
                log.debug("-> %r", reply[:120])
                self._send(reply)


def listen(host: str, port: int) -> socket.socket:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port))
    server.listen(1)
    return server
