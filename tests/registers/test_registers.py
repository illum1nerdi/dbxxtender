"""Register write test: Target.set_registers, gdb `set $reg` / `jump`, and MCP `dos_set_registers`.

    python3 tests/registers/test_registers.py              # offline: a fake agent client
    python3 tests/registers/test_registers.py <tree>       # also live, with a DOSBox-X build whose
                                                           # agent has state.set_registers

Live, a real-mode .COM program (tests/programs/regs.asm) has one block per check: a written EAX is
stored, a written EIP reaches a block the program never runs by itself, a written carry flag
decides an ADC, and a written DS moves a store. PM32.COM (tests/programs/pm32.asm) checks
protected mode: selectors that do not load are refused and change nothing, a written EDI moves
the loop's counter. Real gdb then writes registers and jumps through the adapter, and MCP writes
them by name. Exit code 0 means every check passed.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from dbxxtender.gdbstub import CORE_REGS, GdbServer  # noqa: E402
from dbxxtender.target import Target, eip_for_linear  # noqa: E402

failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + ("" if ok or not detail else f": {detail}"), flush=True)
    if not ok:
        failures.append(name)


def raises(exception: type, function, *args) -> bool:
    try:
        function(*args)
    except exception:
        return True
    return False


# ---- offline --------------------------------------------------------------------------------

class FakeClient:
    """Registers in a dict; state.set_registers writes them, as the agent would in real mode."""

    def __init__(self, writable: bool = True, cpu_mode: str = "real") -> None:
        self.writable = writable
        self.cpu_mode = cpu_mode
        self.regs = {name: 0 for name in CORE_REGS}
        self.regs.update(cs=0x1000, eip=0x100, eflags=0x202, eax=0xAAAA5555)
        self.writes: list[dict] = []

    def capabilities(self) -> dict:
        return {"registers": {"write": True}} if self.writable else {}

    def get_registers(self, session_id: str):
        r = self.regs
        return SimpleNamespace(
            general={n: f"0x{r[n]:08X}" for n in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp")},
            segments={n: f"0x{r[n]:04X}" for n in ("cs", "ds", "es", "fs", "gs", "ss")},
            instruction_pointer=f"0x{r['eip']:08X}", flags=f"0x{r['eflags']:08X}", cpu_mode=self.cpu_mode)

    def call(self, method: str, params: dict) -> dict:
        if method != "state.set_registers" or not self.writable:
            raise RuntimeError(f"Method not found: {method}")
        self.writes.append(dict(params["registers"]))
        self.regs.update(params["registers"])
        return {}


def offline_checks() -> None:
    client = FakeClient()
    target = Target(client, "ses-1", None)
    after = target.set_registers({"AX": "0xbeef", "ebx": 7, "ds": "0x2000"})
    check("Target writes 16-bit parts into the 32-bit register", after["eax"] == 0xAAAABEEF, hex(after["eax"]))
    check("Target sends whole registers to the agent", client.writes[-1] == {"eax": 0xAAAABEEF, "ebx": 7, "ds": 0x2000},
          str(client.writes[-1]))
    target.set_registers({"ah": 0x12, "al": 0x34})
    check("high and low bytes merge", client.regs["eax"] == 0xAAAA1234, hex(client.regs["eax"]))
    target.set_registers({"pc": 0x10120})
    check("pc becomes EIP for the current CS", client.regs["eip"] == 0x120, hex(client.regs["eip"]))
    target.set_registers({"cs": 0x2000, "pc": "0x20010"})
    check("pc uses a CS written in the same call", (client.regs["cs"], client.regs["eip"]) == (0x2000, 0x10))
    check("pc outside the code segment is refused", raises(ValueError, target.set_registers, {"pc": 0x40000}))
    check("unknown register names are refused", raises(ValueError, target.set_registers, {"xmm0": 1}))
    check("values that do not fit are refused", raises(ValueError, target.set_registers, {"ds": 0x10000}) and
          raises(ValueError, target.set_registers, {"al": 0x100}) and
          raises(ValueError, target.set_registers, {"eax": -1}))
    check("pc and eip together are refused", raises(ValueError, target.set_registers, {"pc": 0x20010, "ip": 1}))
    check("a register and its part together are refused", raises(ValueError, target.set_registers, {"eax": 1, "al": 2}))
    check("eip_for_linear in protected mode subtracts the code base",
          eip_for_linear(0x1234, "protected", 8, 0x1000) == 0x234)
    check("a build without register writes says so",
          raises(RuntimeError, Target(FakeClient(writable=False), "ses-1", None).set_registers, {"eax": 1}))

    # gdb adapter packets
    client = FakeClient()
    server = GdbServer(client, "ses-1", None)
    check("gdb P writes one register", server.handle("P0=78563412") == "OK" and client.regs["eax"] == 0x12345678)
    check("gdb P on eip takes a linear address", server.handle("P8=30010100") == "OK" and client.regs["eip"] == 0x130,
          hex(client.regs["eip"]))
    check("gdb P outside the code segment is refused", server.handle("P8=00000500").startswith("E"))
    check("gdb P on an x87 register is refused", server.handle("P10=00000000").startswith("E"))
    check("gdb P on a segment takes 16 bits", server.handle("Pc=00000100").startswith("E") and
          server.handle("Pc=34120000") == "OK" and client.regs["ds"] == 0x1234)
    regs = server.handle("g")
    changed = regs[:8] + "01000000" + regs[16:]   # ecx = 1, everything else as read
    client.writes.clear()
    check("gdb G writes only the registers that changed", server.handle("G" + changed) == "OK" and
          client.writes == [{"ecx": 1}], str(client.writes))
    client.regs["eip"] = 0x100
    server._continue = lambda: "S05"   # noqa: SLF001 - no target to resume
    check("gdb c ADDR moves eip first", server.handle("c10140") == "S05" and client.regs["eip"] == 0x140)
    check("gdb refuses register writes on a build without them",
          GdbServer(FakeClient(writable=False), "ses-1", None).handle("P0=00000000").startswith("E"))


# ---- live: real mode ------------------------------------------------------------------------

def real_mode_checks(tree: Path, runtime: Path, work: Path) -> None:
    from dbxxtender.launcher import HeadlessDosbox  # noqa: PLC0415

    box = HeadlessDosbox(tree, runtime, scratch=work / "real")
    with box.start():
        session = box.client.start("REGS.COM")
        target = Target(box.client, session.id, box.agent.MemoryAddress)
        check("the agent offers register writes", target.registers_writable())
        regs = target.registers()
        cs, base = regs["cs"], regs["cs"] * 16
        check("stopped at the COM entry", regs["eip"] == 0x100, hex(regs["eip"]))

        def word(offset: int, size: int = 2) -> int:
            return int.from_bytes(target.read(base + offset, size), "little")

        after = target.set_registers({"eax": 0x11223344})
        check("set_registers returns the new value", after["eax"] == 0x11223344, hex(after["eax"]))
        target.step(1)
        check("the program stores the written EAX", word(0x200, 4) == 0x11223344, hex(word(0x200, 4)))

        hang = target.add_breakpoint(base + 0x150)
        target.set_registers({"pc": base + 0x120})
        stop = target.run(10000)
        check("a written EIP runs the block the program skips", word(0x204) == 2 and
              stop.get("breakpoint_id") == hang, f"path={word(0x204)} stop={stop}")

        for carry in (1, 0):
            flags = target.registers()["eflags"]
            target.set_registers({"pc": base + 0x130, "eflags": (flags & ~1) | carry})
            target.run(10000)
            check(f"a written carry flag ({carry}) decides the ADC", word(0x206) == carry, hex(word(0x206)))

        target.set_registers({"eax": 0xAAAA5555})
        after = target.set_registers({"pc": base + 0x140, "ds": cs + 0x40, "ax": 0xBEEF})
        check("writing AX keeps the top of EAX", after["eax"] == 0xAAAABEEF, hex(after["eax"]))
        target.run(10000)
        check("a written DS moves the program's store", word(0x410) == 0xBEEF, hex(word(0x410)))
        check("a bad name is refused before the agent", raises(ValueError, target.set_registers, {"ax": 1, "xx": 2}))


# ---- live: protected mode -------------------------------------------------------------------

def protected_mode_checks(tree: Path, runtime: Path, work: Path) -> None:
    from dbxxtender.launcher import HeadlessDosbox  # noqa: PLC0415

    box = HeadlessDosbox(tree, runtime, scratch=work / "pm")
    with box.start():
        session = box.client.start("PM32.COM")
        target = Target(box.client, session.id, box.agent.MemoryAddress)
        base = target.registers()["cs"] * 16
        target.add_breakpoint(base + 0x310)
        target.run(10000)
        regs = target.registers()
        check("stopped in the 32-bit loop", regs["cpu_mode"] == "protected" and regs["cs"] == 8, str(regs))

        def refused(values: dict) -> bool:
            before = target.registers()
            try:
                target.set_registers(values)
            except Exception as error:  # noqa: BLE001 - the agent's refusal comes back as an RPC error
                print(f"  refused {values}: {error}")
                return target.registers() == before
            return False

        check("a selector beyond the GDT is refused, and the EAX in the same call is not written",
              refused({"eax": 5, "ds": 0x18}))
        check("a code segment cannot be the stack", refused({"ss": 0x08}))
        check("a data segment cannot be CS", refused({"cs": 0x10}))
        check("a null CS is refused", refused({"cs": 0x00}))
        after = target.set_registers({"ds": 0x08})
        check("a readable code segment loads into DS", after["ds"] == 8)
        target.set_registers({"ds": 0x10, "cs": 0x08})
        target.write(base + 0x600, bytes(4))
        target.set_registers({"edi": base + 0x600})
        target.step(2)
        check("a written EDI moves the loop's counter", int.from_bytes(target.read(base + 0x600, 4), "little") == 1 and
              target.registers()["eax"] == 1, target.read(base + 0x600, 4).hex())
        before = target.registers()["eflags"]
        target.set_registers({"eflags": before | 0x20000})   # VM: must not switch to virtual 8086 mode
        check("eflags writes cannot set VM", target.registers()["cpu_mode"] == "protected")


# ---- live: gdb ------------------------------------------------------------------------------

GDB_SCRIPT = """set pagination off
set confirm off
target remote 127.0.0.1:{port}
set $base = $cs * 16
break *($base + 0x310)
continue
set $eax = 0x12345678
printf "EAX %x\\n", $eax
set *(unsigned int *)($base + 0x600) = 0
set $edi = $base + 0x600
stepi
stepi
printf "MOVED %x EAX2 %x\\n", *(unsigned int *)($base + 0x600), $eax
set $pc = $base + 0x340
printf "PC %x\\n", $pc - $base
stepi
printf "AFTER %x\\n", $pc - $base
set $eax = 0
jump *($base + 0x310)
printf "JUMPED %x\\n", $pc - $base
printf "DS %x\\n", $ds
python
try:
    gdb.execute("set $ds = 0x18")
except gdb.error as error:
    print("DSERR", error)
end
printf "DS2 %x\\n", $ds
delete
kill
"""


def gdb_checks(tree: Path, runtime: Path, work: Path) -> None:
    gdb = os.environ.get("GDB", "gdb")
    proc = subprocess.Popen(
        [sys.executable, "-m", "dbxxtender", "gdb", "--dosbox-tree", str(tree), "--dir", str(runtime),
         "--program", "PM32.COM", "--port", "0"],
        cwd=str(REPO), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        env=dict(os.environ, PYTHONPATH=str(REPO)))
    port = None
    deadline = time.time() + 60
    while time.time() < deadline and port is None:
        line = proc.stdout.readline()
        if not line:
            break
        match = re.search(r"gdb remote on [\d.]+:(\d+)", line)
        port = int(match.group(1)) if match else None
    if port is None:
        proc.kill()
        check("gdb adapter starts", False)
        return
    script = work / "regs.gdb"
    script.write_text(GDB_SCRIPT.format(port=port))
    result = subprocess.run([gdb, "-batch", "-nx", "-x", str(script)], capture_output=True, text=True, timeout=180)
    output = result.stdout + result.stderr
    print(output, flush=True)
    try:
        proc.communicate(timeout=20)
    except subprocess.TimeoutExpired:
        proc.kill()

    def value(pattern: str) -> int | None:
        match = re.search(pattern, output)
        return int(match.group(1), 16) if match else None

    check("gdb set $eax", value(r"EAX (\w+)") == 0x12345678, output[-300:])
    check("gdb set $edi moves the loop's counter", value(r"MOVED (\w+)") == 1 and value(r"EAX2 (\w+)") == 1)
    check("gdb set $pc", value(r"PC (\w+)") == 0x340)
    check("execution continues at the new pc", value(r"AFTER (\w+)") == 0x345, str(value(r"AFTER (\w+)")))
    check("gdb jump runs from the new address to the breakpoint", value(r"JUMPED (\w+)") == 0x310 and
          "Breakpoint 1" in output.split("JUMPED")[0].split("Continuing at")[-1], output[-600:])
    check("gdb reports a selector that does not load and keeps the old one", "DSERR" in output and
          value(r"DS2 (\w+)") == value(r"DS (\w+)") == 0x10, output[-300:])


# ---- live: MCP ------------------------------------------------------------------------------

def mcp_checks(tree: Path, runtime: Path) -> None:
    from dbxxtender.mcp_server import DosDebugServer  # noqa: PLC0415

    server = DosDebugServer(tree)
    next_id = [0]

    def call(tool: str, **arguments) -> tuple[bool, object]:
        next_id[0] += 1
        reply = server.handle({"jsonrpc": "2.0", "id": next_id[0], "method": "tools/call",
                               "params": {"name": tool, "arguments": arguments}})
        result = reply["result"]
        return not result["isError"], (result.get("structuredContent") or result["content"][0]["text"])

    try:
        ok, started = call("dos_start", dir=str(runtime), program="REGS.COM")
        check("MCP dos_start", ok, str(started)[:200])
        ok, regs = call("dos_registers")
        base = regs["cs"] * 16 if ok else 0
        ok, regs = call("dos_set_registers", registers={"eax": "0x0badf00d", "pc": hex(base + 0x120)})
        check("MCP dos_set_registers returns the registers", ok and regs["eax"] == 0x0BADF00D and
              regs["pc_linear"] == base + 0x120, str(regs)[:300])
        call("dos_break", address=hex(base + 0x150))
        call("dos_run", timeout_ms=10000)
        ok, data = call("dos_read_memory", address=hex(base + 0x204), length=2)
        check("MCP: the program ran from the written pc", ok and data["hex"] == "0200", str(data))
        ok, error = call("dos_set_registers", registers={"bogus": 1})
        check("MCP reports a bad register name as a tool error", not ok and "bogus" in str(error), str(error))
    finally:
        call("dos_stop")


def main() -> int:
    offline_checks()
    if len(sys.argv) > 1:
        tree = Path(sys.argv[1]).resolve()
        work = Path(tempfile.mkdtemp(prefix="dbxx-regs-"))
        runtime = work / "runtime"
        runtime.mkdir()
        for name, source in (("REGS.COM", "regs.asm"), ("PM32.COM", "pm32.asm")):
            subprocess.run(["nasm", "-f", "bin", "-o", str(runtime / name),
                            str(REPO / "tests" / "programs" / source)], check=True)
        real_mode_checks(tree, runtime, work)
        protected_mode_checks(tree, runtime, work)
        gdb_checks(tree, runtime, work)
        mcp_checks(tree, runtime)
    print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
