"""Headless GDB adapter test: real gdb, and a raw protocol client, drive PM32.COM in 32-bit
protected mode through dbxxtender's GDB server. No person and no display needed.

Usage: python3 tests/gdb/test_gdb.py <dosbox-x tree>
Needs gdb (or $GDB) and nasm on PATH. Exit code 0 means every check passed.
"""
from __future__ import annotations

import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
TREE = Path(sys.argv[1]).resolve()
failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""), flush=True)
    if not ok:
        failures.append(name)


def start_adapter(runtime: Path) -> tuple[subprocess.Popen, int]:
    proc = subprocess.Popen(
        [sys.executable, "-m", "dbxxtender", "gdb", "--dosbox-tree", str(TREE), "--dir", str(runtime),
         "--program", "PM32.COM", "--port", "0"],
        cwd=str(REPO), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        env=dict(os.environ, PYTHONPATH=str(REPO)))
    deadline = time.time() + 60
    while time.time() < deadline:
        line = proc.stdout.readline()
        if not line:
            break
        print("adapter:", line.rstrip(), flush=True)
        match = re.search(r"gdb remote on [\d.]+:(\d+)", line)
        if match:
            return proc, int(match.group(1))
    proc.kill()
    raise RuntimeError("adapter did not report a port")


def finish_adapter(proc: subprocess.Popen) -> None:
    try:
        out, _ = proc.communicate(timeout=20)
        for line in (out or "").splitlines():
            print("adapter:", line, flush=True)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        check("adapter exits after gdb kills the target", False)


GDB_SCRIPT = """set pagination off
set confirm off
target remote 127.0.0.1:{port}
printf "ENTRY pc=%x cs=%x\\n", $pc, $cs
set $base = $cs * 16
break *($base + 0x310)
continue
printf "BP pc=%x cs=%x base=%x\\n", $pc, $cs, $base
printf "MARKER %x\\n", *(unsigned int *)($base + 0x504)
printf "EDI %x\\n", $edi
printf "COUNTER %x\\n", *(unsigned int *)($base + 0x500)
monitor snapshot {snap}
stepi
printf "STEP pc=%x\\n", $pc
x/i $pc
delete
watch *(unsigned int *)($base + 0x500)
continue
printf "WATCH pc=%x counter=%x\\n", $pc, *(unsigned int *)($base + 0x500)
delete
kill
"""


def run_gdb(runtime: Path, scratch: Path) -> None:
    proc, port = start_adapter(runtime)
    script = scratch / "commands.gdb"
    snap = scratch / "at_breakpoint.dbxsnap"
    script.write_text(GDB_SCRIPT.format(port=port, snap=snap.as_posix()))
    result = subprocess.run([os.environ.get("GDB", "gdb"), "-batch", "-nx", "-x", str(script)], capture_output=True, text=True,
                            timeout=120)
    output = result.stdout + result.stderr
    print(output, flush=True)
    finish_adapter(proc)

    def value(pattern: str) -> int | None:
        match = re.search(pattern, output)
        return int(match.group(1), 16) if match else None

    entry_pc, entry_cs = value(r"ENTRY pc=(\w+)"), value(r"ENTRY pc=\w+ cs=(\w+)")
    check("gdb connects and reads registers at entry", entry_pc is not None and entry_cs is not None)
    base = (entry_cs or 0) * 16
    check("entry pc is the linear COM entry (cs*16+0x100)", entry_pc == base + 0x100, f"{entry_pc}")
    check("breakpoint hit at the 32-bit loop", value(r"BP pc=(\w+)") == base + 0x310)
    check("protected-mode CS is the flat code selector", value(r"BP pc=\w+ cs=(\w+)") == 0x8)
    check("memory read: marker written by 32-bit code", value(r"MARKER (\w+)") == 0xC0DE0032)
    check("edi points at the counter", value(r"EDI (\w+)") == base + 0x500)
    sys.path.insert(0, str(REPO))
    from dbxxtender import snapshot  # noqa: PLC0415

    check("monitor snapshot reports success", "saved " in output and str(snap) in output)
    if snap.exists():
        taken = snapshot.load(snap)
        in_file = int.from_bytes(taken.read(base + 0x500, 4), "little")
        check("monitor snapshot holds the counter gdb read", in_file == value(r"COUNTER (\w+)"), f"{in_file}")
        check("monitor snapshot holds the breakpoint eip", int(taken.registers.get("eip", "0"), 16) == base + 0x310, str(taken.registers.get("eip")))
    else:
        check("monitor snapshot file written", False, str(snap))
    check("stepi advances one 2-byte instruction", value(r"STEP pc=(\w+)") == base + 0x312)
    check("gdb disassembles 32-bit code", "mov    (%edi),%eax" in output, "x/i")
    check("hardware watchpoint reported", "Hardware watchpoint" in output and "New value" in output)
    check("watchpoint stops inside the loop", (value(r"WATCH pc=(\w+)") or 0) - base in range(0x310, 0x318))


class RawClient:
    """Just enough of the GDB protocol to test what gdb's batch mode cannot: Ctrl-C."""

    def __init__(self, port: int) -> None:
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=30)
        self.buffer = b""

    def _read_reply(self) -> str:
        while True:
            start = self.buffer.find(b"$")
            end = self.buffer.find(b"#", start + 1) if start >= 0 else -1
            if start >= 0 and end >= 0 and len(self.buffer) >= end + 3:
                body = self.buffer[start + 1:end]
                self.buffer = self.buffer[end + 3:]
                self.sock.sendall(b"+")
                return body.decode("latin-1")
            self.buffer += self.sock.recv(4096)

    def request(self, body: str) -> str:
        data = body.encode()
        self.sock.sendall(b"$" + data + b"#" + f"{sum(data) & 0xFF:02x}".encode())
        return self._read_reply()

    def send_only(self, body: str) -> None:
        data = body.encode()
        self.sock.sendall(b"$" + data + b"#" + f"{sum(data) & 0xFF:02x}".encode())


def run_raw(runtime: Path) -> None:
    proc, port = start_adapter(runtime)
    client = RawClient(port)
    check("raw: stop status at entry", client.request("?").startswith("T05"))
    entry = client.request("g")
    base = int.from_bytes(bytes.fromhex(entry[10 * 8:11 * 8]), "little") * 16
    client.send_only("c")
    time.sleep(1.5)
    client.sock.sendall(b"\x03")
    reply = client._read_reply()
    check("raw: Ctrl-C interrupts a running target with SIGINT", reply.startswith("T02"), reply)
    regs = client.request("g")
    eip = int.from_bytes(bytes.fromhex(regs[8 * 8:9 * 8]), "little")
    cs = int.from_bytes(bytes.fromhex(regs[10 * 8:11 * 8]), "little")
    check("raw: interrupted inside the protected-mode loop", cs == 0x8 and eip - base in range(0x310, 0x316),
          f"cs={cs:x} eip={eip:x} base={base:x}")
    reply = client.request("P0=efbeadde")
    if reply == "OK":   # a build with the agent's register writes (tests/registers covers them)
        check("raw: register write lands", client.request("g")[:8] == "efbeadde")
    else:
        check("raw: register write is refused on a build without register writes", reply.startswith("E"), reply)
    client.send_only("k")
    client.sock.close()
    finish_adapter(proc)


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="dbxx-gdb-"))
    runtime = work / "runtime"
    runtime.mkdir()
    subprocess.run(["nasm", "-f", "bin", "-o", str(runtime / "PM32.COM"),
                    str(REPO / "tests" / "programs" / "pm32.asm")], check=True)
    run_gdb(runtime, work)
    run_raw(runtime)
    print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
