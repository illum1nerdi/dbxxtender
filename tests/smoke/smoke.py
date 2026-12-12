"""Headless smoke test: drive DOSBox-X's RPC debugger agent with no person watching.

Usage: python3 tests/smoke/smoke.py <dosbox-x tree>
Assembles HELLO.COM with nasm, starts DOSBox-X headless (Unix socket on Linux and macOS, named
pipe on Windows) and steps, breaks and reads memory through the agent's own Python client.
Exit code 0 means every check passed.
"""
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from dbxxtender.launcher import HeadlessDosbox  # noqa: E402

TREE = Path(sys.argv[1]).resolve()
failures = []


def h(v):
    return v if isinstance(v, int) else int(str(v), 16)


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""), flush=True)
    if not ok:
        failures.append(name)


work = Path(tempfile.mkdtemp(prefix="dbxx-smoke-"))
runtime = work / "runtime"
runtime.mkdir()
subprocess.run(["nasm", "-f", "bin", "-o", str(runtime / "HELLO.COM"), str(Path(__file__).with_name("hello.asm"))],
               check=True)

box = HeadlessDosbox(TREE, runtime, scratch=work / "dosbox")
try:
    box.start()
    agent, MemoryAddress = box.client, box.agent.MemoryAddress
    check("agent answers", bool(agent.capabilities()))
    # No mount_path: the client mounts the launcher's resolved workdir. On Windows a temp path can
    # hold an 8.3 short name, which the agent would not match against the configured workdir.
    session = agent.start("HELLO.COM")
    check("stopped at entry", session.state == "stopped", f"{session.state}/{session.stop_reason}")
    regs = agent.get_registers(session.id)
    check("entry IP is 0100", h(regs.instruction_pointer) == 0x100, regs.instruction_pointer)
    cs = h(regs.segments["cs"])
    for _ in range(3):
        session, regs = agent.step(session.id, "into")
    check("3 steps reach IP 0109", h(regs.instruction_pointer) == 0x109, regs.instruction_pointer)
    check("CX=3 after mov", h(regs.general["ecx"]) == 3, str(regs.general.get("ecx")))
    agent.create_execution_breakpoint(session.id, cs, 0x110)
    op = agent.continue_(session.id)
    agent.wait(session.id, op.id, timeout_ms=10000)
    regs = agent.get_registers(session.id)
    check("breakpoint hit at 0110", h(regs.instruction_pointer) == 0x110, regs.instruction_pointer)
    mem = agent.read_memory(session.id, MemoryAddress.segmented(cs, 0x11C), 2)
    counter = int.from_bytes(mem.data, "little")
    check("loop counter in memory is 3", counter == 3, str(counter))
    stop = agent.stop(session.id)
    waited = agent.wait(session.id, stop.id, timeout_ms=10000)
    check("session stops", not waited.running)
except Exception as error:  # noqa: BLE001 - report, then show the emulator log
    check("no exceptions", False, repr(error))
finally:
    box.close()

if failures:
    log = work / "dosbox" / "dosbox.log"
    if log.exists():
        print("--- DOSBox-X log (last 40 lines) ---")
        print("\n".join(log.read_text(errors="replace").splitlines()[-40:]))
print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
sys.exit(1 if failures else 0)
