"""Headless smoke test: drive DOSBox-X's RPC debugger agent with no person watching.

Usage: python3 smoke.py <dosbox-x source tree> <runtime dir with HELLO.COM> <scratch dir>
(normally run through tests/smoke/run.sh, which assembles HELLO.COM first)
Exit code 0 means every check passed.
"""
import os
import subprocess
import sys
import time
from pathlib import Path

tree, runtime, scratch = (Path(p).resolve() for p in sys.argv[1:4])
sys.path.insert(0, str(tree / "client" / "python"))
from dosbox_agent import AgentClient, MemoryAddress  # noqa: E402

scratch.mkdir(parents=True, exist_ok=True)
sock = scratch / "agent.sock"
env_file = scratch / "agent.env"
env_file.write_text(
    "transport=unix_socket\n"
    f"endpoint={sock}\n"
    f"dosbox_executable={tree / 'src' / 'dosbox-x'}\n"
    f"dosbox_workdir={runtime}\n"
    "profile=production\n"
    "request_timeout_ms=10000\n"
    "max_message_bytes=1048576\n"
    "max_memory_read_bytes=65536\n"
    "max_trace_events=10000\n"
)
conf = scratch / "dosbox.conf"
conf.write_text("[sdl]\nautolock=false\n[dosbox]\ndebugger headless=true\n[cpu]\ncycles=max\n")

env = dict(os.environ, SDL_VIDEODRIVER="dummy", SDL_AUDIODRIVER="dummy")
log = open(scratch / "dosbox.log", "w")
proc = subprocess.Popen(
    [str(tree / "src" / "dosbox-x"), "-conf", str(conf), "--agent-config", str(env_file),
     "-nopromptquit"],
    stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, env=env, cwd=str(scratch))

failures = []


def h(v):
    return v if isinstance(v, int) else int(str(v), 16 if not str(v).startswith("0x") else 0)



def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""))
    if not ok:
        failures.append(name)


try:
    deadline = time.time() + 30
    while not sock.exists() and time.time() < deadline:
        if proc.poll() is not None:
            break
        time.sleep(0.1)
    check("agent socket appears", sock.exists(), f"exit={proc.poll()}")
    with AgentClient.from_config(env_file) as agent:
        caps = agent.capabilities()
        check("capabilities", bool(caps))
        session = agent.start("HELLO.COM", mount_path=runtime)
        check("stopped at entry", session.state == "stopped", f"{session.state}/{session.stop_reason}")
        regs = agent.get_registers(session.id)
        check("entry IP is 0100", h(regs.instruction_pointer) == 0x100, regs.instruction_pointer)
        cs = h(regs.segments["cs"])
        for _ in range(3):
            session, regs = agent.step(session.id, "into")
        check("3 steps reach IP 0109", h(regs.instruction_pointer) == 0x109, regs.instruction_pointer)
        check("CX=3 after mov", h(regs.general["ecx"]) == 3,
              str(regs.general.get("ecx")))
        bp = agent.create_execution_breakpoint(session.id, cs, 0x110)
        op = agent.continue_(session.id)
        result = agent.wait(session.id, op.id, timeout_ms=10000)
        regs = agent.get_registers(session.id)
        check("breakpoint hit at 0110", h(regs.instruction_pointer) == 0x110, regs.instruction_pointer)
        mem = agent.read_memory(session.id, MemoryAddress.segmented(cs, 0x11C), 2)
        counter = int.from_bytes(mem.data, "little")
        check("loop counter in memory is 3", counter == 3, str(counter))
        stop = agent.stop(session.id)
        waited = agent.wait(session.id, stop.id, timeout_ms=10000)
        check("session stops", not waited.running)
finally:
    proc.kill()
    proc.wait()
    log.close()

print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
sys.exit(1 if failures else 0)
