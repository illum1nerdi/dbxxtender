"""Input test: scripted keys and mouse events reach DOS programs the way a user's would.

Usage: python3 tests/input/test_input.py <dosbox-x tree>
The key and mouse spec checks need no emulator. The live checks need a DOSBox-X build whose agent
has input.keyboard and input.mouse (agent.capabilities input); they assemble tests/programs/keys.asm
(raw scancodes and BIOS characters) and tests/programs/mouse.asm (INT 33h position, buttons and
motion counters) with nasm and drive them through the Python API, the CLI (`until --keys`,
`until --mouse`) and the MCP server (dos_keys, dos_mouse).
Exit code 0 means every check passed.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from dbxxtender import keys, mouse, sample  # noqa: E402
from dbxxtender.launcher import HeadlessDosbox  # noqa: E402
from dbxxtender.mcp_server import DosDebugServer  # noqa: E402
from dbxxtender.target import Target  # noqa: E402

failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""), flush=True)
    if not ok:
        failures.append(name)


def raises(function, *args) -> bool:
    try:
        function(*args)
    except Exception:  # noqa: BLE001
        return True
    return False


# ---- key specs (no emulator) ------------------------------------------------------------

def spec_checks() -> None:
    check("a name is a tap", keys.parse("f1") == [
        {"key": "f1", "action": "press", "delay_ms": 0}, {"key": "f1", "action": "release", "delay_ms": 50}])
    chord = keys.parse("ctrl+c", hold_ms=20)
    check("a chord presses in order and releases in reverse",
          [(e["key"], e["action"], e["delay_ms"]) for e in chord] ==
          [("lctrl", "press", 0), ("c", "press", 0), ("c", "release", 20), ("lctrl", "release", 0)], str(chord))
    events = keys.parse("a wait:100 b", gap_ms=10)
    check("wait adds to the next item's gap", events[2]["delay_ms"] == 110, str(events))
    events = keys.parse("gap:0 hold:5 +shift -shift x")
    check("press, release and settings", [(e["action"], e["delay_ms"]) for e in events] ==
          [("press", 0), ("release", 0), ("press", 0), ("release", 5)], str(events))
    text = keys.parse('"Hi" enter', gap_ms=0, hold_ms=1)
    check("quoted text types with shift", [(e["key"], e["action"]) for e in text] ==
          [("lshift", "press"), ("h", "press"), ("h", "release"), ("lshift", "release"),
           ("i", "press"), ("i", "release"), ("enter", "press"), ("enter", "release")], str(text))
    check("quoted text keeps spaces", [e["key"] for e in keys.parse("'a b'")][::2] == ["a", "space", "b"])
    check("\\n in text is enter", keys.parse('"x\\n"')[-1]["key"] == "enter")
    check("text_events matches a quoted spec", keys.text_events("Ok!") == keys.parse('"Ok!"'))
    check("aliases map to agent names", keys.key_name("Escape") == "esc" and keys.key_name("pgdn") == "pagedown")
    check("unknown keys are refused", raises(keys.parse, "nokey"))
    check("non-ASCII text is refused", raises(keys.parse, '"é"'))
    check("bad milliseconds are refused", raises(keys.parse, "wait:x") and raises(keys.parse, "hold:70000"))
    check("the agent's event limit is enforced", raises(keys.parse, "a " * 600))
    check("duration_ms adds the delays", keys.duration_ms(keys.parse("a b", gap_ms=10, hold_ms=5)) == 20)

    events = mouse.parse("move:40,-16 click wait:100 click:right", gap_ms=10, hold_ms=5)
    check("mouse spec: move and clicks", events == [
        {"action": "move", "dx": 40, "dy": -16, "delay_ms": 0},
        {"action": "press", "button": "left", "delay_ms": 10},
        {"action": "release", "button": "left", "delay_ms": 5},
        {"action": "press", "button": "right", "delay_ms": 110},
        {"action": "release", "button": "right", "delay_ms": 5}], str(events))
    drag = mouse.parse("gap:0 +left move:8,0 -left")
    check("mouse spec: a drag", [(e["action"], e.get("button")) for e in drag] ==
          [("press", "left"), ("move", None), ("release", "left")], str(drag))
    for bad in ("move:1", "move:a,b", "move:40000,0", "click:fourth", "+thumb", "wiggle", "wait:-1"):
        check(f"mouse spec refuses {bad!r}", raises(mouse.parse, bad))


# ---- live --------------------------------------------------------------------------------

# Scancodes (set 1) of '"Hi!" enter' with shift chords: make codes, then break codes (| 0x80).
EXPECTED_CODES = [0x2A, 0x23, 0xA3, 0xAA, 0x17, 0x97, 0x2A, 0x02, 0x82, 0xAA, 0x1C, 0x9C]


def program_layout(target: Target) -> dict[str, int]:
    """Linear addresses of the test program's data, found by its marker."""
    regs = target.registers()
    image = target.read(regs["cs"] * 16 + 0x100, 0x100)
    base = regs["cs"] * 16 + 0x100 + image.index(b"KEYS") + 4
    return {"done": base, "ncodes": base + 2, "nchars": base + 4, "codes": base + 6, "chars": base + 70}


def recorded(target: Target, layout: dict[str, int]) -> tuple[list[int], bytes]:
    ncodes = int.from_bytes(target.read(layout["ncodes"], 2), "little")
    nchars = int.from_bytes(target.read(layout["nchars"], 2), "little")
    return list(target.read(layout["codes"], ncodes)) if ncodes else [], \
        target.read(layout["chars"], nchars) if nchars else b""


def api_checks(tree: Path, runtime: Path, work: Path) -> None:
    box = HeadlessDosbox(tree, runtime, scratch=work / "api")
    with box.start():
        session = box.client.start("KEYS.COM")
        target = Target(box.client, session.id, box.agent.MemoryAddress)
        check("the agent offers keyboard input", target.keyboard_supported())
        target.add_breakpoint(target.registers()["cs"] * 16 + 0x115, once=True)  # main: the hook is in
        target.run(10000)
        layout = program_layout(target)
        stop = target.run(500)
        check("no keys arrive unasked", recorded(target, layout) == ([], b""), str(stop))

        scheduled = target.send_keys(keys.parse('"Hi!" enter'))
        check("send_keys reports the emulated time of the last event",
              scheduled == keys.duration_ms(keys.parse('"Hi!" enter')) == 350, str(scheduled))
        check("queued keys wait for the program to run", recorded(target, layout) == ([], b""))
        watch = sample.Watch("done", layout["done"], "u8")
        result = sample.run_until(target, sample.Condition("done == 1"), [watch], timeout_ms=20000)
        check("Enter reaches the program's BIOS read", result.get("condition_met") is True, str(result)[:200])
        target.run(300)  # let the last release arrive
        codes, chars = recorded(target, layout)
        check("the INT 9 handler saw the scancodes in order", codes == EXPECTED_CODES,
              " ".join(f"{c:02x}" for c in codes))
        check("the BIOS delivered the characters", chars == b"Hi!\r", repr(chars))

        try:
            box.client.call("input.keyboard", {"session_id": session.id, "events": [{"key": "nokey"}]})
            refused = False
        except Exception as error:  # noqa: BLE001
            refused = "unknown key" in str(error)
        check("the agent refuses unknown key names", refused)
        codes_after, _ = recorded(target, layout)
        target.run(200)
        check("a refused request queues nothing", recorded(target, layout)[0] == codes_after)


def mouse_state(target: Target, cs: int) -> dict[str, int]:
    image = target.read(cs * 16 + 0x100, 0x100)
    at = image.index(b"MOUS") + 4

    def word(offset: int, signed: bool = False) -> int:
        return int.from_bytes(image[at + offset:at + offset + 2], "little", signed=signed)

    return {"done": image[at], "installed": word(2), "x": word(4), "y": word(6), "buttons": word(8),
            "mickeys_x": word(10, True), "mickeys_y": word(12, True), "left_presses": word(14)}


def mouse_api_checks(tree: Path, runtime: Path, work: Path) -> None:
    box = HeadlessDosbox(tree, runtime, scratch=work / "mouse")
    with box.start():
        session = box.client.start("MOUSE.COM")
        target = Target(box.client, session.id, box.agent.MemoryAddress)
        cs = target.registers()["cs"]  # at the entry point; later stops can be inside the driver
        check("the agent offers mouse input", target.mouse_supported())
        target.run(500)
        before = mouse_state(target, cs)
        check("the INT 33h driver is installed", before["installed"] == 0xFFFF, str(before))
        # Move, click left, move back partly; INT 33h moves 1 pixel per mickey across, 1 per 2 down.
        events = mouse.parse("move:40,16 click move:-8,-32", gap_ms=100)
        scheduled = target.send_mouse(events)
        check("send_mouse reports the emulated time of the last event", scheduled == 100 + 50 + 100, str(scheduled))
        check("queued mouse events wait for the program to run", mouse_state(target, cs) == before)
        target.run(1500)
        after = mouse_state(target, cs)
        check("the cursor moved by the mickeys", (after["x"], after["y"]) == (before["x"] + 32, before["y"] - 8),
              f"{before} -> {after}")
        check("the motion counters summed the mickeys", (after["mickeys_x"], after["mickeys_y"]) == (32, -16),
              str(after))
        check("the left click was counted once", after["left_presses"] == 1 and after["buttons"] == 0, str(after))
        try:
            box.client.call("input.mouse", {"session_id": session.id, "events": [{"action": "move", "dx": 1.5}]})
            refused = False
        except Exception:  # noqa: BLE001
            refused = True
        check("the agent refuses fractional motion", refused)


def cli_checks(tree: Path, runtime: Path) -> None:
    # Where DOS loads the program can change between launches; the Enter flag at 0x4F0 cannot.
    command = [sys.executable, "-m", "dbxxtender", "until", "--dosbox-tree", str(tree), "--dir", str(runtime),
               "--program", "KEYS.COM", "--keys", "x wait:100 enter", "--watch", "done=0x4f0:u8",
               "--until", "done == 1", "--timeout", "60"]
    run = subprocess.run(command, cwd=REPO, capture_output=True, text=True, timeout=300)
    try:
        result = json.loads(run.stdout)
    except ValueError:
        result = {}
    check("CLI until --keys reaches the condition", run.returncode == 0 and result.get("condition_met") is True,
          (run.stdout + run.stderr)[-300:])

    command = [sys.executable, "-m", "dbxxtender", "until", "--dosbox-tree", str(tree), "--dir", str(runtime),
               "--program", "MOUSE.COM", "--mouse", "move:10,10 wait:100 +right", "--watch", "done=0x4f0:u8",
               "--until", "done == 2", "--timeout", "60"]
    run = subprocess.run(command, cwd=REPO, capture_output=True, text=True, timeout=300)
    try:
        result = json.loads(run.stdout)
    except ValueError:
        result = {}
    check("CLI until --mouse reaches the condition", run.returncode == 0 and result.get("condition_met") is True,
          (run.stdout + run.stderr)[-300:])


def mcp_checks(tree: Path, runtime: Path) -> None:
    server = DosDebugServer(tree)
    next_id = [0]

    def call(tool: str, **arguments) -> tuple[bool, object]:
        next_id[0] += 1
        reply = server.handle({"jsonrpc": "2.0", "id": next_id[0], "method": "tools/call",
                               "params": {"name": tool, "arguments": arguments}})
        result = reply["result"]
        return not result["isError"], (result.get("structuredContent") or result["content"][0]["text"])

    try:
        ok, started = call("dos_start", dir=str(runtime), program="KEYS.COM")
        check("MCP dos_start", ok, str(started)[:200])
        ok, queued = call("dos_keys", text="ok\n")
        check("MCP dos_keys queues text", ok and queued.get("queued") == 6, str(queued))
        ok, refused = call("dos_keys", keys="a", text="b")
        check("MCP dos_keys wants one kind of input", not ok, str(refused))
        ok, result = call("dos_run_until", watch=["done=0x4f0:u8"], condition="done == 1",
                          timeout_ms=20000)
        check("MCP run_until sees the typed Enter", ok and result.get("condition_met") is True, str(result)[:200])
        regs = call("dos_registers")[1]
        image = bytes.fromhex(call("dos_read_memory", address=regs["cs"] * 16 + 0x100, length=0x100)[1]["hex"])
        at = regs["cs"] * 16 + 0x100 + image.index(b"KEYS") + 4 + 70
        chars = call("dos_read_memory", address=at, length=3)
        check("MCP: the program read 'ok'", chars[0] and "6f6b0d" in json.dumps(chars[1]), str(chars)[:200])
    finally:
        call("dos_stop")

    try:
        ok, started = call("dos_start", dir=str(runtime), program="MOUSE.COM")
        check("MCP dos_start (mouse program)", ok, str(started)[:200])
        ok, queued = call("dos_mouse", mouse="move:16,0 click:right")
        check("MCP dos_mouse queues a spec", ok and queued.get("queued") == 3, str(queued))
        ok, refused = call("dos_mouse")
        check("MCP dos_mouse wants input", not ok, str(refused))
        ok, result = call("dos_run_until", watch=["done=0x4f0:u8"], condition="done == 2", timeout_ms=20000)
        check("MCP run_until sees the right click", ok and result.get("condition_met") is True, str(result)[:200])
    finally:
        call("dos_stop")


def main() -> int:
    spec_checks()
    if len(sys.argv) > 1:
        tree = Path(sys.argv[1]).resolve()
        work = Path(tempfile.mkdtemp(prefix="dbxx-input-"))
        runtime = work / "runtime"
        runtime.mkdir()
        subprocess.run(["nasm", "-f", "bin", "-o", str(runtime / "KEYS.COM"),
                        str(REPO / "tests" / "programs" / "keys.asm")], check=True)
        subprocess.run(["nasm", "-f", "bin", "-o", str(runtime / "MOUSE.COM"),
                        str(REPO / "tests" / "programs" / "mouse.asm")], check=True)
        try:
            api_checks(tree, runtime, work)
            mouse_api_checks(tree, runtime, work)
            cli_checks(tree, runtime)
            mcp_checks(tree, runtime)
        except Exception as error:  # noqa: BLE001
            check("no exceptions", False, repr(error))
    print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
