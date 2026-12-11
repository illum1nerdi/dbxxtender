"""MCP server test: speak MCP over stdio to `python3 -m dbxxtender mcp`, the way Claude Code does,
and debug PM32.COM in 32-bit protected mode through its tools.

Usage: python3 tests/mcp/test_mcp.py <dosbox-x tree>
Needs nasm. Exit code 0 means every check passed.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
TREE = Path(sys.argv[1]).resolve()
failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""), flush=True)
    if not ok:
        failures.append(name)


class McpClient:
    def __init__(self) -> None:
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "dbxxtender", "mcp", "--dosbox-tree", str(TREE)],
            cwd=str(REPO), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
            env=dict(os.environ, PYTHONPATH=str(REPO)))
        self.next_id = 0

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self.next_id += 1
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.next_id, "method": method,
                                          "params": params or {}}) + "\n")
        self.proc.stdin.flush()
        reply = json.loads(self.proc.stdout.readline())
        assert reply.get("id") == self.next_id, reply
        return reply

    def notify(self, method: str) -> None:
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": method}) + "\n")
        self.proc.stdin.flush()

    def call(self, tool: str, **arguments: Any) -> tuple[bool, Any]:
        result = self.request("tools/call", {"name": tool, "arguments": arguments})["result"]
        text = result["content"][0]["text"]
        if result.get("isError"):
            return False, text
        return True, json.loads(text)

    def close(self) -> int:
        self.proc.stdin.close()
        try:
            return self.proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            return -1


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="dbxx-mcp-"))
    runtime = work / "runtime"
    runtime.mkdir()
    subprocess.run(["nasm", "-f", "bin", "-o", str(runtime / "PM32.COM"),
                    str(REPO / "tests" / "programs" / "pm32.asm")], check=True)
    (work / "pm32.layout").write_text("counter 0x500 u32\nmarker 0x504 u32\n")

    mcp = McpClient()
    try:
        init = mcp.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                          "clientInfo": {"name": "test", "version": "0"}})["result"]
        check("initialize negotiates the protocol", init["protocolVersion"] == "2025-06-18" and
              "tools" in init["capabilities"], str(init))
        mcp.notify("notifications/initialized")
        tools = {t["name"] for t in mcp.request("tools/list")["result"]["tools"]}
        check("tools are listed", {"dos_start", "dos_step", "dos_run", "dos_break", "dos_watch",
                                   "dos_read_memory", "dos_snapshot", "dos_diff", "dos_stop"} <= tools,
              str(sorted(tools)))

        ok, err = mcp.call("dos_registers")
        check("tools refuse to run before dos_start", not ok and "dos_start" in err, str(err))

        ok, started = mcp.call("dos_start", dir=str(runtime), program="PM32.COM", memsize_mb=4)
        check("dos_start stops at entry", ok and started["registers"]["eip"] == 0x100, str(started)[:200])
        base = started["registers"]["cs"] * 16
        check("pc_linear is CS*16+IP in real mode", started["registers"]["pc_linear"] == base + 0x100)

        ok, bp = mcp.call("dos_break", address=hex(base + 0x310))
        check("dos_break accepts a hex address", ok and bp["id"], str(bp))
        ok, stop = mcp.call("dos_run", timeout_ms=10000)
        check("dos_run stops at the breakpoint in protected mode",
              ok and stop["reason"] == "breakpoint" and stop["registers"]["pc_linear"] == base + 0x310
              and stop["registers"]["cpu_mode"] == "protected", str(stop)[:300])

        ok, mem = mcp.call("dos_read_memory", address=base + 0x504, length=4)
        check("dos_read_memory reads the marker", ok and mem["hex"] == "3200dec0", str(mem))

        ok, step = mcp.call("dos_step", count=2)
        check("dos_step executes two instructions", ok and step["registers"]["pc_linear"] == base + 0x314,
              str(step)[:200])

        ok, _ = mcp.call("dos_snapshot", path=str(work / "a.dbxsnap"))
        check("dos_snapshot writes a file", ok and (work / "a.dbxsnap").exists())
        mcp.call("dos_delete_breakpoint", id=bp["id"])
        ok, watch = mcp.call("dos_watch", address=base + 0x500, length=4)
        check("dos_watch sets one watch per byte", ok and len(watch["ids"]) == 4, str(watch))
        ok, stop = mcp.call("dos_run", timeout_ms=10000)
        check("dos_run stops on the watched counter", ok and stop.get("watch_address") == base + 0x500,
              str(stop)[:300])
        ok, _ = mcp.call("dos_snapshot", path=str(work / "b.dbxsnap"))
        ok, diff = mcp.call("dos_diff", a=str(work / "a.dbxsnap"), b=str(work / "b.dbxsnap"),
                            layout=str(work / "pm32.layout"), base=base)
        check("dos_diff names the counter", ok and [f["name"] for f in diff["fields"]] == ["counter"], str(diff)[:300])

        for bp_entry in mcp.call("dos_breakpoints")[1]:
            mcp.call("dos_delete_breakpoint", id=bp_entry["id"])
        ok, stop = mcp.call("dos_run", timeout_ms=500)
        check("dos_run pauses after its timeout in an endless loop", ok and stop.get("timed_out") is True,
              str(stop)[:200])

        ok, stopped = mcp.call("dos_stop")
        check("dos_stop ends the session", ok and stopped["stopped"])
        unknown = mcp.request("tools/call", {"name": "nope", "arguments": {}})
        check("unknown tool is a protocol error", "error" in unknown)
    finally:
        code = mcp.close()
    check("server exits cleanly when stdin closes", code == 0, str(code))
    print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
