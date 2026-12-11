"""MCP server (stdio) that lets Claude Code and other agents debug DOS programs in DOSBox-X.

    python3 -m dbxxtender mcp --dosbox-tree /path/to/dosbox-x

Speaks newline-delimited JSON-RPC 2.0 on stdin/stdout (the MCP stdio transport) with only the
Python standard library. One DOS program at a time: `dos_start` launches DOSBox-X headless and
stops the program at its entry point; the other tools act on it; `dos_stop` ends it.

All addresses are linear and accept integers or hex strings ("0x1234"). Values come back as
integers in JSON.
"""
from __future__ import annotations

import json
import sys
import traceback
from pathlib import Path
from typing import Any, Callable

from . import snapshot
from .launcher import HeadlessDosbox
from .target import Target

PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
SERVER_INFO = {"name": "dbxxtender", "version": "0.1.0"}


def _int(value: Any) -> int:
    if isinstance(value, bool):
        raise ValueError("expected an integer")
    if isinstance(value, int):
        return value
    return int(str(value), 0)


ADDRESS = {"type": ["integer", "string"], "description": "linear address, integer or hex string like 0x1A2B"}


def _schema(properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {"type": "object", "properties": properties, "required": required or []}


class DosDebugServer:
    def __init__(self, dosbox_tree: Path) -> None:
        self.dosbox_tree = dosbox_tree
        self.box: HeadlessDosbox | None = None
        self.target: Target | None = None
        self.memsize_mb = 16
        self.tools: dict[str, tuple[str, dict[str, Any], Callable[[dict[str, Any]], Any]]] = {
            "dos_start": (
                "Start a DOS program in a fresh headless DOSBox-X, stopped at its first instruction. "
                "Ends any program already running.",
                _schema({
                    "dir": {"type": "string", "description": "host folder mounted as C:, holding the program"},
                    "program": {"type": "string", "description": "8.3 DOS file name, e.g. GAME.EXE"},
                    "arguments": {"type": "array", "items": {"type": "string"}},
                    "memsize_mb": {"type": "integer", "description": "guest RAM in MB (default 16)"},
                    "pm_cs_base": {**ADDRESS, "description": "linear base of the protected-mode code "
                                   "segment (default 0, flat model)"},
                }, ["dir", "program"]),
                self.start),
            "dos_registers": ("Read the CPU registers. pc_linear is the linear address of the next instruction.",
                              _schema({}), lambda a: self._t().registers()),
            "dos_read_memory": (
                "Read guest memory as hex (up to 65536 bytes).",
                _schema({"address": ADDRESS, "length": {"type": "integer"},
                         "space": {"type": "string", "enum": ["linear", "physical"]}}, ["address", "length"]),
                self.read_memory),
            "dos_write_memory": (
                "Write bytes (hex string) to guest memory.",
                _schema({"address": ADDRESS, "hex": {"type": "string"}}, ["address", "hex"]),
                self.write_memory),
            "dos_step": ("Execute instructions one at a time (default 1), stopping early at a breakpoint.",
                         _schema({"count": {"type": "integer"}}), self.step),
            "dos_run": (
                "Continue until a breakpoint, a watchpoint or exit; pauses after timeout_ms (default 5000).",
                _schema({"timeout_ms": {"type": "integer"}}), self.run),
            "dos_break": ("Set an execution breakpoint at a linear address.",
                          _schema({"address": ADDRESS, "once": {"type": "boolean"}}, ["address"]), self.add_break),
            "dos_watch": (
                "Stop when any of `length` bytes at a linear address changes value (default 4).",
                _schema({"address": ADDRESS, "length": {"type": "integer"}}, ["address"]), self.add_watch),
            "dos_breakpoints": ("List breakpoints and watchpoints.", _schema({}),
                                lambda a: self._t().breakpoints()),
            "dos_delete_breakpoint": ("Delete a breakpoint or watchpoint by id.",
                                      _schema({"id": {"type": "string"}}, ["id"]), self.delete_break),
            "dos_snapshot": (
                "Save guest RAM and registers to a .dbxsnap file for dos_diff.",
                _schema({"path": {"type": "string"}}, ["path"]), self.take_snapshot),
            "dos_diff": (
                "Diff two snapshots (.dbxsnap or DOSBox-X .sav). A layout file names fields at offsets "
                "from base: one 'name offset type [count]' per line, types u8 s8 u16 s16 u32 s32 f32 bytes:N.",
                _schema({"a": {"type": "string"}, "b": {"type": "string"}, "layout": {"type": "string"},
                         "base": ADDRESS, "max_ranges": {"type": "integer"}}, ["a", "b"]),
                self.diff),
            "dos_stop": ("End the program and shut DOSBox-X down.", _schema({}), self.stop),
        }

    # ---- tools ---------------------------------------------------------------------------

    def _t(self) -> Target:
        if self.target is None:
            raise RuntimeError("no program running: call dos_start first")
        return self.target

    def start(self, a: dict[str, Any]) -> Any:
        self.stop({})
        self.memsize_mb = int(a.get("memsize_mb", 16))
        self.box = HeadlessDosbox(self.dosbox_tree, Path(a["dir"]), memsize_mb=self.memsize_mb).start()
        session = self.box.client.start(a["program"], list(a.get("arguments", [])))
        self.target = Target(self.box.client, session.id, self.box.agent.MemoryAddress,
                             _int(a.get("pm_cs_base", 0)))
        return {"stopped_at": "entry", "registers": self.target.registers()}

    def read_memory(self, a: dict[str, Any]) -> Any:
        data = self._t().read(_int(a["address"]), int(a["length"]), a.get("space", "linear"))
        return {"address": _int(a["address"]), "hex": data.hex()}

    def write_memory(self, a: dict[str, Any]) -> Any:
        data = bytes.fromhex(a["hex"])
        self._t().write(_int(a["address"]), data)
        return {"written": len(data)}

    def step(self, a: dict[str, Any]) -> Any:
        stop = self._t().step(int(a.get("count", 1)))
        return {**stop, "registers": self._t().registers()}

    def run(self, a: dict[str, Any]) -> Any:
        stop = self._t().run(int(a.get("timeout_ms", 5000)))
        if stop.get("state") == "stopped":
            stop["registers"] = self._t().registers()
        return stop

    def add_break(self, a: dict[str, Any]) -> Any:
        return {"id": self._t().add_breakpoint(_int(a["address"]), bool(a.get("once", False)))}

    def add_watch(self, a: dict[str, Any]) -> Any:
        return {"ids": self._t().add_watch(_int(a["address"]), int(a.get("length", 4)))}

    def delete_break(self, a: dict[str, Any]) -> Any:
        self._t().delete_breakpoint(a["id"])
        return {"deleted": a["id"]}

    def take_snapshot(self, a: dict[str, Any]) -> Any:
        t = self._t()
        snap = snapshot.take(t.client, t.session_id, t.memory_address, self.memsize_mb * 1024 * 1024,
                             source=f"MCP dos_snapshot at pc 0x{t.registers()['pc_linear']:x}")
        path = snap.save(a["path"])
        return {"path": str(path), "bytes": len(snap.memory), "excluded": snap.excluded}

    def diff(self, a: dict[str, Any]) -> Any:
        first, second = snapshot.load(a["a"]), snapshot.load(a["b"])
        layout = snapshot.load_layout(a["layout"]) if a.get("layout") else None
        result = snapshot.diff(first, second, layout, _int(a.get("base", 0)))
        out = result.to_json()
        limit = int(a.get("max_ranges", 50))
        if len(out["ranges"]) > limit:
            out["ranges_truncated"] = len(out["ranges"]) - limit
            out["ranges"] = out["ranges"][:limit]
        return out

    def stop(self, a: dict[str, Any]) -> Any:
        if self.box is not None:
            self.box.close()
        self.box, self.target = None, None
        return {"stopped": True}

    # ---- protocol ------------------------------------------------------------------------

    def handle(self, message: dict[str, Any]) -> dict[str, Any] | None:
        method, msg_id = message.get("method"), message.get("id")
        if msg_id is None:
            return None  # notifications (initialized, cancelled) need no answer
        try:
            if method == "initialize":
                requested = message.get("params", {}).get("protocolVersion")
                version = requested if requested in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
                result: Any = {"protocolVersion": version, "capabilities": {"tools": {}},
                               "serverInfo": SERVER_INFO}
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": [{"name": name, "description": desc, "inputSchema": schema}
                                    for name, (desc, schema, _) in self.tools.items()]}
            elif method == "tools/call":
                params = message.get("params", {})
                name = params.get("name")
                if name not in self.tools:
                    return _error(msg_id, -32602, f"unknown tool {name}")
                try:
                    value = self.tools[name][2](params.get("arguments") or {})
                    result = {"content": [{"type": "text", "text": json.dumps(value)}],
                              "structuredContent": value if isinstance(value, dict) else {"result": value},
                              "isError": False}
                except Exception as error:  # noqa: BLE001 - tool errors go back to the model
                    result = {"content": [{"type": "text", "text": f"{type(error).__name__}: {error}"}],
                              "isError": True}
            else:
                return _error(msg_id, -32601, f"method not found: {method}")
        except Exception as error:  # noqa: BLE001
            traceback.print_exc(file=sys.stderr)
            return _error(msg_id, -32603, str(error))
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    def serve(self, stdin: Any = None, stdout: Any = None) -> None:
        stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
        try:
            for line in stdin:
                line = line.strip()
                if not line:
                    continue
                try:
                    message = json.loads(line)
                except json.JSONDecodeError:
                    reply: dict[str, Any] | None = _error(None, -32700, "parse error")
                else:
                    reply = self.handle(message)
                if reply is not None:
                    stdout.write(json.dumps(reply) + "\n")
                    stdout.flush()
        finally:
            self.stop({})


def _error(msg_id: Any, code: int, text: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": text}}
