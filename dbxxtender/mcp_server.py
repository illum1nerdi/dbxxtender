"""MCP server (stdio) that lets Claude Code and other agents debug DOS programs in DOSBox-X.

    python3 -m dbxxtender mcp --dosbox-tree /path/to/dosbox-x

Speaks newline-delimited JSON-RPC 2.0 on stdin/stdout (the MCP stdio transport) with only the
Python standard library. One DOS program at a time: `dos_start` launches DOSBox-X headless and
stops the program at its entry point; the other tools act on it; `dos_stop` ends it.

Addresses accept integers, hex strings ("0x1234") or, once a symbol file is loaded, symbol names
("tick", "tick+0x5"). They are linear, except that for an LE program started with `le: true`
addresses inside its objects are the static ones Ghidra shows. Values come back as integers in
JSON; `pc_symbol`, `watch_symbol` and diff range `symbol` name what a symbol file knows.
"""
from __future__ import annotations

import json
import sys
import traceback
from pathlib import Path
from typing import Any, Callable

from . import snapshot
from . import symbols as symbolmod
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


ADDRESS = {"type": ["integer", "string"],
           "description": "address: integer, hex string like 0x1A2B, a symbol name like main or main+0x10, "
                          "or for an NE program segN:OOOO, SSSS:OOOO or MODULE!segN:OOOO"}


WATCHES = {
    "watch": {"type": "array", "items": {"type": "string"},
              "description": "values to watch: 'NAME=ADDRESS[:TYPE[:COUNT]]' or 'SYMBOL[:TYPE[:COUNT]]'; "
                             "types u8 s8 u16 s16 u32 (default) s32 f32 bytes:N"},
    "layout": {"type": "string", "description": "layout file of fields to watch ('name offset type [count]')"},
    "base": {**ADDRESS, "description": "address the layout's offsets are relative to"},
}
CONDITION = {"type": "string", "description": "expression over watch names: numbers, comparisons, and/or/not, "
             "arithmetic, bitwise operators, name[i] for arrays"}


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
                    "le": {"type": "boolean", "description": "the program is an LE (DOS/4GW-style) "
                           "executable: run to its LE entry point and use the static addresses of its "
                           "objects, as Ghidra shows them (takes a few seconds longer)"},
                    "mz": {"type": "boolean", "description": "the program is a real-mode MZ executable: use "
                           "static addresses as Ghidra's MZ loader shows them (image at 1000:0000)"},
                    "ne": {"type": "boolean", "description": "the program is a 16-bit NE executable under a "
                           "286 DOS extender: run to its NE entry point and use Ghidra's NE addresses (flat "
                           "selector<<16|offset, segment 1 at 1000:0000, segment 2 at 1008:0000); addresses may also be written segN:OOOO, "
                           "SSSS:OOOO or MODULE!segN:OOOO for a DLL. Needs interrupt breakpoints in the build"},
                    "ne_file": {"type": "string", "description": "with ne: the NE file in dir, when program is a "
                                "loader that runs it (e.g. DPMILD16.EXE with the NE file as its argument); "
                                "default: program"},
                    "symbols": {"type": "string", "description": "symbol file: '<hex address> <name> "
                                "[size]' lines (ghidra_scripts/ExportSymbols.java writes these) or an "
                                "Open Watcom .map for an LE program"},
                }, ["dir", "program"]),
                self.start),
            "dos_registers": ("Read the CPU registers. pc_linear is the linear address of the next instruction.",
                              _schema({}), lambda a: self._t().registers()),
            "dos_set_registers": (
                "Write CPU registers while stopped, e.g. {\"eax\": 1, \"pc\": \"0x1234\"}. Names: eax-esp, eip, "
                "eflags, cs, ds, es, fs, gs, ss, the parts ax-dx, al-dh, si, di, bp, sp, ip, and pc (an address "
                "like dos_break takes: becomes EIP for the current or new CS). Values: integers or '0x' hex "
                "strings. All or nothing. Needs a DOSBox-X build with agent register writes. Returns the "
                "registers afterwards.",
                _schema({"registers": {"type": "object", "additionalProperties": {"type": ["integer", "string"]}}},
                        ["registers"]),
                lambda a: self._t().set_registers(dict(a["registers"]))),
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
                         "base": ADDRESS, "max_ranges": {"type": "integer"},
                         "symbols": {"type": "string", "description": "symbol file to name changed "
                                     "ranges (default: the one given to dos_start)"}}, ["a", "b"]),
                self.diff),
            "dos_trace": (
                "Run for up to `instructions` instructions recording every executed address (stops early at "
                "a breakpoint or exit). Returns per-function coverage (with symbols), the hottest addresses "
                "and call edges; `path` writes the full JSON (load it in Ghidra with MarkCoverage.java).",
                _schema({"instructions": {"type": "integer"},
                         "ranges": {"type": "array", "items": {"type": "string"},
                                    "description": "only keep addresses in 'START:END' or 'START+LENGTH'"},
                         "path": {"type": "string", "description": "write the trace JSON here"},
                         "events": {"type": "boolean", "description": "include every address in order in "
                                    "the JSON file"},
                         "top": {"type": "integer", "description": "how many addresses and calls to "
                                 "return (default 20)"}}, ["instructions"]),
                self.trace),
            "dos_calls": (
                "Run until `max` calls, a timeout or exit, logging software interrupt calls: DOS (INT 21h) "
                "and DPMI (INT 31h) by default, with the caller's address, registers, function name and "
                "AX/carry on return. Calls an extender passes on to real-mode DOS appear again with mode "
                "'real'. Needs a DOSBox-X build with agent interrupt breakpoints.",
                _schema({"interrupts": {"type": "array", "items": {"type": "string"},
                                        "description": "hex specs: '21', '21/3d' (AH), '31/0501' (AX)"},
                         "max": {"type": "integer", "description": "most calls to log (default 200)"},
                         "timeout_ms": {"type": "integer", "description": "default 30000"},
                         "mode": {"type": "string", "enum": ["real", "protected"]},
                         "returns": {"type": "boolean", "description": "record AX and carry on return "
                                     "(default true)"},
                         "path": {"type": "string", "description": "write the full log as JSON here"}}, []),
                self.calls),
            "dos_screenshot": (
                "Capture the screen of the stopped program: mode, size and colours used; text-mode screens "
                "come back as rows of text. `path` writes a PNG. Needs a DOSBox-X build with agent video.capture.",
                _schema({"path": {"type": "string", "description": "write the picture as PNG here"}}, []),
                self.screenshot),
            "dos_sample": (
                "Record watched values at chosen moments: every `every` instructions, each time execution "
                "reaches `at`, or every `interval_ms` of wall time; `count` samples after the first. "
                "Stops early when `until` holds. `path` also writes TSV.",
                _schema({**WATCHES, "count": {"type": "integer"}, "every": {"type": "integer"}, "at": ADDRESS,
                         "interval_ms": {"type": "integer"}, "until": CONDITION,
                         "path": {"type": "string", "description": "write the samples as TSV here"}},
                        ["count"]),
                self.sample),
            "dos_run_until": (
                "Run until a condition over watched values holds (for example 'health < 50'). Watches "
                "every byte the condition reads, so it stops at the instruction that made it true; "
                "returns the values and registers. Gives up after timeout_ms (default 60000).",
                _schema({**WATCHES, "condition": CONDITION, "timeout_ms": {"type": "integer"}}, ["condition"]),
                self.run_until),
            "dos_dump_state": (
                "Write the values a spec file names, where the program stands now, as a state dump "
                "(text format 'dbxx-state 1', also written by rebuilds through include/dbxx_state.h).",
                _schema({"spec": {"type": "string", "description": "spec file: 'value NAME ADDRESS TYPE "
                                  "[COUNT]' and 'struct NAME BASE LAYOUT [COUNT STRIDE]' lines"},
                         "path": {"type": "string"},
                         "meta": {"type": "object", "description": "extra @metadata, e.g. {\"moment\": \"frame 5\"}"}},
                        ["spec", "path"]),
                self.dump_state),
            "dos_compare_state": (
                "Compare two state dumps; returns the values that differ (needs no running program).",
                _schema({"a": {"type": "string"}, "b": {"type": "string"},
                         "tolerances": {"type": "object", "description": "name pattern -> allowed difference"},
                         "ignore": {"type": "array", "items": {"type": "string"},
                                    "description": "name patterns to skip"}}, ["a", "b"]),
                self.compare_state),
            "dos_keys": (
                "Queue keyboard input; it arrives in emulated time once the program runs (dos_run, "
                "dos_run_until, ...). Give `keys` (a spec: names like enter f1 lctrl+c, \"quoted text\", "
                "wait:MS, gap:MS, hold:MS), `text` (ASCII on a US layout) or raw `events`. Needs a "
                "DOSBox-X build with the agent's input.keyboard.",
                _schema({"keys": {"type": "string"}, "text": {"type": "string"},
                         "events": {"type": "array", "items": {"type": "object"},
                                    "description": "{key, action: press|release|tap, delay_ms, hold_ms}"}}),
                self.send_keys),
            "dos_mouse": (
                "Queue mouse input; it arrives in emulated time once the program runs. Give `mouse` (a "
                "spec: move:DX,DY in mickeys, click[:left|right|middle], +left/-left to press/release, "
                "wait:MS, gap:MS, hold:MS) or raw `events`. Reaches INT 33h, the PS/2 and serial mouse. "
                "Needs a DOSBox-X build with the agent's input.mouse.",
                _schema({"mouse": {"type": "string"},
                         "events": {"type": "array", "items": {"type": "object"},
                                    "description": "{action: move|press|release|click, dx, dy, button, "
                                    "delay_ms, hold_ms}"}}),
                self.send_mouse),
            "dos_save_state": (
                "Save the whole machine to NAME.sav in the program's folder (the C: drive), to come back "
                "to with dos_load_state. Needs a DOSBox-X build with the agent's state.save.",
                _schema({"name": {"type": "string", "description": "file name ending in .sav"}}, ["name"]),
                lambda a: {"path": self._t().save_state(a["name"])}),
            "dos_load_state": (
                "Replace the machine with NAME.sav from the program's folder (saved by dos_save_state or "
                "DOSBox-X). Breakpoints stay; registers and memory are the saved ones.",
                _schema({"name": {"type": "string", "description": "file name ending in .sav"}}, ["name"]),
                lambda a: {"path": self._t().load_state(a["name"])}),
            "dos_symbol": (
                "Look up a symbol name (returns its address) or an address (returns the symbol and offset).",
                _schema({"query": ADDRESS}, ["query"]), self.symbol),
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
        program, arguments = a["program"], list(a.get("arguments", []))
        exe = Path(a["dir"]) / program
        ne_exe = Path(a["dir"]) / (a.get("ne_file") or program)
        map_exe = ne_exe if a.get("ne") else (exe if a.get("le") or a.get("mz") else None)
        table = symbolmod.load(a["symbols"], map_exe) if a.get("symbols") else None

        def make_box() -> HeadlessDosbox:
            return HeadlessDosbox(self.dosbox_tree, Path(a["dir"]), memsize_mb=self.memsize_mb)

        if a.get("ne"):
            from .neload import run_to_entry as run_ne  # noqa: PLC0415

            self.box = make_box().start()
            stop = run_ne(self.box, program, arguments, ne_exe)
            self.target = Target(self.box.client, stop.session.id, self.box.agent.MemoryAddress, 0,
                                 object_map=stop.ne_map, symbols=table)
        elif a.get("le"):
            from .leload import run_to_entry  # noqa: PLC0415

            self.box, stop = run_to_entry(make_box, program, arguments, str(exe),
                                          memory_size=self.memsize_mb * 1024 * 1024)
            self.target = Target(self.box.client, stop.session.id, self.box.agent.MemoryAddress,
                                 stop.code_base, object_map=stop.object_map, symbols=table)
        elif a.get("mz"):
            from . import mz  # noqa: PLC0415

            self.box = make_box().start()
            session, object_map = mz.start(self.box, program, arguments, exe)
            self.target = Target(self.box.client, session.id, self.box.agent.MemoryAddress, 0,
                                 object_map=object_map, symbols=table)
        else:
            self.box = make_box().start()
            session = self.box.client.start(program, arguments)
            self.target = Target(self.box.client, session.id, self.box.agent.MemoryAddress,
                                 _int(a.get("pm_cs_base", 0)), symbols=table)
        result: dict[str, Any] = {"stopped_at": "entry", "registers": self.target.registers()}
        if self.target.object_map:
            result["objects"] = [vars(p) for p in self.target.object_map.placements]
        ne_map = self.target.object_map
        if a.get("ne") and ne_map is not None:
            selector_of = {(m, n): sel for sel, (m, n, _) in ne_map.selectors.items()}
            result["segments"] = [{"module": module, "segment": p.object, "static": f"{p.static >> 16:04X}:0000",
                                   "static_linear": p.static, "runtime": p.runtime, "size": p.size,
                                   "selector": selector_of.get((module, p.object))}
                                  for module, placements in ne_map.modules.items() for p in placements]
        if table is not None:
            result["symbols_loaded"] = len(table)
        return result

    def send_keys(self, a: dict[str, Any]) -> Any:
        from . import keys  # noqa: PLC0415

        given = [name for name in ("keys", "text", "events") if a.get(name)]
        if len(given) != 1:
            raise ValueError("give exactly one of keys, text or events")
        if "keys" in given:
            events = keys.parse(a["keys"])
        elif "text" in given:
            events = keys.text_events(a["text"])
        else:
            events = list(a["events"])
        return {"queued": len(events), "scheduled_ms": self._t().send_keys(events)}

    def send_mouse(self, a: dict[str, Any]) -> Any:
        from . import mouse  # noqa: PLC0415

        if bool(a.get("mouse")) == bool(a.get("events")):
            raise ValueError("give exactly one of mouse or events")
        events = mouse.parse(a["mouse"]) if a.get("mouse") else list(a["events"])
        return {"queued": len(events), "scheduled_ms": self._t().send_mouse(events)}

    def symbol(self, a: dict[str, Any]) -> Any:
        t = self._t()
        if t.symbols is None:
            raise RuntimeError("no symbol file loaded: pass symbols to dos_start")
        address = t.resolve(a["query"])
        return {"address": address, "symbol": t.name(address)}

    def _watches(self, a: dict[str, Any]) -> list[Any]:
        from . import sample as samplemod  # noqa: PLC0415

        t = self._t()
        watches = []
        if a.get("layout"):
            watches += samplemod.from_layout(snapshot.load_layout(a["layout"]), t.resolve(a.get("base", 0)))
        watches += [samplemod.parse_watch(text, t.resolve) for text in a.get("watch", [])]
        if not watches:
            raise ValueError("give watch or layout")
        return watches

    def sample(self, a: dict[str, Any]) -> Any:
        from . import sample as samplemod  # noqa: PLC0415

        t, watches = self._t(), self._watches(a)
        until = samplemod.Condition(a["until"]) if a.get("until") else None
        rows, stop = samplemod.sample(t, watches, int(a["count"]), every=a.get("every"), at=a.get("at"),
                                      interval_ms=a.get("interval_ms"), until=until)
        if a.get("path"):
            samplemod.write_tsv(a["path"], rows, watches)
        return {"rows": rows[:500], "row_count": len(rows), "stop": stop}

    def run_until(self, a: dict[str, Any]) -> Any:
        from . import sample as samplemod  # noqa: PLC0415

        t = self._t()
        return samplemod.run_until(t, samplemod.Condition(a["condition"]), self._watches(a),
                                   timeout_ms=int(a.get("timeout_ms", 60000)))

    def dump_state(self, a: dict[str, Any]) -> Any:
        from . import state  # noqa: PLC0415

        t = self._t()
        regs = t.registers()
        result = state.capture(t.read, state.load_spec(a["spec"], t.resolve),
                               {"pc": f"0x{regs['pc']:x}", **{str(k): str(v) for k, v in a.get("meta", {}).items()}})
        result.save(a["path"])
        return {"path": a["path"], "values": result.values}

    def compare_state(self, a: dict[str, Any]) -> Any:
        from . import state  # noqa: PLC0415

        first, second = state.load(a["a"]), state.load(a["b"])
        differences = state.compare(first, second, {k: float(v) for k, v in a.get("tolerances", {}).items()},
                                    a.get("ignore", []))
        return {"same": not differences, "differences": [d.to_json() for d in differences[:500]],
                "difference_count": len(differences)}

    def calls(self, a: dict[str, Any]) -> Any:
        from . import calls as callsmod  # noqa: PLC0415

        t = self._t()
        specs = callsmod.parse_specs(list(a.get("interrupts") or ["21", "31"]))
        log = callsmod.record(t, specs, max_calls=int(a.get("max", 200)),
                              timeout_ms=int(a.get("timeout_ms", 30000)), returns=bool(a.get("returns", True)),
                              modes={a["mode"]} if a.get("mode") else None)
        if a.get("path"):
            callsmod.save(log, a["path"])
        result: dict[str, Any] = {"count": len(log.calls), "truncated": log.truncated, "stop": log.stop,
                                  "summary": callsmod.summary(log)}
        # Full records for short logs; one line per call (first 200) for long ones.
        if len(log.calls) <= 50:
            result["calls"] = log.to_json()["calls"]
        else:
            result["calls"] = [call.describe() for call in log.calls[:200]]
        if a.get("path"):
            result["path"] = a["path"]
        return result

    def screenshot(self, a: dict[str, Any]) -> Any:
        from . import video  # noqa: PLC0415

        screen = video.screenshot(self._t())
        result = screen.summary()
        if a.get("path"):
            screen.save_png(a["path"])
            result["path"] = a["path"]
        return result

    def trace(self, a: dict[str, Any]) -> Any:
        from . import trace as tracemod  # noqa: PLC0415

        t = self._t()
        ranges = tracemod.parse_ranges(a.get("ranges", []), t.resolve)
        result = tracemod.record(t, int(a["instructions"]), ranges, keep_events=bool(a.get("events")))
        if a.get("path"):
            result.save(a["path"], t.symbols)
        data = result.to_json(t.symbols)
        top = int(a.get("top", 20))
        summary: dict[str, Any] = {
            "instructions": result.instructions, "stop": result.stop,
            "distinct_addresses": len(result.counts), "outside_ranges": result.outside,
            "unresolved": sum(result.unresolved.values()),
            "hottest": sorted(data["addresses"], key=lambda e: -e["count"])[:top],
            "calls": sorted(data["calls"], key=lambda e: -e["count"])[:top],
        }
        if "functions" in data:
            summary["functions"] = data["functions"]
        if a.get("path"):
            summary["path"] = a["path"]
        return summary

    def read_memory(self, a: dict[str, Any]) -> Any:
        t = self._t()
        data = t.read(a["address"], int(a["length"]), a.get("space", "linear"))
        return {"address": t.resolve(a["address"]), "hex": data.hex()}

    def write_memory(self, a: dict[str, Any]) -> Any:
        data = bytes.fromhex(a["hex"])
        self._t().write(a["address"], data)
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
        return {"id": self._t().add_breakpoint(a["address"], bool(a.get("once", False)))}

    def add_watch(self, a: dict[str, Any]) -> Any:
        return {"ids": self._t().add_watch(a["address"], int(a.get("length", 4)))}

    def delete_break(self, a: dict[str, Any]) -> Any:
        self._t().delete_breakpoint(a["id"])
        return {"deleted": a["id"]}

    def take_snapshot(self, a: dict[str, Any]) -> Any:
        t = self._t()
        snap = snapshot.take(t.client, t.session_id, t.memory_address, self.memsize_mb * 1024 * 1024,
                             source=f"MCP dos_snapshot at pc 0x{t.registers()['pc']:x}")
        if t.object_map:
            snap.objects = [[p.object, p.static, p.runtime, p.size] for p in t.object_map.placements]
        path = snap.save(a["path"])
        return {"path": str(path), "bytes": len(snap.memory), "excluded": snap.excluded}

    def diff(self, a: dict[str, Any]) -> Any:
        first, second = snapshot.load(a["a"]), snapshot.load(a["b"])
        layout = snapshot.load_layout(a["layout"]) if a.get("layout") else None
        table = (symbolmod.load(a["symbols"]) if a.get("symbols")
                 else self.target.symbols if self.target is not None else None)
        base = second.to_runtime(table.resolve(a["base"])) if table is not None and "base" in a \
            else _int(a.get("base", 0))
        result = snapshot.diff(first, second, layout, base, symbols=table)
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
