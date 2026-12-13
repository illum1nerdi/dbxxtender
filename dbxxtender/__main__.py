"""dbxxtender command line.

    python3 -m dbxxtender gdb --dosbox-tree .dosbox-x --dir ./runtime --program GAME.EXE [--port 1234]
    python3 -m dbxxtender mcp --dosbox-tree .dosbox-x            (MCP server on stdio)
    python3 -m dbxxtender diff A.dbxsnap B.sav [--layout fields.txt --base 0x123456] [--json]
    python3 -m dbxxtender trace --dosbox-tree .dosbox-x --dir ./runtime --program GAME.EXE \
        --instructions 1000000 --out trace.json [--le] [--symbols FILE] [--start ADDR] [--range A:B]
    python3 -m dbxxtender sample ... --watch health=0x1A2B40:s16 (--every N | --at ADDR | --interval-ms MS) \
        --count 100 [--until EXPR] --out samples.tsv
    python3 -m dbxxtender until ... --watch health=0x1A2B40:s16 --until "health < 50"
    python3 -m dbxxtender dump ... --spec state.spec (--at ADDR [--hit N] | --until EXPR) --out original.state
    python3 -m dbxxtender dump --snapshot game.sav --spec state.spec --out original.state
    python3 -m dbxxtender compare original.state rebuild.state [--tolerance 'camera.*=0.001'] [--ignore 'debug.*']

Starts DOSBox-X headless, starts the program stopped at its entry point, and serves the GDB
remote protocol on 127.0.0.1:<port> until gdb kills or detaches (or Ctrl-C here).
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .gdbstub import GdbServer, listen
from .launcher import HeadlessDosbox
from . import snapshot


def _ne_path(args: argparse.Namespace) -> Path | None:
    """The NE file given with --ne (default: the program itself), or None without --ne."""
    if getattr(args, "ne", None) is None:
        return None
    return Path(args.dir) / args.ne if args.ne else Path(args.dir) / args.program


def _start_ne(make_box: "Any", args: argparse.Namespace, ne_path: Path) -> tuple[HeadlessDosbox, "Any"]:
    from .neload import run_to_entry  # noqa: PLC0415

    box = make_box().start()
    try:
        stop = run_to_entry(box, args.program, args.arguments, ne_path)
    except BaseException:
        box.close()
        raise
    for line in stop.ne_map.describe().splitlines():
        print(f"dbxxtender: {line}", flush=True)
    return box, stop


def cmd_gdb(args: argparse.Namespace) -> int:
    def make_box() -> HeadlessDosbox:
        return HeadlessDosbox(Path(args.dosbox_tree), Path(args.dir), cycles=args.cycles, memsize_mb=args.memsize)

    table = None
    if args.symbols:
        from . import symbols  # noqa: PLC0415

        le_for_map = (Path(args.le) if args.le else Path(args.dir) / args.program) if args.le is not None else None
        if args.mz:
            le_for_map = Path(args.dir) / args.program
        if args.ne is not None:
            le_for_map = _ne_path(args)
        table = symbols.load(args.symbols, le_for_map)
        print(f"dbxxtender: {len(table)} symbols from {args.symbols}", flush=True)
    pm_cs_base, object_map = args.pm_cs_base, None
    if args.le is not None:
        from .leload import run_to_entry  # noqa: PLC0415

        le_path = Path(args.le) if args.le else Path(args.dir) / args.program
        box, stop = run_to_entry(make_box, args.program, args.arguments, str(le_path),
                                 memory_size=args.memsize * 1024 * 1024)
        session, pm_cs_base, object_map = stop.session, stop.code_base, stop.object_map
        for line in object_map.describe().splitlines():
            print(f"dbxxtender: {line}", flush=True)
    elif args.mz:
        from . import mz  # noqa: PLC0415

        box = make_box().start()
        session, object_map = mz.start(box, args.program, args.arguments, Path(args.dir) / args.program)
        for line in object_map.describe().splitlines():
            print(f"dbxxtender: {line}", flush=True)
    elif args.ne is not None:
        box, stop = _start_ne(make_box, args, _ne_path(args))
        session, object_map = stop.session, stop.ne_map
    else:
        box = make_box().start()
        session = box.client.start(args.program, args.arguments)
    with box:
        server_socket = listen(args.host, args.port)
        port = server_socket.getsockname()[1]
        print(f"dbxxtender: {args.program} stopped at entry; gdb remote on {args.host}:{port}", flush=True)
        try:
            conn, peer = server_socket.accept()
            logging.getLogger("dbxxtender.gdb").info("gdb connected from %s", peer)
            stub = GdbServer(box.client, session.id, box.agent.MemoryAddress, pm_cs_base=pm_cs_base,
                             memory_size=args.memsize * 1024 * 1024, object_map=object_map, symbols=table)
            with conn:
                stub.serve(conn)
        finally:
            server_socket.close()
    return 0


def cmd_mcp(args: argparse.Namespace) -> int:
    from .mcp_server import DosDebugServer  # noqa: PLC0415

    DosDebugServer(Path(args.dosbox_tree).resolve()).serve()
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    a, b = snapshot.load(args.a), snapshot.load(args.b)
    layout = snapshot.load_layout(args.layout) if args.layout else None
    start, end = 0, None
    if args.range:
        first, last = args.range.split(":")
        start, end = int(first, 0), int(last, 0)
    table = None
    if args.symbols:
        from . import symbols  # noqa: PLC0415

        table = symbols.load(args.symbols, args.le)
    result = snapshot.diff(a, b, layout, args.base, start, end, symbols=table)
    print(json.dumps(result.to_json(), indent=1) if args.json else result.to_text(a, b))
    return 0


def _start_target(args: argparse.Namespace) -> tuple[HeadlessDosbox, "Target"]:
    """Start the program stopped at its entry point (its LE entry point with --le)."""
    from .target import Target  # noqa: PLC0415

    def make_box() -> HeadlessDosbox:
        return HeadlessDosbox(Path(args.dosbox_tree), Path(args.dir), cycles=args.cycles, memsize_mb=args.memsize)

    exe = Path(args.dir) / args.program
    table = None
    if args.symbols:
        from . import symbols  # noqa: PLC0415

        map_exe = _ne_path(args) if args.ne is not None else (exe if (args.le or args.mz) else None)
        table = symbols.load(args.symbols, map_exe)
    if args.ne is not None:
        box, stop = _start_ne(make_box, args, _ne_path(args))
        return box, Target(box.client, stop.session.id, box.agent.MemoryAddress, 0, object_map=stop.ne_map,
                           symbols=table)
    if args.mz:
        from . import mz  # noqa: PLC0415

        box = make_box().start()
        session, object_map = mz.start(box, args.program, args.arguments, exe)
        return box, Target(box.client, session.id, box.agent.MemoryAddress, 0, object_map=object_map, symbols=table)
    if args.le:
        from .leload import run_to_entry  # noqa: PLC0415

        box, stop = run_to_entry(make_box, args.program, args.arguments, str(exe),
                                 memory_size=args.memsize * 1024 * 1024)
        return box, Target(box.client, stop.session.id, box.agent.MemoryAddress, stop.code_base,
                           object_map=stop.object_map, symbols=table)
    box = make_box().start()
    session = box.client.start(args.program, args.arguments)
    return box, Target(box.client, session.id, box.agent.MemoryAddress, args.pm_cs_base, symbols=table)


def _run_to_start(args: argparse.Namespace, target: "Target") -> bool:
    if args.start is not None:
        target.add_breakpoint(args.start, once=True)
        stop = target.run(args.timeout * 1000)
        if stop.get("reason") != "breakpoint":
            print(f"dbxxtender: did not reach {args.start}: {stop}", file=sys.stderr)
            return False
    if getattr(args, "keys", None):
        from . import keys  # noqa: PLC0415

        target.send_keys(keys.parse(args.keys))
    if getattr(args, "mouse", None):
        from . import mouse  # noqa: PLC0415

        target.send_mouse(mouse.parse(args.mouse))
    return True


def _watches(args: argparse.Namespace, target: "Target") -> list:
    from . import sample  # noqa: PLC0415

    watches = []
    if args.layout:
        base = target.resolve(args.base) if args.base is not None else 0
        watches += sample.from_layout(snapshot.load_layout(args.layout), base)
    watches += [sample.parse_watch(text, target.resolve) for text in args.watch]
    if not watches:
        raise SystemExit("dbxxtender: give --watch or --layout")
    return watches


def cmd_sample(args: argparse.Namespace) -> int:
    from . import sample  # noqa: PLC0415

    box, target = _start_target(args)
    with box:
        if not _run_to_start(args, target):
            return 1
        watches = _watches(args, target)
        until = sample.Condition(args.until) if args.until else None
        rows, stop = sample.sample(target, watches, args.count, every=args.every, at=args.at,
                                   interval_ms=args.interval_ms, until=until, timeout_ms=args.timeout * 1000)
        sample.write_tsv(args.out, rows, watches)
    print(f"dbxxtender: {len(rows)} samples; stopped: {stop.get('reason')}"
          f"{' (condition met)' if stop.get('condition_met') else ''}; wrote {args.out}", flush=True)
    return 0


def cmd_until(args: argparse.Namespace) -> int:
    from . import sample  # noqa: PLC0415

    box, target = _start_target(args)
    with box:
        if not _run_to_start(args, target):
            return 1
        result = sample.run_until(target, sample.Condition(args.until), _watches(args, target),
                                  timeout_ms=args.timeout * 1000)
    print(json.dumps(result, indent=1))
    return 0 if result.get("condition_met") else 2


def _meta(pairs: list[str]) -> dict[str, str]:
    meta = {}
    for pair in pairs:
        key, _, value = pair.partition("=")
        meta[key.strip()] = value.strip()
    return meta


def cmd_dump(args: argparse.Namespace) -> int:
    from . import sample, state  # noqa: PLC0415

    meta = _meta(args.meta)
    if args.snapshot:
        table = None
        if args.symbols:
            from . import symbols  # noqa: PLC0415

            table = symbols.load(args.symbols, args.le_file)
        resolve = table.resolve if table is not None else (lambda v: int(v, 0))
        snap = snapshot.load(args.snapshot)
        watches = state.load_spec(args.spec, resolve)
        result = state.capture(lambda a, n: snap.read(snap.to_runtime(a), n), watches,
                               {"source": Path(args.snapshot).name, **meta})
        result.save(args.out)
        print(f"dbxxtender: {len(result.values)} values from {args.snapshot}; wrote {args.out}", flush=True)
        return 0
    if not (args.dosbox_tree and args.dir and args.program):
        raise SystemExit("dbxxtender: dump needs --snapshot, or --dosbox-tree, --dir and --program")
    box, target = _start_target(args)
    with box:
        if not _run_to_start(args, target):
            return 1
        watches = state.load_spec(args.spec, target.resolve)
        moment = "start"
        if args.at is not None:
            breakpoint_id = target.add_breakpoint(args.at)
            for _ in range(args.hit):
                stop = target.run(args.timeout * 1000)
                if stop.get("breakpoint_id") != breakpoint_id:
                    print(f"dbxxtender: stopped before hit {args.hit} of {args.at}: {stop}", file=sys.stderr)
                    return 1
            target.delete_breakpoint(breakpoint_id)
            moment = f"{args.at} hit {args.hit}"
        elif args.until:
            stop = sample.run_until(target, sample.Condition(args.until), watches, timeout_ms=args.timeout * 1000)
            if not stop.get("condition_met"):
                print(f"dbxxtender: {args.until!r} never held: {stop}", file=sys.stderr)
                return 2
            moment = f"until {args.until}"
        regs = target.registers()
        result = state.capture(target.read, watches, {"program": args.program, "moment": moment,
                                                      "pc": f"0x{regs['pc']:x}", **meta})
        result.save(args.out)
    print(f"dbxxtender: {len(result.values)} values at {moment}; wrote {args.out}", flush=True)
    return 0


def cmd_compare(args: argparse.Namespace) -> int:
    from . import state  # noqa: PLC0415

    a, b = state.load(args.a), state.load(args.b)
    tolerances = {}
    for item in args.tolerance:
        pattern, _, amount = item.rpartition("=")
        tolerances[pattern] = float(amount)
    differences = state.compare(a, b, tolerances, args.ignore)
    if args.json:
        print(json.dumps({"same": not differences, "compared": len(set(a.values) | set(b.values)),
                          "differences": [d.to_json() for d in differences]}, indent=1))
    else:
        for d in differences:
            print(d)
        print(f"{len(differences)} difference(s)" if differences else "same")
    return 1 if differences else 0


def cmd_trace(args: argparse.Namespace) -> int:
    from . import trace  # noqa: PLC0415

    box, target = _start_target(args)
    with box:
        if not _run_to_start(args, target):
            return 1
        ranges = trace.parse_ranges(args.range, target.resolve)
        result = trace.record(target, args.instructions, ranges, chunk=args.chunk,
                              keep_events=args.events, timeout_ms=args.timeout * 1000)
        result.save(args.out, target.symbols)
    print(f"dbxxtender: {result.instructions} instructions, {len(result.counts)} distinct addresses, "
          f"{len(result.calls)} call edges, {sum(result.unresolved.values())} unresolved; "
          f"stopped: {result.stop.get('reason')}; wrote {args.out}", flush=True)
    return 0


def cmd_calls(args: argparse.Namespace) -> int:
    from . import calls  # noqa: PLC0415

    specs = calls.parse_specs(args.int or ["21", "31"])
    box, target = _start_target(args)
    with box:
        if not _run_to_start(args, target):
            return 1
        log = calls.record(target, specs, max_calls=args.max, timeout_ms=args.timeout * 1000,
                           returns=not args.no_returns, modes=set(args.mode) if args.mode else None)
    if args.out:
        calls.save(log, args.out)
    if args.list:
        for call in log.calls:
            print(call.describe())
    for key, count in calls.summary(log).items():
        print(f"{count:7} {key}")
    print(f"dbxxtender: {len(log.calls)} calls{' (max reached)' if log.truncated else ''}; "
          f"stopped: {log.stop.get('reason') or log.stop.get('state')}"
          + (f"; wrote {args.out}" if args.out else ""), flush=True)
    return 0


def cmd_screenshot(args: argparse.Namespace) -> int:
    from . import video  # noqa: PLC0415

    box, target = _start_target(args)
    with box:
        if not _run_to_start(args, target):
            return 1
        if args.run_ms:
            target.run(args.run_ms)
        screen = video.screenshot(target)
    if args.png:
        screen.save_png(args.png)
    if screen.kind == "text":
        for row in screen.text:
            print(row.rstrip())
    print(f"dbxxtender: {screen.mode_name} {screen.kind} {screen.width}x{screen.height}"
          + (f"; wrote {args.png}" if args.png else ""), flush=True)
    return 0


def cmd_record(args: argparse.Namespace) -> int:
    from . import keys, mouse, replay  # noqa: PLC0415

    if args.cycles == "max":
        args.cycles = "fixed 20000"
    if not replay.is_fixed(args.cycles):
        raise SystemExit(f"dbxxtender: recording needs fixed cycles (--cycles 'fixed N'), not {args.cycles!r}")
    key_events = keys.parse(args.keys) if args.keys else []
    mouse_events = mouse.parse(args.mouse) if args.mouse else []
    args.keys = args.mouse = None  # queued after the state is saved, not at the start point
    box, target = _start_target(args)
    with box:
        if not _run_to_start(args, target):
            return 1
        manifest = replay.record(target, Path(args.dir), Path(args.out), args.program, args.arguments,
                                 args.cycles, args.memsize, args.instructions, key_events, mouse_events,
                                 timeout_ms=args.timeout * 1000)
    result = manifest["result"]
    print(f"dbxxtender: recorded {args.instructions} instructions with {args.cycles} cycles "
          f"(stop: {result['stop'].get('reason')}, eip {result['registers'].get('eip', 0):#x}, "
          f"RAM {result['ram_sha256'][:16]}); wrote {args.out}", flush=True)
    return 0


def cmd_replay(args: argparse.Namespace) -> int:
    from . import replay  # noqa: PLC0415

    manifest = replay.load(Path(args.recording))
    settings = manifest["settings"]
    box = HeadlessDosbox(Path(args.dosbox_tree), Path(args.dir), cycles=settings["cycles"],
                         memsize_mb=settings["memsize_mb"])
    from .target import Target  # noqa: PLC0415

    with box.start():
        session = box.client.start(manifest["program"], manifest["arguments"])
        target = Target(box.client, session.id, box.agent.MemoryAddress)
        outcome = replay.replay(target, Path(args.dir), Path(args.recording), timeout_ms=args.timeout * 1000,
                                snapshot_out=Path(args.snapshot_out) if args.snapshot_out else None)
    if args.json:
        print(json.dumps(outcome, indent=1))
    else:
        for line in outcome["differences"]:
            print(line)
        print("same" if outcome["same"] else f"{len(outcome['differences'])} difference(s)")
    return 0 if outcome["same"] else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dbxxtender")
    parser.add_argument("--version", action="version", version=f"dbxxtender {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true", help="log every GDB packet")
    sub = parser.add_subparsers(dest="command", required=True)

    gdb = sub.add_parser("gdb", help="serve the GDB remote protocol for a DOS program")
    gdb.add_argument("--dosbox-tree", required=True, help="DOSBox-X source tree with src/dosbox-x built")
    gdb.add_argument("--dir", required=True, help="folder mounted as C: that holds the program")
    gdb.add_argument("--program", required=True, help="8.3 DOS file name to start, e.g. GAME.EXE")
    gdb.add_argument("arguments", nargs="*", help="arguments for the DOS program")
    gdb.add_argument("--host", default="127.0.0.1")
    gdb.add_argument("--port", type=int, default=1234, help="TCP port (0 picks a free one)")
    gdb.add_argument("--pm-cs-base", type=lambda v: int(v, 0), default=0,
                     help="linear base of the protected-mode code segment (default 0, flat model)")
    gdb.add_argument("--le", nargs="?", const="", default=None, metavar="FILE",
                     help="the program is an LE executable (DOS/4GW style): run to its LE entry point and "
                          "speak the static addresses of its objects, as Ghidra shows them. FILE defaults "
                          "to the program itself")
    gdb.add_argument("--mz", action="store_true",
                     help="the program is a real-mode MZ executable: speak static addresses as Ghidra's MZ "
                          "loader shows them (image at 1000:0000)")
    gdb.add_argument("--ne", nargs="?", const="", default=None, metavar="FILE",
                     help="the program is (or, when FILE is given, starts) a 16-bit NE executable under a 286 "
                          "DOS extender: run to its NE entry point and speak static addresses as Ghidra's NE "
                          "loader shows them (flat selector<<16|offset: segment 1 at 1000:0000 = 0x10000000). FILE (in --dir) defaults to the program; "
                          "give it when --program is a loader such as DPMILD16.EXE")
    gdb.add_argument("--symbols", metavar="FILE",
                     help="symbol file ('<hex address> <name> [size]' lines, e.g. from "
                          "ghidra_scripts/ExportSymbols.java, or an Open Watcom .map with --le): "
                          "enables `monitor sym` and names stop locations")
    gdb.add_argument("--cycles", default="max", help="DOSBox-X cycles setting (default max)")
    gdb.add_argument("--memsize", type=int, default=16, help="guest RAM in MB (default 16)")
    gdb.set_defaults(func=cmd_gdb)

    mcp = sub.add_parser("mcp", help="serve MCP tools on stdin/stdout for Claude Code and other agents")
    mcp.add_argument("--dosbox-tree", required=True, help="DOSBox-X source tree with src/dosbox-x built")
    mcp.set_defaults(func=cmd_mcp)

    dif = sub.add_parser("diff", help="diff two snapshots (.dbxsnap or DOSBox-X .sav)")
    dif.add_argument("a")
    dif.add_argument("b")
    dif.add_argument("--layout", help="field layout file: 'name offset type [count]' per line")
    dif.add_argument("--base", type=lambda v: int(v, 0), default=0, help="address layout offsets are relative to")
    dif.add_argument("--range", help="only compare START:END (hex or decimal)")
    dif.add_argument("--json", action="store_true", help="print JSON instead of text")
    dif.add_argument("--symbols", metavar="FILE", help="name changed ranges from a symbol file")
    dif.add_argument("--le", metavar="EXE", help="LE executable, needed when --symbols is a Watcom map")
    dif.set_defaults(func=cmd_diff)

    def program_options(p: argparse.ArgumentParser, required: bool = True) -> None:
        p.add_argument("--dosbox-tree", required=required, help="DOSBox-X source tree with src/dosbox-x built")
        p.add_argument("--dir", required=required, help="folder mounted as C: that holds the program")
        p.add_argument("--program", required=required, help="8.3 DOS file name to start, e.g. GAME.EXE")
        p.add_argument("arguments", nargs="*", help="arguments for the DOS program")
        p.add_argument("--le", action="store_true", help="LE executable: start at its LE entry point and "
                       "use static addresses")
        p.add_argument("--mz", action="store_true", help="real-mode MZ executable: use static addresses as "
                       "Ghidra's MZ loader shows them (image at 1000:0000)")
        p.add_argument("--ne", nargs="?", const="", default=None, metavar="FILE",
                       help="16-bit NE executable under a 286 DOS extender: start at its NE entry point and use "
                       "Ghidra's NE addresses (also segN:OOOO, SSSS:OOOO, MODULE!segN:OOOO). FILE (in --dir) "
                       "defaults to the program; give it when --program is a loader such as DPMILD16.EXE")
        p.add_argument("--symbols", metavar="FILE", help="symbol file: names in addresses and output")
        p.add_argument("--pm-cs-base", type=lambda v: int(v, 0), default=0,
                       help="linear base of the protected-mode code segment (default 0)")
        p.add_argument("--start", metavar="ADDR", help="run to this address (or symbol) first")
        p.add_argument("--keys", metavar="SPEC", help="keyboard input queued at the start point, e.g. "
                       "'enter wait:500 \"hello\" lctrl+c' (needs a DOSBox-X build with input.keyboard)")
        p.add_argument("--mouse", metavar="SPEC", help="mouse input queued at the start point, e.g. "
                       "'move:40,-16 click wait:200 +left move:8,0 -left' (needs input.mouse)")
        p.add_argument("--timeout", type=int, default=120, help="seconds to wait for each step (default 120)")
        p.add_argument("--cycles", default="max", help="DOSBox-X cycles setting (default max)")
        p.add_argument("--memsize", type=int, default=16, help="guest RAM in MB (default 16)")

    def watch_options(p: argparse.ArgumentParser) -> None:
        p.add_argument("--watch", action="append", default=[], metavar="NAME=ADDR:TYPE[:COUNT]",
                       help="a value to watch (repeatable): NAME=ADDR[:TYPE[:COUNT]] or SYMBOL[:TYPE[:COUNT]]; "
                            "types u8 s8 u16 s16 u32 (default) s32 f32 bytes:N")
        p.add_argument("--layout", help="layout file of fields to watch ('name offset type [count]')")
        p.add_argument("--base", help="address (or symbol) the layout's offsets are relative to")

    tr = sub.add_parser("trace", help="record executed addresses and call edges (coverage) to JSON")
    program_options(tr)
    tr.add_argument("--instructions", type=int, required=True, help="how many instructions to record")
    tr.add_argument("--chunk", type=int, help="instructions per agent trace (default: the agent's maximum)")
    tr.add_argument("--range", action="append", default=[], metavar="START:END",
                    help="only keep addresses in START:END or START+LENGTH (repeatable; symbols allowed)")
    tr.add_argument("--events", action="store_true", help="also write every kept address in order")
    tr.add_argument("--out", required=True, help="JSON file to write")
    tr.set_defaults(func=cmd_trace)

    cl = sub.add_parser("calls", help="log DOS (INT 21h), DPMI (INT 31h) or other software interrupt calls "
                        "with their registers and results (needs agent interrupt breakpoints)")
    program_options(cl)
    cl.add_argument("--int", action="append", metavar="VEC[/AH|/AX]",
                    help="interrupt to log, hex (repeatable): 21, 21/3d (AH=3Dh only), 31/0501 (AX=0501h); "
                         "default 21 and 31")
    cl.add_argument("--max", type=int, default=1000, help="stop after this many calls (default 1000)")
    cl.add_argument("--mode", action="append", choices=["real", "protected"],
                    help="only log calls made in this CPU mode (repeatable; default both)")
    cl.add_argument("--no-returns", action="store_true", help="don't record AX and carry on return")
    cl.add_argument("--list", action="store_true", help="print every call, not just the counts")
    cl.add_argument("--out", help="JSON file to write")
    cl.set_defaults(func=cmd_calls)

    shot = sub.add_parser("screenshot", help="capture the screen (VGA text and graphics modes) to PNG, and "
                          "print text-mode screens (needs agent video.capture)")
    program_options(shot)
    shot.add_argument("--run-ms", type=int, default=0, help="let the program run this long first (after --start)")
    shot.add_argument("--png", help="PNG file to write")
    shot.set_defaults(func=cmd_screenshot)

    rec = sub.add_parser("record", help="save the machine at the start point, run N instructions with "
                         "scripted input, and write a recording that `replay` repeats exactly")
    program_options(rec)
    rec.add_argument("--instructions", type=int, required=True, help="how many instructions to run")
    rec.add_argument("--out", required=True, help="recording folder to write")
    rec.set_defaults(func=cmd_record)

    rep = sub.add_parser("replay", help="replay a recording and check the machine ends the same "
                         "(exit 1 if not)")
    rep.add_argument("recording", help="folder written by `record`")
    rep.add_argument("--dosbox-tree", required=True, help="DOSBox-X source tree with src/dosbox-x built")
    rep.add_argument("--dir", required=True, help="folder mounted as C: that holds the program")
    rep.add_argument("--timeout", type=int, default=120, help="seconds to wait for the run (default 120)")
    rep.add_argument("--snapshot-out", metavar="FILE", help="also write the replay's final RAM as .dbxsnap")
    rep.add_argument("--json", action="store_true", help="print JSON")
    rep.set_defaults(func=cmd_replay)

    sa = sub.add_parser("sample", help="sample watched values every N instructions, at an address, "
                        "or on a timer, to TSV")
    program_options(sa)
    watch_options(sa)
    when = sa.add_mutually_exclusive_group(required=True)
    when.add_argument("--every", type=int, metavar="N", help="sample every N instructions")
    when.add_argument("--at", metavar="ADDR", help="sample each time execution reaches ADDR (or symbol)")
    when.add_argument("--interval-ms", type=int, metavar="MS", help="sample every MS milliseconds of wall time")
    sa.add_argument("--count", type=int, required=True, help="how many samples after the first")
    sa.add_argument("--until", metavar="EXPR", help="stop once EXPR (over watch names) holds at a sample")
    sa.add_argument("--out", required=True, help="TSV file to write")
    sa.set_defaults(func=cmd_sample)

    un = sub.add_parser("until", help="run until a condition over watched values holds (exit code 2 if it "
                        "never does)")
    program_options(un)
    watch_options(un)
    un.add_argument("--until", required=True, metavar="EXPR", help='condition, e.g. "health < 50"')
    un.set_defaults(func=cmd_until)

    du = sub.add_parser("dump", help="write the values a spec file names as a state dump (from a live "
                        "program at a chosen moment, or from a snapshot)")
    program_options(du, required=False)
    du.add_argument("--spec", required=True, help="spec file: 'value NAME ADDRESS TYPE [COUNT]' and "
                    "'struct NAME BASE LAYOUT [COUNT STRIDE]' lines")
    moment = du.add_mutually_exclusive_group()
    moment.add_argument("--at", metavar="ADDR", help="dump when execution reaches ADDR (or symbol)")
    moment.add_argument("--until", metavar="EXPR", help="dump when EXPR over the spec's names first holds")
    du.add_argument("--hit", type=int, default=1, help="with --at: dump at the N-th arrival (default 1)")
    du.add_argument("--snapshot", metavar="FILE", help="read a .dbxsnap or DOSBox-X .sav instead of running")
    du.add_argument("--le-file", metavar="EXE", help="with --snapshot and a Watcom map: the LE executable")
    du.add_argument("--meta", action="append", default=[], metavar="KEY=VALUE", help="extra @metadata lines")
    du.add_argument("--out", required=True, help="state file to write")
    du.set_defaults(func=cmd_dump)

    co = sub.add_parser("compare", help="compare two state dumps (exit code 1 if they differ)")
    co.add_argument("a")
    co.add_argument("b")
    co.add_argument("--tolerance", action="append", default=[], metavar="PATTERN=AMOUNT",
                    help="allowed absolute difference for names matching PATTERN (fnmatch), repeatable")
    co.add_argument("--ignore", action="append", default=[], metavar="PATTERN",
                    help="skip names matching PATTERN (fnmatch), repeatable")
    co.add_argument("--json", action="store_true", help="print JSON")
    co.set_defaults(func=cmd_compare)

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(name)s: %(message)s", stream=sys.stderr)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
