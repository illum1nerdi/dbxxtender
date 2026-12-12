"""dbxxtender command line.

    python3 -m dbxxtender gdb --dosbox-tree .dosbox-x --dir ./runtime --program GAME.EXE [--port 1234]
    python3 -m dbxxtender mcp --dosbox-tree .dosbox-x            (MCP server on stdio)
    python3 -m dbxxtender diff A.dbxsnap B.sav [--layout fields.txt --base 0x123456] [--json]
    python3 -m dbxxtender trace --dosbox-tree .dosbox-x --dir ./runtime --program GAME.EXE \
        --instructions 1000000 --out trace.json [--le] [--symbols FILE] [--start ADDR] [--range A:B]
    python3 -m dbxxtender sample ... --watch health=0x1A2B40:s16 (--every N | --at ADDR | --interval-ms MS) \
        --count 100 [--until EXPR] --out samples.tsv
    python3 -m dbxxtender until ... --watch health=0x1A2B40:s16 --until "health < 50"

Starts DOSBox-X headless, starts the program stopped at its entry point, and serves the GDB
remote protocol on 127.0.0.1:<port> until gdb kills or detaches (or Ctrl-C here).
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from .gdbstub import GdbServer, listen
from .launcher import HeadlessDosbox
from . import snapshot


def cmd_gdb(args: argparse.Namespace) -> int:
    def make_box() -> HeadlessDosbox:
        return HeadlessDosbox(Path(args.dosbox_tree), Path(args.dir), cycles=args.cycles, memsize_mb=args.memsize)

    table = None
    if args.symbols:
        from . import symbols  # noqa: PLC0415

        le_for_map = (Path(args.le) if args.le else Path(args.dir) / args.program) if args.le is not None else None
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

        table = symbols.load(args.symbols, exe if args.le else None)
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
    if args.start is None:
        return True
    target.add_breakpoint(args.start, once=True)
    stop = target.run(args.timeout * 1000)
    if stop.get("reason") != "breakpoint":
        print(f"dbxxtender: did not reach {args.start}: {stop}", file=sys.stderr)
        return False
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dbxxtender")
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

    def program_options(p: argparse.ArgumentParser) -> None:
        p.add_argument("--dosbox-tree", required=True, help="DOSBox-X source tree with src/dosbox-x built")
        p.add_argument("--dir", required=True, help="folder mounted as C: that holds the program")
        p.add_argument("--program", required=True, help="8.3 DOS file name to start, e.g. GAME.EXE")
        p.add_argument("arguments", nargs="*", help="arguments for the DOS program")
        p.add_argument("--le", action="store_true", help="LE executable: start at its LE entry point and "
                       "use static addresses")
        p.add_argument("--symbols", metavar="FILE", help="symbol file: names in addresses and output")
        p.add_argument("--pm-cs-base", type=lambda v: int(v, 0), default=0,
                       help="linear base of the protected-mode code segment (default 0)")
        p.add_argument("--start", metavar="ADDR", help="run to this address (or symbol) first")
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

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(name)s: %(message)s", stream=sys.stderr)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
