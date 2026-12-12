"""dbxxtender command line.

    python3 -m dbxxtender gdb --dosbox-tree .dosbox-x --dir ./runtime --program GAME.EXE [--port 1234]
    python3 -m dbxxtender mcp --dosbox-tree .dosbox-x            (MCP server on stdio)
    python3 -m dbxxtender diff A.dbxsnap B.sav [--layout fields.txt --base 0x123456] [--json]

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

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(name)s: %(message)s", stream=sys.stderr)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
