"""dbxxtender command line.

    python3 -m dbxxtender gdb --dosbox-tree .dosbox-x --dir ./runtime --program GAME.EXE [--port 1234]

Starts DOSBox-X headless, starts the program stopped at its entry point, and serves the GDB
remote protocol on 127.0.0.1:<port> until gdb kills or detaches (or Ctrl-C here).
"""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from .gdbstub import GdbServer, listen
from .launcher import HeadlessDosbox


def cmd_gdb(args: argparse.Namespace) -> int:
    with HeadlessDosbox(Path(args.dosbox_tree), Path(args.dir), cycles=args.cycles) as box:
        session = box.client.start(args.program, args.arguments)
        server_socket = listen(args.host, args.port)
        port = server_socket.getsockname()[1]
        print(f"dbxxtender: {args.program} stopped at entry; gdb remote on {args.host}:{port}", flush=True)
        try:
            conn, peer = server_socket.accept()
            logging.getLogger("dbxxtender.gdb").info("gdb connected from %s", peer)
            stub = GdbServer(box.client, session.id, box.agent.MemoryAddress, pm_cs_base=args.pm_cs_base)
            with conn:
                stub.serve(conn)
        finally:
            server_socket.close()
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
    gdb.add_argument("--cycles", default="max", help="DOSBox-X cycles setting (default max)")
    gdb.set_defaults(func=cmd_gdb)

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(name)s: %(message)s", stream=sys.stderr)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
