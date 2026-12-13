"""Build the 16-bit NE test program NE16.EXE and its DLL NEDLL.DLL (ne16.asm, nedll.asm).

    from build_ne import build
    exe, symbols = build(out_dir)   # symbols: {"bump": static address, "marker": ..., "entry": ...}

Assembled with nasm (-f obj) and linked by Open Watcom's wlink as 16-bit Windows-format NE files
($WATCOM, else <repo>/.watcom; scripts/get_watcom.py fetches it). The program's header is then
marked as a DOS-extended application, as HX's PatchNE does: target OS 5 (DPMI16, the value Borland's
16-bit extender uses) and application type "full screen", so an NE loader for DOS runs it instead
of handing it to Windows. Static addresses are Ghidra's (segment 1 at 1000:0000, see dbxxtender.ne).
"""
from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(HERE))
from build_le import watcom_root  # noqa: E402
from dbxxtender import ne  # noqa: E402

DLL_LINK = """format windows dll
name NEDLL.DLL
file nedll.obj
export ADDONE.1, TWICE.2
option modname=NEDLL, map=NEDLL.MAP, quiet
"""
EXE_LINK = """format windows
name NE16.EXE
file ne16.obj
import ADDONE NEDLL.1
import TWICE NEDLL.TWICE
option modname=NE16, map=NE16.MAP, stack=2048, heapsize=1024, quiet, packcode=0, packdata=0
"""
TARGET_OS_DPMI16 = 5


def mark_dos_extended(exe: Path, target_os: int = TARGET_OS_DPMI16) -> None:
    data = bytearray(exe.read_bytes())
    header = struct.unpack_from("<I", data, 0x3C)[0]
    data[header + 0x36] = target_os
    data[header + 0x0D] &= ~0x07      # application type: full screen (not a Windows GUI program)
    exe.write_bytes(bytes(data))


def build(out_dir: Path) -> tuple[Path, dict[str, int]]:
    root = watcom_root()
    host_bin = root / ("binnt64" if os.name == "nt" else "binl64")
    wlink = str(host_bin / ("wlink.exe" if os.name == "nt" else "wlink"))
    nasm = os.environ.get("NASM") or shutil.which("nasm") or "nasm"
    env = dict(os.environ, WATCOM=str(root),
               PATH=str(host_bin) + os.pathsep + str(root / "binw") + os.pathsep + os.environ.get("PATH", ""))
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, link in (("nedll", DLL_LINK), ("ne16", EXE_LINK)):
        subprocess.run([nasm, "-f", "obj", "-o", str(out_dir / f"{name}.obj"), str(HERE / f"{name}.asm")], check=True)
        (out_dir / f"{name}.lnk").write_text(link)
        subprocess.run([wlink, f"@{name}.lnk"], cwd=str(out_dir), env=env, check=True)
    exe = out_dir / "NE16.EXE"
    mark_dos_extended(exe)
    image = ne.parse(exe)
    symbols = {"entry": image.entry_static}
    for line in (out_dir / "NE16.MAP").read_text(errors="replace").splitlines():
        match = re.match(r"([0-9a-fA-F]{4}):([0-9a-fA-F]{4})[ +*]+(\S+)\s*$", line)
        if match:
            symbols[match.group(3)] = image.static_address(int(match.group(1), 16), int(match.group(2), 16))
    return exe, symbols


if __name__ == "__main__":
    exe, found = build(Path(sys.argv[1] if len(sys.argv) > 1 else "."))
    for name, address in found.items():
        print(f"{address:#010x} {name}")
