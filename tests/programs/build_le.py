"""Build tests/programs/le32.c into LE32.EXE with Open Watcom and read its link map.

    from build_le import build
    symbols = build(out_dir)    # {"tick_": static address, "_counter": ..., "entry"...}

Finds Open Watcom through $WATCOM, else <repo>/.watcom (scripts/get_watcom.py fetches it).
Static addresses are object relocation base + offset, which is where Ghidra's LE loaders put them.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
from dbxxtender import le  # noqa: E402


def watcom_root() -> Path:
    root = Path(os.environ.get("WATCOM") or REPO / ".watcom")
    if not (root / "h").is_dir():
        raise FileNotFoundError(f"no Open Watcom at {root}; run scripts/get_watcom.py")
    return root.resolve()


def compile_dos4g(source: Path, out_dir: Path, name: str, system: str = "dos4g") -> Path:
    """Compile one C file into <name>.EXE and <name>.MAP; include/ is on the path. `system` is a
    wlink system: dos4g or dos32a (32-bit LE with that extender), or dos (16-bit real mode, large
    model, so the image has segment relocations)."""
    root = watcom_root()
    host_bin = root / ("binnt64" if os.name == "nt" else "binl64")
    env = dict(os.environ, WATCOM=str(root), INCLUDE=str(root / "h") + os.pathsep + str(REPO / "include"),
               PATH=str(host_bin) + os.pathsep + str(root / "binw") + os.pathsep + os.environ.get("PATH", ""))
    out_dir.mkdir(parents=True, exist_ok=True)
    tool = "wcl" if system == "dos" else "wcl386"
    exe = tool + (".exe" if os.name == "nt" else "")
    model = ["-ml"] if system == "dos" else []
    subprocess.run([str(host_bin / exe), "-q", "-bt=dos", f"-l={system}", *model, f"-fm={name}.MAP",
                    f"-fe={name}.EXE", str(source)], cwd=str(out_dir), env=env, check=True)
    return out_dir / f"{name}.EXE"


def build(out_dir: Path) -> dict[str, int]:
    compile_dos4g(HERE / "le32.c", out_dir, "LE32")
    image = le.parse(out_dir / "LE32.EXE")
    symbols = {"entry": image.entry_static}
    for line in (out_dir / "LE32.MAP").read_text(errors="replace").splitlines():
        match = re.match(r"([0-9a-fA-F]{4}):([0-9a-fA-F]{8})[ +*]+(\S+)\s*$", line)
        if match:
            obj, offset, name = int(match.group(1), 16), int(match.group(2), 16), match.group(3)
            if 1 <= obj <= len(image.objects):
                symbols[name] = image.objects[obj - 1].base + offset
    return symbols


if __name__ == "__main__":
    for name, address in build(Path(sys.argv[1] if len(sys.argv) > 1 else ".")).items():
        print(f"{address:#010x} {name}")
