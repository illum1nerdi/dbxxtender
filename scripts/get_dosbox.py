#!/usr/bin/env python3
"""Download a prebuilt Linux x86-64 DOSBox-X for dbxxtender instead of building it (~12 minutes).

Usage: python3 scripts/get_dosbox.py [dest] [--variant stock|plus] [--repo OWNER/NAME] [--url URL]

  stock  the pinned DOSBox-X "-ai" release tag (what scripts/build_dosbox.sh builds by default)
  plus   the DOSBox-X branch with the agent methods proposed upstream (keyboard and mouse input,
         save states, interrupt breakpoints, screen capture), the build the CI job `input` uses

The archives are published by .github/workflows/dosbox-build.yml as assets of this repository's
release `dosbox-x-linux`; --repo defaults to the GitHub repository of this checkout's `origin`.
The download is checked against its .sha256 file. `dest` (default .dosbox-x, or .dosbox-x-plus)
can then be passed as the DOSBox-X tree to every dbxxtender command and test. It needs the
runtime libraries of the build: on Ubuntu 24.04, `apt-get install libsdl2-2.0-0
libsdl2-net-2.0-0 libpng16-16t64 libpcap0.8t64 libfreetype6 libslirp0 libxkbfile1 libncurses6
libasound2t64 libxrandr2`.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

RELEASE_TAG = "dosbox-x-linux"
NAMES = {"stock": "dosbox-x-stock-linux-x64", "plus": "dosbox-x-plus-linux-x64"}


def origin_repo(checkout: Path) -> str:
    url = subprocess.run(["git", "-C", str(checkout), "remote", "get-url", "origin"], capture_output=True,
                         text=True).stdout.strip()
    match = re.search(r"github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?/?$", url)
    if not match:
        raise SystemExit("get_dosbox: cannot tell the GitHub repository from `git remote get-url origin`; "
                         "pass --repo OWNER/NAME")
    return match.group(1)


def fetch(url: str, path: Path) -> None:
    with urllib.request.urlopen(url, timeout=120) as response, open(path, "wb") as out:
        shutil.copyfileobj(response, out)


def install(archive: Path, checksum_line: str, name: str, dest: Path) -> None:
    """Check `archive` against a `sha256sum` line and unpack its `name/` folder as `dest`."""
    expected = checksum_line.split()[0].lower()
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if digest != expected:
        raise SystemExit(f"get_dosbox: checksum mismatch for {archive.name}: got {digest}, expected {expected}")
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp, tarfile.open(archive) as tar:
        if hasattr(tarfile, "data_filter"):
            tar.extractall(tmp, filter="data")
        else:  # Python before 3.10.12 / 3.11.4: refuse links and paths that leave the folder
            for member in tar.getmembers():
                if member.issym() or member.islnk() or member.name.startswith("/") or ".." in Path(member.name).parts:
                    raise SystemExit(f"get_dosbox: unsafe entry {member.name!r} in {archive.name}")
            tar.extractall(tmp)
        unpacked = Path(tmp) / name
        if not (unpacked / "src" / "dosbox-x").is_file():
            raise SystemExit(f"get_dosbox: {archive.name} has no {name}/src/dosbox-x")
        if dest.exists():
            shutil.rmtree(dest)
        unpacked.rename(dest)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("dest", nargs="?", type=Path)
    parser.add_argument("--variant", choices=sorted(NAMES), default="stock")
    parser.add_argument("--repo", help="GitHub repository holding the release (OWNER/NAME)")
    parser.add_argument("--url", help="base URL of the release assets (overrides --repo)")
    args = parser.parse_args()
    name = NAMES[args.variant]
    dest = (args.dest or Path(".dosbox-x" if args.variant == "stock" else ".dosbox-x-plus")).resolve()
    base = args.url or (f"https://github.com/{args.repo or origin_repo(Path(__file__).parent)}"
                        f"/releases/download/{RELEASE_TAG}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / f"{name}.tar.gz"
        checksum = Path(tmp) / f"{name}.tar.gz.sha256"
        fetch(f"{base}/{checksum.name}", checksum)
        fetch(f"{base}/{archive.name}", archive)
        install(archive, checksum.read_text(), name, dest)
    exe = dest / "src" / "dosbox-x"
    exe.chmod(exe.stat().st_mode | 0o111)
    print(f"DOSBox-X ({args.variant}) is in {dest}; {(dest / 'SOURCE.txt').read_text().splitlines()[3]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
