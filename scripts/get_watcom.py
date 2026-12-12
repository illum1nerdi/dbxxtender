"""Download and unpack the Open Watcom v2 toolchain, used only to build the LE test program.

Usage: python3 scripts/get_watcom.py [dest]    (default .watcom; works on Linux and Windows)
Open Watcom publishes one rolling snapshot; CI caches the unpacked copy.
"""
import sys
import tarfile
import urllib.request
from pathlib import Path

URL = "https://github.com/open-watcom/open-watcom-v2/releases/download/Current-build/ow-snapshot.tar.xz"
# Only what wcl386 needs to build a DOS/4GW-style program on a Linux or Windows x64 host.
KEEP = ("binl64/", "binnt64/", "binw/", "h/", "lib386/")

dest = Path(sys.argv[1] if len(sys.argv) > 1 else ".watcom")
dest.mkdir(parents=True, exist_ok=True)
archive = dest / "ow-snapshot.tar.xz"
if not archive.exists():
    print(f"downloading {URL}", flush=True)
    urllib.request.urlretrieve(URL, archive)
with tarfile.open(archive, "r:xz") as tar:
    members = [m for m in tar.getmembers() if m.name.lstrip("./").startswith(KEEP)]
    tar.extractall(dest, members=members, filter="data" if hasattr(tarfile, "data_filter") else None)
archive.unlink()
print(f"Open Watcom unpacked into {dest.resolve()}")
