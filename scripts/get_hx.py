"""Download the HX DOS extender runtime, used only to run the 16-bit NE test program.

Usage: python3 scripts/get_hx.py [dest]    (default .hx; works on Linux and Windows)

HX (https://github.com/Baron-von-Riedesel/HX) is freeware: "may be used for any purpose" and
"can be freely distributed with any application" (HXRT.TXT). Of its runtime only the 16-bit parts
are kept: HDPMI16.EXE (a DPMI host) and DPMILD16.EXE (a loader for 16-bit NE programs and DLLs, the
part a 286 DOS extender plays), plus the licence text. The download is checked by its sha256.
"""
import hashlib
import io
import sys
import urllib.request
import zipfile
from pathlib import Path

VERSION = "v2.24"
URL = f"https://github.com/Baron-von-Riedesel/HX/releases/download/{VERSION}/HXRT224.zip"
SHA256 = "641e92a2c1faf5ab8429518be346a27abebdb6a72f04435dabaf6acb992855e8"
KEEP = {"BIN/HDPMI16.EXE": "HDPMI16.EXE", "BIN/DPMILD16.EXE": "DPMILD16.EXE", "HXRT.TXT": "HXRT.TXT"}

dest = Path(sys.argv[1] if len(sys.argv) > 1 else ".hx")
dest.mkdir(parents=True, exist_ok=True)
print(f"downloading {URL}", flush=True)
data = urllib.request.urlopen(URL, timeout=120).read()
digest = hashlib.sha256(data).hexdigest()
if digest != SHA256:
    raise SystemExit(f"HX download has sha256 {digest}, expected {SHA256}")
with zipfile.ZipFile(io.BytesIO(data)) as archive:
    for member, name in KEEP.items():
        (dest / name).write_bytes(archive.read(member))
print(f"HX {VERSION} 16-bit runtime in {dest.resolve()}")
