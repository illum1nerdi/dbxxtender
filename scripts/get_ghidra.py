"""Download Ghidra and build the LE/LX loader extension into it, for tests/ghidra/test_ghidra.py.

Usage: python3 scripts/get_ghidra.py [dest]     (default .ghidra; Linux and Windows)
Needs Java 21 (JAVA_HOME or java on PATH) and git. Prints the Ghidra install directory last.

Ghidra itself does not read LE executables (it would load only the real-mode stub); the
Apache-2.0 extension yetmorecode/ghidra-lx-loader adds the `LeLoader` used here. Both are pinned.
"""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path

GHIDRA_VERSION = "12.1.3"
GHIDRA_URL = ("https://github.com/NationalSecurityAgency/ghidra/releases/download/"
              "Ghidra_12.1.3_build/ghidra_12.1.3_PUBLIC_20260817.zip")
GHIDRA_SHA256 = "93a5d11a9ad510622acaaf908c556a7b9b764d338e78a7567f3689bf5081fd54"
LOADER_REPO = "https://github.com/yetmorecode/ghidra-lx-loader"
LOADER_COMMIT = "60bae5199fdada5b3b825741a94bfbbe04cb7a5f"


def main() -> int:
    dest = Path(sys.argv[1] if len(sys.argv) > 1 else ".ghidra").resolve()
    dest.mkdir(parents=True, exist_ok=True)
    install = dest / f"ghidra_{GHIDRA_VERSION}_PUBLIC"
    if not (install / "support").is_dir():
        archive = dest / "ghidra.zip"
        print(f"downloading {GHIDRA_URL}", flush=True)
        urllib.request.urlretrieve(GHIDRA_URL, archive)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        if digest != GHIDRA_SHA256:
            raise SystemExit(f"Ghidra download has sha256 {digest}, expected {GHIDRA_SHA256}")
        with zipfile.ZipFile(archive) as zf:
            zf.extractall(dest)
        archive.unlink()
        if os.name != "nt":
            for path in install.rglob("*"):
                rel = path.relative_to(install).parts
                if path.is_file() and ("os" in rel or rel[0] == "support" or path.name == "ghidraRun"):
                    path.chmod(path.stat().st_mode | 0o111)

    extensions = install / "Ghidra" / "Extensions"
    if not any("name=LxLoader" in props.read_text(errors="replace")
               for props in extensions.glob("*/extension.properties")):
        source = dest / "ghidra-lx-loader"
        if not (source / ".git").is_dir():
            subprocess.run(["git", "init", "-q", str(source)], check=True)
            subprocess.run(["git", "-C", str(source), "fetch", "-q", "--depth", "1", LOADER_REPO, LOADER_COMMIT],
                           check=True)
            subprocess.run(["git", "-C", str(source), "checkout", "-q", "FETCH_HEAD"], check=True)
        gradlew = install / "support" / "gradle" / ("gradlew.bat" if os.name == "nt" else "gradlew")
        subprocess.run([str(gradlew), "-q", "-p", str(source), f"-PGHIDRA_INSTALL_DIR={install}", "buildExtension"],
                       check=True)
        built = sorted((source / "dist").glob("*.zip"))
        if not built:
            raise SystemExit("the loader build produced no extension zip")
        with zipfile.ZipFile(built[-1]) as zf:
            zf.extractall(extensions)
    print(install)
    return 0


if __name__ == "__main__":
    sys.exit(main())
