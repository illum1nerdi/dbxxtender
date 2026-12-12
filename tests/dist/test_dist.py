#!/usr/bin/env python3
"""Prebuilt DOSBox-X archives: scripts/package_dosbox.py packs a tree, scripts/get_dosbox.py checks
and unpacks it.

python3 tests/dist/test_dist.py            offline: a fake tree (a git repo with a stand-in
                                           executable) packed, checked and unpacked
python3 tests/dist/test_dist.py <tree>     also packs a real Linux build, unpacks it elsewhere
                                           and runs the smoke test against the unpacked copy
"""
from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))
import get_dosbox  # noqa: E402
import package_dosbox  # noqa: E402

failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""), flush=True)
    if not ok:
        failures.append(name)


def fake_tree(root: Path) -> Path:
    tree = root / "tree"
    (tree / "src").mkdir(parents=True)
    shutil.copyfile(shutil.which("true") or "/bin/true", tree / "src" / "dosbox-x")
    (tree / "src" / "dosbox-x").chmod(0o755)
    (tree / "client" / "python" / "dosbox_agent").mkdir(parents=True)
    (tree / "client" / "python" / "dosbox_agent" / "__init__.py").write_text("# client\n")
    (tree / "client" / "python" / "dosbox_agent" / "__pycache__").mkdir()
    (tree / "client" / "python" / "dosbox_agent" / "__pycache__" / "x.pyc").write_bytes(b"\0")
    (tree / "COPYING").write_text("GNU GENERAL PUBLIC LICENSE\n")
    (tree / "big.o").write_bytes(b"\0" * 4096)
    git = ["git", "-C", str(tree), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run(git[:3] + ["init", "-q"], check=True)
    subprocess.run(git + ["add", "."], check=True)
    subprocess.run(git + ["commit", "-q", "-m", "fake"], check=True)
    return tree


def offline(work: Path) -> None:
    tree = fake_tree(work)
    out = work / "out"
    name = "dosbox-x-test-linux-x64"
    archive = package_dosbox.package(tree, out, name, "some-ref", "https://example.invalid/dosbox-x.git")
    with tarfile.open(archive) as tar:
        names = sorted(tar.getnames())
    check("the archive holds the executable, the client, the licence and the source note",
          {f"{name}/src/dosbox-x", f"{name}/client/python/dosbox_agent/__init__.py", f"{name}/COPYING",
           f"{name}/SOURCE.txt"} <= set(names), str(names))
    check("build leftovers and caches stay out", not any(n.endswith((".o", ".pyc")) for n in names), str(names))
    checksum = (out / f"{name}.tar.gz.sha256").read_text()
    check("the checksum file is sha256sum format",
          checksum == f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n", checksum)
    with tarfile.open(out / f"{name}-source.tar.gz") as tar:
        source = tar.getnames()
    check("the source archive holds the commit", f"{name}-source/big.o" in source, str(source[:5]))

    dest = work / "installed"
    get_dosbox.install(archive, checksum, name, dest)
    note = (dest / "SOURCE.txt").read_text()
    check("install unpacks the tree where asked", (dest / "src" / "dosbox-x").is_file() and "Commit: " in note
          and "some-ref" in note, note)
    (dest / "stale").write_text("x")
    get_dosbox.install(archive, checksum, name, dest)
    check("installing again replaces the old tree", not (dest / "stale").exists())
    try:
        get_dosbox.install(archive, "0" * 64 + "  x\n", name, work / "bad")
        refused = False
    except SystemExit as error:
        refused = "checksum mismatch" in str(error)
    check("a wrong checksum is refused", refused and not (work / "bad").exists())
    check("origin URLs give the repository", get_dosbox.origin_repo(REPO).count("/") == 1)
    ci = (REPO / ".github" / "workflows" / "ci.yml").read_text()
    publish = (REPO / ".github" / "workflows" / "dosbox-build.yml").read_text()
    stock = re.search(r"DOSBOX_REF: (\S+)", ci).group(1)
    plus = re.search(r"INPUT_REF: (\S+)", ci).group(1)
    check("the published builds are the ones CI tests", f"ref: {stock}" in publish and f"ref: {plus}" in publish,
          f"{stock}, {plus}")


def real(work: Path, tree: Path) -> None:
    out = work / "real-out"
    name = "dosbox-x-real-linux-x64"
    archive = package_dosbox.package(tree, out, name, "ref", "repo")
    check("a real build packs small", archive.stat().st_size < 60 << 20, f"{archive.stat().st_size} bytes")
    dest = work / "real-installed"
    get_dosbox.install(archive, (out / f"{name}.tar.gz.sha256").read_text(), name, dest)
    smoke = subprocess.run([str(REPO / "tests" / "smoke" / "run.sh"), str(dest)], capture_output=True, text=True,
                           timeout=600)
    check("the smoke test passes against the unpacked build", smoke.returncode == 0,
          "" if smoke.returncode == 0 else (smoke.stdout + smoke.stderr)[-300:])


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="dbxx-dist-") as tmp:
        work = Path(tmp)
        offline(work)
        if len(sys.argv) > 1:
            real(work, Path(sys.argv[1]).resolve())
    print("RESULT: " + ("OK" if not failures else "FAILED " + ", ".join(failures)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
