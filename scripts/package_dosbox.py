#!/usr/bin/env python3
"""Pack a Linux DOSBox-X build into the small tree dbxxtender needs, for unattended machines.

Usage: python3 scripts/package_dosbox.py <built tree> <out dir> <name> [--ref REF] [--repo URL]

Writes <out dir>/<name>.tar.gz with:
  <name>/src/dosbox-x        the executable, stripped (the launcher looks for it there)
  <name>/client/python/      the agent's Python client (GPL-2.0, imported from the tree)
  <name>/COPYING             DOSBox-X's licence
  <name>/SOURCE.txt          the repository and commit it was built from
plus <name>.tar.gz.sha256, and <name>-source.tar.gz (`git archive` of that commit), so the
corresponding source travels with the binary as the GPL asks.
"""
from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def package(tree: Path, out_dir: Path, name: str, ref: str, repo: str) -> Path:
    exe = tree / "src" / "dosbox-x"
    if not exe.is_file():
        raise SystemExit(f"package_dosbox: {exe} not found (build first)")
    commit = subprocess.run(["git", "-C", str(tree), "rev-parse", "HEAD"], check=True, capture_output=True,
                            text=True).stdout.strip()
    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / name
        (root / "src").mkdir(parents=True)
        subprocess.run(["strip", "-o", str(root / "src" / "dosbox-x"), str(exe)], check=True)
        shutil.copytree(tree / "client" / "python", root / "client" / "python",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        shutil.copyfile(tree / "COPYING", root / "COPYING")
        (root / "SOURCE.txt").write_text(
            f"DOSBox-X built for dbxxtender (GPL-2.0, see COPYING).\n"
            f"Repository: {repo}\nRef: {ref}\nCommit: {commit}\n"
            f"The source of this commit is published next to this archive as {name}-source.tar.gz.\n")
        archive = out_dir / f"{name}.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(root, arcname=name)
    (out_dir / f"{archive.name}.sha256").write_text(f"{sha256(archive)}  {archive.name}\n")
    with open(out_dir / f"{name}-source.tar.gz", "wb") as source:
        subprocess.run(["git", "-C", str(tree), "archive", "--format=tar.gz", f"--prefix={name}-source/", commit],
                       check=True, stdout=source)
    return archive


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("tree", type=Path)
    parser.add_argument("out_dir", type=Path)
    parser.add_argument("name")
    parser.add_argument("--ref", default="")
    parser.add_argument("--repo", default="")
    args = parser.parse_args()
    archive = package(args.tree.resolve(), args.out_dir, args.name, args.ref, args.repo)
    print(f"wrote {archive} ({archive.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
