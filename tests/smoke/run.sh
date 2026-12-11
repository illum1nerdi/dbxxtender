#!/usr/bin/env bash
# Assemble the test program and run the headless smoke test against a DOSBox-X build tree.
# Usage: tests/smoke/run.sh <dosbox-x source tree with src/dosbox-x built>
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
tree="$(cd "${1:?usage: run.sh <dosbox-x tree>}" && pwd)"
work="$(mktemp -d /tmp/dbxx-smoke.XXXXXX)"
mkdir -p "$work/runtime"

nasm -f bin -o "$work/runtime/HELLO.COM" "$here/hello.asm"
status=0
timeout 180 python3 "$here/smoke.py" "$tree" "$work/runtime" "$work/scratch" || status=$?
if [ "$status" -ne 0 ]; then
    echo "--- DOSBox-X log (last 40 lines) ---"
    tail -40 "$work/scratch/dosbox.log" || true
fi
exit "$status"
