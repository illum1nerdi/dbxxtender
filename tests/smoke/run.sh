#!/usr/bin/env bash
# Run the headless smoke test against a DOSBox-X build tree.
# Usage: tests/smoke/run.sh <dosbox-x source tree with DOSBox-X built>
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
exec python3 "$here/smoke.py" "${1:?usage: run.sh <dosbox-x tree>}"
