#!/usr/bin/env bash
# Build stock DOSBox-X (the upstream "-ai" release, which ships the RPC debugger agent)
# headless on Linux. dbxxtender never patches DOSBox-X: it drives a stock build.
#
# Usage: scripts/build_dosbox.sh [dest-dir] [git-ref]
#   dest-dir defaults to ./.dosbox-x, git-ref to the pinned release tag below.
# Needs: git, a C++ toolchain, autotools, SDL2 and SDL2_net dev packages
#   (Ubuntu: see .github/workflows/ci.yml for the apt package list).
set -euo pipefail

DOSBOX_REF_DEFAULT="dosbox-x-v2026.12.01-ai"
dest="${1:-.dosbox-x}"
ref="${2:-$DOSBOX_REF_DEFAULT}"

if [ ! -d "$dest/.git" ]; then
    git clone --depth 1 --branch "$ref" https://github.com/joncampbell123/dosbox-x.git "$dest"
fi

cd "$dest"
./autogen.sh
chmod +x configure vs/sdl/build-scripts/strip_fPIC.sh
./configure --enable-debug=heavy --enable-sdl2 --enable-dosbox_agent
make -j"$(nproc)"
grep -q "define C_DOSBOX_AGENT 1" config.h
echo "Built $(pwd)/src/dosbox-x from $ref"
