# dbxxtender — rules for every session

Tooling that drives a **stock** DOSBox-X `-ai` release build (JSON-RPC debugger agent over a Unix
socket, headless debugger) for AI agents and Ghidra. Not a fork: never vendor or patch DOSBox-X here.
Emulator-side needs become upstream PRs to `joncampbell123/dosbox-x` branch `main-ai`.

- **Every change needs a reproducible test that runs with no person watching** and is wired into
  `.github/workflows/ci.yml`. Test programs are built from source in `tests/` (nasm, or Open Watcom
  for the LE program: `scripts/get_watcom.py`, `tests/programs/build_le.py`), never game binaries.
- **Never commit commercial program data** (games or any other software): no executables, assets,
  save states, memory dumps or traces of them.
- **Keep the repo general-purpose**: never name the owner, the owner's other projects or specific
  games in code, docs, commits or PR text. dbxxtender is for any DOS program.
- Build DOSBox-X with `scripts/build_dosbox.sh` (pinned release tag inside), or on Windows
  `scripts/build_dosbox.ps1` (MSBuild, `Agent Debug SDL2|x64`; keep both tags in step). On Windows the
  launcher uses a named pipe; keep everything in `launcher.py` and the tests portable to both. Run it headless:
  `SDL_VIDEODRIVER=dummy`, stdin from `/dev/null`, conf `[dosbox] debugger headless=true`,
  `--agent-config <env file>`, `-nopromptquit`.
- The agent's Python client lives in the DOSBox-X tree (`client/python/dosbox_agent`); import it from
  there rather than copying it (it is GPL-2.0 like DOSBox-X).
- Agent register values come back as hex strings and use 32-bit names (`ecx`, not `cx`).
- Debug runs need `[cpu] core=normal` (the launcher sets it): the dynamic core executes whole
  blocks, so agent steps and breakpoints skip instructions in protected mode.
- `dbxxtender/launcher.py` starts DOSBox-X headless; `dbxxtender/gdbstub.py` is the GDB server
  (linear addresses, eip reported linear). Tests: `tests/smoke/run.sh <tree>`,
  `python3 tests/gdb/test_gdb.py <tree>`, `python3 tests/snapshot/test_snapshot.py <tree>`, `python3 tests/mcp/test_mcp.py <tree>`, `python3 tests/le/test_le.py <tree>` (includes traces, sampling and state dumps),
  `python3 tests/ghidra/test_ghidra.py <tree> <ghidra dir>` (`scripts/get_ghidra.py` fetches Ghidra and builds the LE loader; Java 21).
- `dbxxtender/le.py` parses LE files and locates their objects in RAM; `dbxxtender/leload.py` runs an LE
  program to its entry point. With interrupt breakpoints `single_run` does it in one instance (stop at INT 21h
  AH=3Eh, the extender's file close; needed for PMODE/W, which loads at a moving address;
  `python3 tests/le/test_single_run.py <tree>` in the `input` job). Otherwise: scout run in one DOSBox-X instance, real run in a fresh one: stopping a
  session inside an extender can crash the emulator); the entry breakpoint's selector must read base 0 at the IVT and BIOS
  area too, since an extender's file buffer holds a second copy of the code: `tests/le/test_selector.py`).
- `dbxxtender/target.py` wraps one session in linear addresses; `dbxxtender/mcp_server.py` is the
  stdio MCP server built on it (stdlib only).
- `dbxxtender/snapshot.py`: RAM snapshots (.dbxsnap, or DOSBox-X .sav) and layout-aware diffs.
- `dbxxtender/symbols.py`: symbol tables (plain files from `ghidra_scripts/ExportSymbols.java`, Watcom
  maps); `python3 tests/symbols/test_symbols.py` needs no emulator.
- `dbxxtender/trace.py`: traces and coverage from agent `trace.*` (chunks of `max_trace_events`; the
  agent records the instruction it stops at without running it, so that last event is dropped);
  `ghidra_scripts/MarkCoverage.java` marks coverage; `python3 tests/trace/test_trace.py` needs no emulator.
- `dbxxtender/sample.py`: watch lists, sampling to TSV (every N instructions via the trace counter, at an
  address, on a timer) and `run_until` (value-change watchpoints on the bytes a condition reads; conditions
  are a whitelisted AST); `python3 tests/sample/test_sample.py` needs no emulator.
- `dbxxtender/state.py`: `dbxx-state 1` dumps (spec in `docs/state-format.md`; keep it, the parser and
  `include/dbxx_state.h` in step), spec files, `compare`; `python3 tests/state/test_state.py` needs no emulator.
  `tests/programs/rebuild.c` is the "rebuild" the LE test compares against.
- `dbxxtender/mz.py`: real-mode MZ programs as a one-object map (static image at 0x10000 = Ghidra's MZ
  loader; Watcom 16-bit maps are `SSSS:OOOO`); `--mz` in the CLI, `mz: true` in MCP. `python3 tests/formats/test_formats.py
  <tree>` covers MZ and DOS/32A. Open Watcom's `lib286/` is needed for the 16-bit program.
- `dbxxtender/ne.py`: 16-bit NE programs and DLLs (parser, relocation masks, Ghidra's NE addresses: segment N
  at selector 0x1000+8*(N-1), flat value selector<<16|offset; `segN:OOOO`, `SSSS:OOOO`, `MODULE!segN:OOOO`),
  NeMap (per-selector bases; Target/gdb compute protected-mode PCs through it), descriptor tables from the
  debugger's `CPU` command. `dbxxtender/neload.py` runs to the NE entry point on INT 21h interrupt
  breakpoints (needs the `input` build). `--ne [FILE]` in the CLI, `ne`/`ne_file` in MCP.
  `python3 tests/ne/test_ne_offline.py` (nasm + Watcom, no emulator), `python3 tests/ne/test_ne.py <tree>`
  (`input` job; HX's free DPMILD16/HDPMI16 from `scripts/get_hx.py`, never committed).
- `dbxxtender/keys.py`: key specs to events for the agent's `input.keyboard` (not in a DOSBox-X release yet;
  CI job `input` builds the branch from the owner's dosbox-x fork); `--keys` in the CLI, `dos_keys` in MCP,
  `Target.send_keys`. `dbxxtender/mouse.py`: the same for `input.mouse` (`--mouse`, `dos_mouse`,
  `Target.send_mouse`; the CI job builds `claude/agent-mouse-input`, which has both).
  `python3 tests/input/test_input.py [<tree>]` (no tree: offline spec checks only).
- `dbxxtender/calls.py`: DOS/DPMI call logs on the agent's interrupt breakpoints (kind `interrupt`, not in a
  release yet; the `input` CI job builds `claude/agent-register-writes`, which stacks on the other agent
  branches). Return values come from a one-shot breakpoint at CS:EIP+2. `--int`/`calls` in the CLI, `dos_calls`
  in MCP. `python3 tests/calls/test_calls.py [<tree>]` (no tree: offline checks against a fake target).
- `dbxxtender/video.py`: screens from the agent's `video.capture` (not in a release yet; the `input` job builds
  `claude/agent-register-writes`, stacked on the other agent branches): rebuilt from CRTC/attribute registers,
  DAC and plane-interleaved video memory (byte 4*a+p = plane p, address a). `screenshot` CLI, `dos_screenshot`
  MCP. `python3 tests/video/test_video.py [<tree>]` (no tree: offline renderer checks).
- `dbxxtender/replay.py`: `record`/`replay` (a .sav from the agent's `state.save`, input, fixed cycles, N
  instructions, final registers + RAM hash + snapshot). Recording loads its own state back before running,
  because a fresh run after a save differs slightly from runs after a load. The CI job `input` builds
  `claude/agent-register-writes` (keyboard, mouse, save/load, interrupt breakpoints, video capture and register writes). `python3 tests/replay/test_replay.py <tree>`.
  Stepping into a BIOS callback (e.g. INT 1Ah) can hang the agent: don't `dos_step` through INTs in tests.
- Register writes: the agent's `state.set_registers` (not in a release yet; the `input` job builds
  `claude/agent-register-writes`, stacked on the other agent branches). `Target.set_registers` (parts like
  `ax`/`al` and `pc` merged client side), gdb `P`/`G`/`c ADDR`, MCP `dos_set_registers`.
  `python3 tests/registers/test_registers.py [<tree>]` (no tree: offline checks against a fake client).
- `Target.run` waits in 2-second slices: one agent `execution.wait` longer than the client's request
  timeout drops the connection and leaves the program running.
- `scripts/package_dosbox.py` packs a Linux build (stripped executable, agent client, licence, source note and
  source archive); `.github/workflows/dosbox-build.yml` publishes the stock and the `INPUT_REF` builds to the
  release `dosbox-x-linux`; `scripts/get_dosbox.py` downloads and checks one. `python3 tests/dist/test_dist.py [<tree>]`
  (keep the workflow's refs equal to `DOSBOX_REF`/`INPUT_REF`; the test checks it).
- The README guide is client-neutral: any MCP client or the CLI. Don't make it specific to one AI product.
- The launcher sets `[video] scanline render on demand=true`: otherwise per-scanline draw events exist only when the
  host renderer takes a frame, and runs from one state stop repeating.
- `ROADMAP.md` is the plan; update its tables when an item lands.
- Releases: `dbxxtender/__init__.py` `__version__` (printed by `--version`; `tests/docs/test_readme.py` checks it) and a
  `vX.Y.Z` tag on main with a GitHub release. The extra agent methods are upstream PR joncampbell123/dosbox-x#6959.
