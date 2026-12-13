# dbxxtender

A connector that lets an AI agent, or Ghidra, drive DOSBox-X's debugger with no person watching:
breakpoints, stepping, register and memory reads, save states and state diffs, all over a headless
API. It exists to test and compare decompilations and ground-up rebuilds of old DOS programs against
the original `.exe`.

> **Made with AI.** This repository was designed and written with the help of an AI coding assistant
> (Claude, by Anthropic), directed and reviewed by its owner. Treat it accordingly: read the code
> before trusting it, and rely on the tests rather than on comments.

## What it does

DOSBox-X's `-ai` release line (`dosbox-x-v2026.12.01-ai` and later) ships a JSON-RPC debugger agent:
a local Unix socket through which a program can start a DOS executable, stop it, step it, set
breakpoints, read registers and read or write memory. It also has a headless debugger mode, so none of
this needs a window, a terminal or a person.

dbxxtender builds on that agent from the outside. It is **not** a fork of DOSBox-X and never patches
it; it drives a stock upstream build. What it adds:

| Piece | What it is for | Status |
| --- | --- | --- |
| Headless build script + smoke test, run in CI | Proves a stock build can be driven end to end by a script | done |
| GDB remote-protocol adapter | Lets Ghidra's debugger (or `gdb`) attach to a running DOS program, including 32-bit protected-mode code (DOS4GW and similar) | done (tested with gdb; Ghidra not yet tested) |
| MCP server | Lets any MCP-capable AI agent call the debugger as tools | done |
| State tooling | RAM snapshots (live, from gdb, or from DOSBox-X `.sav` files) and layout-aware diffs | done; framebuffer capture planned |
| Symbols and traces | Ghidra symbol exports and Watcom maps; executed-address traces with call edges and per-function coverage, marked back in Ghidra | done |
| Keyboard and mouse input | Scripted key presses and mouse events in emulated time, so a program reaches the same states on every run | done; needs a DOSBox-X build with the agent's `input.keyboard` and `input.mouse` (proposed upstream) |
| Screen capture | The picture a program is showing (VGA text and graphics modes) as indexed pixels, palette and PNG | done; needs the agent's `video.capture` (proposed upstream) |
| Call log | Every DOS (INT 21h) and DPMI (INT 31h) call with registers and results, in real and protected mode | done; needs the agent's interrupt breakpoints (proposed upstream) |
| Register writes | gdb `set $reg`, `set $pc` and `jump`; MCP `dos_set_registers`; skip code or force a branch while testing | done; needs the agent's `state.set_registers` (proposed upstream) |
| Program formats | 32-bit LE (DOS/4GW, DOS/32A, PMODE/W), 16-bit NE under 286 DOS extenders (with their DLLs), real-mode MZ: static addresses as Ghidra shows them | done; NE needs the agent's interrupt breakpoints (proposed upstream) |

It is meant for any DOS program: typical uses are checking a decompilation or a ground-up rebuild
against the original `.exe`, finding which code writes a piece of state, and capturing program state
at chosen moments for comparison.

What comes next is in [ROADMAP.md](ROADMAP.md).

## Requirements

- **Linux** (tested on Ubuntu 24.04) or **Windows 10/11 x64** (tested on the GitHub Windows Server
  2022 runner). On Windows the agent listens on a named pipe instead of a Unix socket; the launcher
  picks the right one. macOS should work through a Unix socket but is untested.
- **DOSBox-X built from the `-ai` release** with the debugger and agent enabled. `scripts/build_dosbox.sh`
  does this; the release tag it uses is pinned inside the script.
- Build tools and libraries for DOSBox-X. On Ubuntu:

  ```sh
  sudo apt-get install build-essential autoconf automake libtool pkg-config nasm \
      libsdl2-dev libsdl2-net-dev libpng-dev zlib1g-dev libpcap-dev \
      libfreetype-dev libasound2-dev libxkbfile-dev libxrandr-dev libslirp-dev
  ```

- On Windows: **Visual Studio 2022** (or its Build Tools) with the C++ desktop workload, and git.
  The official DOSBox-X Windows downloads are built without the agent, so you build it yourself.
- **Python 3.10+** (standard library only).
- **nasm**, to assemble the test programs, and **gdb** for the adapter test. On Windows, MSYS2's
  `mingw-w64-x86_64-gdb` works; point the test at it with the `GDB` environment variable if it is
  not on `PATH`.
- About 1 GB of disk for the DOSBox-X build, and around 12 minutes to compile it on 4 cores.

## Quick start: a prompt for your AI coding session

Paste this into an AI coding agent that has a shell (in a cloud sandbox, a container, or on your
own Linux machine) to have it set dbxxtender up and start using it. Replace `OWNER` with this
repository's owner.

```text
You can debug DOS executables headlessly with dbxxtender (https://github.com/OWNER/dbxxtender,
MIT). It drives a DOSBox-X build that has the JSON-RPC debugger agent; no display is needed.

Setup (Linux x86-64; needs git, Python 3.10+ and nasm):
1. Clone https://github.com/OWNER/dbxxtender and work from that folder. It is plain Python with
   no packages to install: run it as `python3 -m dbxxtender ...`.
2. Get a DOSBox-X build with the agent methods proposed upstream (keyboard and mouse input,
   save states, interrupt breakpoints, screen capture, register writes):
   - quickest: `python3 scripts/get_dosbox.py .dosbox-x-plus --variant plus` downloads a
     prebuilt one (it needs the runtime libraries listed at the top of that script);
   - or build it, about 12 minutes:
     `scripts/build_dosbox.sh .dosbox-x-plus claude/agent-register-writes https://github.com/OWNER/dosbox-x.git`
     (build dependencies: the apt list in .github/workflows/ci.yml).
   Check it with `tests/smoke/run.sh .dosbox-x-plus`.
3. Register the MCP server (stdio) with your MCP client, with the dbxxtender folder as working
   directory: `python3 -m dbxxtender mcp --dosbox-tree /abs/path/.dosbox-x-plus`. If you have no
   MCP client, use the same functions through the CLI (`python3 -m dbxxtender --help`).

What you get: dos_* MCP tools for breakpoints, stepping, registers and memory, snapshots and
diffs, symbols, traces and coverage, DOS/DPMI call logs, sampling and run-until-condition,
keyboard and mouse input, save/load state, record/replay and screenshots. There is also a GDB
remote-protocol adapter (`python3 -m dbxxtender gdb`, with `--le` for DOS/4GW-style LE programs
so addresses match Ghidra's LE loader) and a plain CLI for scripts.

For repeatable runs: fixed cycles (not max), start from a saved state, and queue input with the
input tools; `python3 -m dbxxtender record` / `replay` check that a run repeats exactly.
Read the README section "Guide: DOSBox-X plus an AI agent" for details and troubleshooting.
```

## Guide: DOSBox-X plus an AI agent

This walks through the whole setup: build DOSBox-X, hand the debugger to an AI agent and let the
agent work on a DOS program by itself. Any agent that speaks the Model Context Protocol (MCP) can
use it, whichever model or client runs it; agents without MCP can drive the same functions through
the command line or the Python API (section 9). Nothing needs a window
or a person at the keyboard. Every step is the same on Linux and Windows unless a step says
otherwise; use `python` in place of `python3` on Windows.

### Step 1: pick and build a DOSBox-X

There are two builds to choose from:

| Build | Command | What the agent can do with it |
| --- | --- | --- |
| Stock `-ai` release (pinned tag) | `scripts/build_dosbox.sh .dosbox-x` (Windows: `scripts\build_dosbox.ps1 -Dest .dosbox-x`) | Start, stop, step, breakpoints, watchpoints, memory, register reads, snapshots and diffs, traces, sampling, state dumps, gdb/Ghidra |
| Branch with the agent methods proposed upstream | `scripts/build_dosbox.sh .dosbox-x-plus claude/agent-register-writes https://github.com/OWNER/dosbox-x.git` (OWNER: this repository's owner, as in `INPUT_REPO` in `.github/workflows/ci.yml`) | All of the above, plus keyboard and mouse input, save/load state and record/replay, DOS and DPMI call logs, screen capture, register writes (gdb `set $reg`/`jump`), and PMODE/W programs |

The extra agent methods are proposed upstream in one pull request,
[dosbox-x#6959](https://github.com/joncampbell123/dosbox-x/pull/6959); once a DOSBox-X release
includes them, the stock build will do everything. The second build is what CI tests the extra features against. It is built and tested on Linux only
so far. On Windows, use the stock build until a DOSBox-X release includes these methods, or run
the Linux build under WSL.

A build takes about 12 minutes on 4 cores. On Linux x86-64 you can download both builds instead
(see "Unattended runs" below). Check the build with the smoke test:

```sh
tests/smoke/run.sh .dosbox-x            # Windows: python tests/smoke/smoke.py .dosbox-x
```

### Step 2: put the program in a folder

The folder becomes drive C: inside DOSBox-X, so put the `.EXE`/`.COM` file (and whatever files it
loads) in one folder, for example `./runtime`. Use 8.3 file names. If you have symbols for the
program, put them next to it:

- a Watcom linker map (`.MAP`) works as it is;
- from Ghidra, run `ghidra_scripts/ExportSymbols.java` to write a plain `address name [size]` file
  (section 3 shows the command).

dbxxtender never copies or uploads the program; it only reads it from that folder.

### Step 3: register the MCP server with the agent

The MCP server speaks MCP over stdio and uses the Python standard library only. Every MCP client
starts it with the same command line:

```sh
python3 -m dbxxtender mcp --dosbox-tree /abs/path/.dosbox-x-plus
```

run with dbxxtender's folder as the working directory (or on `PYTHONPATH`). Most clients take it as
a JSON entry like this one; the file and the top-level key (`mcpServers`, `servers`, ...) depend on
the client, so check its MCP documentation:

```json
{
  "mcpServers": {
    "dbxxtender": {
      "command": "python3",
      "args": ["-m", "dbxxtender", "mcp", "--dosbox-tree", "/abs/path/.dosbox-x-plus"],
      "cwd": "/abs/path/dbxxtender"
    }
  }
}
```

Clients with a command for it take the same command line; for example
`<client> mcp add dbxxtender -- python3 -m dbxxtender mcp --dosbox-tree /abs/path/.dosbox-x-plus`
in clients that have an `mcp add` command. On Windows, give the full path to `python.exe` and the
Windows path of the build folder. Restart the agent, and it lists the `dos_*` tools (section 8 has
the full table).

### Step 4: tell the agent what to do

Each `dos_start` launches a fresh headless DOSBox-X with the program stopped at its first
instruction. It runs one program at a time; `dos_stop` ends it. A good first prompt names the
folder, the program and what kind of program it is:

> Use the dbxxtender tools. The program is `GAME.EXE` in `/abs/path/runtime`; it is a 32-bit
> DOS/4GW (LE) program, symbols are in `game.sym`. Start it at its entry point, then find which
> function writes the player's health at 0x2a4c0 and show me the code path.

What to pass to `dos_start`:

- `le: true` for 32-bit LE programs (DOS/4GW, DOS/32A, PMODE/W). Addresses inside the program
  are then the static ones Ghidra shows, and the program stops at its LE entry point.
- `mz: true` for real-mode `.EXE` files, for the same static addresses as Ghidra's MZ loader.
- `ne: true` for 16-bit NE programs under a 286 DOS extender (and `ne_file` when `program` is a
  loader that runs it). Addresses are Ghidra's NE addresses; `seg2:0010`, `1008:0010` and
  `MYDLL!seg1:0004` work too.
- `symbols` for a symbol file, so addresses can be names like `main+0x10`.

Things an agent can then do by itself, with the tool that does it:

| Task | Tools |
| --- | --- |
| Find who writes a value | `dos_watch` on the address, `dos_run`, `dos_registers` at the stop |
| Stop at a function and look around | `dos_break` (address or symbol), `dos_run`, `dos_read_memory`, `dos_step` |
| Wait for a game state | `dos_run_until` with a condition such as `level == 3` over watched values |
| See which code ran | `dos_trace` (coverage per function, call edges; JSON for Ghidra's MarkCoverage.java) |
| See what the program asks DOS for | `dos_calls` (INT 21h and DPMI calls with registers and results) |
| Compare memory before and after | `dos_snapshot` twice, then `dos_diff` (with a layout file to name fields) |
| Check the screen | `dos_screenshot` (PNG, text rows in text modes) |
| Press keys, move the mouse | `dos_keys` (`'enter wait:500 "hello"'`), `dos_mouse` (`'move:40,-16 click'`) |
| Skip code or force a branch | `dos_set_registers` with `pc` (or a flag, e.g. `eflags`) at a stop, then `dos_run` |
| Go back to a known point | `dos_save_state`, then `dos_load_state` as often as needed |
| Compare an original with a rebuild | `dos_dump_state` in both (one spec file), then `dos_compare_state` |

### Step 5: make runs repeatable

Two runs of a DOS program only behave the same if everything they read is the same. For results
you can compare from one run to the next:

- Use fixed cycles. `cycles=max` depends on how fast the host is.
- Start from a saved state, not from the DOS prompt. How long DOSBox-X sits at the prompt changes
  the timer phase.
- Send input with `dos_keys`/`dos_mouse` (or `--keys`/`--mouse`). They are queued in emulated
  time, so they land at the same moment every run.
- For a run you want to keep, `python3 -m dbxxtender record` saves the state, the input, the
  cycles and the instruction count. `replay` then checks that a fresh DOSBox-X ends with the same
  registers and RAM (section 7b).

### Step 6: when something goes wrong

- **Breakpoints skip or steps run too far.** The program must run on the normal CPU core. The
  launcher sets `core=normal`; keep that setting if you write your own config.
- **An LE program never reaches its entry point.** The program may not be an LE file: an LE
  program has the letters `LE` at the file offset stored at 0x3C. PMODE/W programs need the build
  with the upstream branches.
- **A tool says the build lacks a method** (input, state, calls, screenshot). You are on the stock
  build; use the build with the upstream branches.
- **Stepping hangs inside a BIOS interrupt.** This is an agent bug that happens when stepping into
  INT 1Ah and similar BIOS calls. Put a breakpoint after the INT and use `dos_run` instead.
- **Everything else:** each tool error says why it failed, so an agent can usually correct itself.
  When DOSBox-X itself fails to start, the error names its log file (`dosbox.log` in the launcher's
  scratch folder).

## Unattended runs (CI, containers, cloud agent sessions)

Nothing in dbxxtender needs a display, a terminal or a person: DOSBox-X runs headless and every
function is a CLI command, an MCP tool or a Python call. So it works the same on a CI runner, in a
container, or in a hosted agent session that has a shell (any AI coding agent running in a cloud
sandbox). What such a machine needs is Python 3.10+, git, and a DOSBox-X build.

**Getting DOSBox-X without building it.** The workflow `.github/workflows/dosbox-build.yml`
publishes both builds from Step 1, for Linux x86-64 (built on Ubuntu 24.04), as assets of this
repository's release `dosbox-x-linux`, with the DOSBox-X source of each next to it (GPL-2.0).
`scripts/get_dosbox.py` downloads one, checks its SHA-256 and unpacks it (a few seconds instead of
about 12 minutes):

```sh
python3 scripts/get_dosbox.py .dosbox-x                     # the stock -ai release
python3 scripts/get_dosbox.py .dosbox-x-plus --variant plus  # with the methods proposed upstream
```

It finds the release from the checkout's `origin`; give `--repo OWNER/NAME` for a copy without
one. The build needs its runtime libraries (the list is at the top of `scripts/get_dosbox.py`).
Building with `scripts/build_dosbox.sh` works too, and is the way on other systems.

**A setup script** for a fresh Ubuntu 24.04 machine or container, run once before the agent starts
(the network has to reach github.com and the Ubuntu package mirrors):

```sh
set -e
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq git python3 nasm \
  libsdl2-2.0-0 libsdl2-net-2.0-0 libpng16-16t64 libpcap0.8t64 libfreetype6 libslirp0 \
  libxkbfile1 libncurses6 libasound2t64 libxrandr2
git clone https://github.com/OWNER/dbxxtender.git ~/dbxxtender      # OWNER: this repository's owner
cd ~/dbxxtender
python3 scripts/get_dosbox.py .dosbox-x-plus --variant plus
tests/smoke/run.sh .dosbox-x-plus                                   # optional check, ~20 s
```

Then register the MCP server as in Step 3 (with `--dosbox-tree ~/dbxxtender/.dosbox-x-plus`), or
call the CLI directly. Put the DOS program in a folder the session can read; dbxxtender never
uploads it anywhere.

**Tips for unattended runs:**

- One DOSBox-X instance per session. Each `dos_start` or CLI command starts its own, so several
  agents or jobs can run side by side on one machine.
- Running tools give up after a time limit (`timeout_ms` in the MCP tools, `--timeout` on the
  long-running CLI commands), so a program that never reaches its breakpoint can't hold the job.
  Put an overall limit on the job as well (for example `timeout 600 python3 -m dbxxtender ...`).
- Results that should compare across runs need fixed cycles and a saved start state (Step 5).
- Exit codes are meaningful: the tests and `replay` return non-zero on a mismatch, so a CI step can
  gate on them.

## Usage

### 1. Build DOSBox-X

```sh
scripts/build_dosbox.sh .dosbox-x                 # clones and builds the pinned -ai release
scripts/build_dosbox.sh .dosbox-x <tag-or-branch> # or another upstream ref, e.g. main-ai
```

The executable ends up at `.dosbox-x/src/dosbox-x`.

On Windows, from PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build_dosbox.ps1 -Dest .dosbox-x
```

This clones the same pinned tag and builds its `Agent Debug SDL2` x64 configuration with MSBuild
(found on `PATH` or through `vswhere`). The executable ends up at
`.dosbox-x\bin\x64\Agent Debug SDL2\dosbox-x.exe`. Every command below works the same on Windows
with `python` in place of `python3` and `python tests/smoke/smoke.py .dosbox-x` in place of
`run.sh`.

### 2. Run the smoke test

```sh
tests/smoke/run.sh .dosbox-x
```

It assembles `tests/smoke/hello.asm` into `HELLO.COM`, starts DOSBox-X headless and, through the agent
socket, starts the program stopped at its entry point, single-steps three instructions, checks a
register, sets a breakpoint, runs to it, reads a counter out of guest memory and stops the session.
Each check prints `PASS` or `FAIL`; the script exits non-zero if any failed and then prints the tail
of DOSBox-X's log.

### 3. Debug a DOS program with gdb or Ghidra

```sh
python3 -m dbxxtender gdb --dosbox-tree .dosbox-x --dir ./runtime --program GAME.EXE --port 1234
```

This starts DOSBox-X headless, starts `GAME.EXE` from `./runtime` (mounted as `C:`) stopped at its
first instruction, and serves the GDB remote protocol on `127.0.0.1:1234` until the debugger kills
or detaches. Then, in gdb:

```
(gdb) target remote 127.0.0.1:1234
(gdb) break *0x00012345
(gdb) continue
(gdb) x/8i $pc
(gdb) watch *(int *)0x00034560
```

In Ghidra, use the Debugger's GDB connector with a remote target at the same address, i386
(32-bit) architecture. For LE programs, add `--le` (below) so addresses match Ghidra's listing.
CI checks that headless Ghidra's import of an LE program and the adapter agree byte for byte
(`tests/ghidra/test_ghidra.py`); the interactive Debugger connector itself is not exercised.

How the adapter presents the guest:

| Topic | Behaviour |
| --- | --- |
| Architecture | 32-bit i386 (`target.xml` with the core registers; x87 registers read as unavailable) |
| Addresses | All memory addresses are **linear**. `eip` is reported as a linear address: CS*16 + IP in real and V86 mode, `--pm-cs-base` + EIP in protected mode (default 0, right for flat-model programs such as DOS/4GW ones) |
| Breakpoints | `break *addr` becomes an agent execution breakpoint at CS:offset for the current CS |
| Watchpoints | `watch` (write) works: one agent memory-change breakpoint per byte. It fires when a byte's value changes, so writing the same value is not reported. `rwatch`/`awatch` are not supported |
| Stepping | `stepi` steps one instruction; Ctrl-C interrupts a running program |
| Registers | `set $eax = ...`, `set $pc = ...` and `jump` work on a DOSBox-X build with agent register writes (the upstream branches; the release refuses them). A new `$pc` is converted back to EIP for the current CS, so in real mode it must lie in that segment. In protected mode a selector that does not load is refused and nothing changes. x87 registers cannot be written |
| CPU core | The launcher sets `core=normal`: the dynamic core runs whole blocks, so steps and breakpoints would skip instructions in protected mode |

`-v` logs every protocol packet.

#### LE programs (DOS/4GW and similar extenders): static addresses

Static tools place an LE program's objects at the relocation base addresses in its object table
(Ghidra's LE loaders do this, so code usually starts at `0x10000`). The extender loads each object
somewhere else at run time, and can move the code and data objects by different amounts. With
`--le` the adapter works this out and translates, so gdb (and Ghidra) use the same addresses as the
static listing:

```sh
python3 -m dbxxtender gdb --dosbox-tree .dosbox-x --dir ./runtime --program PROG.EXE --le
```

With a DOSBox-X build that has the agent's interrupt breakpoints (proposed upstream), one instance
is enough: an interrupt breakpoint on INT 21h AH=3Eh stops the CPU each time the extender closes a
file. At the first close where the relocated objects are in memory, an execution breakpoint goes on
the entry point. This also handles extenders that load the program somewhere different on every
run, such as PMODE/W. Without interrupt breakpoints, it takes two runs:

1. A scouting run lets the program go, pauses it now and then, and finds every object in RAM by
   matching the file's pages while ignoring the bytes the fixups rewrite. It also learns the
   program's code selector.
2. A second, fresh DOSBox-X instance starts the program again, watches one relocated byte to catch
   the extender in protected mode right after it loaded the code, and runs to the LE entry point.
   Loading is deterministic for one configuration, and the map is checked again at the entry.

The adapter prints the map (`object 1: static 0x00010000 ... -> runtime 0x0015e000 (delta +0x14e000)`)
and `monitor objects` shows it from gdb. Inside the objects, `break`, `watch`, `x` and `$pc` all use
static addresses; outside them addresses stay linear. `--le FILE` reads the object table from
another copy of the executable. The test program, `tests/programs/le32.c`, is built with
[Open Watcom](https://github.com/open-watcom/open-watcom-v2) (`python3 scripts/get_watcom.py`
fetches it) and runs under the DOS/4GW-compatible extender DOSBox-X provides.

`tests/ghidra/test_ghidra.py` imports the same program into Ghidra headless with the LE loader
from [ghidra-lx-loader](https://github.com/yetmorecode/ghidra-lx-loader) (`python3
scripts/get_ghidra.py` downloads Ghidra 12.1.3 and builds the loader into it; needs Java 21). A
Ghidra script reports the memory blocks, the functions found and the bytes at the entry point,
`tick()`, `main()` and a data word. gdb reads the same static addresses through `--le`. The
bytes must match, and at fixup sites the value Ghidra relocated to the static bases must map to
the value the extender relocated, through the adapter's object map.

#### Real-mode `.EXE` programs (`--mz`)

DOS loads an MZ program at whatever segment follows its PSP and patches its segment relocations to
match; Ghidra's MZ loader puts the same image at `1000:0000`. With `--mz` (MCP: `mz: true`) the
adapter reads the load segment at the entry point and speaks Ghidra's addresses: static address =
`0x10000 + segment * 16 + offset`, segments relative to the image as 16-bit Watcom maps write them.
`tests/formats/test_formats.py` checks this on a large-model test program (`tests/programs/mz16.c`)
and the Ghidra test compares Ghidra's MZ import with live memory, relocated segments included. The
same test file runs the LE program under a second extender, DOS/32A.

#### 16-bit NE programs under a 286 DOS extender (`--ne`)

Some protected-mode DOS programs are NE ("New Executable") files: an MZ stub, an `NE` header, many
16-bit segments with relocations, and often DLLs of their own, run by a 286 DOS extender such as Phar
Lap's 286|DOS-Extender, Borland's RTM or HX's DPMILD16. The extender gives every segment a selector
(usually in the LDT) and patches the relocations to match.

With `--ne [FILE]` (MCP: `ne: true`, `ne_file`) the adapter runs the program to its NE entry point
and works out where each segment went: it stops at the loader's INT 21h calls (interrupt
breakpoints), reads the descriptor tables (GDT and LDT bases from the DOSBox-X debugger's `CPU`
command, the descriptors from memory), and matches every segment of the program and of the DLLs next
to it against the code or data descriptors by its file bytes outside the relocation sites. Selectors
are usually handed out in segment-table order; the test checks that for its program, but nothing
relies on it. `FILE` (in `--dir`) is the NE program when `--program` is a loader that takes it as an
argument, e.g. `--program DPMILD16.EXE --ne NE16.EXE NE16.EXE`; when the program's stub starts the
extender itself, `--ne` alone will do.

Addresses are the ones Ghidra's NE loader uses: it gives segment N the selector `0x1000 + 8*(N-1)`
(segment 1 at `1000:0000`, segment 2 at `1008:0000`), and an address's flat value, which gdb, the
symbol files from `ExportSymbols.java` and every number here use, is `selector << 16 | offset`
(`1008:0005` is `0x10080005`). Anywhere an address is taken as text, `segN:OOOO`, Ghidra's
`SSSS:OOOO` and `MODULE!segN:OOOO` (a DLL's segment, which stands for its runtime address, since
Ghidra imports each DLL on its own at the same selectors) work too. In protected mode the program
counter is computed through the selector's own base, so gdb, traces and `dos_registers`
(`pc_segment`: `NE16!seg2:0005`) show static addresses in every segment, and breakpoints on a static
address are set through that segment's selector. Open Watcom maps of NE programs (`NNNN:OOOO`,
segment numbers) load as symbols.

This needs the agent's interrupt breakpoints (proposed upstream; the `input` CI job builds them).
`tests/ne/test_ne.py` runs `tests/programs/ne16.asm` and its DLL `nedll.asm` (built with nasm and
Open Watcom's wlink) under HX's free DPMILD16 loader and HDPMI16 host (`scripts/get_hx.py`), and checks
the map byte for byte: every byte outside relocation sites equals the file, and every site holds the
selector or offset of the segment or DLL export it names. The parser and locator are also tested
offline against a self-built descriptor table (`tests/ne/test_ne_offline.py`), and the Ghidra test
checks that Ghidra's NE import puts every segment, function and byte where `dbxxtender.ne` does.
Not handled yet: self-loading NE files (Windows' own loader scheme), and segments a loader brings in
only on first use, which are mapped only if they are present when the program reaches its entry point.

#### Symbols

`--symbols FILE` (gdb), `symbols` (MCP `dos_start`) and `diff --symbols FILE` load names for
addresses. Two formats are read:

* plain text, one `<hex address> <name> [size]` per line. `ghidra_scripts/ExportSymbols.java`
  writes this from a Ghidra program: functions with their body size, defined data with its
  length, other labels unsized. Headless:
  `analyzeHeadless <project dir> <project> -process <program> -noanalysis -scriptPath ghidra_scripts -postScript ExportSymbols.java out.sym`;
  in the GUI, run it from the Script Manager.
* an Open Watcom linker map, for LE programs together with `--le` (the map gives object:offset),
  for NE programs with `--ne` (segment number:offset), or for real-mode programs with `--mz`
  (segment:offset).

Symbols use the same addresses as gdb: static ones inside LE objects with `--le`, linear
otherwise. With symbols loaded, gdb's console shows where each `continue` stopped
(`stopped at 0x10010 <tick_>`, and which variable a watchpoint saw change), and `monitor sym
<name|address>` looks one up. gdb itself still takes numeric addresses (`break *0x10010`).

### 4. Snapshot RAM and diff it

At a breakpoint in gdb (or Ghidra's debugger console):

```
(gdb) monitor snapshot /tmp/before.dbxsnap
(gdb) continue
(gdb) monitor snapshot /tmp/after.dbxsnap
```

Then diff any two snapshots. DOSBox-X's own save states (`.sav`, from Capture > Save state) work as
inputs too, so existing hand-made states can be compared:

```sh
python3 -m dbxxtender diff /tmp/before.dbxsnap /tmp/after.dbxsnap
python3 -m dbxxtender diff state1.sav state2.sav --layout player.layout --base 0x1A2B30
python3 -m dbxxtender diff a.dbxsnap b.dbxsnap --range 0x100000:0x400000 --json
```

A snapshot is guest physical RAM from address 0 plus the registers. Video memory and ROM
(`0xA0000`-`0xFFFFF`) are left out of live snapshots, because reading VGA memory changes its latches.
Without a layout, the diff lists changed address ranges with their old and new bytes. A layout file
names fields at offsets from `--base`, one per line:

```
# name      offset  type     [count]
health      0x10    s16
position    0x20    s32      3
flags       0x2C    u8
name        0x30    bytes:16
```

Types are `u8`, `s8`, `u16`, `s16`, `u32`, `s32`, `f32` and `bytes:N`; a count makes an array. The diff
then reports `health @0x1a2b40: 100 (0x0064) -> 87 (0x0057)`, and lists only the changed bytes that
no field covers as raw ranges. From Python: `dbxxtender.snapshot.take()`, `load()` and `diff()`.

### 5. Trace execution and mark coverage in Ghidra

`trace` runs a program for a number of instructions and records every executed address, how often
it ran, and the call edges between them (a `call` and the instruction after it). It uses the agent's
CPU trace, a window at a time (the agent's `max_trace_events`, 10000 by default), and keeps only
addresses and counts, so millions of instructions fit in a small JSON file instead of a CPU log.

```sh
python3 -m dbxxtender trace --dosbox-tree .dosbox-x --dir ./runtime --program GAME.EXE --le \
    --symbols game.sym --start main --instructions 2000000 --range 0x10000:0x80000 --out trace.json
```

`--start` runs to an address or symbol first; `--range` (repeatable, `START:END` or
`START+LENGTH`, names allowed) keeps only addresses inside it; `--events` also writes every address
in order. With `--le`, addresses are static, as Ghidra shows them. With symbols, the file has a
`functions` list (executions and distinct instructions per symbol) and named call edges. Events in
code whose segment base can't be worked out (rare, usually an extender's own 16-bit code) are
counted under `unresolved` as `SEL:OFFSET`. A breakpoint or program exit ends the window early.

To see the coverage in Ghidra, run `ghidra_scripts/MarkCoverage.java` on the trace: each executed
function gets a "dbxxtender coverage" bookmark with its covered and total instruction counts, the
executed instructions get a background colour in the GUI, and a report of every function (covered
or not) is printed and optionally written to a file:

```sh
analyzeHeadless <project> <name> -process GAME.EXE -noanalysis \
    -scriptPath /path/to/dbxxtender/ghidra_scripts -postScript MarkCoverage.java trace.json coverage.txt
```

From Python: `dbxxtender.trace.record(target, instructions, ranges)` returns the counts, call edges
and stop reason; `Trace.save()` and `trace.load()` write and read the JSON.

### 5a. Capture the screen

`screenshot` captures what the program is showing: graphics as a PNG, and text-mode screens also
as text. It rebuilds the picture from the VGA registers, the DAC palette and video memory, as the
CRTC would scan them out. That covers mode 13h, unchained 256-colour layouts (mode X and the like),
16-colour planar modes and text modes. It needs the agent's `video.capture`, which is proposed
upstream (CI builds that branch).

```sh
python3 -m dbxxtender screenshot --dosbox-tree .dosbox-x-input --dir ./runtime --program GAME.EXE \
    --start main --run-ms 2000 --png screen.png
```

MCP: `dos_screenshot` (mode, size, colours used, text rows, optional PNG). Python:
`dbxxtender.video.screenshot(target)` returns indexed pixels plus the 256-entry palette, so two
programs' screens can be compared pixel by pixel or palette entry by palette entry. Split screens,
horizontal panning and SVGA linear modes are not handled yet.

### 5b. Log DOS and DPMI calls

`calls` runs a program and logs every DOS (INT 21h) and DPMI (INT 31h) call it makes, or any other
software interrupt you name: where it was called from, the registers going in, the function's name,
and AX and the carry flag when it came back. It needs the agent's interrupt breakpoints, which are
proposed upstream and not in a DOSBox-X release yet (CI builds that branch).

```sh
python3 -m dbxxtender calls --dosbox-tree .dosbox-x-input --dir ./runtime --program GAME.EXE \
    --int 21 --int 31/0501 --max 5000 --list --out calls.json
```

`--int` takes a hex vector, optionally with an AH (`21/3d`) or AX (`31/0501`) filter; the default is
`21` and `31`. The interrupt breakpoint stops before the `INT` instruction runs, in real, V86 or
protected mode, so a protected-mode program's calls under an extender are logged too. The extender
passes most DOS calls on to real-mode DOS, so those appear a second time with mode `real`;
`--mode protected` keeps only the program's side. Calls that don't return (INT 21h AH=4Ch and the
like) have no result. Without `--list` it prints counts per function; `--out` writes every call as
JSON. MCP: `dos_calls`. Python: `dbxxtender.calls.record(target, calls.parse_specs(["21"]))`.

### 6. Sample values and run until a condition holds

Watch a few values (a symbol, an address with a type, or a layout file's fields) and record them
as the program runs, to TSV:

```sh
python3 -m dbxxtender sample --dosbox-tree .dosbox-x --dir ./runtime --program GAME.EXE --le \
    --symbols game.sym --watch health=player+0x10:s16 --watch frame_count \
    --at end_frame --count 600 --out frames.tsv
```

`--at ADDR` samples each time execution reaches an address (a once-per-frame function gives one row
per frame); `--every N` samples every N instructions, exactly (the agent's CPU trace counts them);
`--interval-ms MS` samples on a wall-clock timer. `--until EXPR` stops at the first sample where a
condition holds. Watches are `NAME=ADDRESS[:TYPE[:COUNT]]` or `SYMBOL[:TYPE[:COUNT]]` (types as in
layouts, default `u32`), or `--layout FILE --base ADDR`.

To stop the moment something happens, `until` puts value-change watchpoints on every byte the
condition reads, lets the program run at full speed, and re-checks the condition at each change:

```sh
python3 -m dbxxtender until ... --layout player.layout --base player --until "health < 50"
```

It prints the values and registers as JSON (exit code 2 if the condition never held before
`--timeout`). Conditions use watch names, numbers, comparisons, `and`/`or`/`not`, arithmetic and
bitwise operators and `name[i]`; dotted names like `player.health` are just field names. From
Python: `dbxxtender.sample.sample()`, `run_until()` and `run_instructions()`.

### 7. Compare the original against a rebuild

A state dump is a small text file of named values (`dbxx-state 1`, specified in
[docs/state-format.md](docs/state-format.md)). dbxxtender writes the original program's, reading
memory as a spec file describes; a rebuild or decompiled port writes its own with the single C header
[`include/dbxx_state.h`](include/dbxx_state.h) (or any code that prints lines); `compare` lists what
differs.

```sh
# the original, at the 120th arrival at end_frame
python3 -m dbxxtender dump --dosbox-tree .dosbox-x --dir ./runtime --program GAME.EXE --le \
    --symbols game.sym --spec game.spec --at end_frame --hit 120 --out original.state
# or from an existing save state
python3 -m dbxxtender dump --snapshot 3.sav --spec game.spec --out original.state

python3 -m dbxxtender compare original.state rebuild.state --tolerance 'camera.*=0.001' --ignore 'debug.*'
```

A spec file has `value NAME ADDRESS TYPE [COUNT]` and `struct NAME BASE LAYOUT [COUNT STRIDE]` lines
(addresses and bases may be symbols; layouts are the snapshot-diff layout files). `dump --until EXPR`
picks the moment by a condition over the spec's names instead. `compare` exits 1 when the files
differ and prints JSON with `--json`.

### 7a. Type on the program's keyboard and move its mouse

With a DOSBox-X build whose agent has `input.keyboard` and `input.mouse` (proposed upstream to
`main-ai`; build it with `scripts/build_dosbox.sh .dosbox-x-input claude/agent-mouse-input <fork url>`
until a release has them), every command that runs a program takes `--keys` and `--mouse`, and the
MCP server has `dos_keys` and `dos_mouse`:

```sh
python3 -m dbxxtender until --dosbox-tree .dosbox-x-input --dir ./runtime --program GAME.EXE \
    --symbols game.sym --keys 'enter wait:2000 "new game" enter' --watch level:u8 --until 'level == 2'
```

A key spec is a list of items: a key name taps it (`enter`, `f1`, `kp5`, `lshift`, `a`), `ctrl+c`
is a chord, `+name`/`-name` press or release only, `"text"` types ASCII on a US layout, `wait:MS`
waits, and `gap:MS`/`hold:MS` set the delay between items and how long taps hold (50 ms each by
default). The keys are queued when the program reaches its start point (`--start` or the entry
point) and arrive in **emulated** time as it runs, at the keyboard controller: the program sees
real scancodes through port 0x60, its own INT 9 handler and the BIOS buffer. From Python:
`dbxxtender.keys.parse()` and `Target.send_keys()`.

A mouse spec works the same way: `move:DX,DY` moves by mickeys (the INT 33h cursor follows the
driver's ratio, by default one pixel per mickey across and one per two down), `click`,
`click:right`, `+left`/`-left` press or release (a drag is `+left move:40,0 -left`), plus `wait:`,
`gap:` and `hold:`. Events reach the INT 33h driver (position, buttons, motion counters, press
counts, the event handler), the PS/2 mouse and a serial mouse, with no host cursor involved.
From Python: `dbxxtender.mouse.parse()` and `Target.send_mouse()`.

### 7b. Record a run and replay it exactly

```sh
python3 -m dbxxtender record --dosbox-tree .dosbox-x-input --dir ./runtime --program GAME.EXE \
    --cycles 'fixed 20000' --keys 'wait:500 enter' --instructions 5000000 --out run.dbxrec
python3 -m dbxxtender replay run.dbxrec --dosbox-tree .dosbox-x-input --dir ./runtime   # prints "same"
```

`record` saves the whole machine where the program stands (its entry point, or `--start`), loads
it back, queues the `--keys`/`--mouse` input and runs that many instructions; the folder keeps
the state, the input, and the registers, RAM hash and RAM snapshot it ended with. `replay` repeats
it in a fresh DOSBox-X and exits 1, listing what differs, if the machine does not end the same
(`--snapshot-out` writes the replay's RAM for `dbxxtender diff`). It needs fixed cycles: with
`cycles=max` the emulated time an instruction takes depends on the host. The MCP tools
`dos_save_state` and `dos_load_state` save and restore the machine by name. Needs the agent's
`state.save` and `state.load` (proposed upstream, in the same branch as input).

### 8. Let an AI agent debug through MCP

`python3 -m dbxxtender mcp --dosbox-tree .dosbox-x` serves MCP tools on stdin/stdout (standard
library only, no extra packages), for any MCP client; Step 3 of the guide shows how to register it
(run from the repo folder, or set `PYTHONPATH` to it). One program runs at a time:

| Tool | What it does |
| --- | --- |
| `dos_start` | Start a program (`dir`, `program`, optional `arguments`, `memsize_mb`, `pm_cs_base`, `le`, `mz`, `symbols`) in a fresh headless DOSBox-X, stopped at its first instruction (its LE entry point with `le: true`) |
| `dos_registers` | CPU registers as integers, plus `pc` (static address), `pc_linear`, `pc_symbol` and `cpu_mode` |
| `dos_set_registers` | Write registers by name (`eax`, `ax`, `al`, `ds`, `eflags`, ... and `pc`, an address like `dos_break` takes); all or nothing; returns the registers (build with the upstream branches) |
| `dos_read_memory` / `dos_write_memory` | Linear (or physical) memory as hex, up to 64 KB per read |
| `dos_step` | Execute `count` instructions |
| `dos_run` | Continue until a breakpoint, watchpoint or exit; pause after `timeout_ms` |
| `dos_break` / `dos_watch` / `dos_breakpoints` / `dos_delete_breakpoint` | Execution breakpoints and value-change watchpoints by linear address |
| `dos_snapshot` / `dos_diff` | Save RAM and registers; diff two snapshots or `.sav` files with an optional layout; changed ranges are named from the symbol file |
| `dos_trace` | Record `instructions` instructions: per-function coverage, hottest addresses and call edges; optional `ranges` and a JSON `path` for MarkCoverage.java |
| `dos_sample` | Record watched values every N instructions, at an address, or on a timer; optional `until` and TSV `path` |
| `dos_run_until` | Run until a condition over watched values holds; stops at the instruction that made it true |
| `dos_dump_state` / `dos_compare_state` | Write a state dump from a spec file where the program stands; compare two dumps |
| `dos_calls` | Log DOS (INT 21h) and DPMI (INT 31h) calls, or other interrupts: caller, registers, function name, result (build with the upstream branches) |
| `dos_screenshot` | Capture the screen: mode, size, colours, text rows; optional PNG `path` (build with the upstream branches) |
| `dos_keys` / `dos_mouse` | Queue keyboard or mouse input in emulated time from a spec string (build with the upstream branches) |
| `dos_save_state` / `dos_load_state` | Save the whole machine to a `.sav` in the program's folder and load it back (build with the upstream branches) |
| `dos_symbol` | Look up a symbol's address, or the symbol at an address |
| `dos_stop` | End the program and DOSBox-X |

Addresses accept integers, hex strings or, with a symbol file, names like `main` or `main+0x10`.
With `le: true`, addresses inside an LE program's objects are its static ones (see `--le` above).
Errors come back as tool errors with the reason, so the agent can correct itself.

### 9. Drive DOSBox-X from your own script

Scripts can also talk to the agent directly. `dbxxtender/launcher.py` starts DOSBox-X headless and
returns the agent client that ships in the DOSBox-X tree (`.dosbox-x/client/python/dosbox_agent`):

```python
from dbxxtender.launcher import HeadlessDosbox

with HeadlessDosbox(".dosbox-x", "./runtime") as box:
    session = box.client.start("GAME.EXE")
    regs = box.client.get_registers(session.id)
    data = box.client.read_memory(session.id, box.agent.MemoryAddress.linear(0x12345), 64).data
```

The client's methods include `start`, `step`, `get_registers`, `read_memory`, `write_memory`,
`create_execution_breakpoint`, `create_breakpoint` (`memory_change`), `continue_`, `pause`, `wait`
and `stop`. Register values come back as hex strings with 32-bit names (`ecx`, not `cx`); the
program must be an 8.3 DOS file name inside the `C:` folder; one session runs per DOSBox-X process.
`dbxxtender.target.Target` wraps a session in linear (or static) addresses; its `set_registers()` writes
registers by name, including 16- and 8-bit parts and `pc`, on a build with the agent's
`state.set_registers`.

## Tests and CI

Every change comes with a test that runs headless with no person watching.
`.github/workflows/ci.yml` builds the pinned DOSBox-X release (cached between runs) and runs every
test below on each push to main and each pull request, on both Ubuntu and Windows:

- **Smoke**: a tiny real-mode program, driven end to end through the agent.
- **GDB adapter**: `tests/programs/pm32.asm` switches to 32-bit flat protected mode by itself; real
  gdb sets a breakpoint, reads memory, takes `monitor snapshot`, single-steps, uses a hardware
  watchpoint and interrupts with Ctrl-C.
- **Snapshots**: two snapshots one loop iteration apart, diffed against a layout; a synthetic `.sav`.
- **MCP**: speaks the protocol over stdio and runs every tool against the same program.
- **Symbols**, **trace recorder**, **sampling** and **state dumps**: offline tests (the last two against a fake
  agent: chunking, segment bases, ranges, call edges, exact instruction counts, conditions).
- **LE program**: `tests/programs/le32.c`, built with Open Watcom and run under DOSBox-X's DOS/4GW;
  object location, gdb on static addresses, symbols from the linker map, a 25000-instruction trace
  with coverage and call edges, sampling at a function and run-until on a counter, a state dump
  compared against `tests/programs/rebuild.c` (built with `dbxx_state.h`, run under DOS/4GW), and the
  MCP tools by name.
- **Program types**: a real-mode large-model MZ program (Target API, gdb, a real-mode trace) and the LE
  program under DOS/32A.
- **NE programs** (offline in every job; live in job `input`): `tests/programs/ne16.asm` and its DLL
  `nedll.asm`, run under HX's DPMILD16; the segment map must agree with RAM byte for byte (relocation
  sites included), breakpoints by `segN:OOOO`, symbol and `MODULE!segN:OOOO` must hit, and gdb `--ne`,
  MCP `ne: true` and `dump --ne` must work. Offline: the parser on wlink's output and a hand-built NE
  file, and the locator against a self-built LDT with decoys.
- **Screen capture** (job `input`): `tests/programs/video.asm` draws known pictures in mode 13h, an
  unchained 256-colour mode, mode 12h and text mode; every pixel, the DAC palette, characters and
  attributes must match, through the API, the CLI and MCP. The renderer is also tested offline.
- **Call log** (job `input`): `tests/programs/calls.asm` makes five known DOS calls; the log must list
  them in order with their callers and results (matching what the program stored), honour AH filters,
  and work through the CLI and MCP; the LE program under DOS/4GW must show DPMI calls and DOS calls in
  both modes. The recorder's logic is also tested offline against a scripted fake target.
- **Single-instance LE entry** (job `input`): the LE program linked for DOS/4GW, DOS/32A and PMODE/W
  must stop at its entry point in one instance, hit a breakpoint and read data by symbol; the CLI must
  start the PMODE/W program with `--le`.
- **Record and replay** (job `input`): `tests/programs/replay.asm` logs timer ticks, keys and mouse
  motion against its own loop counter and reads the RTC; a recording with input must replay to
  byte-identical RAM twice, a recording with one key moved 30 ms must be caught, and MCP must save
  and load a state.
- **Register writes** (job `input`): `tests/programs/regs.asm` has one block per register; a written
  EAX must be stored, a written EIP must run a block the program skips, a written carry flag must
  decide an ADC and a written DS must move a store. In 32-bit protected mode (PM32.COM) selectors that
  do not load must be refused with no register changed, and a written EDI must move the loop's
  counter. Real gdb then uses `set $reg`, `set $pc` and `jump`, and MCP `dos_set_registers` runs the
  real-mode program from a new `pc`. The Target and gdb packet logic is also tested offline.
- **Keyboard and mouse input** (Ubuntu, job `input`, on a DOSBox-X build of the branch that adds
  `input.keyboard`, `input.mouse`, `state.save`, `state.load` and interrupt breakpoints): `tests/programs/keys.asm` hooks INT 9 and reads the BIOS, and a
  key spec typed through the Python API, `until --keys` and MCP `dos_keys` must arrive as the expected
  scancodes and characters; `tests/programs/mouse.asm` polls INT 33h, and mouse specs sent through the
  same three routes must move its cursor, motion counters and buttons exactly. The spec parsers are
  also tested offline in the other jobs.
- **Ghidra**: headless Ghidra with the LE loader imports the same program; its layout and bytes must
  agree with the adapter, exported symbols must load, and MarkCoverage.java must mark a recorded
  trace's functions; the MZ loader's import of the real-mode program must agree with live memory; the
  NE loader's import of the NE program and its DLL must put segments, functions and bytes where
  `dbxxtender.ne` does.

## Game data

Never commit original game data to this repository: no executables, extracted assets, save states,
memory dumps or traces taken from commercial games. Tests use small programs assembled from source
here.

## Licence

MIT, see [LICENSE](LICENSE). This covers dbxxtender's own code only. DOSBox-X and its Python agent
client (`client/python/dosbox_agent` in the DOSBox-X tree) are GPL-2.0; dbxxtender imports that client
from a DOSBox-X checkout at run time and never copies it into this repository.
