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
breakpoints and read or write memory and registers. It also has a headless debugger mode, so none of
this needs a window, a terminal or a person.

dbxxtender builds on that agent from the outside. It is **not** a fork of DOSBox-X and never patches
it; it drives a stock upstream build. What it adds:

| Piece | What it is for | Status |
| --- | --- | --- |
| Headless build script + smoke test, run in CI | Proves a stock build can be driven end to end by a script | done |
| GDB remote-protocol adapter | Lets Ghidra's debugger (or `gdb`) attach to a running DOS program, including 32-bit protected-mode code (DOS4GW and similar) | done (tested with gdb; Ghidra not yet tested) |
| MCP server | Lets Claude Code and other agents call the debugger as tools | planned |
| State tooling | Save states, whole-RAM dumps, framebuffer from save states, layout-aware snapshot diffs | planned |
| Symbols and traces | Load Ghidra symbol exports; filtered, structured instruction traces | planned |

The first users are two reverse-engineering projects: a ground-up rebuild (the primary test case,
which needs state diffing, memory and graphics inspection, and tracing behaviour back to the original
code) and a decompilation compared side by side with its original `.exe`.

The design and its reasoning are in the
[design doc](https://claude.ai/artifact/K8taJLBaUwzf3LQAYwiaR1).

## Requirements

- **Linux** (tested on Ubuntu 24.04). macOS should work, since the agent supports Unix sockets
  there, but is untested. Windows uses a named pipe instead and is not supported yet.
- **DOSBox-X built from the `-ai` release** with the debugger and agent enabled. `scripts/build_dosbox.sh`
  does this; the release tag it uses is pinned inside the script.
- Build tools and libraries for DOSBox-X. On Ubuntu:

  ```sh
  sudo apt-get install build-essential autoconf automake libtool pkg-config nasm \
      libsdl2-dev libsdl2-net-dev libpng-dev zlib1g-dev libpcap-dev \
      libfreetype-dev libasound2-dev libxkbfile-dev libxrandr-dev libslirp-dev
  ```

- **Python 3.10+** (standard library only).
- **nasm**, to assemble the test programs, and **gdb** for the adapter test.
- About 1 GB of disk for the DOSBox-X build, and around 12 minutes to compile it on 4 cores.

## Usage

### 1. Build DOSBox-X

```sh
scripts/build_dosbox.sh .dosbox-x                 # clones and builds the pinned -ai release
scripts/build_dosbox.sh .dosbox-x <tag-or-branch> # or another upstream ref, e.g. main-ai
```

The executable ends up at `.dosbox-x/src/dosbox-x`.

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
(32-bit) architecture. This route has not been tested with Ghidra yet.

How the adapter presents the guest:

| Topic | Behaviour |
| --- | --- |
| Architecture | 32-bit i386 (`target.xml` with the core registers; x87 registers read as unavailable) |
| Addresses | All memory addresses are **linear**. `eip` is reported as a linear address: CS*16 + IP in real and V86 mode, `--pm-cs-base` + EIP in protected mode (default 0, right for flat-model programs such as DOS/4GW ones) |
| Breakpoints | `break *addr` becomes an agent execution breakpoint at CS:offset for the current CS |
| Watchpoints | `watch` (write) works: one agent memory-change breakpoint per byte. It fires when a byte's value changes, so writing the same value is not reported. `rwatch`/`awatch` are not supported |
| Stepping | `stepi` steps one instruction; Ctrl-C interrupts a running program |
| Registers | Read only. The agent cannot write registers, so `set $eax = ...` and `jump` fail |
| CPU core | The launcher sets `core=normal`: the dynamic core runs whole blocks, so steps and breakpoints would skip instructions in protected mode |

`-v` logs every protocol packet.

### 4. Drive DOSBox-X from your own script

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

## Tests and CI

Every change comes with a test that runs headless with no person watching.
`.github/workflows/ci.yml` builds the pinned DOSBox-X release (cached between runs) and runs the
smoke test and the GDB adapter test on every push and pull request. The GDB test assembles
`tests/programs/pm32.asm`, a small program that switches to 32-bit flat protected mode by itself,
and drives it with real gdb: breakpoint, memory reads, `stepi`, a hardware watchpoint, Ctrl-C.

## Game data

Never commit original game data to this repository: no executables, extracted assets, save states,
memory dumps or traces taken from commercial games. Tests use small programs assembled from source
here.

## Licence

MIT, see [LICENSE](LICENSE). This covers dbxxtender's own code only. DOSBox-X and its Python agent
client (`client/python/dosbox_agent` in the DOSBox-X tree) are GPL-2.0; dbxxtender imports that client
from a DOSBox-X checkout at run time and never copies it into this repository.
