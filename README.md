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
| GDB remote-protocol adapter | Lets Ghidra's debugger (or `gdb`) attach to a running DOS program, including 32-bit protected-mode code (DOS4GW and similar) | next |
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
- **nasm**, to assemble the test programs.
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

### 3. Drive DOSBox-X from your own script

Until the adapter and MCP server land, scripts talk to the agent directly with the Python client that
ships in the DOSBox-X tree (`.dosbox-x/client/python/dosbox_agent`). `tests/smoke/smoke.py` is a
complete, working example. The essentials:

1. Write an agent config file (`transport=unix_socket`, an absolute `endpoint` socket path, the
   `dosbox_executable`, and `dosbox_workdir`, the folder mounted as `C:` that holds your program).
2. Start DOSBox-X headless:

   ```sh
   SDL_VIDEODRIVER=dummy SDL_AUDIODRIVER=dummy \
     .dosbox-x/src/dosbox-x -conf headless.conf --agent-config agent.env -nopromptquit < /dev/null
   ```

   where `headless.conf` contains `[dosbox]` / `debugger headless=true`.
3. Connect with `AgentClient.from_config("agent.env")` and call `start`, `step`, `get_registers`,
   `read_memory`, `create_execution_breakpoint`, `continue_`, `wait` and `stop`.

Notes on the agent: register values come back as hex strings with 32-bit names (`ecx`, not `cx`);
the target must be an 8.3 DOS file name inside the `C:` folder; one session runs per DOSBox-X process.

## Tests and CI

Every change comes with a test that runs headless with no person watching.
`.github/workflows/ci.yml` builds the pinned DOSBox-X release (cached between runs) and runs the
smoke test on every push and pull request.

## Game data

Never commit original game data to this repository: no executables, extracted assets, save states,
memory dumps or traces taken from commercial games. Tests use small programs assembled from source
here.

## Licence

MIT, see [LICENSE](LICENSE). This covers dbxxtender's own code only. DOSBox-X and its Python agent
client (`client/python/dosbox_agent` in the DOSBox-X tree) are GPL-2.0; dbxxtender imports that client
from a DOSBox-X checkout at run time and never copies it into this repository.
