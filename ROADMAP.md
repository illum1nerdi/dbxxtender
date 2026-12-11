# Roadmap

dbxxtender is a general-purpose adapter for debugging any DOS program inside a stock DOSBox-X,
from scripts, AI agents, gdb and Ghidra. The roadmap is ordered by the reverse-engineering workflow
it serves: first observe what the original program does, then compare the original against a
rebuild or decompilation of it, then make those comparisons repeatable.

Every item ships with a test that runs headless in CI with no person watching. "Local setup" marks
items that need a desktop environment to verify (a Ghidra install, Windows); everything else can be
built and tested in CI. "Upstream" marks items that need a change inside DOSBox-X, which go as pull
requests to `joncampbell123/dosbox-x` branch `main-ai` so dbxxtender keeps running on stock builds.

## Done

| Item | Where |
| --- | --- |
| Headless build of the stock `-ai` release, scripted smoke test, CI | PR #1 |
| GDB remote-protocol adapter: i386 registers, linear memory, breakpoints, `stepi`, write watchpoints, Ctrl-C; tested with real gdb on 32-bit protected-mode code | PR #2 |

## Phase 1: observe the original program

1. **RAM snapshots and layout-aware diff** *(PR #3)*. Dump guest RAM and registers to a snapshot
   file from a script or from gdb (`monitor snapshot`), read existing DOSBox-X `.sav` save states too,
   and diff any two of them. A layout file names fields relative to a base address (for example, a
   structure the program allocates at run time), so a diff reads "player.health 100 -> 87" instead of
   raw offsets.
2. **MCP server**: the launcher, agent calls, snapshots and diffs exposed as tools that Claude Code
   and other MCP clients can call directly (start, step, break, run, read, snapshot, diff).
3. **Ghidra attach** *(local setup)*. Connect Ghidra's GDB debugger to the adapter with the program
   loaded in Ghidra, and document the steps. The open problem is address mapping for programs that a
   DOS extender relocates: Ghidra's loaders place LE/LX objects at static addresses, while DOS/4GW and
   similar extenders load them elsewhere at run time. The adapter needs a module map (or a Ghidra
   rebase script) that finds the runtime object bases and translates.
4. **Symbols**: load symbol tables exported from Ghidra (or plain name/address lists) so
   breakpoints, stop reports, traces and snapshot diffs use function and data names.

## Phase 2: compare an original against a rebuild or decompilation

5. **Trace and coverage export**. Use the agent's `trace.*` methods to record executed addresses
   and call edges over a window, filtered by address range, and write JSON plus a Ghidra script that
   marks covered functions. Replaces multi-gigabyte `LOGCPU.TXT` captures. Follow-on: an INT 21h and
   DPMI call log.
6. **Sampling and wait-on-condition**. Sample a watch list (layout fields) every N instructions or
   per frame to TSV, and "run until expression" (for example, until `player.health < 50`).
7. **Cross-program state comparison**. A documented dump format (layout-described structures) that
   a native rebuild or a decompiled port can also write, so the original and the new program can be
   diffed at matching moments.

## Phase 3: determinism

8. **Scripted input** *(upstream)*: keyboard and mouse events through the agent.
9. **Record and replay**: fixed cycles and clock, recorded input, replay to the same instruction
   count. Needed before original-versus-rebuild diffs are free of timing noise.

## Phase 4: breadth

10. **More program types in the test suite**: real-mode `.EXE` with relocations, a DOS/4GW-style LE
    executable built from source, and other extenders, so each memory model is covered in CI.
11. **Windows support** *(local setup)*: the agent uses a named pipe on Windows. Add that transport
    to the launcher and a Windows CI job.

## Upstream pull requests to DOSBox-X `main-ai`

| Need | Why | Status |
| --- | --- | --- |
| Register writes in the agent | gdb `set $reg`, `jump`, and skipping code while testing | not started |
| Scripted keyboard and mouse input | Reach program states without a person (phase 3) | not started |
| Save state and load state as agent methods | `debugger.execute_command` allows only HELP, CPU and PIC, so `SAVESTATE` is unreachable | not started |
| Execution breakpoints by linear address | Today they need CS:offset, so the adapter assumes the CS base in protected mode | not started |
| Read and access watchpoints | gdb `rwatch`/`awatch`; memory-change breakpoints only see value changes | not started |
| Force or warn about the normal core when stepping | With the dynamic core one step runs a whole block in protected mode | not started |
| Framebuffer and palette capture | Graphics comparison without going through save states | not started |
