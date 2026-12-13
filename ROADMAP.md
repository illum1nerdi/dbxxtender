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
| RAM snapshots, `.sav` loading, layout-aware diff, gdb `monitor snapshot` | PR #3 |
| MCP server (stdio): start, registers, memory, step, run, breakpoints, watchpoints, snapshot, diff | PR #4 |
| Windows: named-pipe transport in the launcher, MSBuild script for the agent build, Windows CI job | PR #5 |
| LE object map: locate relocated objects in RAM, run to the LE entry point, gdb uses static addresses (`--le`) | PR #6 |
| Headless Ghidra (12.1.3 + ghidra-lx-loader) imports the LE test program; its layout and bytes agree with the adapter | PR #7 |
| Symbols: Ghidra export script, Watcom maps, names in gdb, MCP and diffs | PR #8 |
| Trace and coverage: executed addresses, call edges and per-function coverage to JSON (`trace`, `dos_trace`), MarkCoverage.java for Ghidra | PR #9 |
| Sampling (every N instructions, at an address, on a timer) to TSV and run-until a condition (`sample`, `until`, `dos_sample`, `dos_run_until`) | PR #10 |
| State dumps for comparing an original with a rebuild: `dbxx-state 1` format, spec files, `dump`/`compare`, C writer `include/dbxx_state.h` | PR #11 |
| Real-mode MZ programs (`--mz`, static addresses as Ghidra's MZ loader shows them, 16-bit Watcom maps) and a second extender (DOS/32A) in CI | PR #12 |
| Keyboard input: key specs (`--keys`, `dos_keys`, `Target.send_keys`) on the agent's `input.keyboard` (proposed upstream; CI builds that branch) | PR #13 |
| Mouse input: mouse specs (`--mouse`, `dos_mouse`, `Target.send_mouse`) on the agent's `input.mouse` (proposed upstream) | PR #14 |
| Screen capture: `screenshot`, `dos_screenshot`, `video.screenshot` (mode 13h, unchained 256 colours, 16-colour planar, text) on the agent's `video.capture` (proposed upstream) | PR #18 |
| PMODE/W programs: single-instance LE entry run (stop at the extender's file close), used whenever the build has interrupt breakpoints | PR #17 |
| DOS and DPMI call log (`calls`, `dos_calls`): caller, registers, function names and results, real and protected mode, on agent interrupt breakpoints (proposed upstream) | PR #16 |
| Record and replay: `record`/`replay` (state + input + fixed cycles + instruction count, checked by registers and RAM), `dos_save_state`/`dos_load_state`, on the agent's `state.save`/`state.load` (proposed upstream) | PR #15 |
| Guide for using DOSBox-X with any MCP-capable AI agent; prebuilt Linux DOSBox-X archives for unattended machines (`scripts/get_dosbox.py`, `dosbox-build` workflow) | PR #19 |
| Register writes: gdb `set $reg`/`jump`, MCP `dos_set_registers`, `Target.set_registers` (agent `state.set_registers`, proposed upstream) | PR #20 |
| 16-bit NE programs under 286 DOS extenders (`--ne`, `ne: true`): NE parser with DLLs, Ghidra's NE addresses, segment map from the LDT/GDT, run to entry on interrupt breakpoints; tested under HX's DPMILD16 | PR #21 |

## Phase 1: observe the original program

Snapshots, diffs and the MCP server are done (see above).

1. **Ghidra attach**: done. `gdb --le` speaks the static addresses Ghidra's LE loader uses, and CI
   checks headless Ghidra's import against the adapter. Not exercised automatically: Ghidra's
   interactive Debugger connector (a GUI); it talks plain GDB remote protocol, which real gdb covers.
2. **Symbols**: done. Plain `address name [size]` files (exported from Ghidra by
   `ghidra_scripts/ExportSymbols.java`) and Open Watcom maps name stop locations in gdb, take the
   place of addresses in the MCP tools, and label snapshot diff ranges and traces.

## Phase 2: compare an original against a rebuild or decompilation

3. **Trace and coverage export**: done. `trace` and `dos_trace` record executed addresses, counts
   and call edges over a window (stitched from agent traces), filtered by address range, as JSON;
   `ghidra_scripts/MarkCoverage.java` marks covered functions. Follow-on, done: `calls` and `dos_calls`
   log INT 21h and DPMI (INT 31h) calls with their registers and results, in real and protected mode.

4. **Sampling and wait-on-condition**: done. `sample` records watched values (symbols, typed
   addresses or layout fields) every N instructions, at an address (per frame) or on a timer, to
   TSV; `until` runs until an expression such as `player.health < 50` holds, using value-change
   watchpoints so the program runs at full speed in between.
5. **Cross-program state comparison**: done. `docs/state-format.md` specifies `dbxx-state 1`, a
   line-based dump of named values; `dump` writes the original's from a spec file (at an address hit,
   on a condition, or from a snapshot), `include/dbxx_state.h` lets a native rebuild write the same,
   and `compare` diffs two dumps with tolerances and ignore patterns.

## Phase 3: determinism

6. **Scripted input** *(upstream)*: done on the dbxxtender side. The agent method
   `input.keyboard` queues key presses and releases on the emulated keyboard controller in emulated
   time, so programs see real scancodes (port 0x60, INT 9, the BIOS buffer) at the same moments on
   every run; `input.mouse` does the same for mouse motion (in mickeys) and buttons, through the
   INT 33h driver, the PS/2 mouse and a serial mouse, bypassing the host cursor. Both are proposed
   upstream; until a release has them, the `input` CI job builds the branch.
7. **Record and replay** *(upstream)*: done. `record` saves the whole machine at the start point
   (agent `state.save`), queues scripted input in emulated time and runs a number of instructions
   with fixed cycles; `replay` loads the state in a fresh DOSBox-X, repeats the input and checks the
   registers and RAM end identical. What made runs differ, and how it is handled: how long DOSBox-X
   sits at the DOS prompt before the program starts (host-dependent, so runs start from a saved
   state instead), host-speed cycles (`cycles=max`; recording requires fixed cycles), and the
   real-time clock, which save states did not keep (fixed upstream: the RTC is now saved).

## Phase 4: breadth

8. **More program types in the test suite**: done for real-mode `.EXE` with relocations (`--mz`;
   checked against Ghidra's MZ loader), and the LE program under DOS/4GW, DOS/32A and PMODE/W. PMODE/W
   places the program at a different address on each run, so it needs the single-instance entry run
   (`leload.single_run`: stop at the extender's file close with an interrupt breakpoint, which needs
   the upstream interrupt breakpoints). 16-bit NE programs under 286 DOS extenders (`--ne`), with
   their DLLs: done, tested under HX's DPMILD16 (a free NE loader); Phar Lap's 286|DOS-Extender and
   Borland's RTM are commercial, so CI cannot run them, but they load NE files the same way
   (selectors in the LDT). Not yet: CauseWay's own format, self-loading NE files.
9. **Windows support**: done (see above).

## Upstream pull requests to DOSBox-X `main-ai`

All the branch work below is in one combined pull request, [dosbox-x#6959](https://github.com/joncampbell123/dosbox-x/pull/6959) (branch
`claude/agent-register-writes` of the owner's fork, which the `input` CI job and the `plus` build use).
When it lands in a release, move the CI jobs and `get_dosbox.py`'s default to that tag.

| Need | Why | Status |
| --- | --- | --- |
| Register writes in the agent (`state.set_registers`) | gdb `set $reg`, `jump`, and skipping code while testing; all or nothing, protected-mode selectors loaded through their descriptors | in combined PR [dosbox-x#6959](https://github.com/joncampbell123/dosbox-x/pull/6959); used by `Target.set_registers`, the gdb adapter and `dos_set_registers` |
| Scripted keyboard input (`input.keyboard`) | Reach program states without a person (phase 3) | in combined PR [dosbox-x#6959](https://github.com/joncampbell123/dosbox-x/pull/6959) |
| Scripted mouse input (`input.mouse`) | The same for mouse-driven programs | in combined PR [dosbox-x#6959](https://github.com/joncampbell123/dosbox-x/pull/6959) |
| Save state and load state as agent methods (`state.save`, `state.load`), RTC kept in save states | `debugger.execute_command` allows only HELP, CPU and PIC, so `SAVESTATE` is unreachable; record/replay | in combined PR [dosbox-x#6959](https://github.com/joncampbell123/dosbox-x/pull/6959) |
| Start targets only once the DOS shell waits at its prompt | `session.start` counted the shell as ready before it had finished starting up; now and then MOUNT ran nested in the start-up and DOSBox-X aborted ("something is messing with the memory", about 1 start in 40). Probably also the cause of the occasional "Configured C drive mount did not become active" (the launcher still retries that) | in combined PR [dosbox-x#6959](https://github.com/joncampbell123/dosbox-x/pull/6959) |
| Headless debugger: no interrupts while stopped | A pending IRQ was taken while stopped and the machine resumed behind the agent's back, so the handler ran outside trace and step counts, depending on host timing | in combined PR [dosbox-x#6959](https://github.com/joncampbell123/dosbox-x/pull/6959) |
| Keep the VGA frame-rate time base in save states | It was left out, so after a load the vertical retraces moved by up to 0.1 ms depending on the session, which moved where pending interrupts were taken: replays from one state differed by a few instructions in about 1 process in 5 | in combined PR [dosbox-x#6959](https://github.com/joncampbell123/dosbox-x/pull/6959) |
| Stepping into a BIOS callback | `execution.step` into INT 1Ah (a callback) times out and the agent stops answering | not started |
| Interrupt breakpoints (`breakpoints.create` kind `interrupt`, optional AH/AL) | DOS and DPMI call logs: stop before `INT n` with the caller's registers, in any CPU mode | in combined PR [dosbox-x#6959](https://github.com/joncampbell123/dosbox-x/pull/6959) |
| Execution breakpoints by linear address | Today they need CS:offset, so the adapter assumes the CS base in protected mode | not started |
| Read and access watchpoints | gdb `rwatch`/`awatch`; memory-change breakpoints only see value changes | not started |
| Force or warn about the normal core when stepping | With the dynamic core one step runs a whole block in protected mode | not started |
| Video state capture (`video.capture`: VGA registers, DAC palette, raw video memory) | Graphics comparison without going through save states (`screenshot`, `dos_screenshot`) | in combined PR [dosbox-x#6959](https://github.com/joncampbell123/dosbox-x/pull/6959) |
| Raise `_WIN32_WINNT` in `vs/config.h` for agent builds | The named-pipe transport calls `CancelIoEx` (Vista+) while the VS config targets XP, so `Agent Debug SDL2` fails to compile; `build_dosbox.ps1` force-includes a declaration of it (raising `_WIN32_WINNT` globally breaks `enet.h`) | not started |
