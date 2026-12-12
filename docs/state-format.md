# State dump format (`dbxx-state 1`)

A state dump is a small text file of named values taken at one moment of a program's run. The
original program writes one through dbxxtender (`dump`, or the MCP tool `dos_dump_state`), reading
its memory in the emulator. A rebuild or a decompiled port writes the same format itself, natively,
with [`include/dbxx_state.h`](../include/dbxx_state.h) or any code that can print lines. `compare`
then lists the values that differ.

## Syntax

```
dbxx-state 1
@program original
@moment frame 120
; comments start with a semicolon
player.health 87
player.pos 1024 -200 33
camera.zoom 1.5
monsters[2].name #474f424c494e00
```

- **Line 1** is exactly `dbxx-state 1` (format and version).
- **`@key value`** lines are metadata: free text, kept but never compared. Useful keys: `program`,
  `moment`, `pc`, `source`.
- **Value lines** are a name, then one or more values separated by spaces:
  - integers in decimal, optionally negative, any size (`-12345678901`);
  - floats, written with a `.`, an exponent, `inf` or `nan` (`1.5`, `3.0`, `2e-3`, `-inf`);
  - raw bytes as `#` followed by an even number of hex digits (`#4c4500`).
- Names are any token without spaces, unique within a file. By convention `struct.field` and
  `array[i].field`, so names match the spec file below.
- Blank lines and lines starting with `;` are ignored. Line order has no meaning.

## Comparing

`python3 -m dbxxtender compare A B` matches values by name:

- a name present on only one side is a difference;
- arrays must have the same length and agree element by element;
- integers and floats compare by value (`3` equals `3.0`); NaN equals NaN; bytes compare exactly;
- `--tolerance PATTERN=AMOUNT` allows an absolute difference for names matching an fnmatch pattern
  (first matching pattern wins), `--ignore PATTERN` skips names.

The exit code is 0 when the files agree and 1 when they don't; `--json` prints
`{"same", "compared", "differences": [{"name", "a", "b"}]}`.

## Spec files: where the original keeps each value

`dump` reads the values from the original program's memory as a spec file describes:

```
# value  NAME  ADDRESS  TYPE  [COUNT]
value  frame_count  frame_count  u32
value  palette      0x2A000      bytes:768
# struct NAME  BASE  LAYOUT  [COUNT STRIDE]
struct player    player_data   player.layout
struct monsters  monster_table monster.layout  32  0x40
```

ADDRESS and BASE are numbers or symbol names, in static addresses (the ones Ghidra shows, with
`--le`). TYPE is `u8 s8 u16 s16 u32 s32 f32` or `bytes:N`; COUNT makes an array. LAYOUT is a layout
file (`name offset type [count]` per line, the same format snapshot diffs use), relative to the spec
file. A struct with COUNT and STRIDE is an array of COUNT records STRIDE bytes apart, named
`monsters[0].hp`, `monsters[1].hp`, …

## Writing it from a rebuild

```c
#include "dbxx_state.h"

dbxx_state s;
if (dbxx_state_open(&s, "state.txt")) {
    dbxx_state_meta(&s, "moment", "frame 120");
    dbxx_state_int(&s, "player.health", player.health);
    dbxx_state_begin(&s, "player.pos");
    dbxx_state_add_int(&s, player.x);
    dbxx_state_add_int(&s, player.y);
    dbxx_state_end(&s);
    dbxx_state_float(&s, "camera.zoom", camera.zoom);
    dbxx_state_bytes(&s, "player.name", player.name, sizeof player.name);
    dbxx_state_close(&s);
}
```

The header is C89 plus `long long` and needs only stdio, so it also builds with old DOS compilers;
the tests build it with Open Watcom and run the result under DOS/4GW in DOSBox-X. Write the
values at the same moment you dump the original (`dump --at ADDR --hit N` or `--until EXPR`), with
the same names, and units as the original stores them (a fixed-point value stays an integer).
