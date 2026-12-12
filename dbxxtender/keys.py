"""Keyboard input: a short text form of key presses for the CLI and MCP server.

DOSBox-X's agent method `input.keyboard` (in DOSBox-X builds that have it; check
`agent.capabilities` for input.keyboard) queues press and release events on the emulated keyboard
controller at emulated-time offsets, so the program reads real scancodes from port 0x60, its own
INT 9 handler or the BIOS buffer. Times are emulated: a stopped program gets the keys after it
continues, and a run gets them at the same moments every time.

A key spec is a list of items separated by spaces:

    NAME            tap a key: press, release `hold` ms later (default 50)
    NAME+NAME...    chord: press in order, then release in reverse order (lctrl+c, lshift+f1)
    +NAME / -NAME   press only / release only
    "TEXT"          type ASCII text on a US layout (shell-style quotes; \\n is enter)
    wait:MS         wait MS ms before the next item
    gap:MS          delay before each following item (default 50)
    hold:MS         how long following taps hold their key (default 50)

Key names are the agent's: a-z, 0-9, f1-f12, esc, tab, backspace, enter, space, lshift, rshift,
lctrl, rctrl, lalt, ralt, capslock, numlock, scrolllock, grave, minus, equals, backslash,
lbracket, rbracket, semicolon, quote, comma, period, slash, lessthan, printscreen, pause, insert,
delete, home, end, pageup, pagedown, left, right, up, down, kp0-kp9, kpdivide, kpmultiply,
kpminus, kpplus, kpenter, kpperiod, lwindows, rwindows, menu. Aliases: shift, ctrl, alt, win
(the left keys), return, escape, del, ins, pgup, pgdn, bksp.
"""
from __future__ import annotations

import shlex
from typing import Any

MAX_EVENTS = 1024  # the agent's per-request limit

KEY_NAMES = frozenset(
    [chr(c) for c in range(ord("a"), ord("z") + 1)] + [str(d) for d in range(10)]
    + [f"f{n}" for n in range(1, 13)] + [f"kp{d}" for d in range(10)]
    + """esc tab backspace enter space lshift rshift lctrl rctrl lalt ralt capslock numlock scrolllock
         grave minus equals backslash lbracket rbracket semicolon quote comma period slash lessthan
         printscreen pause insert delete home end pageup pagedown left right up down kpdivide
         kpmultiply kpminus kpplus kpenter kpperiod lwindows rwindows menu""".split())

ALIASES = {"shift": "lshift", "ctrl": "lctrl", "control": "lctrl", "alt": "lalt", "win": "lwindows",
           "return": "enter", "escape": "esc", "del": "delete", "ins": "insert", "pgup": "pageup",
           "pgdn": "pagedown", "bksp": "backspace"}

# ASCII character -> (key, needs shift) on a US layout.
_PLAIN = {" ": "space", "\n": "enter", "\r": "enter", "\t": "tab", "`": "grave", "-": "minus",
          "=": "equals", "[": "lbracket", "]": "rbracket", "\\": "backslash", ";": "semicolon",
          "'": "quote", ",": "comma", ".": "period", "/": "slash"}
_SHIFTED = dict(zip('~!@#$%^&*()_+{}|:"<>?', ["grave", "1", "2", "3", "4", "5", "6", "7", "8", "9", "0",
                                              "minus", "equals", "lbracket", "rbracket", "backslash",
                                              "semicolon", "quote", "comma", "period", "slash"]))


class KeySpecError(ValueError):
    pass


def key_name(name: str) -> str:
    """Validate a key name (or alias) and return the agent's name for it."""
    key = ALIASES.get(name.lower(), name.lower())
    if key not in KEY_NAMES:
        raise KeySpecError(f"unknown key {name!r}")
    return key


def char_key(character: str) -> tuple[str, bool]:
    """The key that types an ASCII character on a US layout, and whether it needs shift."""
    if "a" <= character <= "z" or "0" <= character <= "9":
        return character, False
    if "A" <= character <= "Z":
        return character.lower(), True
    if character in _PLAIN:
        return _PLAIN[character], False
    if character in _SHIFTED:
        return _SHIFTED[character], True
    raise KeySpecError(f"no US-layout key types {character!r}")


class _Builder:
    def __init__(self, gap_ms: int, hold_ms: int) -> None:
        self.events: list[dict[str, Any]] = []
        self.gap_ms, self.hold_ms = gap_ms, hold_ms
        self.pending_ms = 0  # delay owed to the next event

    def event(self, key: str, action: str, delay_ms: int = 0) -> None:
        self.events.append({"key": key, "action": action, "delay_ms": self.pending_ms + delay_ms})
        self.pending_ms = 0

    def item_start(self) -> None:
        if self.events:
            self.pending_ms += self.gap_ms

    def tap(self, key: str) -> None:
        self.event(key, "press")
        self.event(key, "release", self.hold_ms)

    def chord(self, keys: list[str]) -> None:
        for key in keys:
            self.event(key, "press")
        for index, key in enumerate(reversed(keys)):
            self.event(key, "release", self.hold_ms if index == 0 else 0)

    def text(self, text: str) -> None:
        for index, character in enumerate(text):
            if index:
                self.pending_ms += self.gap_ms
            key, shifted = char_key(character)
            self.chord(["lshift", key] if shifted else [key])


def _ms(item: str, value: str) -> int:
    try:
        ms = int(value)
    except ValueError:
        raise KeySpecError(f"{item!r}: expected a number of milliseconds") from None
    if not 0 <= ms <= 60000:
        raise KeySpecError(f"{item!r}: milliseconds must be 0 to 60000")
    return ms


def parse(spec: str, gap_ms: int = 50, hold_ms: int = 50) -> list[dict[str, Any]]:
    """A key spec to `input.keyboard` events (explicit press/release, each with delay_ms)."""
    lexer = shlex.shlex(spec, posix=True)
    lexer.whitespace_split = True
    lexer.escape = ""  # keep backslashes; quotes alone mark text
    build = _Builder(gap_ms, hold_ms)
    quoted = _quoted_items(spec)
    for index, item in enumerate(lexer):
        if quoted[index]:
            build.item_start()
            build.text(item.replace("\\n", "\n").replace("\\t", "\t"))
            continue
        head, _, value = item.partition(":")
        if value and head in ("wait", "gap", "hold"):
            ms = _ms(item, value)
            if head == "wait":
                build.pending_ms += ms
            elif head == "gap":
                build.gap_ms = ms
            else:
                build.hold_ms = ms
            continue
        build.item_start()
        if item[:1] in "+-" and len(item) > 1:
            build.event(key_name(item[1:]), "press" if item[0] == "+" else "release")
        else:
            keys = [key_name(part) for part in item.split("+")] if "+" in item.strip("+") else [key_name(item)]
            build.chord(keys)
    if len(build.events) > MAX_EVENTS:
        raise KeySpecError(f"{len(build.events)} key events; the agent takes at most {MAX_EVENTS} per request")
    return build.events


def _quoted_items(spec: str) -> list[bool]:
    """For each shell-style item of `spec`, whether it was written in quotes."""
    flags: list[bool] = []
    in_item = False
    quote = ""
    for character in spec:
        if quote:
            if character == quote:
                quote = ""
            continue
        if character in "\"'":
            if not in_item:
                flags.append(True)
                in_item = True
            quote = character
        elif character.isspace():
            in_item = False
        elif not in_item:
            flags.append(False)
            in_item = True
    return flags


def text_events(text: str, gap_ms: int = 50, hold_ms: int = 50) -> list[dict[str, Any]]:
    """Events that type ASCII text on a US layout, one character every gap_ms after the last release."""
    build = _Builder(gap_ms, hold_ms)
    build.text(text)
    return build.events


def duration_ms(events: list[dict[str, Any]]) -> int:
    """Emulated time from the request to the last event."""
    total = 0
    for event in events:
        total += int(event.get("delay_ms", 0))
        if event.get("action", "tap") == "tap":
            total += int(event.get("hold_ms", 50))
    return total
