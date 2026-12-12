"""Mouse input: a short text form of mouse events for the CLI and MCP server.

DOSBox-X's agent method `input.mouse` (in builds that have it; check `agent.capabilities` for
input.mouse) queues motion and button events in emulated time, delivered through the emulated
INT 33h driver, the PS/2 mouse and a serial mouse, without involving the host cursor.

A mouse spec is a list of items separated by spaces:

    move:DX,DY      relative motion in mickeys (INT 33h moves its cursor by the driver's ratio,
                    by default 8 mickeys per 8 pixels across and 16 per 8 down)
    click[:BUTTON]  press and release (left by default; left, right or middle)
    +BUTTON/-BUTTON press only / release only (drag: +left move:40,0 -left)
    wait:MS         wait MS ms before the next item
    gap:MS          delay before each following item (default 50)
    hold:MS         how long following clicks hold the button (default 50)
"""
from __future__ import annotations

from typing import Any

from .keys import MAX_EVENTS, KeySpecError

BUTTONS = ("left", "right", "middle")


class MouseSpecError(KeySpecError):
    pass


def _ms(item: str, value: str) -> int:
    try:
        ms = int(value)
    except ValueError:
        raise MouseSpecError(f"{item!r}: expected a number of milliseconds") from None
    if not 0 <= ms <= 60000:
        raise MouseSpecError(f"{item!r}: milliseconds must be 0 to 60000")
    return ms


def _button(item: str, name: str) -> str:
    if name not in BUTTONS:
        raise MouseSpecError(f"{item!r}: the button must be left, right or middle")
    return name


def parse(spec: str, gap_ms: int = 50, hold_ms: int = 50) -> list[dict[str, Any]]:
    """A mouse spec to `input.mouse` events (move, press and release, each with delay_ms)."""
    events: list[dict[str, Any]] = []
    pending = 0

    def add(event: dict[str, Any], delay: int = 0) -> None:
        nonlocal pending
        events.append({**event, "delay_ms": pending + delay})
        pending = 0

    for item in spec.split():
        head, _, value = item.partition(":")
        if head in ("wait", "gap", "hold") and value:
            ms = _ms(item, value)
            if head == "wait":
                pending += ms
            elif head == "gap":
                gap_ms = ms
            else:
                hold_ms = ms
            continue
        if events:
            pending += gap_ms
        if head == "move":
            parts = value.split(",")
            try:
                dx, dy = (int(part) for part in parts)
            except ValueError:
                raise MouseSpecError(f"{item!r}: expected move:DX,DY in whole mickeys") from None
            if not (-32768 <= dx <= 32767 and -32768 <= dy <= 32767):
                raise MouseSpecError(f"{item!r}: motion must be -32768 to 32767 mickeys")
            add({"action": "move", "dx": dx, "dy": dy})
        elif head == "click":
            button = _button(item, value or "left")
            add({"action": "press", "button": button})
            add({"action": "release", "button": button}, hold_ms)
        elif item[:1] in "+-" and len(item) > 1:
            add({"action": "press" if item[0] == "+" else "release", "button": _button(item, item[1:])})
        else:
            raise MouseSpecError(f"unknown mouse item {item!r}")
    if len(events) > MAX_EVENTS:
        raise MouseSpecError(f"{len(events)} mouse events; the agent takes at most {MAX_EVENTS} per request")
    return events
