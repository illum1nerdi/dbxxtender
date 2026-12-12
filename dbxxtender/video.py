"""Screen captures from the emulated VGA: the picture a program is showing, as indexed pixels plus
palette (and PNG), or as characters and attributes in text modes.

Built on the agent's `video.capture` (in DOSBox-X builds that have it), which returns the video
registers (CRTC, sequencer, graphics controller, attribute controller), the DAC palette and raw
video memory. DOSBox-X keeps the four VGA planes interleaved, so byte 4*a + p is plane p at plane
address a. The picture is rebuilt here from the registers the way the CRTC scans it out:

- every scanline row starts at start address + row * offset * 2 (CRTC units); a CRTC unit is 1, 2 or
  4 plane bytes in byte, word or doubleword mode;
- 256-colour modes (attribute mode bit 6) show 4 pixels per character clock, one from each plane, so
  mode 13h (chain 4, doubleword) and unchained "mode X/Y" layouts both come out right;
- 16-colour planar modes show 8 pixels per clock, one bit from each plane, through the attribute
  palette;
- text modes take characters from plane 0, attributes from plane 1 and glyphs from plane 2.

Not handled: split screens (line compare), horizontal pel panning, CGA/Hercules/Tandy layouts and
SVGA linear modes beyond what the same rules give.
"""
from __future__ import annotations

import base64
import struct
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

FIELDS = ("crtc", "seq", "gfx", "attr", "dac_rgb", "memory")


def capture(target: Any, length: int = 0x40000) -> dict[str, Any]:
    """The raw agent video.capture result for a stopped target, with byte fields decoded."""
    caps = target.client.capabilities()
    if not (caps.get("video") or {}).get("capture"):
        raise RuntimeError("this DOSBox-X build has no video capture (agent method video.capture)")
    result = dict(target.client.call("video.capture", {"session_id": target.session_id, "offset": 0,
                                                       "length": length}))
    for name in FIELDS:
        result[name] = base64.b64decode(result.pop(name + "_base64"))
    return result


@dataclass
class Screen:
    mode_name: str
    width: int
    height: int
    pixels: bytes                                   # one DAC index per pixel, row by row
    palette: list[tuple[int, int, int]]             # 256 entries, 8 bits per channel
    kind: str = "graphics"                          # "graphics" (256 or 16 colours) or "text"
    text: list[str] = field(default_factory=list)   # text modes: one string per row
    attributes: list[bytes] = field(default_factory=list)

    def index(self, x: int, y: int) -> int:
        return self.pixels[y * self.width + x]

    def rgb(self, x: int, y: int) -> tuple[int, int, int]:
        return self.palette[self.index(x, y)]

    def to_png(self) -> bytes:
        raw = bytearray()
        for y in range(self.height):
            raw.append(0)  # filter: none
            for x in range(self.width):
                raw.extend(self.palette[self.pixels[y * self.width + x]])
        return png(self.width, self.height, bytes(raw))

    def save_png(self, path: str | Path) -> None:
        Path(path).write_bytes(self.to_png())

    def summary(self) -> dict[str, Any]:
        info: dict[str, Any] = {"mode": self.mode_name, "kind": self.kind, "width": self.width, "height": self.height,
                                "colours_used": len(set(self.pixels))}
        if self.kind == "text":
            info["text"] = [row.rstrip() for row in self.text]
        return info


def png(width: int, height: int, rgb_rows: bytes) -> bytes:
    """A PNG (8-bit RGB) from rows that each start with a filter byte."""
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(rgb_rows, 6)) + chunk(b"IEND", b"")


def palette_of(state: dict[str, Any]) -> list[tuple[int, int, int]]:
    bits = int(state.get("dac_bits", 6)) or 6
    top = (1 << bits) - 1
    rgb = state["dac_rgb"]
    return [tuple((rgb[3 * i + c] & top) * 255 // top for c in range(3)) for i in range(256)]  # type: ignore[misc]


def _geometry(crtc: bytes) -> tuple[int, int, int, bool]:
    """(character clocks per line, scanlines, scanlines per row, double scan) from the CRTC."""
    clocks = crtc[1] + 1
    overflow = crtc[7]
    lines = crtc[0x12] | ((overflow >> 1) & 1) << 8 | ((overflow >> 6) & 1) << 9
    return clocks, lines + 1, (crtc[9] & 0x1F) + 1, bool(crtc[9] & 0x80)


def _unit(crtc: bytes) -> int:
    """Plane bytes per CRTC address unit: 4 in doubleword mode, 1 in byte mode, else 2 (word mode)."""
    if crtc[0x14] & 0x40:
        return 4
    return 1 if crtc[0x17] & 0x40 else 2


def render(state: dict[str, Any]) -> Screen:
    crtc, attr, memory = state["crtc"], state["attr"], state["memory"]
    if len(crtc) < 25 or len(attr) < 21:
        raise ValueError("video state is missing registers")
    palette = palette_of(state)
    clocks, lines, per_row, double = _geometry(crtc)
    rows = max(1, lines // (per_row * (2 if double else 1)))
    start = crtc[0x0C] << 8 | crtc[0x0D]
    pitch = crtc[0x13] * 2                       # CRTC units per row
    unit = _unit(crtc)
    size = len(memory) // 4

    def plane_byte(address: int, plane: int) -> int:
        at = 4 * (address % size) + plane if size else 0
        return memory[at] if at < len(memory) else 0

    attr_mode = attr[0x10]
    plane_enable = attr[0x12] & 0x0F
    color_select = attr[0x14]

    def attribute_to_dac(value: int) -> int:
        entry = attr[value & 0x0F] if value < 16 else value
        if attr_mode & 0x80:                       # palette bits 5-4 from colour select
            return (entry & 0x0F) | (color_select & 0x0F) << 4
        return (entry & 0x3F) | (color_select & 0x0C) << 4

    if state.get("mode_name") == "M_TEXT" or not (state["gfx"][6] & 1 if len(state["gfx"]) > 6 else 1):
        return _render_text(state, clocks, rows, per_row, start, pitch, unit, plane_byte, attribute_to_dac, palette)

    if attr_mode & 0x40:                           # 256 colours: 4 pixels per clock, one per plane
        width = clocks * 4
        pixels = bytearray(width * rows)
        for y in range(rows):
            line = start + y * pitch
            for x in range(width):
                pixels[y * width + x] = plane_byte((line + x // 4) * unit, x & 3)
        return Screen(state.get("mode_name", "?"), width, rows, bytes(pixels), palette)

    width = clocks * 8                             # 16 colours: 8 pixels per clock, a bit per plane
    pixels = bytearray(width * rows)
    for y in range(rows):
        line = start + y * pitch
        for column in range(clocks):
            address = (line + column) * unit
            planes = [plane_byte(address, p) for p in range(4)]
            for bit in range(8):
                value = 0
                for p in range(4):
                    value |= ((planes[p] >> (7 - bit)) & 1) << p
                pixels[y * width + column * 8 + bit] = attribute_to_dac(value & plane_enable)
    return Screen(state.get("mode_name", "?"), width, rows, bytes(pixels), palette)


def _render_text(state, columns, rows, char_height, start, pitch, unit, plane_byte, attribute_to_dac, palette):
    blink = bool(state["attr"][0x10] & 0x08)
    text, attributes = [], []
    width, height = columns * 8, rows * char_height
    pixels = bytearray(width * height)
    for row in range(rows):
        chars, attrs = [], bytearray()
        for column in range(columns):
            address = (start + row * pitch + column) * unit
            char, attribute = plane_byte(address, 0), plane_byte(address, 1)
            chars.append(bytes([char]).decode("cp437"))
            attrs.append(attribute)
            foreground = attribute_to_dac(attribute & 0x0F)
            background = attribute_to_dac((attribute >> 4) & (0x07 if blink else 0x0F))
            for line in range(char_height):
                glyph = plane_byte(char * 32 + line, 2)
                base = (row * char_height + line) * width + column * 8
                for bit in range(8):
                    pixels[base + bit] = foreground if glyph & (0x80 >> bit) else background
        text.append("".join(chars))
        attributes.append(bytes(attrs))
    return Screen(state.get("mode_name", "?"), width, height, bytes(pixels), palette, "text", text, attributes)


def screenshot(target: Any) -> Screen:
    return render(capture(target))
