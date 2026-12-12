"""Screen capture test: dbxxtender.video, `dbxxtender screenshot` and `dos_screenshot`.

    python3 tests/video/test_video.py              # offline: the renderer on synthetic VGA states, PNG
    python3 tests/video/test_video.py <tree>       # also live, with a DOSBox-X build that has the
                                                   # agent's video.capture

Live, tests/programs/video.asm draws a known picture in mode 13h, an unchained 256-colour mode,
mode 12h (16 colours, planar) and text mode; every pixel (or character and attribute) must match,
the DAC palette must come through, and the CLI and MCP must write PNGs. Exit code 0 means every
check passed.
"""
from __future__ import annotations

import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from dbxxtender import video  # noqa: E402

failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + ("" if ok or not detail else f": {detail}"), flush=True)
    if not ok:
        failures.append(name)


def read_png(data: bytes) -> tuple[int, int, bytes]:
    """(width, height, RGB bytes) of an 8-bit RGB PNG with filter 0 rows, as video.png writes."""
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    at, idat, width, height = 8, b"", 0, 0
    while at < len(data):
        length, kind = struct.unpack(">I4s", data[at:at + 8])
        body = data[at + 8:at + 8 + length]
        if kind == b"IHDR":
            width, height = struct.unpack(">II", body[:8])
        elif kind == b"IDAT":
            idat += body
        at += 12 + length
    raw = zlib.decompress(idat)
    stride = 1 + 3 * width
    return width, height, b"".join(raw[y * stride + 1:(y + 1) * stride] for y in range(height))


def dac(i: int) -> tuple[int, int, int]:
    return (i & 63, (i >> 1) & 63, 63 - (i & 63))


# ---- offline -------------------------------------------------------------------------------

# Register sets as the BIOS leaves them (captured from DOSBox-X): mode 13h, mode 12h, mode 03h.
CRTC_13 = bytes.fromhex("5f4f50825480bf1f00410000000000009c8e8f284096b9a3ff")
CRTC_12 = bytes.fromhex("5f4f508254800b3e0040000000000000ea8cdf2800e704e3ff")
CRTC_03 = bytes.fromhex("5f4f50825581bf1f004f0d0e000000009c8e8f281f96b9a3ff")
ATTR_256 = bytes.fromhex("000102030405060708090a0b0c0d0e0f49000f0000")
ATTR_16 = bytes.fromhex("000102030405140738393a3b3c3d3e3f09000f0000")
ATTR_TEXT = bytes.fromhex("000102030405140738393a3b3c3d3e3f0c000f0800")
GFX_GRAPHICS = bytes.fromhex("000000000000050f00")
GFX_TEXT = bytes.fromhex("000000000010000e00")


def state(mode: str, crtc: bytes, attr: bytes, gfx: bytes, memory: bytearray) -> dict:
    rgb = bytes(c for i in range(256) for c in dac(i))
    return {"mode_name": mode, "crtc": crtc, "attr": attr, "gfx": gfx, "seq": b"\0" * 5, "dac_bits": 6,
            "dac_rgb": rgb, "memory": bytes(memory)}


def offline_checks() -> None:
    memory = bytearray(0x40000)
    for y in range(200):
        for x in range(320):
            a = y * 320 + x                      # chain 4: CPU address a -> plane a & 3 at plane address a & ~3
            memory[4 * (a & ~3) + (a & 3)] = (2 * x + y) & 0xFF
    screen = video.render(state("M_VGA", CRTC_13, ATTR_256, GFX_GRAPHICS, memory))
    check("mode 13h layout renders 320x200", (screen.width, screen.height) == (320, 200))
    check("mode 13h pixels come from chain-4 memory", all(screen.index(x, y) == (2 * x + y) & 0xFF
                                                          for y in range(0, 200, 7) for x in range(320)))
    check("DAC entries are scaled to 8 bits", screen.palette[10] == (40, 20, 214) and screen.palette[0] == (0, 0, 255),
          str(screen.palette[:2]))

    memory = bytearray(0x40000)
    for y in range(16):
        for x in range(64):
            colour, a = (x >> 2) & 15, y * 80 + x // 8
            for p in range(4):
                if colour >> p & 1:
                    memory[4 * a + p] |= 0x80 >> (x % 8)
    screen = video.render(state("M_EGA", CRTC_12, ATTR_16, GFX_GRAPHICS, memory))
    expected = [ATTR_16[(x >> 2) & 15] & 0x3F for x in range(64)]
    check("mode 12h renders 640x480", (screen.width, screen.height) == (640, 480))
    check("16-colour planar pixels go through the attribute palette",
          [screen.index(x, 5) for x in range(64)] == expected and screen.index(100, 100) == 0)

    memory = bytearray(0x40000)
    for k, ch in enumerate(b"Hi"):               # text: character k at plane address 2k (word mode)
        memory[4 * 2 * k] = ch
        memory[4 * 2 * k + 1] = 0x1E
    for line in range(16):                       # glyph for 'H': a full row on line 3
        memory[4 * (ord("H") * 32 + line) + 2] = 0xFF if line == 3 else 0
    screen = video.render(state("M_TEXT", CRTC_03, ATTR_TEXT, GFX_TEXT, memory))
    check("text mode gives 80x25 characters", len(screen.text) == 25 and len(screen.text[0]) == 80)
    check("text and attributes come from planes 0 and 1",
          screen.text[0].startswith("Hi") and screen.attributes[0][:2] == b"\x1e\x1e")
    fg, bg = ATTR_TEXT[0x0E] & 0x3F, ATTR_TEXT[0x01] & 0x3F
    check("glyphs come from plane 2 in the attribute colours",
          screen.index(0, 3) == fg and screen.index(0, 2) == bg and screen.index(9, 3) == bg)

    png = screen.to_png()
    width, height, rgb = read_png(png)
    check("PNG round trip keeps size and colours", (width, height) == (640, 400) and
          tuple(rgb[3 * (3 * 640):3 * (3 * 640) + 3]) == screen.palette[fg])


# ---- live ----------------------------------------------------------------------------------

def live_checks(tree: Path, work: Path) -> None:
    from dbxxtender import sample  # noqa: PLC0415
    from dbxxtender.launcher import HeadlessDosbox  # noqa: PLC0415
    from dbxxtender.target import Target  # noqa: PLC0415

    runtime = work / "runtime"
    runtime.mkdir()
    subprocess.run(["nasm", "-f", "bin", "-o", str(runtime / "VIDEO.COM"),
                    str(REPO / "tests" / "programs" / "video.asm")], check=True)
    box = HeadlessDosbox(tree, runtime, scratch=work / "api")
    with box.start():
        session = box.client.start("VIDEO.COM")
        target = Target(box.client, session.id, box.agent.MemoryAddress)
        flag = [sample.Watch("phase", 0x4F0, "u8")]
        screens = {}
        for phase in (1, 2, 3, 4):
            reached = sample.run_until(target, sample.Condition(f"phase == {phase}"), flag, timeout_ms=30000)
            check(f"phase {phase} reached", reached.get("condition_met") is True, str(reached)[:200])
            screens[phase] = video.screenshot(target)
            target.write(0x4F1, bytes([phase + 1]))

    s = screens[1]
    check("mode 13h: 320x200", (s.mode_name, s.width, s.height) == ("M_VGA", 320, 200), f"{s.mode_name} {s.width}x{s.height}")
    check("mode 13h: every pixel matches", all(s.index(x, y) == (2 * x + y) & 0xFF for y in range(200) for x in range(320)))
    check("mode 13h: the program's DAC palette comes through",
          all(s.palette[i] == tuple(c * 255 // 63 for c in dac(i)) for i in range(256)))
    s = screens[2]
    check("unchained 256 colours: every pixel matches", (s.width, s.height) == (320, 200) and
          all(s.index(x, y) == (x + 2 * y) & 0xFF for y in range(200) for x in range(320)))
    s = screens[3]
    check("mode 12h: 640x480, 16 colours", (s.mode_name, s.width, s.height) == ("M_EGA", 640, 480))
    row = [s.index(x, 8) for x in range(0, 64, 4)]
    check("mode 12h: the drawn block shows 16 distinct colours, the rest colour 0",
          len(set(row)) == 16 and s.index(200, 100) == s.index(0, 0) and s.index(0, 20) == s.index(0, 0), str(row))
    s = screens[4]
    check("text mode: characters", s.kind == "text" and s.text[0].startswith("Video!") and s.text[1].startswith("X"),
          str(s.text[:2]))
    check("text mode: attributes", s.attributes[0][:6] == b"\x1e" * 6 and s.attributes[1][0] == 0x4F)
    check("text mode: the glyphs are drawn", len(set(s.pixels[:640 * 16])) >= 2)

    png = work / "cli.png"
    done = subprocess.run([sys.executable, "-m", "dbxxtender", "screenshot", "--dosbox-tree", str(tree), "--dir",
                           str(runtime), "--program", "VIDEO.COM", "--run-ms", "3000", "--png", str(png)],
                          cwd=REPO, capture_output=True, text=True, timeout=300)
    ok = done.returncode == 0 and png.exists()
    if ok:
        width, height, rgb = read_png(png.read_bytes())
        ok = (width, height) == (320, 200) and tuple(rgb[3 * 5:3 * 6]) == tuple(c * 255 // 63 for c in dac(10))
    check("CLI screenshot writes the mode 13h picture as PNG", ok, (done.stdout + done.stderr)[-300:])

    from dbxxtender.mcp_server import DosDebugServer  # noqa: PLC0415
    server = DosDebugServer(tree)
    next_id = [0]

    def call(tool: str, **arguments) -> tuple[bool, object]:
        next_id[0] += 1
        reply = server.handle({"jsonrpc": "2.0", "id": next_id[0], "method": "tools/call",
                               "params": {"name": tool, "arguments": arguments}})
        result = reply["result"]
        return not result["isError"], (result.get("structuredContent") or result["content"][0]["text"])

    try:
        call("dos_start", dir=str(runtime), program="VIDEO.COM")
        call("dos_run", timeout_ms=3000)
        ok, shot = call("dos_screenshot", path=str(work / "mcp.png"))
        check("MCP dos_screenshot reports the mode and writes a PNG",
              ok and shot.get("mode") == "M_VGA" and shot.get("width") == 320 and (work / "mcp.png").exists()
              and shot.get("colours_used") == 256, str(shot)[:300])
    finally:
        call("dos_stop")


def main() -> int:
    offline_checks()
    if len(sys.argv) > 1:
        live_checks(Path(sys.argv[1]).resolve(), Path(tempfile.mkdtemp(prefix="dbxx-video-")))
    print("RESULT:", "OK" if not failures else "FAILED " + ", ".join(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
