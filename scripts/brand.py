"""Generate flintdns's brand art: logo, mark and README banner.

The look is an inked manga sticker, the same build as its sister project otakrawl:
bubbly charcoal letters on black with a halftone screentone and a gloss mark, a white keyline
and a hard ink shadow, a katakana sound effect, and a scalloped badge holding a
knapped flint with a keyhole, striking sparks. The banner is a manga panel with
focus lines, halftone corners and two DNS delegation trees (root, TLDs, names;
the lit knots are cached answers).

The letters are real glyph outlines (Fredoka Bold for the Latin wordmark, M PLUS
Rounded 1c Black for the katakana), so the SVGs need no fonts to display. Both
fonts are under the SIL Open Font License and are not stored in the repo. Only the
Python standard library is used, so the fonts must be static TrueType files; Google
Fonts serves a static Fredoka Bold through its CSS API
(https://fonts.googleapis.com/css2?family=Fredoka:wght@700 lists the .ttf):

    python scripts/brand.py --latin Fredoka-Bold.ttf --kana MPLUSRounded1c-Black.ttf --png

``--png`` also renders PNGs through a headless Chromium-family browser
(``--browser``, e.g. Chrome or Edge; on WSL a Windows ``chrome.exe`` works).
ImageMagick's SVG renderer drops the banner's gradient and clip, so it is not used.
The banner PNG is then compressed with pngquant and optipng when they are installed.
"""

from __future__ import annotations

import argparse
import math
import random
import shutil
import struct
import subprocess
from pathlib import Path

# Charcoal letters on black, with ember sparks as the only warm accent.
FILL, LINE, DEPTH, GLOSS = "#3a3d45", "#17181c", "#050506", "#ffffff"
TONE = "#6a6f7a"
INK, PAPER = "#0b0b0d", "#ffffff"
SPARK, EMBER, EMBER_DEEP = "#ffd25e", "#f0781e", "#a3410f"
STONE, STONE_LIGHT = "#8a8f99", "#c3c7cf"
WORD, KANA = "flintdns", "フリントディーエヌエス"
J = 'stroke-linejoin="round"'


# ---- glyph outlines --------------------------------------------------------------
class Glyphs:
    """Reads a static TrueType font and turns text into SVG path data, one path per character."""

    def __init__(self, path: str) -> None:
        self.b = b = Path(path).read_bytes()
        n = struct.unpack_from(">H", b, 4)[0]
        self.t = {}
        for i in range(n):
            tag, _, off, length = struct.unpack_from(">4sIII", b, 12 + 16 * i)
            self.t[tag.decode("latin-1")] = (off, length)
        if "glyf" not in self.t or "fvar" in self.t:
            raise SystemExit(f"{path}: needs a static TrueType font (no CFF, no variable font)")
        head = self.t["head"][0]
        self.upm = struct.unpack_from(">H", b, head + 18)[0]
        self.long_loca = struct.unpack_from(">h", b, head + 50)[0] == 1
        self.num_hmetrics = struct.unpack_from(">H", b, self.t["hhea"][0] + 34)[0]
        self.cmap = self._cmap()

    def _cmap(self) -> dict[int, int]:
        b, base = self.b, self.t["cmap"][0]
        n = struct.unpack_from(">H", b, base + 2)[0]
        subs = {}
        for i in range(n):
            pid, eid, off = struct.unpack_from(">HHI", b, base + 4 + 8 * i)
            subs[(pid, eid)] = base + off
        out: dict[int, int] = {}
        if (3, 10) in subs:  # format 12, full Unicode
            o = subs[(3, 10)]
            groups = struct.unpack_from(">I", b, o + 12)[0]
            for g in range(groups):
                start, end, gid = struct.unpack_from(">III", b, o + 16 + 12 * g)
                for c in range(start, end + 1):
                    out[c] = gid + c - start
            return out
        o = subs[(3, 1)]  # format 4, BMP
        segx2 = struct.unpack_from(">H", b, o + 6)[0]
        ends, starts = o + 14, o + 16 + segx2
        deltas, ranges = starts + segx2, starts + 2 * segx2
        for s in range(segx2 // 2):
            end = struct.unpack_from(">H", b, ends + 2 * s)[0]
            start = struct.unpack_from(">H", b, starts + 2 * s)[0]
            delta = struct.unpack_from(">h", b, deltas + 2 * s)[0]
            ro = struct.unpack_from(">H", b, ranges + 2 * s)[0]
            for c in range(start, end + 1):
                if c == 0xFFFF:
                    continue
                if ro == 0:
                    out[c] = (c + delta) & 0xFFFF
                else:
                    gid = struct.unpack_from(">H", b, ranges + 2 * s + ro + 2 * (c - start))[0]
                    out[c] = (gid + delta) & 0xFFFF if gid else 0
        return out

    def advance(self, gid: int) -> int:
        i = min(gid, self.num_hmetrics - 1)
        return struct.unpack_from(">H", self.b, self.t["hmtx"][0] + 4 * i)[0]

    def _loca(self, gid: int) -> tuple[int, int]:
        o = self.t["loca"][0]
        if self.long_loca:
            a, z = struct.unpack_from(">II", self.b, o + 4 * gid)
        else:
            a, z = (2 * v for v in struct.unpack_from(">HH", self.b, o + 2 * gid))
        return self.t["glyf"][0] + a, z - a

    def contours(self, gid: int) -> list[list[tuple[float, float, bool]]]:
        """Contours of points ``(x, y, on_curve)`` in font units; composites are flattened."""
        b = self.b
        o, length = self._loca(gid)
        if length == 0:
            return []
        nc = struct.unpack_from(">h", b, o)[0]
        p = o + 10
        if nc < 0:
            out = []
            while True:
                flags, sub = struct.unpack_from(">HH", b, p)
                p += 4
                if flags & 1:
                    dx, dy = struct.unpack_from(">hh", b, p)
                    p += 4
                else:
                    dx, dy = struct.unpack_from(">bb", b, p)
                    p += 2
                a, b_, c, d = 1.0, 0.0, 0.0, 1.0
                if flags & 0x08:
                    a = d = struct.unpack_from(">h", b, p)[0] / 16384
                    p += 2
                elif flags & 0x40:
                    a, d = (v / 16384 for v in struct.unpack_from(">hh", b, p))
                    p += 4
                elif flags & 0x80:
                    a, b_, c, d = (v / 16384 for v in struct.unpack_from(">hhhh", b, p))
                    p += 8
                if not flags & 2:
                    dx = dy = 0  # point-matched components: not used by these fonts
                for cont in self.contours(sub):
                    out.append([(a * x + c * y + dx, b_ * x + d * y + dy, on) for x, y, on in cont])
                if not flags & 0x20:
                    return out
        ends = struct.unpack_from(f">{nc}H", b, p)
        p += 2 * nc
        p += 2 + struct.unpack_from(">H", b, p)[0]  # skip hinting instructions
        npts = ends[-1] + 1 if nc else 0
        flags = []
        while len(flags) < npts:
            f = b[p]
            p += 1
            flags.append(f)
            if f & 8:
                flags.extend([f] * b[p])
                p += 1
        flags = flags[:npts]

        def coords(short: int, same: int) -> list[int]:
            nonlocal p
            v, out = 0, []
            for f in flags:
                if f & short:
                    d = b[p]
                    p += 1
                    v += d if f & same else -d
                elif not f & same:
                    v += struct.unpack_from(">h", b, p)[0]
                    p += 2
                out.append(v)
            return out

        xs, ys = coords(2, 0x10), coords(4, 0x20)
        out, start = [], 0
        for e in ends:
            out.append([(xs[i], ys[i], bool(flags[i] & 1)) for i in range(start, e + 1)])
            start = e + 1
        return out

    def run(self, text: str, size: float, x: float, y: float, tracking: float = 0.0) -> list[dict]:
        """Lay ``text`` out on a baseline at ``y``; returns ``{d, box, cx, cy}`` per glyph."""
        s = size / self.upm
        out = []
        for ch in text:
            gid = self.cmap.get(ord(ch), 0)
            conts = [[(x + px * s, y - py * s, on) for px, py, on in c] for c in self.contours(gid)]
            if conts:
                xs = [q[0] for c in conts for q in c]
                ys = [q[1] for c in conts for q in c]
                box = (min(xs), min(ys), max(xs), max(ys))
                # Counters (holes) wind the other way from the outlines; the sticker
                # backing leaves them out so it stays solid behind the letter.
                areas = [_area(c) for c in conts]
                sign = math.copysign(1, max(areas, key=abs))
                out.append(
                    {
                        "d": " ".join(contour_path(c) for c in conts),
                        "outer": " ".join(contour_path(c) for c, a in zip(conts, areas) if a * sign > 0),
                        "box": box,
                        "cx": (box[0] + box[2]) / 2,
                        "cy": (box[1] + box[3]) / 2,
                    }
                )
            x += self.advance(gid) * s + tracking
        return out


def _area(pts: list[tuple[float, float, bool]]) -> float:
    return sum(x0 * y1 - x1 * y0 for (x0, y0, _), (x1, y1, _) in zip(pts, pts[1:] + pts[:1])) / 2


def contour_path(pts: list[tuple[float, float, bool]]) -> str:
    """A closed TrueType contour (quadratic, implied on-curve midpoints) as SVG path data."""
    if not any(on for _, _, on in pts):  # all off-curve: start on an implied midpoint
        (x0, y0, _), (x1, y1, _) = pts[0], pts[1]
        pts = [((x0 + x1) / 2, (y0 + y1) / 2, True)] + pts[1:] + pts[:1]
    first = next(i for i, q in enumerate(pts) if q[2])
    pts = pts[first:] + pts[:first]
    # Insert the implied on-curve point between every pair of off-curve points.
    full = []
    for i, q in enumerate(pts):
        full.append(q)
        nxt = pts[(i + 1) % len(pts)]
        if not q[2] and not nxt[2]:
            full.append(((q[0] + nxt[0]) / 2, (q[1] + nxt[1]) / 2, True))
    full.append(full[0])
    d = [f"M{full[0][0]:.1f} {full[0][1]:.1f}"]
    i = 1
    while i < len(full):
        x, y, on = full[i]
        if on:
            d.append(f"L{x:.1f} {y:.1f}")
            i += 1
        else:
            nx, ny, _ = full[i + 1]
            d.append(f"Q{x:.1f} {y:.1f} {nx:.1f} {ny:.1f}")
            i += 2
    return " ".join(d) + " Z"


def span(glyphs: list[dict]) -> tuple[float, float, float, float]:
    return (
        min(g["box"][0] for g in glyphs),
        min(g["box"][1] for g in glyphs),
        max(g["box"][2] for g in glyphs),
        max(g["box"][3] for g in glyphs),
    )


# ---- shared paint ----------------------------------------------------------------
def defs() -> str:
    """Screentone dots and the mask that fades them in towards the bottom of each shape."""
    return (
        "<defs>"
        '<pattern id="tone" width="11" height="11" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">'
        f'<circle cx="5.5" cy="5.5" r="2.6" fill="{TONE}"/></pattern>'
        '<linearGradient id="fade" x1="0" y1="0" x2="0" y2="1">'
        '<stop offset="0.42" stop-color="#000"/><stop offset="1" stop-color="#fff"/></linearGradient>'
        '<mask id="lower" maskContentUnits="objectBoundingBox">'
        '<rect width="1" height="1" fill="url(#fade)"/></mask>'
        "</defs>"
    )


def gloss(x: float, y: float, k: float, w: float, dot: float) -> str:
    """The highlight every shape shares: a short curve and a dot under it."""
    return (
        f'<path d="M{x:.1f} {y + k:.1f} Q{x:.1f} {y:.1f} {x + k:.1f} {y - k * 0.35:.1f}" fill="none" '
        f'stroke="{GLOSS}" stroke-width="{w:.1f}" stroke-linecap="round"/>'
        f'<circle cx="{x - k * 0.05:.1f}" cy="{y + k * 1.55:.1f}" r="{dot:.1f}" fill="{GLOSS}"/>'
    )


def inked(
    glyphs: list[dict],
    moves: list[tuple[float, float]],
    *,
    line: float,
    pad: float,
    depth: float,
    ink: float,
    shadow: tuple[float, float] = (8, 12),
    fill: str = FILL,
    edge: str = LINE,
    deep: str = DEPTH,
    tone: bool = True,
    shine: list[tuple[float, float]] | None = None,
) -> str:
    """Ink shadow and outline, a white keyline, then the letters with depth, screentone and shine.

    ``shine`` places each glyph's highlight as a fraction of its box; None leaves it out.
    """

    def each(fmt: str, key: str = "d") -> str:
        return "".join(
            f'<g transform="translate(0 {dy}) rotate({r} {g["cx"]:.1f} {g["cy"]:.1f})">{fmt.format(d=g[key])}</g>'
            for g, (r, dy) in zip(glyphs, moves)
        )

    # The ink and paper layers use only the outer contours, so counters stay
    # solid behind the letter instead of filling with ink.
    out = [
        each(
            f'<path d="{{d}}" fill="{INK}" stroke="{INK}" stroke-width="{line + pad + ink}" {J} '
            f'transform="translate({shadow[0]} {shadow[1]})"/>',
            "outer",
        ),
        each(f'<path d="{{d}}" fill="{INK}" stroke="{INK}" stroke-width="{line + pad + ink}" {J}/>', "outer"),
        each(f'<path d="{{d}}" fill="{PAPER}" stroke="{PAPER}" stroke-width="{line + pad}" {J}/>', "outer"),
        each(
            f'<path d="{{d}}" fill="{deep}" stroke="{deep}" stroke-width="{line}" {J} transform="translate(0 {depth})"/>'
            f'<path d="{{d}}" fill="{edge}" stroke="{edge}" stroke-width="{line}" {J}/>'
            f'<path d="{{d}}" fill="{fill}"/>'
            + ('<path d="{d}" fill="url(#tone)" mask="url(#lower)" opacity="0.55"/>' if tone else "")
        ),
    ]
    if shine:
        marks = []
        for g, (r, dy), (fx, fy) in zip(glyphs, moves, shine):
            x0, y0, x1, y1 = g["box"]
            w, h = x1 - x0, y1 - y0
            k = min(w, h) * 0.16
            marks.append(
                f'<g transform="translate(0 {dy}) rotate({r} {g["cx"]:.1f} {g["cy"]:.1f})">'
                + gloss(x0 + w * fx, y0 + h * fy, k, max(5, line * 0.45), max(2.6, line * 0.24))
                + "</g>"
            )
        out.append("".join(marks))
    return "\n".join(out)


def ticks(x: float, y: float, s: float) -> str:
    """Three impact strokes, the way manga marks a sound going off."""
    d = " ".join(
        f"M{x - (a + 18) * s:.1f} {y + b * s:.1f} L{x - a * s:.1f} {y + c * s:.1f}"
        for a, b, c in ((6, -22, -12), (8, 2, 2), (6, 26, 16))
    )
    return (
        f'<path d="{d}" stroke="{INK}" stroke-width="{11 * s:.1f}" stroke-linecap="round"/>'
        f'<path d="{d}" stroke="{PAPER}" stroke-width="{4.5 * s:.1f}" stroke-linecap="round"/>'
    )


# ---- shapes ------------------------------------------------------------------------
def scallop(cx: float, cy: float, r: float, bumps: int = 14, amp: float | None = None, n: int = 280) -> str:
    amp = r * 0.05 if amp is None else amp
    pts = []
    for i in range(n):
        t = 2 * math.pi * i / n
        rr = r + amp * math.cos(bumps * t)
        pts.append(f"{cx + rr * math.cos(t):.1f},{cy + rr * math.sin(t):.1f}")
    return "M" + " L".join(pts) + " Z"


def star(cx: float, cy: float, r: float, inner: float = 0.5, rot: float = -90) -> str:
    pts = []
    for i in range(10):
        rr = r if i % 2 == 0 else r * inner
        t = math.radians(rot + 36 * i)
        pts.append(f"{cx + rr * math.cos(t):.1f},{cy + rr * math.sin(t):.1f}")
    return "M" + " L".join(pts) + " Z"


def sparkle(cx: float, cy: float, r: float, rot: float = 0, waist: float = 0.12) -> str:
    """A four-point spark: straight tips joined by curves that pinch in to ``waist``."""
    t = math.radians(rot)
    tips = [(cx + r * math.cos(t + i * math.pi / 2), cy + r * math.sin(t + i * math.pi / 2)) for i in range(4)]
    d = f"M{tips[0][0]:.1f} {tips[0][1]:.1f}"
    for i in range(4):
        a = t + i * math.pi / 2 + math.pi / 4
        nx, ny = tips[(i + 1) % 4]
        d += f" Q{cx + r * waist * math.cos(a):.1f} {cy + r * waist * math.sin(a):.1f} {nx:.1f} {ny:.1f}"
    return d + " Z"


# A knapped flint, drawn around (0, 0) at about 136 units tall.
FLINT = "M-4 -68 L30 -44 L46 -4 L36 38 L6 66 L-26 56 L-46 22 L-40 -24 Z"
FACETS = "M-4 -68 L-8 -26 L-40 -24 M-8 -26 L14 -12 L46 -4 M14 -12 L10 30 L36 38 M10 30 L-20 24 L-46 22 M-20 24 L-26 56 M10 30 L6 66"


def spark(cx: float, cy: float, r: float, rot: float = 0) -> str:
    """A small inked spark, with no sticker backing."""
    p = sparkle(cx, cy, r, rot)
    return (
        f'<path d="{p}" fill="{INK}" stroke="{INK}" stroke-width="{r * 0.32:.1f}" {J}/>'
        f'<path d="{p}" fill="{SPARK}" stroke="{EMBER}" stroke-width="{r * 0.12:.1f}" {J}/>'
    )


def flint(cx: float, cy: float, s: float, rot: float = 0) -> str:
    """A knapped flint with a keyhole, inked like the letters."""
    return (
        f'<g transform="translate({cx:.1f} {cy:.1f}) rotate({rot}) scale({s:.3f})" '
        'stroke-linejoin="round" stroke-linecap="round">'
        f'<path d="{FLINT}" fill="{INK}" stroke="{INK}" stroke-width="16" transform="translate(0 8)"/>'
        f'<path d="{FLINT}" fill="{STONE}" stroke="{INK}" stroke-width="10"/>'
        f'<path d="M-4 -68 L-8 -26 L-40 -24 Z" fill="{STONE_LIGHT}"/>'
        f'<path d="M-8 -26 L14 -12 L46 -4 L30 -44 L-4 -68 Z" fill="{STONE_LIGHT}" opacity="0.55"/>'
        f'<path d="{FACETS}" fill="none" stroke="{INK}" stroke-width="4" opacity="0.6"/>'
        f'<path d="{FLINT}" fill="none" stroke="{INK}" stroke-width="10"/>'
        + gloss(-30, -26, 18, 7, 3.6)
        + f'<circle cx="4" cy="12" r="12" fill="{INK}"/>'
        f'<path d="M-3 16 L11 16 L15 40 L-7 40 Z" fill="{INK}"/>'
        "</g>"
    )


def badge(cx: float, cy: float, r: float, sticker: bool = True) -> str:
    """Scalloped badge holding the keyhole flint, striking sparks: DNS, struck from trust."""
    ring, inner = scallop(cx, cy, r), scallop(cx, cy, r * 0.8, amp=r * 0.04)
    disc = scallop(cx, cy, r + 22, amp=0)
    s = []
    if sticker:
        s += [
            f'<path d="{disc}" fill="{INK}" stroke="{INK}" stroke-width="16" transform="translate(8 12)"/>',
            f'<path d="{disc}" fill="{INK}" stroke="{INK}" stroke-width="16"/>',
            f'<path d="{disc}" fill="{PAPER}"/>',
        ]
    k = r / 120
    s += [
        f'<path d="{ring}" fill="{DEPTH}" stroke="{DEPTH}" stroke-width="6" {J} transform="translate(0 9)"/>',
        f'<path d="{ring}" fill="{LINE}" stroke="{LINE}" stroke-width="6" {J}/>',
        f'<path d="{inner}" fill="{FILL}" stroke="{PAPER}" stroke-width="5" {J}/>',
        f'<path d="{inner}" fill="url(#tone)" mask="url(#lower)" opacity="0.55"/>',
        flint(cx - r * 0.14, cy + r * 0.06, k * 0.92, rot=-14),
        spark(cx + r * 0.4, cy - r * 0.24, 24 * k, rot=8),
        spark(cx + r * 0.48, cy + r * 0.24, 15 * k, rot=-10),
        spark(cx + r * 0.14, cy - r * 0.5, 13 * k, rot=20),
    ]
    return "\n".join(s)


def sticker(p: str, line: float = 8, keyline: float = 30, ink: float = 14) -> str:
    """Any closed path in the sticker build: ink shadow and outline, white keyline, depth, face."""
    return "\n".join(
        [
            f'<path d="{p}" fill="{INK}" stroke="{INK}" stroke-width="{keyline + ink}" {J} transform="translate(6 9)"/>',
            f'<path d="{p}" fill="{INK}" stroke="{INK}" stroke-width="{keyline + ink}" {J}/>',
            f'<path d="{p}" fill="{PAPER}" stroke="{PAPER}" stroke-width="{keyline}" {J}/>',
            f'<path d="{p}" fill="{EMBER_DEEP}" stroke="{EMBER_DEEP}" stroke-width="{line}" {J} transform="translate(0 5)"/>',
            f'<path d="{p}" fill="{SPARK}" stroke="{EMBER}" stroke-width="{line}" {J}/>',
        ]
    )


# ---- output ------------------------------------------------------------------------
def svg(w: float, h: float, body: str, title: str = "flintdns") -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w:.0f} {h:.0f}" '
        f'width="{w:.0f}" height="{h:.0f}" role="img" aria-label="{title}">\n{body}\n</svg>\n'
    )


# ---- assets --------------------------------------------------------------------------
# Where each letter's highlight goes, as a fraction of its box: the thin letters
# get it on the stem, "f" and "t" below their hook and crossbar, "d" on its ascender.
SHINE = {
    "f": (0.3, 0.2),
    "l": (0.32, 0.12),
    "i": (0.3, 0.42),
    "n": (0.16, 0.28),
    "t": (0.3, 0.14),
    "d": (0.74, 0.1),
    "s": (0.2, 0.22),
}


def wordmark(latin: Glyphs, kana: Glyphs) -> tuple[str, float, float]:
    """The full logo: inked ``flintdns``, a katakana sound effect and the flint badge."""
    letters = latin.run(WORD, 190, 70, 250, tracking=8)
    moves = [(-4, 4), (3, -3), (-2, 3), (3, -4), (-3, 2), (2, -3), (-3, 3), (3, -2)]
    x0, _, x1, _ = span(letters)
    kanas = kana.run(KANA, 56, 0, 0, tracking=1)
    kx = x0 + 120 - span(kanas)[0]
    kanas = kana.run(KANA, 56, kx, 364, tracking=1)
    kk0, ky0, kk1, ky1 = span(kanas)
    kcx, kcy = (kk0 + kk1) / 2, (ky0 + ky1) / 2
    W, H = x1 + 215, 430
    body = "\n".join(
        [
            defs(),
            inked(letters, moves, line=15, pad=30, depth=11, ink=16, shine=[SHINE[c] for c in WORD]),
            f'<g transform="translate({kcx:.1f} {kcy:.1f}) skewX(-12) translate({-kcx:.1f} {-kcy:.1f})">'
            + ticks(kk0 - 16, kcy, 1.0)
            + inked(
                kanas,
                [(0, 0)] * len(kanas),
                line=9,
                pad=14,
                depth=5,
                ink=12,
                shadow=(6, 8),
                fill=FILL,
                edge=LINE,
                tone=False,
            )
            + "</g>",
            sticker(sparkle(x1 + 150, 92, 38, rot=12)),
            badge(x1 + 90, 250, 70),
        ]
    )
    return body, W, H


def mark(latin: Glyphs, flat: bool = False) -> str:
    """Square icon: one inked ``f`` with the flint badge and a spark."""
    c = latin.run("f", 500, 0, 0)[0]
    dx, dy = 215 - c["cx"], 225 - c["cy"]
    c = latin.run("f", 500, dx, dy)
    if flat:
        f = inked(c, [(0, 0)], line=22, pad=0, depth=14, ink=0, shadow=(0, 0), shine=[SHINE["f"]])
        # No ink or keyline round the flat mark: blank out those passes.
        for colour in (INK, PAPER):
            f = f.replace(f'fill="{colour}" stroke="{colour}" stroke-width="22"', 'fill="none" stroke="none"')
    else:
        f = inked(c, [(0, 0)], line=22, pad=50, depth=14, ink=20, shadow=(10, 14), shine=[SHINE["f"]])
    body = f'<g transform="rotate(-8 256 256)">{f}</g>\n{badge(380, 380, 92, sticker=not flat)}'
    if not flat:
        body += "\n" + sticker(sparkle(418, 96, 34, rot=12))
    return svg(512, 512, f'{defs()}<g transform="translate(256 256) scale(0.9) translate(-256 -256)">{body}</g>')


def banner(word: str, ww: float, wh: float) -> str:
    """README banner: a manga panel with focus lines, halftone corners and two
    resolution trees, from a root down through TLDs to names, some already cached."""
    BW, BH = 2400, 1260
    rnd = random.Random(7)
    scale = min(1.9, (BW - 420) / ww)
    tx, ty = (BW - ww * scale) / 2, (BH - wh * scale) / 2 - 10
    cx, cy = BW / 2, BH / 2

    # Focus lines: thin wedges aimed at the wordmark, leaving its middle clear.
    rays = []
    for _ in range(170):
        a = rnd.uniform(0, 2 * math.pi)
        r0 = rnd.uniform(0.78, 1.15)
        w = rnd.uniform(0.004, 0.014)
        ox, oy = 1700 * math.cos(a), 1700 * math.sin(a)
        ix, iy = r0 * 820 * math.cos(a), r0 * 470 * math.sin(a)
        px, py = -math.sin(a) * w * 1700, math.cos(a) * w * 1700
        rays.append(
            f"M{cx + ix:.0f} {cy + iy:.0f} L{cx + ox + px:.0f} {cy + oy + py:.0f} L{cx + ox - px:.0f} {cy + oy - py:.0f} Z"
        )

    def tree(ox: float, oy: float, a0: float, a1: float) -> str:
        """A DNS delegation tree fanning out of a corner: the root, TLDs, then names.
        Lit knots are answers already in the cache."""
        radii, fan = (0, 220, 410, 580), (3, 2, 2)
        nodes = [[(ox, oy, a0, a1)]]
        for depth, n in enumerate(fan, start=1):
            level = []
            for _, _, b0, b1 in nodes[-1]:
                for i in range(n):
                    c0, c1 = b0 + (b1 - b0) * i / n, b0 + (b1 - b0) * (i + 1) / n
                    a = math.radians((c0 + c1) / 2 + rnd.uniform(-3, 3))
                    level.append((ox + radii[depth] * math.cos(a), oy + radii[depth] * math.sin(a), c0, c1))
            nodes.append(level)
        lines, knots = [], []
        for parents, kids in zip(nodes, nodes[1:]):
            per = len(kids) // len(parents)
            for i, (x, y, _, _) in enumerate(kids):
                px, py = parents[i // per][:2]
                lines.append(f"M{px:.0f} {py:.0f} L{x:.0f} {y:.0f}")
        for depth, level in enumerate(nodes[1:], start=1):
            for x, y, _, _ in level:
                lit = rnd.random() < 0.3
                r = (14, 11, 9)[depth - 1]
                knots.append(
                    f'<circle cx="{x:.0f}" cy="{y:.0f}" r="{r + 2 if lit else r}" '
                    + (f'fill="{EMBER}" fill-opacity="0.7" stroke="none"/>' if lit else 'fill="none"/>')
                )
        return f'<path d="{" ".join(lines)}" fill="none" stroke-width="4"/><g stroke-width="4">{"".join(knots)}</g>'

    def halftone(ox: float, oy: float, reach: float) -> str:
        dots, step = [], 28
        for gy in range(0, BH + step, step):
            for gx in range(0, BW + step, step):
                x, y = gx + (step / 2 if (gy // step) % 2 else 0), gy
                t = 1 - math.hypot(x - ox, y - oy) / reach
                if t > 0.06:
                    dots.append(f'<circle cx="{x:.0f}" cy="{y:.0f}" r="{11 * t**1.2:.1f}"/>')
        return "".join(dots)

    # A few loose sparks flying off towards the top right, as if struck from the badge.
    loose = "".join(
        spark(x, y, r, rot)
        for x, y, r, rot in ((2010, 250, 16, 10), (2120, 360, 11, -14), (1930, 170, 9, 24), (2190, 210, 8, 4))
    )
    body = f"""<defs>
<linearGradient id="bg" x1="0" y1="0" x2="0.35" y2="1">
<stop offset="0" stop-color="#050506"/><stop offset="0.55" stop-color="#101114"/><stop offset="1" stop-color="#26272c"/>
</linearGradient>
<radialGradient id="glow" cx="0.5" cy="0.5" r="0.5">
<stop offset="0" stop-color="#ffffff" stop-opacity="0.08"/><stop offset="1" stop-color="#ffffff" stop-opacity="0"/>
</radialGradient>
<clipPath id="r"><rect width="{BW}" height="{BH}" rx="120"/></clipPath>
</defs>
<g clip-path="url(#r)">
<rect width="{BW}" height="{BH}" fill="url(#bg)"/>
<g fill="#ffffff" fill-opacity="0.09">{halftone(BW, 0, 900)}{halftone(0, BH, 900)}</g>
<path d="{" ".join(rays)}" fill="#ffffff" fill-opacity="0.07"/>
<ellipse cx="{cx}" cy="{cy}" rx="1050" ry="520" fill="url(#glow)"/>
<g stroke="#ffffff" stroke-opacity="0.16">{tree(-20, -20, 2, 88)}{tree(BW + 20, BH + 20, 182, 268)}</g>
{loose}
<g transform="translate({tx:.0f} {ty:.0f}) scale({scale:.3f})">{word}</g>
<rect x="34" y="34" width="{BW - 68}" height="{BH - 68}" rx="92" fill="none" stroke="#ffffff" stroke-opacity="0.18" stroke-width="6"/>
</g>"""
    return svg(BW, BH, body, "flintdns: DNS, struck from trust")


def render_png(svg_path: Path, png_path: Path, scale: float, browser: str) -> None:
    """Screenshot the SVG in a headless Chromium-family browser, with a transparent background."""
    text = svg_path.read_text("utf-8")
    head = text[: text.index(">")]
    w = int(float(head.split('width="')[1].split('"')[0]))
    h = int(float(head.split('height="')[1].split('"')[0]))
    html = png_path.with_suffix(".html")
    html.write_text(f'<html><body style="margin:0;background:transparent">{text}</body></html>', "utf-8")

    def native(p: Path) -> str:
        # A Windows browser run from WSL needs Windows paths.
        if browser.lower().endswith(".exe") and shutil.which("wslpath"):
            return subprocess.run(["wslpath", "-w", str(p.resolve())], check=True, capture_output=True, text=True).stdout.strip()
        return str(p.resolve())

    try:
        subprocess.run(
            [
                browser,
                "--headless=new",
                "--disable-gpu",
                "--hide-scrollbars",
                "--default-background-color=00000000",
                f"--force-device-scale-factor={scale}",
                f"--window-size={w},{h}",
                f"--screenshot={native(png_path)}",
                native(html),
            ],
            check=True,
            capture_output=True,
        )
    finally:
        html.unlink(missing_ok=True)


def compress(png: Path) -> None:
    """Shrink a PNG in place: pngquant to a 256-colour palette, then optipng.

    The banner's gradients, glow and halftone make a large true-colour PNG; quantized
    it is a fraction of the size and looks the same. Each tool is skipped if missing.
    """
    if shutil.which("pngquant"):
        subprocess.run(
            ["pngquant", "--force", "--skip-if-larger", "--strip", "--quality=75-95", "--speed=1",
             "--output", str(png), str(png)],
            check=False,
        )
    if shutil.which("optipng"):
        subprocess.run(["optipng", "-quiet", "-o5", "-strip", "all", str(png)], check=False)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--latin", required=True, help="Fredoka Bold TTF (static)")
    ap.add_argument("--kana", required=True, help="M PLUS Rounded 1c Black TTF")
    ap.add_argument("--out", default="assets/brand")
    ap.add_argument("--png", action="store_true", help="also render PNGs")
    ap.add_argument("--browser", default="chromium", help="Chrome, Edge or Chromium binary for --png")
    args = ap.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    latin, kana = Glyphs(args.latin), Glyphs(args.kana)

    word, ww, wh = wordmark(latin, kana)
    files = {
        "logo.svg": svg(ww, wh, word),
        "mark.svg": mark(latin),
        "mark-flat.svg": mark(latin, flat=True),
        "banner.svg": banner(word, ww, wh),
    }
    for name, text in files.items():
        (out / name).write_text(text, "utf-8")
    if args.png:
        for name, scale in (("logo", 2), ("mark", 2), ("banner", 1)):
            render_png(out / f"{name}.svg", out / f"{name}.png", scale, args.browser)
        compress(out / "banner.png")
    print("wrote", ", ".join(sorted(p.name for p in out.iterdir())))


if __name__ == "__main__":
    main()
