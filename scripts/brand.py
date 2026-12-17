"""Generate flintdns's sticker-style brand art: logo, mark and README banner.

The letters are real glyph outlines (M PLUS Rounded 1c ExtraBold for the Latin
wordmark, M PLUS Rounded 1c Black for the katakana), so the SVGs need no fonts
to display. The fonts are under the SIL Open Font License and are not stored in
the repo. Only the Python standard library is used; the TrueType outlines are
read directly:

    python scripts/brand.py --latin MPLUSRounded1c-ExtraBold.ttf \
        --kana MPLUSRounded1c-Black.ttf --png

``--png`` also renders PNGs through a headless Chromium-family browser
(``--browser``, e.g. Chrome or Edge; on WSL a Windows ``msedge.exe`` works).
ImageMagick's SVG renderer drops the banner's gradient and clip, so it is not used.
"""

from __future__ import annotations

import argparse
import math
import shutil
import struct
import subprocess
from pathlib import Path

# Gray flint letters on black; the sparks are the only warm accent.
FILL, LINE, DEPTH, GLOSS = "#c9cdd3", "#4a4e56", "#1b1d21", "#ffffff"
STICKER, SHADOW = "#ffffff", "#3a3d44"
SPARK, SPARK_LINE, SPARK_DEEP = "#ffd25e", "#f07f1d", "#9c4310"
STONE, STONE_LIGHT, STONE_DARK = "#4b4f57", "#7c818a", "#1b1d21"
WORD, KANA = "flintdns", "フリントディーエヌエス"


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


def width(glyphs: list[dict]) -> tuple[float, float]:
    return min(g["box"][0] for g in glyphs), max(g["box"][2] for g in glyphs)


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


# A knapped flint, drawn around (0, 0) at about 136 units tall, and a spark.
FLINT = "M-4 -68 L30 -44 L46 -4 L36 38 L6 66 L-26 56 L-46 22 L-40 -24 Z"
FACETS = "M-4 -68 L-8 -26 L-40 -24 M-8 -26 L14 -12 L46 -4 M14 -12 L10 30 L36 38 M10 30 L-20 24 L-46 22 M-20 24 L-26 56 M10 30 L6 66"
SPARKLE = "M0 -60 Q6 -6 60 0 Q6 6 0 60 Q-6 6 -60 0 Q-6 -6 0 -60 Z"


def spark(cx: float, cy: float, s: float, rot: float = 0) -> str:
    """A small four-point spark (no sticker backing)."""
    return (
        f'<g transform="translate({cx:.1f} {cy:.1f}) rotate({rot}) scale({s:.3f})">'
        f'<path d="{SPARKLE}" fill="{SPARK}" stroke="{SPARK_LINE}" stroke-width="{8 / s * 0.5:.1f}" '
        'stroke-linejoin="round"/></g>'
    )


def flint(cx: float, cy: float, s: float, rot: float = 0) -> str:
    """A knapped flint with a keyhole, striking sparks: DNS you can trust."""
    sw = 7
    return (
        f'<g transform="translate({cx:.1f} {cy:.1f}) rotate({rot}) scale({s:.3f})" '
        'stroke-linejoin="round" stroke-linecap="round">'
        f'<path d="{FLINT}" fill="{STONE_DARK}" stroke="{STONE_DARK}" stroke-width="{sw}" transform="translate(0 7)"/>'
        f'<path d="{FLINT}" fill="{STONE}" stroke="{STONE_DARK}" stroke-width="{sw}"/>'
        f'<path d="M-4 -68 L-8 -26 L-40 -24 Z" fill="{STONE_LIGHT}"/>'
        f'<path d="M-8 -26 L14 -12 L46 -4 L30 -44 L-4 -68 Z" fill="{STONE_LIGHT}" opacity="0.55"/>'
        f'<path d="{FACETS}" fill="none" stroke="{STONE_DARK}" stroke-width="4" opacity="0.7"/>'
        f'<path d="{FLINT}" fill="none" stroke="{STONE_DARK}" stroke-width="{sw}"/>'
        f'<path d="M-30 -20 L-34 12" fill="none" stroke="{GLOSS}" stroke-width="6" opacity="0.8"/>'
        f'<circle cx="2" cy="10" r="11" fill="{STONE_DARK}"/>'
        f'<path d="M-4 14 L8 14 L12 38 L-8 38 Z" fill="{STONE_DARK}"/>'
        "</g>"
    )


def badge(cx: float, cy: float, r: float, sticker: bool = True) -> str:
    """Scalloped badge holding the keyhole flint and its sparks."""
    ring, inner = scallop(cx, cy, r), scallop(cx, cy, r * 0.8, amp=r * 0.04)
    s = []
    if sticker:
        s.append(f'<path d="{scallop(cx, cy, r + 22, amp=0)}" fill="{SHADOW}" transform="translate(8 14)"/>')
        s.append(f'<path d="{scallop(cx, cy, r + 22, amp=0)}" fill="{STICKER}"/>')
    k = r / 165
    s += [
        f'<path d="{ring}" fill="#7d8494" transform="translate(0 9)"/>',
        f'<path d="{ring}" fill="#d4d7e0" stroke="#7d8494" stroke-width="6" stroke-linejoin="round"/>',
        f'<path d="{inner}" fill="#f1f2f4" stroke="{LINE}" stroke-width="6" stroke-linejoin="round"/>',
        flint(cx - r * 0.14, cy + r * 0.08, k * 1.3, rot=-14),
        spark(cx + r * 0.36, cy - r * 0.3, k * 0.5, rot=10),
        spark(cx + r * 0.5, cy + r * 0.12, k * 0.3, rot=-8),
        spark(cx + r * 0.12, cy - r * 0.54, k * 0.28, rot=20),
    ]
    return "\n".join(s)


def shape_sticker(p: str, fill: str = SPARK, line: str = SPARK_LINE, deep: str = SPARK_DEEP) -> str:
    """Any closed path in the sticker build: shadow, white edge, depth, then the glossy face."""
    return "\n".join(
        [
            (
                f'<path d="{p}" fill="{SHADOW}" stroke="{SHADOW}" stroke-width="30" stroke-linejoin="round" '
                'transform="translate(5 9)"/>'
            ),
            f'<path d="{p}" fill="{STICKER}" stroke="{STICKER}" stroke-width="30" stroke-linejoin="round"/>',
            (
                f'<path d="{p}" fill="{deep}" stroke="{deep}" stroke-width="8" stroke-linejoin="round" '
                'transform="translate(0 5)"/>'
            ),
            f'<path d="{p}" fill="{fill}" stroke="{line}" stroke-width="8" stroke-linejoin="round"/>',
        ]
    )


def star_sticker(cx: float, cy: float, r: float) -> str:
    return shape_sticker(star(cx, cy, r))


def spark_sticker(cx: float, cy: float, r: float, rot: float = 0) -> str:
    """A big four-point spark, in the same sticker build as the star."""
    t = math.radians(rot)
    pts = []
    for i in range(4):
        a = t + i * math.pi / 2
        tip = (cx + r * math.cos(a), cy + r * math.sin(a))
        mid = a + math.pi / 4
        ctl = (cx + r * 0.12 * math.cos(mid), cy + r * 0.12 * math.sin(mid))
        pts.append((tip, ctl))
    d = f"M{pts[0][0][0]:.1f} {pts[0][0][1]:.1f}"
    for i in range(4):
        (_, ctl), (nxt, _) = pts[i], pts[(i + 1) % 4]
        d += f" Q{ctl[0]:.1f} {ctl[1]:.1f} {nxt[0]:.1f} {nxt[1]:.1f}"
    return shape_sticker(d + " Z")


# ---- bubble letters ------------------------------------------------------------------
def tilt(g: dict, rot: float, dy: float) -> str:
    return f"translate(0 {dy}) rotate({rot} {g['cx']:.1f} {g['cy']:.1f})"


def bubble(
    glyphs: list[dict],
    jitter: list[tuple[float, float]],
    *,
    line: float,
    pad: float,
    depth: float,
    sticker: bool = True,
    gloss: bool = True,
    fill: str = FILL,
    edge: str = LINE,
    deep: str = DEPTH,
    shine_at: list[tuple[float, float]] | None = None,
) -> str:
    """Sticker back (shadow + white edge) under every glyph first, then the glossy letters."""

    def each(fmt: str, key: str = "d") -> str:
        return "".join(
            f'<g transform="{tilt(g, r, dy)}">{fmt.format(d=g[key])}</g>' for g, (r, dy) in zip(glyphs, jitter)
        )

    j = 'stroke-linejoin="round"'
    out = []
    if sticker:
        out.append(
            each(
                f'<path d="{{d}}" fill="{SHADOW}" stroke="{SHADOW}" stroke-width="{line + pad + 8}" {j} '
                'transform="translate(7 12)"/>',
                "outer",
            )
        )
        out.append(
            each(f'<path d="{{d}}" fill="{STICKER}" stroke="{STICKER}" stroke-width="{line + pad}" {j}/>', "outer")
        )
    out.append(
        each(
            f'<path d="{{d}}" fill="{deep}" stroke="{deep}" stroke-width="{line}" {j} '
            f'transform="translate(0 {depth})"/>'
            f'<path d="{{d}}" fill="{edge}" stroke="{edge}" stroke-width="{line}" {j}/>'
            f'<path d="{{d}}" fill="{fill}"/>'
        )
    )
    if gloss:
        shine = []
        spots = shine_at or [(0.2, 0.16)] * len(glyphs)
        for g, (r, dy), (fx, fy) in zip(glyphs, jitter, spots):
            x0, y0, x1, y1 = g["box"]
            w, h = x1 - x0, y1 - y0
            x, y = x0 + w * fx, y0 + h * fy
            shine.append(
                f'<g transform="{tilt(g, r, dy)}"><path d="M{x:.1f} {y + h * 0.12:.1f} l0 {-h * 0.08:.1f}" '
                f'stroke="{GLOSS}" stroke-width="{max(5, line * 0.4):.1f}" stroke-linecap="round" '
                'opacity="0.9"/></g>'
            )
        out.append("".join(shine))
    return "\n".join(out)


def svg(w: float, h: float, body: str, title: str = "flintdns") -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w:.0f} {h:.0f}" '
        f'width="{w:.0f}" height="{h:.0f}" role="img" aria-label="{title}">\n{body}\n</svg>\n'
    )


# ---- assets --------------------------------------------------------------------------
# Where each letter's gloss goes: "f", "l", "i" and "t" get it on the stem, "d" on its
# ascender (the usual spot would land on the bowl's edge).
SHINE = [(0.62, 0.1), (0.5, 0.1), (0.5, 0.42), (0.2, 0.16), (0.42, 0.2), (0.84, 0.1), (0.2, 0.16), (0.2, 0.16)]


def wordmark(latin: Glyphs, kana: Glyphs) -> tuple[str, float, float]:
    """The full logo: bubbly ``flintdns``, katakana under it, the flint badge, a star and a spark."""
    letters = latin.run(WORD, 200, 70, 236, tracking=6)
    jitter = [(-6, 2), (4, -4), (-3, 4), (5, -3), (-4, 2), (4, -3), (-5, 3), (3, -2)]
    x0, x1 = width(letters)
    kanas = kana.run(KANA, 50, 0, 0)
    k0, k1 = width(kanas)
    kx, ky = (x0 + x1) / 2 - (k0 + k1) / 2 - 40, 336
    kanas = kana.run(KANA, 50, kx, ky)
    W = x1 + 200
    body = "\n".join(
        [
            # The gloss on "d" goes on its stem: the usual spot is the bowl's edge.
            bubble(letters, jitter, line=15, pad=46, depth=10, shine_at=SHINE),
            star_sticker(x0 + 26, 50, 22),
            spark_sticker(x1 - 4, 56, 40, 12),
            bubble(kanas, [(0, 0)] * len(kanas), line=10, pad=22, depth=5, gloss=False, fill=LINE, edge=LINE),
            badge(x1 + 96, 252, 72),
        ]
    )
    return body, W, 390


def mark(latin: Glyphs, flat: bool = False) -> str:
    """Square icon: one bubble ``f`` and the flint badge."""
    c = latin.run("f", 520, 0, 0)[0]
    dx, dy = 210 - c["cx"], 230 - c["cy"]
    c = latin.run("f", 520, dx, dy)
    body = (
        f'<g transform="rotate(-8 256 256)">'
        f"{bubble(c, [(0, 0)], line=22, pad=0 if flat else 70, depth=14, sticker=not flat, shine_at=[SHINE[0]])}</g>\n"
        f"{badge(380, 380, 92, sticker=not flat)}"
    )
    if not flat:
        body += "\n" + star_sticker(420, 92, 26)
    return svg(512, 512, f'<g transform="translate(256 256) scale(0.9) translate(-256 -256)">{body}</g>')


def banner(word: str, ww: float, wh: float) -> str:
    """README banner: the wordmark on a black-to-charcoal gradient with a faint icon pattern."""
    BW, BH = 2400, 1260

    def p_flint(x: float, y: float) -> str:
        return (
            f'<g transform="translate({x} {y}) scale(0.6)" fill="none" stroke-width="13" '
            f'stroke-linejoin="round" stroke-linecap="round"><path d="{FLINT}"/>'
            '<path d="M-4 -68 L-8 -26 L-40 -24 M-8 -26 L14 -12 L46 -4 M14 -12 L10 30 L-20 24"/></g>'
        )

    def p_bolt(x: float, y: float) -> str:
        return (
            f'<path d="M{x + 8} {y - 46} L{x - 22} {y + 6} H{x + 2} L{x - 8} {y + 46} L{x + 24} {y - 8} '
            f'H{x} Z" fill="none" stroke-width="8" stroke-linejoin="round"/>'
        )

    def p_globe(x: float, y: float) -> str:
        r = 44
        return (
            f'<g fill="none" stroke-width="8" stroke-linecap="round"><circle cx="{x}" cy="{y}" r="{r}"/>'
            f'<ellipse cx="{x}" cy="{y}" rx="{r * 0.42:.0f}" ry="{r}"/>'
            f'<path d="M{x - r} {y} H{x + r} M{x - r * 0.86:.0f} {y - r * 0.5:.0f} H{x + r * 0.86:.0f} '
            f'M{x - r * 0.86:.0f} {y + r * 0.5:.0f} H{x + r * 0.86:.0f}"/></g>'
        )

    def p_key(x: float, y: float) -> str:
        return (
            '<g fill="none" stroke-width="8" stroke-linecap="round" stroke-linejoin="round">'
            f'<circle cx="{x - 30}" cy="{y}" r="22"/><circle cx="{x - 30}" cy="{y}" r="6"/>'
            f'<path d="M{x - 8} {y} H{x + 50} M{x + 34} {y} V{y + 18} M{x + 48} {y} V{y + 14}"/></g>'
        )

    def p_star(x: float, y: float) -> str:
        return f'<path d="{star(x, y, 40, inner=0.48)}" fill="none" stroke-width="8" stroke-linejoin="round"/>'

    def p_sparkle(x: float, y: float) -> str:
        r = 38
        return (
            f'<path d="M{x} {y - r} Q{x} {y} {x + r} {y} Q{x} {y} {x} {y + r} Q{x} {y} {x - r} {y} '
            f'Q{x} {y} {x} {y - r} Z" fill="none" stroke-width="8" stroke-linejoin="round"/>'
        )

    pattern = [p_flint, p_globe, p_star, p_bolt, p_key, p_sparkle]
    icons, k = [], 0
    for row in range(6):
        for col in range(9):
            x = col * 290 + (145 if row % 2 else 0)
            y = row * 230 + 90
            icons.append(f'<g transform="rotate({(-14, 9, -6, 12)[k % 4]} {x} {y})">{pattern[k % 6](x, y)}</g>')
            k += 5
    scale = min(1.95, (BW - 360) / ww)
    tx, ty = (BW - ww * scale) / 2, (BH - wh * scale) / 2 + 10
    body = f"""<defs>
<linearGradient id="bg" x1="0" y1="0" x2="0" y2="1">
<stop offset="0" stop-color="#0a0a0b"/><stop offset="0.55" stop-color="#18191c"/><stop offset="1" stop-color="#3a3c41"/>
</linearGradient>
<clipPath id="r"><rect width="{BW}" height="{BH}" rx="120"/></clipPath>
</defs>
<g clip-path="url(#r)">
<rect width="{BW}" height="{BH}" fill="url(#bg)"/>
<g stroke="#ffffff" opacity="0.09">{"".join(icons)}</g>
<g transform="translate({tx:.0f} {ty:.0f}) scale({scale:.3f})">{word}</g>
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


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--latin", required=True, help="M PLUS Rounded 1c ExtraBold TTF")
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
    print("wrote", ", ".join(sorted(p.name for p in out.iterdir())))


if __name__ == "__main__":
    main()
