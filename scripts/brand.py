"""Generate imperialdns's brand art: logo, mark and README banner.

The look is a subdued woven unit patch, all in greys: a round patch with a merrowed edge
and a stitched rim lettered IMPERIUM NOMINUM ("the empire of names") over IMPERIAL DNS.
A tall shield, pointed at both ends, breaks out through the rim and splits the lettering;
it holds a temple front (pediment, four columns, steps), the authority names come from.
The wordmark is widely tracked condensed capitals; the logo and the banner both set the
patch beside the wordmark on a dark woven plate with a stitched border.

The letters are real glyph outlines from Oswald Bold, so the SVGs need no fonts to display.
Oswald is under the SIL Open Font License and is not stored in the repo. Only the Python
standard library is used, so the font must be a static TrueType file; Google Fonts serves
one through its CSS API (https://fonts.googleapis.com/css2?family=Oswald:wght@700 lists
the .ttf):

    python scripts/brand.py --caps Oswald-Bold.ttf --png

``--png`` also renders PNGs through a headless Chromium-family browser
(``--browser``, e.g. Chrome or Edge; on WSL a Windows ``msedge.exe`` works).
ImageMagick's SVG renderer drops gradients, patterns, filters and clips, so it is not used.
The banner PNG is then compressed with pngquant and optipng when they are installed.
"""

from __future__ import annotations

import argparse
import math
import re
import shutil
import struct
import subprocess
from pathlib import Path

# Charcoal cloth and grey thread, nothing else.
INK = "#0a0a0b"
EDGE = "#1c1d1e"
RIM = "#343536"
BODY, BODY_DEEP = "#2a2b2c", "#1a1b1c"
THREAD, THREAD_LIGHT, THREAD_DIM = "#a9aba7", "#c9cbc6", "#6c6e6b"
TITLE = "imperialdns: imperium nominum, the empire of names"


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


def cap_height(font: Glyphs, size: float) -> float:
    """Height of a capital H at ``size``, measured from the outline."""
    _, y0, _, y1 = font.run("H", size, 0, 0)[0]["box"]
    return y1 - y0


def svg(w: float, h: float, body: str, title: str = "imperialdns") -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w:.0f} {h:.0f}" '
        f'width="{w:.0f}" height="{h:.0f}" role="img" aria-label="{title}">\n{body}\n</svg>\n'
    )


# ---- shared paint ----------------------------------------------------------------
def defs(p: str) -> str:
    """Woven texture for a patch: fine diagonal threads, fabric grain and a soft sheen.
    Ids are prefixed by ``p`` so several patches can share one document."""
    return (
        "<defs>"
        f'<pattern id="{p}weave" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(35)">'
        f'<rect width="6" height="3" fill="#ffffff" fill-opacity="0.035"/></pattern>'
        f'<pattern id="{p}twill" width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(-55)">'
        f'<rect width="5" height="1.6" fill="#000000" fill-opacity="0.22"/></pattern>'
        f'<filter id="{p}grain" x="0" y="0" width="100%" height="100%">'
        '<feTurbulence type="fractalNoise" baseFrequency="0.9" numOctaves="2" seed="4"/>'
        '<feColorMatrix values="0 0 0 0 1  0 0 0 0 1  0 0 0 0 1  0 0 0 0.16 0"/>'
        '<feComposite in2="SourceGraphic" operator="in"/>'
        "</filter>"
        f'<radialGradient id="{p}sheen" cx="0.4" cy="0.32" r="0.75">'
        '<stop offset="0" stop-color="#ffffff" stop-opacity="0.09"/>'
        '<stop offset="0.7" stop-color="#ffffff" stop-opacity="0"/>'
        '<stop offset="1" stop-color="#000000" stop-opacity="0.25"/></radialGradient>'
        "</defs>"
    )


def stitched(d: str, fill: str, *, edge: float = 3) -> str:
    """A filled shape with twill on its thread and a dark edge, as satin stitch looks."""
    return (
        f'<path d="{d}" fill="{fill}" stroke="{INK}" stroke-opacity="0.55" stroke-width="{edge}" stroke-linejoin="round" paint-order="stroke"/>'
    )


def arc_text(font: Glyphs, text: str, size: float, cx: float, cy: float, r: float, *, top: bool,
             at: float, tracking: float) -> str:
    """Capitals around a circle, centred on the angle ``at`` (degrees clockwise from the top).
    Top text reads clockwise with its baseline on ``r``; bottom text reads left to right with
    its cap tops on ``r``. Returns path data, one subpath per letter, already placed."""
    glyphs = font.run(text, size, 0, 0, tracking)
    x0, _, x1, _ = span(glyphs)
    mid = (x0 + x1) / 2
    out = []
    for g in glyphs:
        if top:
            a = at + math.degrees((g["cx"] - mid) / r)
            dy = -r
        else:
            rb = r + cap_height(font, size)
            a = at + math.degrees((mid - g["cx"]) / rb)
            dy = rb
        t = math.radians(a)
        cos, sin = math.cos(t), math.sin(t)
        # Rotate each outline point about the centre rather than nesting transforms, so the
        # letters can be drawn as one stitched path.
        def place(m: re.Match) -> str:
            x, y = float(m.group(1)) - g["cx"], float(m.group(2)) + dy
            return f"{cx + x * cos - y * sin:.1f} {cy + x * sin + y * cos:.1f}"

        out.append(re.sub(r"(-?\d+\.?\d*) (-?\d+\.?\d*)", place, g["d"]))
    return " ".join(out)


# ---- the patch ---------------------------------------------------------------------
# The device, on a 512 grid centred at (256, 256): a tall shield, pointed at both ends, that
# breaks out through the rim at top and bottom and splits the lettering, holding a temple
# front (pediment, four columns, steps): the authority the names come from.
SHIELD = "M256 52 L382 178 L382 292 Q382 386 256 462 Q130 386 130 292 L130 178 Z"


def temple() -> str:
    pediment = "M170 196 L256 146 L342 196 Z"
    tympanum = "M196 188 L256 160 L316 188 Z"
    entablature = "M168 202 H344 V224 H168 Z"
    columns = " ".join(
        f"M{x - 13} 232 H{x + 13} V240 H{x + 9} V318 H{x + 13} V326 H{x - 13} V318 H{x - 9} V240 H{x - 13} Z"
        for x in (190, 234, 278, 322)
    )
    steps = "M172 332 H340 V343 H172 Z M164 349 H348 V360 H164 Z M156 366 H356 V376 H156 Z"
    flutes = " ".join(f"M{x + o} 244 V314" for x in (190, 234, 278, 322) for o in (-3, 3))
    return (
        stitched(pediment, THREAD)
        + f'<path d="{tympanum}" fill="{BODY}"/>'
        + f'<circle cx="256" cy="178" r="7" fill="{THREAD}"/>'
        + stitched(entablature, THREAD)
        + f'<path d="M176 213 H336" stroke="{THREAD_DIM}" stroke-width="3" stroke-dasharray="6 5"/>'
        + stitched(columns, THREAD)
        + f'<path d="{flutes}" stroke="{THREAD_DIM}" stroke-width="2"/>'
        + stitched(steps, THREAD)
    )


def patch(caps: Glyphs, p: str, *, rim: bool = True) -> str:
    """The round patch on a 512 grid. ``rim=False`` leaves out the lettering (small sizes)."""
    c = 256
    parts = [
        defs(p),
        f'<circle cx="{c}" cy="{c + 7}" r="248" fill="{INK}" fill-opacity="0.5"/>',  # drop shadow
        f'<circle cx="{c}" cy="{c}" r="248" fill="{EDGE}"/>',  # merrowed border
        f'<circle cx="{c}" cy="{c}" r="248" fill="url(#{p}twill)"/>',
        f'<circle cx="{c}" cy="{c}" r="238" fill="{RIM}"/>',
        f'<circle cx="{c}" cy="{c}" r="238" fill="url(#{p}weave)"/>',
        f'<circle cx="{c}" cy="{c}" r="230" fill="none" stroke="{THREAD_DIM}" stroke-width="2.5" stroke-dasharray="7 5"/>',
        f'<circle cx="{c}" cy="{c}" r="176" fill="{BODY}"/>',
        f'<circle cx="{c}" cy="{c}" r="176" fill="url(#{p}weave)"/>',
        f'<circle cx="{c}" cy="{c}" r="176" fill="none" stroke="{THREAD}" stroke-width="5"/>',
        f'<circle cx="{c}" cy="{c}" r="166" fill="none" stroke="{THREAD_DIM}" stroke-width="2"/>',
    ]
    if rim:
        size = 29 / cap_height(caps, 1)
        track = size * 0.16
        d = " ".join(
            (
                arc_text(caps, "IMPERIUM", size, c, c, 191, top=True, at=-50, tracking=track),
                arc_text(caps, "NOMINUM", size, c, c, 191, top=True, at=50, tracking=track),
                arc_text(caps, "IMPERIAL", size, c, c, 187, top=False, at=48, tracking=track),
                arc_text(caps, "DNS", size, c, c, 187, top=False, at=-46, tracking=track * 2),
            )
        )
        parts.append(stitched(d, THREAD, edge=2.5))
        parts.append(f'<path d="{d}" fill="url(#{p}twill)"/>')
    # The shield: dark field, a broad outer band and a thin inner line, as on a woven patch.
    k = 1.0 if rim else 1.06
    parts += [
        f'<g transform="translate({c} {c}) scale({k}) translate({-c} {-c})">',
        f'<path d="{SHIELD}" fill="{BODY_DEEP}" stroke="{INK}" stroke-opacity="0.6" stroke-width="26" stroke-linejoin="round" paint-order="stroke"/>',
        f'<path d="{SHIELD}" fill="url(#{p}weave)"/>',
        f'<path d="{SHIELD}" fill="none" stroke="{THREAD}" stroke-width="13" stroke-linejoin="round"/>',
        f'<path d="{SHIELD}" fill="none" stroke="url(#{p}twill)" stroke-width="13" stroke-linejoin="round"/>',
        f'<path d="{SHIELD}" fill="none" stroke="{THREAD_DIM}" stroke-width="3" stroke-linejoin="round" '
        f'transform="translate({c} 266) scale(0.84) translate({-c} -266)"/>',
        temple(),
        "</g>",
        f'<circle cx="{c}" cy="{c}" r="248" fill="#000000" filter="url(#{p}grain)"/>',
        f'<circle cx="{c}" cy="{c}" r="248" fill="url(#{p}sheen)"/>',
    ]
    return "\n".join(parts)


def mark(caps: Glyphs, flat: bool = False) -> str:
    return svg(512, 512, patch(caps, "f" if flat else "m", rim=not flat))


# ---- wordmark ------------------------------------------------------------------------
def lettering(caps: Glyphs, x: float, y: float, h: float) -> tuple[str, float]:
    """IMPERIAL DNS in widely tracked capitals at cap height ``h`` (baseline ``y``), a rule,
    and the motto under it. Returns the SVG and its width."""
    size = h / cap_height(caps, 1)
    word = caps.run("IMPERIAL DNS", size, x, y, tracking=h * 0.28)
    x1 = span(word)[2]
    small = 0.2 * h
    s_size = small / cap_height(caps, 1)
    motto = caps.run("IMPERIUM NOMINUM", s_size, x, y + h * 0.6, tracking=small * 0.9)
    rest = caps.run("RECURSIVE · AUTHORITATIVE · DNSSEC", s_size, x, y + h * 0.98, tracking=small * 0.55)
    rule_y = y + h * 0.22
    d = " ".join(g["d"] for g in word)
    body = (
        f'<path d="{d}" fill="{INK}" transform="translate({h * 0.025:.1f} {h * 0.04:.1f})" fill-opacity="0.7"/>'
        f'<path d="{d}" fill="{THREAD_LIGHT}"/>'
        f'<rect x="{x:.1f}" y="{rule_y:.1f}" width="{x1 - x:.1f}" height="{h * 0.025:.1f}" fill="{THREAD_DIM}"/>'
        f'<path d="{" ".join(g["d"] for g in motto)}" fill="{THREAD}"/>'
        f'<path d="{" ".join(g["d"] for g in rest)}" fill="{THREAD_DIM}"/>'
    )
    return body, max(x1, span(rest)[2]) - x


def logo(caps: Glyphs) -> str:
    """The patch beside the lettering, on a dark plate so it reads on light and dark pages."""
    H, pad, m, gap = 400, 40, 340, 60
    text, tw = lettering(caps, pad + m + gap, 0, 110)
    W = pad + m + gap + tw + pad + 30
    body = (
        plate(W, H, "l", rx=34, inset=18)
        + f'<g transform="translate({pad} {(H - m) / 2}) scale({m / 512})">{patch(caps, "lp")}</g>'
        + f'<g transform="translate(0 {H / 2 + 20})">{text}</g>'
    )
    return svg(W, H, body, TITLE)


# ---- banner --------------------------------------------------------------------------
def plate(W: float, H: float, p: str, *, rx: float, inset: float) -> str:
    """The dark woven plate the logo and the banner sit on, with a stitched inner border."""
    return (
        defs(p)
        + f'<rect x="3" y="3" width="{W - 6:.0f}" height="{H - 6:.0f}" rx="{rx}" fill="{BODY_DEEP}" stroke="{RIM}" stroke-width="6"/>'
        + f'<rect x="3" y="3" width="{W - 6:.0f}" height="{H - 6:.0f}" rx="{rx}" fill="url(#{p}weave)"/>'
        + f'<rect x="{inset}" y="{inset}" width="{W - 2 * inset:.0f}" height="{H - 2 * inset:.0f}" rx="{rx - inset + 4}" '
        f'fill="none" stroke="{THREAD_DIM}" stroke-opacity="0.6" stroke-width="{inset / 7:.1f}" stroke-dasharray="{inset / 2:.0f} {inset / 2.7:.0f}"/>'
    )


def banner(caps: Glyphs) -> str:
    """README banner: the logo's layout, patch beside lettering on the woven plate, at 2400 x 1260."""
    BW, BH = 2400, 1260
    m, gap, margin = 820, 100, 150
    text, tw = lettering(caps, 0, 0, 100)
    k = (BW - 2 * margin - m - gap) / tw  # scale the lettering to fill the rest of the width
    left = margin
    return svg(
        BW,
        BH,
        plate(BW, BH, "b", rx=110, inset=40)
        + f'<g transform="translate({left:.0f} {(BH - m) / 2:.0f}) scale({m / 512:.4f})">{patch(caps, "bp")}</g>'
        + f'<g transform="translate({left + m + gap:.0f} {BH / 2 + 20 * k:.0f}) scale({k:.4f})">{text}</g>',
        TITLE,
    )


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
    ap.add_argument("--caps", required=True, help="Oswald Bold TTF (static)")
    ap.add_argument("--out", default="assets/brand")
    ap.add_argument("--png", action="store_true", help="also render PNGs")
    ap.add_argument("--browser", default="chromium", help="Chrome, Edge or Chromium binary for --png")
    args = ap.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    caps = Glyphs(args.caps)

    files = {
        "logo.svg": logo(caps),
        "mark.svg": mark(caps),
        "mark-flat.svg": mark(caps, flat=True),
        "banner.svg": banner(caps),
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
