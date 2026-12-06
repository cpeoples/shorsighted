#!/usr/bin/env python3
"""Generate the ShorSighted brand assets into docs/assets/.

The mark is an eye whose iris is a lattice: seeing past Shor's algorithm with
lattice-based (ML-KEM / ML-DSA) cryptography. One geometry feeds every variant
so the icon, wordmarks and social card never drift apart:

    docs/assets/shorsighted-icon.svg   128x128 app icon / favicon / sidebar logo
    docs/assets/brand-mark.svg         wordmark for dark backgrounds
    docs/assets/brand-mark-light.svg   wordmark for light backgrounds
    docs/assets/og-image.svg           1200x630 social preview card
    + .png renders of each (needs rsvg-convert: brew install librsvg)

    python .hugo/scripts/make_brand.py
"""

from __future__ import annotations

import math
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
OUT = REPO / "docs" / "assets"

VIOLET = "#8B5CF6"
CYAN = "#22D3EE"
PANEL = "#14161c"
FONT = "'JetBrains Mono','SFMono-Regular',ui-monospace,Menlo,monospace"
TAGLINE = "POST-QUANTUM TLS &amp; SSH READINESS"


EYE = "M10 64 C30 26 98 26 118 64 C98 102 30 102 10 64 Z"
IRIS_R = 24.0
PUPIL_R = 8.5


def defs(p: str) -> str:
    """Gradients and filters shared by every variant; ``p`` prefixes ids."""
    return f"""  <defs>
    <linearGradient id="{p}-eye" x1="10" y1="0" x2="118" y2="0" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="{VIOLET}"/><stop offset="0.55" stop-color="#6366F1"/>
      <stop offset="1" stop-color="{CYAN}"/>
    </linearGradient>
    <radialGradient id="{p}-sclera" cx="64" cy="64" r="56" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="#1b1640"/><stop offset="0.6" stop-color="#0c0b1f"/>
      <stop offset="1" stop-color="#06070f"/>
    </radialGradient>
    <radialGradient id="{p}-iris" cx="64" cy="64" r="{IRIS_R}" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="#0b0a24"/><stop offset="0.34" stop-color="#312e81"/>
      <stop offset="0.6" stop-color="#6d28d9"/><stop offset="0.8" stop-color="#8b5cf6"/>
      <stop offset="0.94" stop-color="#22d3ee"/><stop offset="1" stop-color="#0e7490"/>
    </radialGradient>
    <radialGradient id="{p}-pupil" cx="64" cy="64" r="{PUPIL_R}" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="{CYAN}" stop-opacity="0.9"/>
      <stop offset="0.25" stop-color="#0891b2" stop-opacity="0.55"/>
      <stop offset="0.6" stop-color="#03040b"/><stop offset="1" stop-color="#03040b"/>
    </radialGradient>
    <radialGradient id="{p}-glow" cx="64" cy="64" r="62" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="#6366F1" stop-opacity="0.5"/>
      <stop offset="0.55" stop-color="{VIOLET}" stop-opacity="0.12"/>
      <stop offset="1" stop-color="{VIOLET}" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="{p}-lid" x1="0" y1="26" x2="0" y2="102" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="#000" stop-opacity="0.85"/>
      <stop offset="0.32" stop-color="#000" stop-opacity="0"/>
      <stop offset="0.85" stop-color="#000" stop-opacity="0"/>
      <stop offset="1" stop-color="#000" stop-opacity="0.45"/>
    </linearGradient>
    <linearGradient id="{p}-scan" x1="0" y1="68" x2="0" y2="84" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="{CYAN}" stop-opacity="0"/>
      <stop offset="0.5" stop-color="{CYAN}" stop-opacity="0.22"/>
      <stop offset="1" stop-color="{CYAN}" stop-opacity="0"/>
    </linearGradient>
    <filter id="{p}-bloom" x="-30%" y="-30%" width="160%" height="160%">
      <feGaussianBlur stdDeviation="3.2"/>
    </filter>
    <filter id="{p}-soft" x="-50%" y="-50%" width="200%" height="200%">
      <feGaussianBlur stdDeviation="1.1"/>
    </filter>
    <clipPath id="{p}-eyeclip"><path d="{EYE}"/></clipPath>
    <clipPath id="{p}-irisclip"><circle cx="64" cy="64" r="{IRIS_R - 1.2}"/></clipPath>
  </defs>
"""


def _sphere(x: float, y: float, radius: float) -> tuple[float, float, float] | None:
    """Wrap a flat lattice point onto a sphere seen head-on (orthographic).

    Points crowd and shrink toward the rim, which reads as a curved 3-D iris.
    Returns (x, y, depth 0..1) or None if it falls off the visible hemisphere.
    """
    d = math.hypot(x, y)
    reach = radius * math.pi / 2
    if d >= reach * 0.96:
        return None
    if d == 0:
        return 64.0, 64.0, 1.0
    theta = d / radius
    r = radius * math.sin(theta)
    return 64 + x / d * r, 64 + y / d * r, math.cos(theta)


def lattice(radius: float) -> tuple[str, str]:
    """A hexagonal lattice wrapped on the iris: (mesh lines, nodes) SVG."""
    b1, b2 = (6.4, 0.0), (3.2, 5.54)
    pts: dict[tuple[int, int], tuple[float, float, float]] = {}
    for i in range(-9, 10):
        for j in range(-9, 10):
            s = _sphere(i * b1[0] + j * b2[0], i * b1[1] + j * b2[1], radius)
            if s is not None:
                pts[(i, j)] = s
    lines = []
    for (i, j), (x, y, z) in pts.items():
        for di, dj in ((1, 0), (0, 1), (-1, 1)):
            q = pts.get((i + di, j + dj))
            if q is not None:
                op = 0.08 + 0.24 * min(z, q[2])
                lines.append(
                    f'<path d="M{x:.2f} {y:.2f}L{q[0]:.2f} {q[1]:.2f}" stroke-opacity="{op:.2f}"/>'
                )
    nodes = "".join(
        f'<circle cx="{x:.2f}" cy="{y:.2f}" r="{0.45 + 0.95 * z:.2f}" fill-opacity="{0.25 + 0.55 * z:.2f}"/>'
        for (x, y, z) in pts.values()
        if math.hypot(x - 64, y - 64) > PUPIL_R + 0.8
    )
    return "".join(lines), nodes


def fibres(n: int = 96) -> str:
    """Radial iris fibres: thin rays between pupil and limbus, varying in length."""
    out = []
    for k in range(n):
        a = 2 * math.pi * k / n
        r0 = PUPIL_R + 0.6 + (k * 7 % 5) * 0.35
        r1 = IRIS_R - 1.4 - (k * 11 % 7) * 0.9
        op = 0.10 + (k * 13 % 9) * 0.025
        out.append(
            f'<path d="M{64 + r0 * math.cos(a):.2f} {64 + r0 * math.sin(a):.2f}'
            f'L{64 + r1 * math.cos(a):.2f} {64 + r1 * math.sin(a):.2f}" stroke-opacity="{op:.3f}"/>'
        )
    return "".join(out)


def _arc(r: float, a0: float, a1: float) -> str:
    """SVG arc path on a circle about (64, 64), angles in degrees."""
    x0, y0 = 64 + r * math.cos(math.radians(a0)), 64 + r * math.sin(math.radians(a0))
    x1, y1 = 64 + r * math.cos(math.radians(a1)), 64 + r * math.sin(math.radians(a1))
    large = 1 if (a1 - a0) % 360 > 180 else 0
    return f"M{x0:.2f} {y0:.2f}A{r} {r} 0 {large} 1 {x1:.2f} {y1:.2f}"


def hud() -> str:
    """Scanner reticle: a dashed ring, two bright arcs and cardinal ticks."""
    ticks = "".join(
        f'<path d="M{64 + 28.5 * math.cos(math.radians(a)):.2f} {64 + 28.5 * math.sin(math.radians(a)):.2f}'
        f'L{64 + 32 * math.cos(math.radians(a)):.2f} {64 + 32 * math.sin(math.radians(a)):.2f}"/>'
        for a in (0, 90, 180, 270)
    )
    return f"""<circle cx="64" cy="64" r="27" fill="none" stroke="{CYAN}" stroke-opacity="0.45"
            stroke-width="0.8" stroke-dasharray="1.2 2.4"/>
      <g fill="none" stroke-width="1.6" stroke-linecap="round">
        <path d="{_arc(30.5, 200, 260)}" stroke="{VIOLET}" stroke-opacity="0.9"/>
        <path d="{_arc(30.5, 20, 80)}" stroke="{CYAN}" stroke-opacity="0.9"/>
      </g>
      <g stroke="{CYAN}" stroke-opacity="0.7" stroke-width="1.2" stroke-linecap="round">{ticks}</g>"""


def brackets() -> str:
    """Scanner corner brackets on the panel."""
    s, m, L = 128, 14, 13
    corners = [
        f"M{m} {m + L}V{m}H{m + L}",
        f"M{s - m - L} {m}H{s - m}V{m + L}",
        f"M{s - m} {s - m - L}V{s - m}H{s - m - L}",
        f"M{m + L} {s - m}H{m}V{s - m - L}",
    ]
    return "".join(f'<path d="{d}"/>' for d in corners)


def mark(p: str) -> str:
    """The eye, drawn in a 128x128 box (panel included)."""
    mesh, nodes = lattice(IRIS_R - 1.5)
    return f"""    <rect x="0" y="0" width="128" height="128" rx="28" fill="{PANEL}"/>
    <rect x="4" y="4" width="120" height="120" rx="25" fill="url(#{p}-glow)"/>
    <g fill="none" stroke="{CYAN}" stroke-opacity="0.55" stroke-width="2.2"
       stroke-linecap="round" stroke-linejoin="round">{brackets()}</g>
    <!-- Eye: sclera, then everything inside is clipped to the lids. -->
    <path d="{EYE}" fill="url(#{p}-sclera)"/>
    <g clip-path="url(#{p}-eyeclip)">
      {hud()}
      <!-- Iris glow, iris, fibres and a hexagonal lattice wrapped on a sphere
           (ML-KEM / ML-DSA are lattice-based). -->
      <circle cx="64" cy="64" r="{IRIS_R + 2}" fill="#7c3aed" opacity="0.55" filter="url(#{p}-bloom)"/>
      <circle cx="64" cy="64" r="{IRIS_R}" fill="url(#{p}-iris)"/>
      <g clip-path="url(#{p}-irisclip)">
        <g stroke="#e0e7ff" stroke-width="0.5" stroke-linecap="round">{fibres()}</g>
        <g stroke="#a5f3fc" stroke-width="0.45">{mesh}</g>
        <g fill="#cffafe">{nodes}</g>
      </g>
      <circle cx="64" cy="64" r="{IRIS_R - 0.6}" fill="none" stroke="#020617" stroke-opacity="0.85" stroke-width="1.6"/>
      <circle cx="64" cy="64" r="{IRIS_R + 0.4}" fill="none" stroke="{CYAN}" stroke-opacity="0.8" stroke-width="0.8"/>
      <!-- Pupil with a lit core: the lattice origin. -->
      <circle cx="64" cy="64" r="{PUPIL_R}" fill="url(#{p}-pupil)"/>
      <circle cx="64" cy="64" r="{PUPIL_R}" fill="none" stroke="{CYAN}" stroke-opacity="0.75" stroke-width="0.9"/>
      <circle cx="64" cy="64" r="2.6" fill="{CYAN}" filter="url(#{p}-soft)"/>
      <circle cx="64" cy="64" r="1.3" fill="#ffffff"/>
      <!-- Scan beam and lid shading. -->
      <rect x="0" y="68" width="128" height="16" fill="url(#{p}-scan)"/>
      <path d="M10 76H118" stroke="{CYAN}" stroke-opacity="0.35" stroke-width="0.6"/>
      <rect x="0" y="0" width="128" height="128" fill="url(#{p}-lid)"/>
      <!-- Catchlights. -->
      <ellipse cx="55.5" cy="54.5" rx="4.2" ry="2.6" transform="rotate(-30 55.5 54.5)" fill="#ffffff" fill-opacity="0.92"/>
      <circle cx="73.5" cy="72" r="1.2" fill="#ffffff" fill-opacity="0.7"/>
    </g>
    <!-- Lid outline with a bloom underneath. -->
    <path d="{EYE}" fill="none" stroke="url(#{p}-eye)" stroke-width="5" opacity="0.6"
          filter="url(#{p}-bloom)"/>
    <path d="{EYE}" fill="none" stroke="url(#{p}-eye)" stroke-width="4" stroke-linejoin="round"/>
"""


def icon() -> str:
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128" '
        'role="img" aria-label="ShorSighted">\n  <title>ShorSighted</title>\n'
        + defs("ss")
        + "  <g>\n"
        + mark("ss")
        + "  </g>\n</svg>\n"
    )


def wordmark(light: bool) -> str:
    ink, sub = ("#16181d", "#5b6673") if light else ("#f4f4f5", "#9aa4b2")
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 620 140" width="620" height="140" '
        'role="img" aria-label="ShorSighted - post-quantum TLS and SSH readiness">\n'
        "  <title>ShorSighted</title>\n"
        + defs("ss")
        + '  <g transform="translate(6 6)">\n'
        + mark("ss")
        + "  </g>\n"
        f'  <text x="156" y="70" font-family="{FONT}" font-size="54" font-weight="700" '
        f'letter-spacing="1" fill="{ink}">ShorSighted</text>\n'
        f'  <text x="158" y="102" font-family="{FONT}" font-size="15" font-weight="500" '
        f'letter-spacing="2" fill="{sub}">{TAGLINE}</text>\n'
        "</svg>\n"
    )


def og_image() -> str:
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 630" width="1200" height="630" '
        'role="img" aria-label="ShorSighted: post-quantum TLS and SSH readiness">\n'
        + defs("ss").replace(
            "  </defs>\n",
            '    <linearGradient id="ss-bg" x1="0" y1="0" x2="1200" y2="630" gradientUnits="userSpaceOnUse">\n'
            '      <stop offset="0" stop-color="#0b0d12"/><stop offset="1" stop-color="#17122b"/>\n'
            "    </linearGradient>\n"
            '    <linearGradient id="ss-rule" x1="410" y1="0" x2="1000" y2="0" gradientUnits="userSpaceOnUse">\n'
            f'      <stop offset="0" stop-color="{VIOLET}"/><stop offset="1" stop-color="{CYAN}" stop-opacity="0"/>\n'
            "    </linearGradient>\n  </defs>\n",
        )
        + '  <rect width="1200" height="630" fill="url(#ss-bg)"/>\n'
        '  <g transform="translate(88 180) scale(2.11)">\n' + mark("ss") + "  </g>\n"
        f'  <text x="410" y="300" font-family="{FONT}" font-size="84" font-weight="700" fill="#f4f4f5">ShorSighted</text>\n'
        '  <rect x="410" y="328" width="590" height="4" fill="url(#ss-rule)"/>\n'
        f'  <text x="412" y="380" font-family="{FONT}" font-size="26" font-weight="500" letter-spacing="2" fill="#c4b5fd">{TAGLINE}</text>\n'
        f'  <text x="412" y="430" font-family="{FONT}" font-size="22" fill="#9aa4b2">X25519MLKEM768 · P-256 CA distrust · dated deadlines</text>\n'
        "</svg>\n"
    )


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    files = {
        "shorsighted-icon.svg": icon(),
        "brand-mark.svg": wordmark(light=False),
        "brand-mark-light.svg": wordmark(light=True),
        "og-image.svg": og_image(),
    }
    for name, text in files.items():
        (OUT / name).write_text(text, encoding="utf-8")
    rsvg = shutil.which("rsvg-convert")
    if rsvg is None:
        print("make_brand: rsvg-convert not found; wrote SVGs only", file=sys.stderr)
        return 0
    widths = {
        "shorsighted-icon": 512,
        "brand-mark": 1240,
        "brand-mark-light": 1240,
        "og-image": 1200,
    }
    for stem, width in widths.items():
        subprocess.run(  # noqa: S603 - fixed argv, rsvg-convert resolved via which
            [rsvg, "-w", str(width), "-o", str(OUT / f"{stem}.png"), str(OUT / f"{stem}.svg")],
            check=True,
        )
    print(f"make_brand: wrote {len(files)} SVGs and {len(widths)} PNGs to {OUT}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
