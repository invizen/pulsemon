#!/usr/bin/env python3
"""Render pulsemon favicon set + apple-touch from vector geometry.

favicon (simplified variant, single arc): pulse with EQUAL horizontal runs
(4.3 units each side), one arc, gradient #10b981 -> #06b6d4, stroke 3.2 @ 32.
apple-touch: the REAL logo (header/login master, 3 concentric arcs) on opaque #0b0f17.
"""
import math, struct, sys
from PIL import Image, ImageDraw

SS = 4  # supersample factor

def lerp_color(c1, c2, t):
    return tuple(round(c1[i] + (c2[i] - c1[i]) * t) for i in range(3))

def grad_color(x, x1, x2, c1=(16, 185, 129), c2=(6, 182, 212)):
    t = max(0.0, min(1.0, (x - x1) / (x2 - x1)))
    return lerp_color(c1, c2, t)

def draw_polyline(draw, pts, width, x1, x2):
    """Stroke a polyline segment-by-segment with x-gradient; round joins/caps."""
    width = max(1, round(width))
    for (ax, ay), (bx, by) in zip(pts, pts[1:]):
        n = max(2, int(math.hypot(bx - ax, by - ay) * 2) + 1)
        for i in range(n):
            t0, t1 = i / n, (i + 1) / n
            mx = ax + (bx - ax) * (t0 + t1) / 2
            draw.line([(ax + (bx - ax) * t0, ay + (by - ay) * t0),
                       (ax + (bx - ax) * t1, ay + (by - ay) * t1)],
                      fill=grad_color(mx, x1, x2), width=width)
    for x, y in pts:  # round caps + joins
        r = width / 2
        draw.ellipse([x - r, y - r, x + r, y + r], fill=grad_color(x, x1, x2))

def draw_arc(draw, cx, cy, r, a0_deg, a1_deg, width, x1, x2):
    width = max(1, round(width))
    steps = 64
    prev = None
    for i in range(steps + 1):
        a = math.radians(a0_deg + (a1_deg - a0_deg) * i / steps)
        p = (cx + r * math.cos(a), cy + r * math.sin(a))
        if prev is not None:
            draw.line([prev, p], fill=grad_color((prev[0] + p[0]) / 2, x1, x2), width=width)
        prev = p
    for a in (a0_deg, a1_deg):  # round caps
        p = (cx + r * math.cos(math.radians(a)), cy + r * math.sin(math.radians(a)))
        rr = width / 2
        draw.ellipse([p[0] - rr, p[1] - rr, p[0] + rr, p[1] + rr],
                     fill=grad_color(p[0], x1, x2))

def render_favicon(size):
    s = size * SS
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    k = s / 32.0  # viewBox 32 -> pixels
    # left run 1.7->6 = 4.3, right run 17.4->21.7 = 4.3 (equalized);
    # baseline 16 == arc center height 16 (pulse centered on the arc, as in the master logo)
    pts = [(1.7 * k, 16 * k), (6 * k, 16 * k), (9.4 * k, 6 * k),
           (14 * k, 26 * k), (17.4 * k, 16 * k), (21.7 * k, 16 * k)]
    draw_polyline(d, pts, 3.2 * k, 2 * k, 30 * k)
    # arc: chord (24.9,6.1)->(24.9,25.9), r=14, center (15,16), -45deg -> +45deg
    draw_arc(d, 15 * k, 16 * k, 14 * k, -45, 45, 3.2 * k, 2 * k, 30 * k)
    return img.resize((size, size), Image.LANCZOS)

def render_apple_touch(size=180):
    s = size * SS
    img = Image.new("RGB", (s, s), (11, 15, 23))  # opaque #0b0f17
    d = ImageDraw.Draw(img)
    # master viewBox "300 550 1498 948": fit width, center vertically
    k = s / 1498.0
    oy = (s - 948 * k) / 2
    def P(x, y): return ((x - 300) * k, (y - 550) * k + oy)
    pts = [P(364, 1024), P(594, 1024), P(734, 774), P(884, 1274),
           P(1014, 1024), P(1244, 1024)]
    draw_polyline(d, pts, 64 * k, 32 * k, 1466 * k)
    for r in (280, 430, 580):
        cx, cy = P(1154, 1024)
        draw_arc(d, cx, cy, r * k, -45, 45, 64 * k, 32 * k, 1466 * k)
    return img.resize((size, size), Image.LANCZOS)

def write_ico(path, pngs):
    """pngs: list of (size, bytes) ascending."""
    hdr = struct.pack("<HHH", 0, 1, len(pngs))
    entries, blob = b"", b""
    offset = 6 + 16 * len(pngs)
    for size, data in pngs:
        entries += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset)
        blob += data; offset += len(data)
    open(path, "wb").write(hdr + entries + blob)

out = sys.argv[1]
import os
os.makedirs(out, exist_ok=True)
for sz in (16, 32, 48):
    render_favicon(sz).save(f"{out}/favicon-{sz}x{sz}.png")
render_apple_touch().save(f"{out}/apple-touch-icon.png")
# .ico from the same three PNGs
pngs = []
for sz in (16, 32, 48):
    with open(f"{out}/favicon-{sz}x{sz}.png", "rb") as f:
        pngs.append((sz, f.read()))
write_ico(f"{out}/pulsemon.ico", pngs)
print("wrote", sorted(os.listdir(out)))
