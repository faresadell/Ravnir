"""Render the website's hero background loop procedurally: flowing light ribbons in the brand colours, sparks that travel along
them, and slowly drifting colour fields on navy. No stock footage, no product claims: decoration only.

    python3 scripts/hero_video.py OUT_DIR            # writes OUT_DIR/frames/*.png, then encode with ffmpeg (docs/WEBSITE.md)

Every motion is a whole number of cycles over the loop, so the last frame runs straight into the first."""
from __future__ import annotations

import os
import sys
from multiprocessing import Pool

import numpy as np
from PIL import Image

W, H = 960, 540            # rendered size; ffmpeg scales to 1600x900 (the glow is soft, so nothing is lost)
FPS, SECONDS = 30, 16
N = FPS * SECONDS
TAU = 2 * np.pi
NAVY = np.array([5, 8, 22]) / 255
AMBER, ORANGE, PINK, BLUE = (np.array(c) / 255 for c in ((255, 177, 59), (255, 107, 53), (229, 38, 92), (70, 90, 220)))

X = np.linspace(0, 1, W)[None, :]
Y = np.linspace(0, 1, H)[:, None]
RNG = np.random.default_rng(20271)

# Three ribbon bundles; each strand has its own offsets so the bundle braids. (centre y, amplitude, thickness, strands, x-freq, speed)
BUNDLES = [(0.62, 0.12, 1.0, 16, 1.4, 1), (0.55, 0.16, 0.8, 12, 1.1, -1), (0.70, 0.09, 0.7, 10, 1.9, 2)]
STRANDS = []
for bi, (cy, amp, th, n, fx, sp) in enumerate(BUNDLES):
    bph = RNG.uniform(0, TAU)                       # strands of a bundle share its phase, so they flow together as a ribbon
    for k in range(n):
        STRANDS.append(dict(b=bi, cy=cy + RNG.normal(0, 0.008), amp=amp * RNG.uniform(0.9, 1.1), fx=fx * RNG.uniform(0.97, 1.03),
                            ph=bph + RNG.normal(0, 0.28), sp=sp, spread=RNG.uniform(-1, 1), th=th * RNG.uniform(0.6, 1.3),
                            sparks=[(RNG.uniform(0, 1), int(RNG.integers(1, 3))) for _ in range(int(RNG.integers(0, 2)))]))
DUST = np.c_[RNG.uniform(0, 1, 140), RNG.uniform(0.05, 0.95, 140), RNG.uniform(0, TAU, 140), RNG.integers(1, 4, 140)]


def ribbon_y(s, x, th_t):
    """Height of a strand at x for loop angle th_t (0..2pi)."""
    braid = 0.035 * s["spread"] * np.sin(TAU * (x * 0.8) + th_t * 2 + s["ph"])
    return (s["cy"] + s["amp"] * np.sin(TAU * s["fx"] * x + s["sp"] * th_t + s["ph"]) * (0.55 + 0.45 * np.sin(th_t + s["ph"]) ** 2)
            + braid - 0.10 * (x - 0.5))


def colour_along(x):
    """Amber on the left, orange in the middle, pink on the right."""
    t = np.clip(x, 0, 1)
    a = np.clip(1 - 2 * t, 0, 1)
    c = np.clip(2 * t - 1, 0, 1)
    b = 1 - a - c
    return a[..., None] * AMBER + b[..., None] * ORANGE + c[..., None] * PINK


def frame(i: int) -> np.ndarray:
    th_t = TAU * i / N
    img = np.zeros((H, W, 3))
    # Background: navy with drifting colour fields (each moves on a closed path over the loop)
    img += NAVY
    for (cx, cy, r, col, k, ph) in ((0.25, 0.35, 0.35, BLUE * 0.35, 1, 0.0), (0.75, 0.30, 0.30, PINK * 0.22, 1, 2.0),
                                    (0.55, 0.80, 0.40, ORANGE * 0.18, 2, 4.0), (0.10, 0.85, 0.28, PINK * 0.14, 1, 1.0)):
        px, py = cx + 0.08 * np.cos(k * th_t + ph), cy + 0.06 * np.sin(k * th_t + ph)
        d2 = ((X - px) * 1.78) ** 2 + (Y - py) ** 2
        img += np.exp(-d2 / (r * r))[..., None] * col
    # Ribbons: additive light, a thin bright core and a wide soft glow
    light = np.zeros((H, W, 3))
    xs = X[0]
    col_x = colour_along(xs)                          # (W, 3)
    for s in STRANDS:
        yc = ribbon_y(s, xs, th_t)                    # (W,)
        d = np.abs(Y - yc[None, :]) * H               # pixel distance, (H, W)
        fade = np.clip(np.sin(np.pi * xs) * 1.4, 0, 1) ** 1.5
        core = np.exp(-(d / (0.9 * s["th"])) ** 2) * 0.55
        glow = np.exp(-(d / (9 * s["th"])) ** 2) * 0.06
        light += ((core + glow) * fade[None, :])[..., None] * col_x[None, :, :]
        # Sparks: bright points that run along the strand, left to right
        for x0, laps in s["sparks"]:
            sx = (x0 + laps * i / N) % 1.0
            sy = ribbon_y(s, np.array([sx]), th_t)[0]
            d2 = ((X - sx) * W) ** 2 + ((Y - sy) * H) ** 2
            tail = np.exp(-d2 / 6.0) + 0.35 * np.exp(-d2 / 120.0)
            light += (tail * np.sin(np.pi * sx) ** 2)[..., None] * (colour_along(np.array([sx]))[0] * 1.7)
    # Dust: faint twinkling points
    for dx, dy, ph, k in DUST:
        a = 0.5 + 0.5 * np.sin(k * th_t + ph)
        x0, y0 = int(dx * (W - 1)), int(dy * (H - 1))
        light[y0, x0] += 0.5 * a * np.array([1.0, 0.55, 0.25])
    img += light
    img = 1 - np.exp(-img * 1.35)                    # soft tone map, no clipping
    v = np.clip(1 - 0.55 * (((X - 0.5) * 1.3) ** 2 + ((Y - 0.5) * 1.6) ** 2), 0.35, 1)   # vignette
    return (np.clip(img * v[..., None], 0, 1) * 255).astype(np.uint8)


def save(args):
    i, out = args
    Image.fromarray(frame(i)).save(os.path.join(out, f"{i:04d}.png"))


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    out = os.path.join(sys.argv[1], "frames")
    os.makedirs(out, exist_ok=True)
    only = os.environ.get("HERO_FRAME")
    if only is not None:
        save((int(only), out))
        return 0
    with Pool() as pool:
        pool.map(save, [(i, out) for i in range(N)], chunksize=4)
    print(f"{N} frames in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
