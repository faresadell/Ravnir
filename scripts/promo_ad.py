"""Render the Ravnir promotional films (1280x720, 30 fps) and the still ad images used on the website.

Every product picture is a real console screenshot (site/assets/media/tour/, recorded by apps/web/e2e/demo.record.mjs on synthetic
evidence); this script only adds the background, the 3D panel moves, the headlines and the title and end cards. Every headline repeats
a claim that is verified in docs/LAUNCH_PROGRAM.md (the same text the site uses). Needs numpy, Pillow, fontTools[woff] and ffmpeg.

usage: python3 scripts/promo_ad.py [name ...]   # default: every film in ADS. Writes site/assets/media/<name>.mp4, <name>.webm,
                                               # <name>-poster.jpg, and for "ad" also the ad-*.jpg scene stills
"""
from __future__ import annotations

import math
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFilter, ImageFont

ROOT = Path(__file__).resolve().parents[1]
MEDIA = ROOT / "site" / "assets" / "media"
TOUR = MEDIA / "tour"
W, H, FPS = 1280, 720, 30
AMBER, FLAME, ROSE = (255, 177, 59), (255, 107, 53), (229, 38, 92)
NIGHT = (5, 8, 22)

SCENES = [  # (screenshot, headline, line under it, still file name or "")
    ("02-evidence.jpg", "Hashed the moment\nit arrives", "SHA-256, SHA-1 and MD5 while evidence streams in. Stored read-only.", "ad-evidence.jpg"),
    ("05-detections.jpg", "Detections with\nthe proof attached", "Sigma matches with their ATT&CK techniques, on 37,364 real records.", "ad-detections.jpg"),
    ("06-findings.jpg", "Every finding\nshows its basis", "The evidence, record, tool and run behind every result.", "ad-findings.jpg"),
    ("10-incidents.jpg", "Two people approve\nevery response", "Playbooks where one responder requests and another verifies.", "ad-incidents.jpg"),
    ("08-report.jpg", "Reports that prove\ntheir own integrity", "Signed exports a standalone verifier checks without trusting us.", "ad-report.jpg"),
]
# Each film: two intro lines (the second in the flare), its scenes, and the poster scene. Headlines repeat verified claims only.
ADS = {
    "ad": (("Evidence speaks.", "Ravnir makes it provable."), SCENES, 2),
    "ad-security": (("Your evidence.", "Your servers. Your proof."), [
        ("03-integrity.jpg", "Re-hash it\nany time", "Compare any item with the hashes taken when it arrived.", ""),
        ("04-investigation.jpg", "Tools that\ncannot reach out", "Analysis runs without network access, on copies it cannot write back to.", ""),
        ("01-dashboard.jpg", "Every action\non the record", "A hash-chained audit log and deny-by-default roles.", ""),
        ("08-report.jpg", "Proof that leaves\nwith the case", "A signed bundle a standalone verifier checks without trusting us.", ""),
    ], 1),
    "ad-response": (("When an incident hits,", "every step stays provable."), [
        ("09-hunting.jpg", "Hunt across\nevery case", "Keep the queries and the results with the case.", ""),
        ("07-timeline.jpg", "One timeline for\nall the evidence", "Deterministic, with undated items kept apart.", ""),
        ("05-detections.jpg", "Detections\nmapped to ATT&CK", "Sigma matches with their techniques. Tools that did not run are named.", ""),
        ("10-incidents.jpg", "Two-person\nresponse", "One responder requests, another approves and verifies.", ""),
    ], 3),
}
INTRO, SCENE, OUTRO, FADE = 3.0, 4.4, 4.2, 0.35


def font_file() -> str:
    from fontTools.ttLib import TTFont
    out = Path(tempfile.gettempdir()) / "ravnir-archivo.ttf"
    if not out.exists():
        f = TTFont(str(ROOT / "site" / "assets" / "archivo.woff2"))
        f.flavor = None
        f.save(str(out))
    return str(out)


FONT = font_file()


def font(size: int, wght: int = 700, wdth: int = 100) -> ImageFont.FreeTypeFont:
    f = ImageFont.truetype(FONT, size)
    f.set_variation_by_axes([wght, wdth])
    return f


def ease(x: float) -> float:
    x = min(1.0, max(0.0, x))
    return 1 - (1 - x) ** 3


def flare(w: int, h: int, horizontal: bool = True) -> Image.Image:
    t = np.linspace(0, 1, w if horizontal else h)
    stops = [(0, AMBER), (.48, FLAME), (1, ROSE)]
    cols = np.zeros((len(t), 3))
    for c in range(3):
        cols[:, c] = np.interp(t, [s[0] for s in stops], [s[1][c] for s in stops])
    arr = np.tile(cols[None, :, :], (h, 1, 1)) if horizontal else np.tile(cols[:, None, :], (1, w, 1))
    return Image.fromarray(arr.astype(np.uint8), "RGB")


def background(seed: int) -> Image.Image:
    """Night navy with two soft flare glows; larger than the frame so it can drift."""
    bw, bh = int(W * 1.25), int(H * 1.25)
    yy, xx = np.mgrid[0:bh, 0:bw].astype(np.float32)
    img = np.zeros((bh, bw, 3), np.float32) + np.array(NIGHT, np.float32)
    rng = np.random.default_rng(seed)
    for col, strength in ((ROSE, .42), (FLAME, .32), ((40, 52, 140), .55)):
        cx, cy, r = rng.uniform(.1, .9) * bw, rng.uniform(.1, .9) * bh, rng.uniform(.35, .6) * bw
        g = np.exp(-(((xx - cx) ** 2 + (yy - cy) ** 2) / (r * r)) * 2.2)[..., None] * strength
        img = img * (1 - g) + np.array(col, np.float32) * g
    return Image.fromarray(np.clip(img, 0, 255).astype(np.uint8), "RGB")


def rounded(img: Image.Image, r: int) -> Image.Image:
    m = Image.new("L", img.size, 0)
    ImageDraw.Draw(m).rounded_rectangle((0, 0, img.size[0] - 1, img.size[1] - 1), r, fill=255)
    out = img.convert("RGBA")
    out.putalpha(m)
    return out


def coeffs(dst, src):
    """Perspective coefficients mapping output quad `dst` back to input quad `src` (for Image.transform)."""
    a = []
    for (x, y), (u, v) in zip(dst, src):
        a.append([x, y, 1, 0, 0, 0, -u * x, -u * y])
        a.append([0, 0, 0, x, y, 1, -v * x, -v * y])
    b = np.array(src, np.float64).reshape(8)
    return np.linalg.solve(np.array(a, np.float64), b).tolist()


def panel(shot: Image.Image) -> tuple[Image.Image, Image.Image]:
    pw = 780
    ph = int(shot.size[1] * pw / shot.size[0])
    p = shot.resize((pw, ph), Image.LANCZOS)
    frame = Image.new("RGB", (pw + 8, ph + 8), (255, 140, 70))
    frame.paste(flare(pw + 8, ph + 8), (0, 0))
    frame.paste(p, (4, 4))
    fr = rounded(frame, 18)
    glow = Image.new("RGBA", (pw + 200, ph + 200), (0, 0, 0, 0))
    gl = Image.new("RGBA", fr.size, (255, 107, 53, 150))
    gl.putalpha(fr.getchannel("A").point(lambda v: v * 150 // 255))
    glow.paste(gl, (100, 100), gl)
    return fr, glow.filter(ImageFilter.GaussianBlur(40))


def place(canvas: Image.Image, layer: Image.Image, cx: float, cy: float, rot: float, scale: float) -> None:
    """Draw `layer` centred at (cx, cy), turned about the vertical axis by `rot` radians (perspective), scaled."""
    w, h = layer.size
    w2, h2 = w * scale / 2, h * scale / 2
    d = 1400.0
    pts = []
    for sx, sy in ((-1, -1), (1, -1), (1, 1), (-1, 1)):
        x, z = sx * w2 * math.cos(rot), sx * w2 * math.sin(rot)
        f = d / (d + z)
        pts.append((cx + x * f, cy + sy * h2 * f))
    big = layer.transform((W, H), Image.PERSPECTIVE, coeffs(pts, [(0, 0), (w, 0), (w, h), (0, h)]), Image.BICUBIC)
    canvas.alpha_composite(big)


def text_block(canvas: Image.Image, head: str, sub: str, t: float, x: int = 84, y: int = 250) -> None:
    a = ease(t / .7)
    dy = int((1 - a) * 40)
    layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    d = ImageDraw.Draw(layer)
    bar = flare(84, 6)
    layer.paste(bar, (x, y - 34 + dy))
    size = 54
    hf, sf = font(size, 800, 108), font(22, 420)
    while size > 36 and d.multiline_textbbox((0, 0), head, font=hf, spacing=6)[2] > 470:
        size -= 2
        hf = font(size, 800, 108)
    d.multiline_text((x, y + dy), head, font=hf, fill=(255, 255, 255, 255), spacing=6)
    lines, line = [], ""
    for wd in sub.split():
        if d.textlength((line + " " + wd).strip(), font=sf) > 380:
            lines.append(line)
            line = wd
        else:
            line = (line + " " + wd).strip()
    lines.append(line)
    hy = y + dy + d.multiline_textbbox((0, 0), head, font=hf, spacing=6)[3] + 26
    d.multiline_text((x, hy), "\n".join(lines), font=sf, fill=(200, 205, 235, 255), spacing=8)
    layer.putalpha(layer.getchannel("A").point(lambda v: int(v * a)))
    canvas.alpha_composite(layer)


LOGO_L = [(2, 5), (9.4, 5), (18.6, 27), (11.2, 27)]
LOGO_R = [(22.6, 5), (30, 5), (21.8, 24.6), (18.1, 15.8)]


def logo(canvas: Image.Image, cx: float, cy: float, size: float, alpha: float) -> None:
    s = size / 32
    layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    d = ImageDraw.Draw(layer)
    d.polygon([(cx + (x - 16) * s, cy + (y - 16) * s) for x, y in LOGO_L], fill=(255, 255, 255, 255))
    m = Image.new("L", (W, H), 0)
    ImageDraw.Draw(m).polygon([(cx + (x - 16) * s, cy + (y - 16) * s) for x, y in LOGO_R], fill=255)
    layer.paste(flare(W, H, horizontal=False), (0, 0), m)
    layer.putalpha(layer.getchannel("A").point(lambda v: int(v * alpha)))
    canvas.alpha_composite(layer)


def centred(canvas: Image.Image, text: str, y: int, f: ImageFont.FreeTypeFont, alpha: float, grad: bool = False, fill=(255, 255, 255)) -> None:
    layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    d = ImageDraw.Draw(layer)
    tw = d.textlength(text, font=f)
    if grad:
        m = Image.new("L", (W, H), 0)
        ImageDraw.Draw(m).text(((W - tw) / 2, y), text, font=f, fill=255)
        layer.paste(flare(W, H), (0, 0), m)
    else:
        d.text(((W - tw) / 2, y), text, font=f, fill=fill + (255,))
    layer.putalpha(layer.getchannel("A").point(lambda v: int(v * alpha)))
    canvas.alpha_composite(layer)


def render(name: str) -> dict:
    (line1, line2), SCENES, poster = ADS[name]
    bgs = [background(i) for i in range(len(SCENES) + 2)]
    panels = [panel(Image.open(TOUR / s[0]).convert("RGB")) for s in SCENES]
    total = INTRO + SCENE * len(SCENES) + OUTRO
    n = int(total * FPS)
    tmp = Path(tempfile.mkdtemp())
    stills = {}

    def frame(t: float) -> Image.Image:
        if t < INTRO:
            k, bg = t / INTRO, bgs[-2]
        elif t < INTRO + SCENE * len(SCENES):
            i = int((t - INTRO) // SCENE)
            k, bg = ((t - INTRO) % SCENE) / SCENE, bgs[i]
        else:
            k, bg = (t - INTRO - SCENE * len(SCENES)) / OUTRO, bgs[-1]
        ox, oy = int(k * (bg.size[0] - W)), int((1 - k) * (bg.size[1] - H) * .6)
        c = bg.crop((ox, oy, ox + W, oy + H)).convert("RGBA")
        if t < INTRO:
            logo(c, W / 2, 250, 120, ease(t / .8))
            centred(c, line1, 350, font(64, 800, 110), ease((t - .5) / .8))
            centred(c, line2, 432, font(64, 800, 110), ease((t - 1.1) / .8), grad=True)
            local = t
            end = INTRO
        elif t < INTRO + SCENE * len(SCENES):
            i = int((t - INTRO) // SCENE)
            local = (t - INTRO) % SCENE
            end = SCENE
            shot, head, sub, _ = SCENES[i]
            fr, glow = panels[i]
            e = ease(local / 1.1)
            rot = math.radians(-24 + 14 * e + 2 * k)
            cx = 880 + (1 - e) * 220 - k * 20
            sc = .78 + .08 * e + .03 * k
            place(c, glow, cx, 372, rot, sc)
            place(c, fr, cx, 372, rot, sc)
            text_block(c, head, sub, local - .15)
        else:
            local = t - INTRO - SCENE * len(SCENES)
            end = OUTRO
            logo(c, W / 2, 230, 110, ease(local / .7))
            centred(c, "Ravnir", 300, font(84, 800, 112), ease((local - .3) / .7))
            centred(c, "Self-hosted digital forensics and incident response", 410, font(28, 500), ease((local - .7) / .7), fill=(200, 205, 235))
            a = ease((local - 1.1) / .7)
            btn = Image.new("RGBA", (W, H), (0, 0, 0, 0))
            bw, bh = 420, 70
            m = Image.new("L", (W, H), 0)
            ImageDraw.Draw(m).rounded_rectangle(((W - bw) / 2, 480, (W + bw) / 2, 480 + bh), 35, fill=int(255 * a))
            btn.paste(flare(W, H), (0, 0), m)
            c.alpha_composite(btn)
            centred(c, "Start your 14-day free trial", 500, font(28, 750), a, fill=(26, 11, 5))
        fade = min(1.0, local / FADE, (end - local) / FADE)
        if fade < 1:
            c = Image.blend(Image.new("RGBA", (W, H), NIGHT + (255,)), c, max(0.0, fade))
        return c.convert("RGB")

    for f in range(n):
        t = f / FPS
        img = frame(t)
        img.save(tmp / f"f{f:05d}.png", compress_level=1)
    for i, (_, _, _, still) in enumerate(SCENES):
        if still:
            stills[still] = frame(INTRO + SCENE * i + 2.6)
    for name, img in stills.items():
        img.resize((960, 540), Image.LANCZOS).save(MEDIA / name, quality=84, optimize=True, progressive=True)
    frame(INTRO + SCENE * poster + 2.6).save(MEDIA / f"{name}-poster.jpg", quality=84, optimize=True, progressive=True)
    pat = str(tmp / "f%05d.png")
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-framerate", str(FPS), "-i", pat, "-c:v", "libx264", "-pix_fmt", "yuv420p",
                    "-crf", "27", "-preset", "slow", "-movflags", "+faststart", str(MEDIA / f"{name}.mp4")], check=True)
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-framerate", str(FPS), "-i", pat, "-c:v", "libvpx-vp9", "-crf", "44", "-b:v", "0",
                    "-row-mt", "1", "-pix_fmt", "yuv420p", str(MEDIA / f"{name}.webm")], check=True)
    for p in tmp.iterdir():
        p.unlink()
    tmp.rmdir()
    return {"film": name, "frames": n, "seconds": round(total, 1)}


def main(argv=None) -> int:
    names = (argv if argv is not None else sys.argv[1:]) or list(ADS)
    for n in names:
        if n not in ADS:
            print(f"unknown film {n!r}; choose from {', '.join(ADS)}", file=sys.stderr)
            return 2
    for n in names:
        print(render(n), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
