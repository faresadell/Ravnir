"""Cut the real console walkthrough into the looping demo film on the website (1280x720, 30 fps).

Every product frame comes from the screen recording made by apps/web/e2e/demo.record.mjs against a real stack
(scripts/e2e_web.sh); this script only adds the background, 3D camera moves, captions and the title and end cards.
Needs numpy, Pillow, fontTools[woff] and ffmpeg.

usage: E2E_SCRIPT=$PWD/apps/web/e2e/demo.record.mjs E2E_SHOTS=out bash scripts/e2e_web.sh
       python3 scripts/demo_film.py out site/assets/media/demo-master.mp4
       (then encode demo.mp4 / demo.webm from the master as described in docs/WEBSITE.md)
"""
import json, subprocess, sys, tempfile
from pathlib import Path
import numpy as np
from PIL import Image, ImageDraw, ImageFilter, ImageFont

SRC, OUT = sys.argv[1], sys.argv[2]
W, H, FPS = 1280, 720, 30
ROOT = Path(__file__).resolve().parents[1]


def _font_file() -> str:
    """The site's Archivo variable font, unpacked from WOFF2 to a TTF that Pillow can read."""
    from fontTools.ttLib import TTFont
    out = Path(tempfile.gettempdir()) / "ravnir-archivo.ttf"
    if not out.exists():
        f = TTFont(str(ROOT / "site" / "assets" / "archivo.woff2"))
        f.flavor = None
        f.save(str(out))
    return str(out)


FONT = _font_file()
AMBER, FLAME, ROSE = (255, 177, 59), (255, 107, 53), (229, 38, 92)
NIGHT, NAVY, LINE = (5, 8, 22), (17, 26, 68), (42, 53, 102)


def font(size, wght=600, wdth=100):
    f = ImageFont.truetype(FONT, size)
    f.set_variation_by_axes([wght, wdth])
    return f


def flare(w, h, horizontal=True):
    t = np.linspace(0, 1, w if horizontal else h)[:, None]
    stops = np.array([AMBER, FLAME, ROSE], float)
    c = np.where(t < .5, stops[0] + (stops[1] - stops[0]) * (t / .5), stops[1] + (stops[2] - stops[1]) * ((t - .5) / .5))
    a = c[None, :, :] if horizontal else c[:, None, :]
    return np.broadcast_to(a, (h, w, 3)).astype(np.uint8)


# ---------- static layers ----------
yy, xx = np.mgrid[0:H, 0:W].astype(float)
bg = np.zeros((H, W, 3), float) + NIGHT
g1 = np.exp(-(((xx - 180) / 620) ** 2 + ((yy - 40) / 420) ** 2))
g2 = np.exp(-(((xx - 1180) / 520) ** 2 + ((yy - 760) / 300) ** 2))
bg += g1[..., None] * (np.array(NAVY) - NIGHT) * 1.4 + g2[..., None] * np.array([70, 26, 18]) * .9
BG = np.clip(bg, 0, 255).astype(np.uint8)

SW, SH = 1088, 680                       # the console, scaled from 1440x900
SX, SY = (W - SW) // 2, 18
R = 16
mask = Image.new("L", (SW, SH), 0)
ImageDraw.Draw(mask).rounded_rectangle((0, 0, SW - 1, SH - 1), R, fill=255)
MASK = np.asarray(mask, float)[..., None] / 255
shadow = Image.new("L", (W, H), 0)
ImageDraw.Draw(shadow).rounded_rectangle((SX - 4, SY + 14, SX + SW + 4, SY + SH + 26), R, fill=200)
SHADOW = np.asarray(shadow.filter(ImageFilter.GaussianBlur(26)), float)[..., None] / 255
border = Image.new("RGBA", (W, H), (0, 0, 0, 0))
ImageDraw.Draw(border).rounded_rectangle((SX - 1, SY - 1, SX + SW, SY + SH), R + 1, outline=LINE + (255,), width=1)
BORDER = np.asarray(border, float)
BASE = (BG * (1 - SHADOW * .85)).astype(np.uint8)


def over(dst, rgba, x=0, y=0, alpha=1.0):
    """Alpha-composite an RGBA array onto dst (float HxWx3) at (x, y)."""
    h, w = rgba.shape[:2]
    x0, y0, x1, y1 = max(x, 0), max(y, 0), min(x + w, W), min(y + h, H)
    if x0 >= x1 or y0 >= y1:
        return
    src = rgba[y0 - y:y1 - y, x0 - x:x1 - x]
    a = src[..., 3:4] / 255 * alpha
    dst[y0:y1, x0:x1] = dst[y0:y1, x0:x1] * (1 - a) + src[..., :3] * a


def caption(i, n, title, sub):
    pad, cw = 26, 560
    tf, sf, nf = font(30, 700), font(18, 420), font(15, 600)
    lines, cur = [], ""
    for wd in sub.split():
        t = (cur + " " + wd).strip()
        if sf.getlength(t) > cw - 2 * pad - 8:
            lines.append(cur); cur = wd
        else:
            cur = t
    lines.append(cur)
    ch = pad + 22 + 40 + len(lines) * 26 + pad + 6
    im = Image.new("RGBA", (cw, ch), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.rounded_rectangle((0, 0, cw - 1, ch - 1), 14, fill=(8, 12, 34, 236), outline=LINE + (255,))
    bar = Image.fromarray(flare(5, ch - 28, horizontal=False))
    im.paste(bar, (0, 14))
    d.text((pad, pad - 2), f"{i:02d} / {n:02d}", font=nf, fill=(255, 154, 107))
    d.text((pad, pad + 20), title, font=tf, fill=(240, 242, 252))
    for k, ln in enumerate(lines):
        d.text((pad, pad + 62 + k * 26), ln, font=sf, fill=(170, 177, 210))
    # chapter progress
    seg = (cw - 2 * pad) / n
    for k in range(n):
        c = (255, 107, 53, 255) if k < i else (42, 53, 102, 255)
        d.rounded_rectangle((pad + k * seg + 2, ch - 12, pad + (k + 1) * seg - 2, ch - 9), 2, fill=c)
    return np.asarray(im, float)


def logo(size):
    """The split-V mark: white left bar, flare right bar."""
    s = size / 32
    im = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    left = [(4, 6), (10.5, 6), (17.5, 26), (11, 26)]
    right = [(21.5, 6), (28, 6), (22.5, 21), (18.6, 15.7)]
    ImageDraw.Draw(im).polygon([(x * s, y * s) for x, y in left], fill=(255, 255, 255, 255))
    m = Image.new("L", (size, size), 0)
    ImageDraw.Draw(m).polygon([(x * s, y * s) for x, y in right], fill=255)
    im.paste(Image.fromarray(flare(size, size, horizontal=False)), (0, 0), m)
    return im


def card(lines, mark=True):
    im = Image.fromarray(BG).convert("RGBA")
    d = ImageDraw.Draw(im)
    total = sum(h for _, h, _, _ in lines) + (110 if mark else 0)
    y = (H - total) // 2
    if mark:
        lg = logo(84)
        im.alpha_composite(lg, ((W - 84) // 2, y))
        y += 110
    for text, h, f, fill in lines:
        tw = f.getlength(text)
        if fill == "flare":
            m = Image.new("L", (W, h + 20), 0)
            ImageDraw.Draw(m).text(((W - tw) / 2, 0), text, font=f, fill=255)
            im.paste(Image.fromarray(flare(W, h + 20)), (0, y), m)
        else:
            d.text(((W - tw) / 2, y), text, font=f, fill=fill)
        y += h
    return np.asarray(im.convert("RGB"), float)


INTRO = card([("Ravnir", 92, font(76, 800), (244, 246, 252)),
              ("Every finding, traced back to the evidence", 48, font(34, 600), "flare"),
              ("A real case, worked end to end in the Ravnir console", 30, font(20, 420), (163, 170, 203))])
OUTRO = card([("Try Ravnir free for 14 days", 74, font(56, 800), (244, 246, 252)),
              ("40% off your first year while we launch", 50, font(32, 650), "flare"),
              ("Self-hosted. Your evidence never leaves your servers.", 30, font(20, 420), (163, 170, 203))])


def coeffs(dst, src):
    A = []
    for (x, y), (u, v) in zip(dst, src):
        A.append([x, y, 1, 0, 0, 0, -u * x, -u * y]); A.append([0, 0, 0, x, y, 1, -v * x, -v * y])
    return np.linalg.solve(np.array(A, float), np.array(src, float).reshape(8)).tolist()


def project(ry, rx, scale, cx=W / 2, cy=SY + SH / 2, focal=1500.0):
    """Corners of the console plane after rotating it ry (about Y) and rx (about X), in degrees."""
    ry, rx = np.radians(ry), np.radians(rx)
    out = []
    for x, y in [(-SW / 2, -SH / 2), (SW / 2, -SH / 2), (SW / 2, SH / 2), (-SW / 2, SH / 2)]:
        x, y = x * scale, y * scale
        x1, z1 = x * np.cos(ry), x * np.sin(ry)
        y2, z2 = y * np.cos(rx) - z1 * np.sin(rx), y * np.sin(rx) + z1 * np.cos(rx)
        k = focal / (focal + z2)
        out.append((cx + x1 * k, cy + y2 * k))
    return out


SRCQ = [(0, 0), (SW, 0), (SW, SH), (0, SH)]
RMASK = mask


def place(shot, ry, rx, scale):
    """Render the console screen in 3D onto the background with a soft shadow and edge light."""
    q = project(ry, rx, scale)
    c = coeffs(q, SRCQ)
    im = Image.fromarray(shot.astype(np.uint8)).convert("RGBA")
    im.putalpha(RMASK)
    edge = ImageDraw.Draw(im)
    edge.rounded_rectangle((0, 0, SW - 1, SH - 1), R, outline=LINE + (255,), width=2)
    warped = im.transform((W, H), Image.PERSPECTIVE, c, Image.BICUBIC)
    a = warped.getchannel("A")
    sh = Image.new("L", (W, H), 0)
    sh.paste(a, (0, 22))
    sh = np.asarray(sh.filter(ImageFilter.GaussianBlur(24)), float)[..., None] / 255
    f = BG * (1 - sh * .8)
    over(f, np.asarray(warped, float))
    return f


def spin_logo(t):
    """The mark turning about its vertical axis, extruded so it reads as a solid."""
    size = 150
    lg = logo(size)
    ang = t * 2 * np.pi
    cw = abs(np.cos(ang))
    w = max(2, int(size * cw))
    face = lg.resize((w, size), Image.LANCZOS)
    im = Image.new("RGBA", (size + 40, size + 20), (0, 0, 0, 0))
    depth = int(14 * abs(np.sin(ang))) + 2
    side = np.sign(np.sin(ang)) or 1
    a = face.getchannel("A")
    for d in range(depth, 0, -1):
        layer = Image.new("RGBA", face.size, (int(90 + 60 * d / depth), int(40 + 20 * d / depth), int(40), 255))
        layer.putalpha(a)
        im.alpha_composite(layer, (int((size + 40 - w) / 2 + side * d * .9), 10))
    im.alpha_composite(face, ((size + 40 - w) // 2, 10))
    return np.asarray(im, float)

CHAPTERS = [
    ("step2", "step3", "Open a case", "Every investigation starts as a case with an owner, a status and a full audit trail."),
    ("step3", "step4", "Ingest evidence", "Files are hashed with SHA-256 as they stream in and the original is stored read-only."),
    ("step4", "step5", "Verify integrity", "Re-hash any item at any time and compare it with the hash recorded on intake."),
    ("step5", "step6", "Run an investigation", "The engine plans the tools for each evidence type and runs them confined, with versions recorded."),
    ("step6", "step7", "Review detections", "Sigma rule hits and static analysis of executables, mapped to MITRE ATT&CK."),
    ("step7", "step8", "Read the findings", "Each finding shows the evidence, the tool and the run it came from."),
    ("step8", "step9", "Follow the timeline", "Events from every evidence item, merged in one ordered timeline."),
    ("step9", "step10", "Export the report", "A self-contained report with its own SHA-256, ready to hand over."),
    ("step10", "step11", "Hunt for threats", "Run a library hunt over the case's recorded events and see exactly what was covered."),
    ("step11", "end", "Respond to the incident", "Open an incident, apply a playbook and track every response task to done."),
]
TARGET, MAXSPEED, FADE = 5.2, 4.0, int(.45 * FPS)
marks = {m["id"]: m["t"] for m in json.load(open(f"{SRC}/marks.json"))}
enc = subprocess.Popen(["ffmpeg", "-loglevel", "error", "-y", "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{W}x{H}", "-r", str(FPS),
                        "-i", "-", "-c:v", "libx264", "-crf", "23", "-preset", "slow", "-pix_fmt", "yuv420p", "-movflags", "+faststart", OUT],
                       stdin=subprocess.PIPE)
prev = None                               # last frame written, for cross-fades


def emit(f, fade_in=None):
    global prev
    enc.stdin.write(np.clip(f, 0, 255).astype(np.uint8).tobytes())
    prev = f


def ease(t):
    t = min(max(t, 0), 1)
    return 1 - (1 - t) ** 3


def hold(frame, secs):
    start = prev
    for k in range(int(secs * FPS)):
        f = frame if start is None or k >= FADE else start + (frame - start) * ease(k / FADE)
        emit(f)


INTRO_TXT = card([("Ravnir", 92, font(76, 800), (244, 246, 252)),
                  ("Every finding, traced back to the evidence", 48, font(34, 600), "flare"),
                  ("A real case, worked end to end in the Ravnir console", 30, font(20, 420), (163, 170, 203))], mark=False)
for k in range(int(3.6 * FPS)):
    t = k / FPS
    f = BG.astype(float)
    spin = spin_logo(min(t / 1.6, 1) * 1.0 if t < 1.6 else 0)
    over(f, spin, (W - spin.shape[1]) // 2, 120 - int(40 * (1 - ease(t / .8))), alpha=ease(t / .5))
    txt = INTRO_TXT.copy()
    a = ease((t - .7) / .8)
    f[300:] = f[300:] * (1 - a) + (txt[300 - 40:H - 40] if True else 0) * a
    emit(f)
for i, (a, b, title, sub) in enumerate(CHAPTERS, 1):
    t0, t1 = marks[a] + .3, marks[b]
    length = t1 - t0
    speed = min(max(length / TARGET, 1.0), MAXSPEED)
    take = min(length, TARGET * speed)
    dec = subprocess.Popen(["ffmpeg", "-loglevel", "error", "-ss", f"{t0:.3f}", "-t", f"{take:.3f}", "-i", f"{SRC}/demo.webm",
                            "-vf", f"setpts=PTS/{speed:.4f},fps={FPS},scale={SW}:{SH}:flags=lanczos", "-f", "rawvideo", "-pix_fmt", "rgb24", "-"],
                           stdout=subprocess.PIPE)
    cap = caption(i, len(CHAPTERS), title, sub)
    start, k = prev, 0
    n = int(take / speed * FPS)
    while True:
        raw = dec.stdout.read(SW * SH * 3)
        if len(raw) < SW * SH * 3:
            break
        shot = np.frombuffer(raw, np.uint8).reshape(SH, SW, 3).astype(float)
        e = ease(k / (1.5 * FPS))
        d = 1 if i % 2 else -1
        f = place(shot, ry=d * 16 * (1 - e) + d * 1.2 * e, rx=9 * (1 - e) + 1.0 * e, scale=.86 + .12 * e + .02 * (k / max(n, 1)))
        p = ease((k - 4) / 14)
        q = 1 - ease((k - (n - 12)) / 10) if n > 30 else 1
        over(f, cap, int(56 - (1 - p) * 40), H - cap.shape[0] - 34, alpha=p * q)
        if start is not None and k < FADE:
            f = start + (f - start) * ease(k / FADE)
        emit(f)
        k += 1
    dec.wait()
    # dwell on the result so it can be read
    last = prev
    for _ in range(int(.5 * FPS)):
        emit(last)
hold(OUTRO, 4.2)
start = prev
for k in range(FADE):                    # back to the intro's first frame, so the loop is seamless
    emit(start + (BG - start) * ease(k / FADE))
enc.stdin.close()
enc.wait()
print("promo written", OUT)
