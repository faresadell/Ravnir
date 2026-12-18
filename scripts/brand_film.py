#!/usr/bin/env python3
"""Assemble the site's live-action brand film from its two generated parts and add the Ravnir end card.

    python3 scripts/brand_film.py PART1.mp4 PART2.mp4

The parts are 15-second live-action clips with AI-generated actors (made with Canva's video generator; they are not kept in the
repository). This script scales both to 1280x720, appends a 4-second end card drawn with the same look as scripts/promo_ad.py,
and writes site/assets/media/brand.mp4, brand.webm and brand-poster.jpg. Needs ffmpeg, Pillow, NumPy and fontTools[woff].
"""
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw

sys.path.insert(0, str(Path(__file__).resolve().parent))
import promo_ad as A  # noqa: E402  (font, colours, logo and background helpers)

END = 4.0
POSTER_AT = 5.2          # seconds into part one: both investigators at the screens


def end_card(out: Path) -> None:
    bg = A.background(0)
    n = int(END * A.FPS)
    for f in range(n):
        t = f / A.FPS
        k = t / END
        ox = int(k * (bg.size[0] - A.W))
        c = bg.crop((ox, 0, ox + A.W, A.H)).convert("RGBA")
        A.logo(c, A.W / 2, 220, 110, A.ease(t / .6))
        A.centred(c, "Ravnir", 292, A.font(84, 800, 112), A.ease((t - .2) / .6))
        A.centred(c, "Every finding, traced back to the evidence", 404, A.font(30, 560), A.ease((t - .5) / .6), fill=(200, 205, 235))
        a = A.ease((t - .9) / .6)
        btn = Image.new("RGBA", (A.W, A.H), (0, 0, 0, 0))
        m = Image.new("L", (A.W, A.H), 0)
        bw, bh = 440, 72
        ImageDraw.Draw(m).rounded_rectangle(((A.W - bw) / 2, 482, (A.W + bw) / 2, 482 + bh), 36, fill=int(255 * a))
        btn.paste(A.flare(A.W, A.H), (0, 0), m)
        c.alpha_composite(btn)
        A.centred(c, "Start your 14-day free trial", 502, A.font(29, 750), a, fill=(26, 11, 5))
        fade = min(1.0, t / .35)
        if fade < 1:
            c = Image.blend(Image.new("RGBA", (A.W, A.H), A.NIGHT + (255,)), c, fade)
        c.convert("RGB").save(out / f"e{f:04d}.png", compress_level=1)


def run(*args: str) -> None:
    subprocess.run(["ffmpeg", "-v", "error", "-y", *args], check=True)


def main(argv: list) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    p1, p2 = (Path(a) for a in argv)
    tmp = Path(tempfile.mkdtemp())
    end_card(tmp)
    run("-framerate", str(A.FPS), "-i", str(tmp / "e%04d.png"), "-f", "lavfi", "-t", str(END), "-i", "anullsrc=r=44100:cl=stereo",
        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-c:a", "aac", "-shortest", str(tmp / "end.mp4"))
    norm = f"scale={A.W}:{A.H}:force_original_aspect_ratio=increase,crop={A.W}:{A.H},fps={A.FPS},setsar=1"
    graph = (f"[0:v]{norm}[v0];[1:v]{norm}[v1];[2:v]{norm}[v2];"
             "[0:a]aresample=44100,aformat=channel_layouts=stereo[a0];[1:a]aresample=44100,aformat=channel_layouts=stereo[a1];"
             "[2:a]aresample=44100,aformat=channel_layouts=stereo[a2];"
             "[v0][a0][v1][a1][v2][a2]concat=n=3:v=1:a=1[v][a]")
    master = tmp / "master.mp4"
    run("-i", str(p1), "-i", str(p2), "-i", str(tmp / "end.mp4"), "-filter_complex", graph, "-map", "[v]", "-map", "[a]",
        "-c:v", "libx264", "-crf", "18", "-preset", "slow", "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "160k", str(master))
    media = A.MEDIA
    run("-i", str(master), "-c:v", "libx264", "-crf", "22", "-preset", "slow", "-pix_fmt", "yuv420p", "-movflags", "+faststart",
        "-c:a", "aac", "-b:a", "128k", str(media / "brand.mp4"))
    run("-i", str(master), "-c:v", "libvpx-vp9", "-crf", "34", "-b:v", "0", "-row-mt", "1", "-c:a", "libopus", "-b:a", "96k",
        str(media / "brand.webm"))
    run("-ss", str(POSTER_AT), "-i", str(master), "-frames:v", "1", "-q:v", "3", str(media / "brand-poster.jpg"))
    print("wrote", media / "brand.mp4", media / "brand.webm", media / "brand-poster.jpg")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
