"""Generate the PWA icons (static/*.png) with Pillow.

Derivatives are generated from assets/osint-badge-original.png when it
is present (manual binary package / local checkout). In a text-only
checkout without the original, existing valid derivatives are kept;
if none exist, a simple drawn fallback icon is generated so CI and
tests can still run. Snapshot pushes carry UTF-8 text only, so the
manual package supplies the badge original and PNG derivatives.
"""
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent

STATIC = Path(__file__).resolve().parent.parent / "static"
ORIGINAL = ROOT / "assets" / "osint-badge-original.png"
BG = (11, 15, 20)        # #0b0f14
PANEL = (17, 24, 33)
BORDER = (42, 54, 71)
RING = (77, 163, 255)
CORE = (30, 107, 240)
HANDLE = (226, 232, 240)


def draw_icon(size: int, maskable: bool = False) -> Image.Image:
    s = size * 4  # supersample, then downscale for smooth edges
    img = Image.new("RGB", (s, s), BG)
    d = ImageDraw.Draw(img)
    pad = 0 if maskable else int(s * 0.045)
    radius = 0 if maskable else int(s * 0.19)
    d.rounded_rectangle([pad, pad, s - pad, s - pad], radius=radius,
                        fill=PANEL, outline=BORDER, width=max(2, s // 128))
    # Shield outline behind the magnifier.
    shield=[(s*.50,s*.10),(s*.82,s*.22),(s*.82,s*.55),(s*.50,s*.90),(s*.18,s*.55),(s*.18,s*.22)]
    d.polygon(shield, outline=RING, width=max(3,s//90))
    # Magnifier: ring + core, handle to lower right.
    cx, cy = s * 0.44, s * 0.44
    r_out, r_in, r_core = s * 0.255, s * 0.185, s * 0.145
    d.ellipse([cx - r_out, cy - r_out, cx + r_out, cy + r_out], fill=RING)
    d.ellipse([cx - r_in, cy - r_in, cx + r_in, cy + r_in], fill=PANEL)
    d.ellipse([cx - r_core, cy - r_core, cx + r_core, cy + r_core], fill=CORE)
    hw = s * 0.045
    x0, y0 = cx + r_out * 0.72, cy + r_out * 0.72
    x1, y1 = s * 0.80, s * 0.80
    d.polygon([(x0 - hw, y0 + hw), (x0 + hw, y0 - hw),
               (x1 + hw, y1 - hw), (x1 - hw, y1 + hw)], fill=HANDLE)
    return img.resize((size, size), Image.LANCZOS)


TARGETS = [("icon-192.png", 192, False),
           ("icon-512.png", 512, False),
           ("icon-maskable-512.png", 512, True),
           ("apple-touch-icon.png", 180, True),
           ("logo-osint-512.png", 512, False),
           ("logo-osint-256.png", 256, False),
           ("logo-osint-128.png", 128, False),
           ("logo-osint-64.png", 64, False),
           ("favicon-32.png", 32, False),
           ("favicon-16.png", 16, False)]


def badge_icon(original: Image.Image, size: int, maskable: bool) -> Image.Image:
    """Resize the square badge; maskable/apple get an opaque backdrop."""
    icon = original.resize((size, size), Image.LANCZOS).convert("RGBA")
    if maskable:
        backdrop = Image.new("RGBA", (size, size), BG + (255,))
        backdrop.alpha_composite(icon)
        return backdrop
    # Circular badge: force fully transparent corners.
    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).ellipse([0, 0, size - 1, size - 1], fill=255)
    alpha = icon.getchannel("A")
    icon.putalpha(Image.composite(alpha, Image.new("L", (size, size), 0), mask))
    return icon


def save_icon(icon: Image.Image, out: Path) -> None:
    icon.save(out, optimize=True)
    if out.stat().st_size >= 150_000:
        # Detailed badge: palette quantization keeps the web derivative
        # well under the size budget without visible loss at UI sizes.
        icon.quantize(colors=256, method=Image.Quantize.FASTOCTREE).save(
            out, optimize=True)


# Regenerates the icons in static/ from the badge in assets/.
def main() -> None:
    STATIC.mkdir(parents=True, exist_ok=True)
    original = None
    if ORIGINAL.exists():
        with Image.open(ORIGINAL) as im:
            original = im.convert("RGBA").copy()
    for name, size, maskable in TARGETS:
        out = STATIC / name
        if original is not None:
            icon = badge_icon(original, size, maskable)
        elif out.exists() and 0 < out.stat().st_size < 150_000:
            print("kept", out)
            continue
        else:
            icon = draw_icon(size, maskable).convert("RGBA")
            if not maskable:
                mask = Image.new("L", (size, size), 0)
                ImageDraw.Draw(mask).ellipse(
                    [0, 0, size - 1, size - 1], fill=255)
                icon.putalpha(mask)
        save_icon(icon, out)
        print("wrote", out)


if __name__ == "__main__":
    main()
