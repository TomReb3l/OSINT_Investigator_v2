"""Generate the PWA icons (static/*.png) with Pillow.

The PNG icons are binary assets and are not kept in the GitHub repo
(snapshot pushes carry UTF-8 text only), so CI generates them from
this script before running tests / PyInstaller. Running it locally
recreates the same icons; existing files are overwritten.
"""
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent

STATIC = Path(__file__).resolve().parent.parent / "static"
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


def emblem_icon(size: int, maskable: bool = False):
    """Argos emblem icon from bundled original/512 logo, if present."""
    for candidate in (ROOT / "assets" / "argos-emblem-original.png",
                      STATIC / "logo-argos-512.png"):
        if candidate.exists():
            src = Image.open(candidate).convert("RGBA")
            side = min(src.size)
            src = src.crop(((src.width-side)//2, (src.height-side)//2,
                            (src.width+side)//2, (src.height+side)//2))
            if maskable:
                canvas = Image.new("RGBA", (size, size), BG + (255,))
                inner = int(size * 0.82)
                canvas.alpha_composite(src.resize((inner, inner), Image.LANCZOS),
                                       ((size-inner)//2, (size-inner)//2))
                return canvas.convert("RGB")
            icon = src.resize((size, size), Image.LANCZOS)
            mask = Image.new("L", (size, size), 0)
            ImageDraw.Draw(mask).ellipse([0, 0, size - 1, size - 1], fill=255)
            icon.putalpha(mask)
            return icon
    return None


def main() -> None:
    STATIC.mkdir(parents=True, exist_ok=True)
    targets = [("icon-192.png", 192, False),
               ("icon-512.png", 512, False),
               ("icon-maskable-512.png", 512, True),
               ("apple-touch-icon.png", 180, True),
               ("logo-argos-512.png", 512, False),
               ("logo-argos-256.png", 256, False),
               ("logo-argos-128.png", 128, False),
               ("logo-argos-64.png", 64, False),
               ("favicon-32.png", 32, False),
               ("favicon-16.png", 16, False)]
    for name, size, maskable in targets:
        existing = STATIC / name
        if existing.exists() and existing.stat().st_size < 150_000:
            try:
                with Image.open(existing) as im:
                    if im.size == (size, size):
                        print("keep", existing)
                        continue
            except Exception:
                pass
        icon = emblem_icon(size, maskable)
        if icon is None:
            icon = draw_icon(size, maskable).convert("RGBA")
            if not maskable:
                # Transparent corners for logo/favicon derivatives when the
                # binary Argos original is absent from a text-only checkout.
                mask = Image.new("L", (size, size), 0)
                ImageDraw.Draw(mask).ellipse([0, 0, size - 1, size - 1], fill=255)
                icon.putalpha(mask)
        out = STATIC / name
        icon.save(out, optimize=True)
        if out.stat().st_size >= 150_000:
            # Photographic emblem: palette quantization keeps the web
            # derivative well under the size budget without visible loss.
            icon.quantize(colors=256, method=Image.Quantize.FASTOCTREE).save(
                out, optimize=True)
        print("wrote", out)


if __name__ == "__main__":
    main()
