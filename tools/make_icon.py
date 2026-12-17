"""Genera assets/icon.png (512px) y assets/icon.ico (multitamaño) desde assets/icon.svg."""

from __future__ import annotations

import io
from pathlib import Path

import resvg_py
from PIL import Image

REPO_ROOT = Path(__file__).resolve().parent.parent
ASSETS_DIR = REPO_ROOT / "assets"
SVG_PATH = ASSETS_DIR / "icon.svg"
PNG_PATH = ASSETS_DIR / "icon.png"
ICO_PATH = ASSETS_DIR / "icon.ico"

ICO_SIZES: tuple[int, ...] = (16, 20, 24, 32, 40, 48, 64, 128, 256)

# Versión simplificada y con trazos más gruesos para tamaños pequeños (<= 24px),
# manteniendo exactamente la misma paleta e identidad visual que assets/icon.svg.
SMALL_ICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512">
  <defs>
    <linearGradient id="bgGrad" x1="0.12" y1="0.06" x2="0.88" y2="0.96">
      <stop offset="0%" stop-color="#4A8FF7"/>
      <stop offset="52%" stop-color="#1A73E8"/>
      <stop offset="100%" stop-color="#114BB5"/>
    </linearGradient>
  </defs>
  <rect x="8" y="8" width="496" height="496" rx="116" ry="116" fill="url(#bgGrad)"/>
  <g transform="translate(0, 12)">
    <!-- Arco Wi-Fi único y grueso para máxima legibilidad a 16-24px -->
    <path d="M 152 146 A 140 140 0 0 1 360 146"
          fill="none" stroke="#DCEBFF" stroke-width="38" stroke-linecap="round"/>
    <!-- Enlaces de topología reforzados -->
    <line x1="256" y1="226" x2="140" y2="366"
          stroke="#FFFFFF" stroke-width="38" stroke-linecap="round"/>
    <line x1="256" y1="226" x2="372" y2="366"
          stroke="#FFFFFF" stroke-width="38" stroke-linecap="round"/>
    <line x1="140" y1="366" x2="372" y2="366"
          stroke="#DCEBFF" stroke-width="34" stroke-linecap="round"/>
    <!-- Tres nodos sólidos de alto contraste -->
    <circle cx="256" cy="226" r="52" fill="#FFFFFF"/>
    <circle cx="256" cy="226" r="18" fill="#1A73E8"/>
    <circle cx="140" cy="366" r="46" fill="#FFFFFF"/>
    <circle cx="372" cy="366" r="46" fill="#FFFFFF"/>
  </g>
</svg>
"""


def _render_svg(svg_text: str, size: int) -> Image.Image:
    # Supersampling 2x para bordes suaves y nítidos al reducir a tamaños pequeños
    render_size = size * 2 if size <= 64 else size
    png_bytes = resvg_py.svg_to_bytes(
        svg_string=svg_text,
        width=render_size,
        height=render_size,
    )
    img = Image.open(io.BytesIO(png_bytes)).convert("RGBA")
    if img.size != (size, size):
        img = img.resize((size, size), Image.Resampling.LANCZOS)
    return img


def generate_icons() -> None:
    if not SVG_PATH.is_file():
        raise FileNotFoundError(f"No se encontró {SVG_PATH}")

    main_svg = SVG_PATH.read_text(encoding="utf-8")

    # 1. PNG principal de 512x512 optimizado
    png_512 = _render_svg(main_svg, 512)
    png_512.save(PNG_PATH, format="PNG", optimize=True)

    # 2. ICO multitamaño con frames individuales (simplificado para <= 24px)
    frames: list[Image.Image] = []
    for sz in ICO_SIZES:
        svg_src = SMALL_ICON_SVG if sz <= 24 else main_svg
        frames.append(_render_svg(svg_src, sz))

    # Pillow requiere pasar la imagen de mayor tamaño como base y append_images para conservar
    # cada frame personalizado en vez de reescalar solo el primero.
    frames_desc = sorted(frames, key=lambda im: im.width, reverse=True)
    primary = frames_desc[0]
    others = frames_desc[1:]
    primary.save(
        ICO_PATH,
        format="ICO",
        append_images=others,
        sizes=[(im.width, im.height) for im in frames_desc],
    )

    print(f"Generado: {PNG_PATH} ({PNG_PATH.stat().st_size:,} bytes)")
    print(f"Generado: {ICO_PATH} ({ICO_PATH.stat().st_size:,} bytes) -> tamaños {ICO_SIZES}")


if __name__ == "__main__":
    generate_icons()
