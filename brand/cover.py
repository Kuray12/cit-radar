"""Draw the background of the report cover: backend/app/reports/assets/cover.jpg.

A full A4 page: a blue panel with a dotted world map, radar rings and the rays of the CLARUS logo, and a band at the foot.
The map is decoration. It marks no country, so it makes no statement about where a threat comes from.
Needs the map shapes of the frontend (npm ci). Run: python brand/cover.py
"""

import json
import math
from pathlib import Path

from PIL import Image, ImageChops, ImageDraw, ImageFilter

ROOT = Path(__file__).parent.parent
PX = 8  # pixels per millimetre, about 200 dpi
W, H = 210 * PX, 297 * PX
TOP, LEFT_END, RIGHT_END, BAND = 56, 192, 176, 275  # millimetres from the top of the page
NAVY, BLUE, SKY, YELLOW = (7, 34, 58), (0, 104, 170), (120, 205, 250), (255, 203, 49)
RADAR = (156, 104)


def land() -> list[list[tuple[float, float]]]:
    topo = json.loads((ROOT / "frontend/node_modules/world-atlas/land-110m.json").read_text())
    (sx, sy), (tx, ty) = topo["transform"]["scale"], topo["transform"]["translate"]
    arcs = []
    for arc in topo["arcs"]:
        x = y = 0
        points = []
        for dx, dy in arc:
            x, y = x + dx, y + dy
            points.append((x * sx + tx, y * sy + ty))
        arcs.append(points)
    rings = []
    for shape in topo["objects"]["land"]["geometries"]:
        for polygon in shape["arcs"] if shape["type"] == "MultiPolygon" else [shape["arcs"]]:
            rings.append([p for i in polygon[0] for p in (arcs[i] if i >= 0 else arcs[~i][::-1])])
    return rings


def mm(*values: float) -> list[float]:
    return [v * PX for v in values]


def corners(y0: float, y1: float, y2: float) -> list[float]:
    return [2 * PX * v for v in (0, y0, 210, y0, 210, y2, 0, y1)]


def circle(d: ImageDraw.ImageDraw, x: float, y: float, r: float, **style) -> None:
    d.ellipse(mm(x - r, y - r, x + r, y + r), **style)


def main() -> None:
    # blue panel, dark at the left where the title stands
    ramp = Image.linear_gradient("L").rotate(90).resize((W, H))
    ramp = ImageChops.add(ramp, Image.effect_noise((W, H), 5), offset=-128)  # no visible steps in the gradient
    panel = Image.composite(Image.new("RGB", (W, H), BLUE), Image.new("RGB", (W, H), NAVY), ramp.point(lambda v: int(255 * (v / 255) ** 1.25)))
    glow = Image.new("L", (W, H))
    circle(ImageDraw.Draw(glow), *RADAR, 46, fill=120)
    panel = Image.composite(Image.new("RGB", (W, H), (22, 150, 220)), panel, glow.filter(ImageFilter.GaussianBlur(26 * PX)))

    # dotted map, brighter towards the radar
    mask = Image.new("L", (3600, 1800))
    d = ImageDraw.Draw(mask)
    for ring in land():
        points = [ring[0]]
        for x, y in ring[1:]:  # keep a shape in one piece where it crosses 180 degrees
            points.append((x + 360 * round((points[-1][0] - x) / 360), y))
        if abs(points[-1][0] - points[0][0]) > 180:  # Antarctica runs around the pole
            continue
        for shift in (-360, 0, 360):
            d.polygon([((x + 180 + shift) * 10, (90 - y) * 10) for x, y in points], fill=255)
    dots = Image.new("L", (W, H))
    d = ImageDraw.Draw(dots)
    left, width, top, step = -8, 232, 46, 2.05
    for row in range(62):
        for col in range(116):
            x, y = left + (col + row % 2 / 2) * step, top + row * step * 0.9
            lon, lat = (x - left) / width * 360 - 180, 84 - (y - top) / width * 360
            if x < 212 and y > TOP + 2 and lat > -57 and lon < 179.5 and mask.getpixel((int((lon + 180) * 10), int((90 - lat) * 10))):
                circle(d, x, y, 0.52, fill=int(60 + 150 * max(0, 1 - math.dist((x, y), RADAR) / 95)))
    panel.paste(SKY, mask=dots)

    # radar: rings, cross and sweep
    lines = Image.new("L", (W, H))
    d = ImageDraw.Draw(lines)
    for i, r in enumerate((14, 28, 42, 56, 70)):
        circle(d, *RADAR, r, outline=120 - i * 17, width=3)
    for a in range(0, 180, 45):
        dx, dy = 70 * math.cos(math.radians(a)), 70 * math.sin(math.radians(a))
        d.line(mm(RADAR[0] - dx, RADAR[1] - dy, RADAR[0] + dx, RADAR[1] + dy), fill=38, width=2)
    sweep = Image.new("L", (W, H))
    s = ImageDraw.Draw(sweep)
    for a in range(60):
        s.pieslice(mm(RADAR[0] - 70, RADAR[1] - 70, RADAR[0] + 70, RADAR[1] + 70), -100 + a, -98.8 + a, fill=int(105 * (a / 60) ** 1.7))
    panel.paste(SKY, mask=ImageChops.lighter(lines, sweep))

    # the rays of the logo
    d = ImageDraw.Draw(panel)
    for a in range(0, 181, 30):
        for r, size in ((14, 1.9), (21, 1.45), (27.5, 1.05)):
            circle(d, RADAR[0] - r * math.cos(math.radians(a)), RADAR[1] - r * math.sin(math.radians(a)), size, fill=YELLOW)

    page = Image.new("RGB", (W * 2, H * 2), "white")
    cut = Image.new("L", (W * 2, H * 2))
    ImageDraw.Draw(page).polygon(corners(TOP, LEFT_END + 2.6, RIGHT_END + 2.6), fill=YELLOW)
    ImageDraw.Draw(cut).polygon(corners(TOP, LEFT_END, RIGHT_END), fill=255)
    page.paste(panel.resize(page.size), mask=cut)
    d = ImageDraw.Draw(page)
    d.rectangle([0, 2 * PX * BAND, 2 * W, 2 * H], fill=NAVY)
    d.rectangle([0, 2 * PX * (BAND - 1.4), 2 * W, 2 * PX * BAND], fill=YELLOW)
    page.resize((W, H), Image.Resampling.LANCZOS).save(ROOT / "backend/app/reports/assets/cover.jpg", quality=88, optimize=True, dpi=(PX * 25.4, PX * 25.4))


if __name__ == "__main__":
    main()
