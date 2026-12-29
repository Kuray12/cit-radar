"""Extract the wordmark outlines from Montserrat (SIL OFL) into brand/wordmark.json."""

import json
import sys
from pathlib import Path

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont

STRETCH, TRACK = 1.16, 46
font = TTFont(sys.argv[1])
glyphs, cmap = font.getGlyphSet(), font.getBestCmap()
cap = font["OS/2"].sCapHeight
out = {"height": cap, "words": []}
x = 0.0
for word in ("CIT", "RADΛR"):
    pen = SVGPathPen(glyphs, ntos=lambda v: f"{v:.0f}")
    begin = x
    for ch in word:
        flip = ch == "Λ"  # the crossbar-less A of the reference is a mirrored V
        g = glyphs[cmap[ord("V" if flip else ch)]]
        g.draw(TransformPen(pen, (STRETCH, 0, 0, 1 if flip else -1, x, 0 if flip else cap)))
        x += g.width * STRETCH + TRACK
    out["words"].append({"path": pen.getCommands(), "from": round(begin), "to": round(x - TRACK)})
    x += 210
out["width"] = round(x - 210 - TRACK)
Path(__file__).with_name("wordmark.json").write_text(json.dumps(out), encoding="utf-8")
