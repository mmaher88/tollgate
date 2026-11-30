#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["shapely>=2.0"]
# ///
"""Draws the app icon into ios/App/AppIcon.icon: its layers and Icon Composer's manifest.

The icon is three shields of frosted glass, one inside the other, around a core of light,
over a glow. The outline is drawn once and the inner shields are even insets of it, which is
why the layers are computed here and not drawn by hand. To change the icon, change the
numbers below and run this again, then look at the artifact of the `icon` workflow: it holds
the icon as Icon Composer renders it, in every appearance.

The app draws the same shields on its Home screen. Their outlines are written from here
too, as a table of points in ios/App/Design/ShieldOutlines.swift, so that the app computes
no geometry of its own and the shield in the app is the shield of the icon.

Icon Composer's manifest format is not documented. The keys used here are ones that Icon
Composer 27.1 reads; refractivity came with iOS 27 and earlier systems ignore it.
"""
import json
from pathlib import Path

from shapely.geometry import Polygon

ICON = Path(__file__).resolve().parents[2] / "ios" / "App" / "AppIcon.icon"
OUTLINES = ICON.parent / "Design" / "ShieldOutlines.swift"

# The shield, on the 1024 point canvas.
CENTER_X, TOP, WIDTH = 512, 165, 610
CORNER = 26   # how round its corners and its point are
BAND = 58     # how much of each shield shows around the next one
# In the app the inner shields have their corners softened a little: there they carry a
# thin bright rim, which a corner as sharp as the icon's would turn into a spike.
APP_CORNERS = (16, 10)   # the middle shield's and the core's

# Glass and light. The shields are white with a breath of the background's colour.
OUTER_GLASS, MIDDLE_GLASS = "#D9F5F7", "#F0FCFC"
CORE_LIGHT = ("#FFFFFF", "#A9FFD9")                        # top to bottom
BACKGROUND = ("#12BCCB", "#0A3C96")                        # top to bottom
BACKGROUND_DARK = ("#0A4A5E", "#020C1C")
GLOW = [(0, "#9DFFD4", 0.95), (0.35, "#35DCCB", 0.8), (0.7, "#1E9BD8", 0.3), (1, "#1E9BD8", 0)]
GLOW_CENTER_Y, GLOW_RADIUS = 600, 620
REFRACTION = {"enabled": True, "strength": 0.6, "depth": 0.5}


def cubic(p0, p1, p2, p3, n=48):
    """Points along a cubic Bézier curve, without its start."""
    return [((1 - t) ** 3 * p0[0] + 3 * (1 - t) ** 2 * t * p1[0] + 3 * (1 - t) * t * t * p2[0] + t ** 3 * p3[0],
             (1 - t) ** 3 * p0[1] + 3 * (1 - t) ** 2 * t * p1[1] + 3 * (1 - t) * t * t * p2[1] + t ** 3 * p3[1])
            for t in (i / n for i in range(1, n + 1))]


HEIGHT_OVER_WIDTH = 1.15


def shield():
    """A shield with a low peak, round shoulders and a soft point, 1.15 times as high as wide."""
    # The right half, in units of half the width, from the peak down to the point.
    right = [(0, 0)]
    right += cubic((0, 0), (0.35, 0.10), (0.62, 0.17), (0.84, 0.17))
    right += cubic((0.84, 0.17), (0.93, 0.17), (1.0, 0.22), (1.0, 0.31), n=16)
    right += [(1.0, 0.95)]
    right += cubic((1.0, 0.95), (1.0, 1.62), (0.52, 2.02), (0, 2.30))
    left = [(-x, y) for x, y in reversed(right[1:-1])]
    half = WIDTH / 2
    outline = Polygon([(CENTER_X + x * half, TOP + y * half) for x, y in right + left])
    return outline.buffer(-CORNER, quad_segs=24).buffer(CORNER, quad_segs=24)


def inset(shape, distance):
    return shape.buffer(-distance, quad_segs=24, join_style="round")


def path(shape):
    points = list(shape.exterior.coords)[:-1]
    return "M" + " L".join(f"{x:.1f},{y:.1f}" for x, y in points) + " Z"


def svg(d, fill, defs=""):
    defs = f"  <defs>{defs}</defs>\n" if defs else ""
    return ('<svg xmlns="http://www.w3.org/2000/svg" width="1024" height="1024" viewBox="0 0 1024 1024">\n'
            f'{defs}  <path fill="{fill}" d="{d}"/>\n</svg>\n')


def top_to_bottom(top, bottom):
    return (f'<linearGradient id="f" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="{top}"/>'
            f'<stop offset="1" stop-color="{bottom}"/></linearGradient>')


def glow():
    """A soft light behind the shields that fades to nothing, so the background shows around it."""
    stops = "".join(f'<stop offset="{at}" stop-color="{colour}" stop-opacity="{opacity}"/>' for at, colour, opacity in GLOW)
    return svg("M0,0 H1024 V1024 H0 Z", "url(#g)",
               f'<radialGradient id="g" cx="512" cy="{GLOW_CENTER_Y}" r="{GLOW_RADIUS}" gradientUnits="userSpaceOnUse">'
               f'{stops}</radialGradient>')


def srgb(colour):
    r, g, b = (int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5))
    return f"srgb:{r:.5f},{g:.5f},{b:.5f},1.00000"


def background(top, bottom):
    return {"linear-gradient": [srgb(top), srgb(bottom)],
            "orientation": {"start": {"x": 0.5, "y": 0}, "stop": {"x": 0.5, "y": 1}}}


def group(name, image, glass=True, translucency=0.0, shadow="neutral", **more):
    """A group of one layer. Groups are listed from the front to the back."""
    layer = {"name": image.removesuffix(".svg"), "image-name": image, "glass": glass,
             "position": {"scale": 1, "translation-in-points": [0, 0]}}
    return {"name": name, "layers": [layer], "lighting": "individual",
            "shadow": {"kind": shadow, "opacity": 0.5 if glass else 0}, "specular": glass,
            "translucency": {"enabled": translucency > 0, "value": translucency}, **more}


def softened(shape, radius):
    """The shape with its outward corners rounded: what is left after taking `radius` off
    all round, grown again by as much."""
    return shape.buffer(-radius, quad_segs=24).buffer(radius, quad_segs=24)


def swift_outlines(outer):
    """The Swift table of the shields' outlines, in units of the outer shield's width, from
    the top left corner of the box the unrounded outline fills."""
    left = CENTER_X - WIDTH / 2
    shapes = {
        "outer": outer,
        "middle": softened(inset(outer, BAND), APP_CORNERS[0]),
        "core": softened(inset(outer, 2 * BAND), APP_CORNERS[1]),
    }
    lines = [
        "// Written by tooling/scripts/draw-icon.py. Do not edit: change the numbers there and run",
        "// it again.",
        "",
        "import CoreGraphics",
        "",
        "/// The outlines of the icon's three shields, as closed runs of points: x then y, in units",
        "/// of the outer shield's width, from the top left corner of the box the shield is fitted",
        f"/// into (1 wide, {HEIGHT_OVER_WIDTH} high). `ShieldShape` draws them.",
        "enum ShieldOutlines {",
    ]
    for name, shape in shapes.items():
        points = list(shape.simplify(0.05).exterior.coords)[:-1]
        numbers = [f"{(x - left) / WIDTH:.4f}, {(y - TOP) / WIDTH:.4f}" for x, y in points]
        lines.append(f"    static let {name}: [CGFloat] = [")
        lines += ["        " + ", ".join(numbers[i:i + 4]) + "," for i in range(0, len(numbers), 4)]
        lines.append("    ]")
        if name != "core":
            lines.append("")
    lines.append("}")
    return "\n".join(lines) + "\n"


def main():
    outer = shield()
    layers = {
        "core.svg": svg(path(inset(outer, 2 * BAND)), "url(#f)", top_to_bottom(*CORE_LIGHT)),
        "middle.svg": svg(path(inset(outer, BAND)), MIDDLE_GLASS),
        "outer.svg": svg(path(outer), OUTER_GLASS),
        "glow.svg": glow(),
    }
    manifest = {
        "fill-specializations": [{"value": background(*BACKGROUND)},
                                 {"appearance": "dark", "value": background(*BACKGROUND_DARK)}],
        "groups": [
            group("Core", "core.svg", shadow="layer-color"),
            group("Middle", "middle.svg", translucency=0.7, refractivity=REFRACTION),
            group("Outer", "outer.svg", translucency=0.9, refractivity=REFRACTION),
            group("Glow", "glow.svg", glass=False, shadow="none"),
        ],
        "supported-platforms": {"squares": ["iOS"]},
    }
    assets = ICON / "Assets"
    assets.mkdir(parents=True, exist_ok=True)
    for old in assets.iterdir():
        old.unlink()
    for name, text in layers.items():
        (assets / name).write_text(text)
    (ICON / "icon.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"wrote {ICON}")
    OUTLINES.write_text(swift_outlines(outer))
    print(f"wrote {OUTLINES}")


if __name__ == "__main__":
    main()
