"""palette.py PNG : reduces a screenshot to the fixed colors in AGENTS.md, which keeps it small"""

import sys

from PIL import Image

BACKGROUND = "171717"
COLORS = [
    "c4c4c4",
    "8a8a8a",
    "04d7d7",
    "8056ff",
    "31bb71",
    "d3e561",
    "d74e6f",
    "ed61d7",
    "ff5a54",
    "e6bf29",
    "52c12b",
]
STEPS = 5  # Shades between the background and each color, for smooth edges


def rgb(color):
    return tuple(bytes.fromhex(color))


background = rgb(BACKGROUND)
palette = {background}
for color in COLORS:
    for step in range(1, STEPS + 1):
        palette.add(
            tuple(
                round(b + (c - b) * step / STEPS)
                for b, c in zip(background, rgb(color))
            )
        )

colors = sorted(palette) + [background] * (256 - len(palette))
reference = Image.new("P", (1, 1))
reference.putpalette([channel for color in colors for channel in color])

image = Image.open(sys.argv[1]).convert("RGB")
image.quantize(palette=reference, dither=Image.Dither.NONE).convert("RGB").save(
    sys.argv[1]
)
