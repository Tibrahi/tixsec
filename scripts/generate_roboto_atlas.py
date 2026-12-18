#!/usr/bin/env python3
"""Generate a compact native bitmap font atlas from Google Fonts Roboto.

This is a development-time asset generator. The TIXSEC runtime embeds the
resulting atlas with include_bytes! and does not depend on Python or PIL.
"""
from pathlib import Path
import struct
from PIL import ImageFont

ROOT = Path(__file__).resolve().parent.parent
FONT_PATH = ROOT / "assets" / "fonts" / "Roboto.ttf"
OUTPUT = ROOT / "assets" / "roboto_atlas.bin"
SIZES = [12, 14, 16, 20, 26, 34]
WEIGHTS = [(0, 400), (1, 700)]
FIRST_CHAR = 32
LAST_CHAR = 126
GLYPH_COUNT = LAST_CHAR - FIRST_CHAR + 1


def main() -> None:
    faces = []
    for weight_id, weight_value in WEIGHTS:
        for size in SIZES:
            font = ImageFont.truetype(str(FONT_PATH), size)
            font.set_variation_by_axes([weight_value, 100])
            ascent, descent = font.getmetrics()
            line_height = ascent + descent
            glyphs = []
            for codepoint in range(FIRST_CHAR, LAST_CHAR + 1):
                char = chr(codepoint)
                bbox = font.getbbox(char)
                x0, y0, x1, y1 = bbox
                width = max(0, x1 - x0)
                height = max(0, y1 - y0)
                mask = font.getmask(char, mode="L")
                alpha = bytes(mask)
                if len(alpha) != width * height:
                    raise SystemExit(
                        f"glyph {char!r} size {size}: mask {len(alpha)} != {width}x{height}"
                    )
                advance = max(1, int(round(font.getlength(char))))
                glyphs.append(
                    {
                        "advance": advance,
                        "offset_x": x0,
                        "offset_y": y0,
                        "width": width,
                        "height": height,
                        "alpha": alpha,
                    }
                )
            faces.append(
                {
                    "weight": weight_id,
                    "size": size,
                    "ascent": ascent,
                    "descent": descent,
                    "line_height": line_height,
                    "glyphs": glyphs,
                }
            )

    header_size = 12
    face_header_size = 6
    glyph_metric_size = 10
    cursor = header_size
    for face in faces:
        face["pixel_start"] = cursor + face_header_size + GLYPH_COUNT * glyph_metric_size
        pixel_cursor = face["pixel_start"]
        for glyph in face["glyphs"]:
            glyph["data_offset"] = pixel_cursor
            pixel_cursor += len(glyph["alpha"])
        cursor = pixel_cursor

    out = bytearray()
    out.extend(b"TIXFONT1")
    out.extend(struct.pack("<BBH", 1, len(faces), 0))
    for face in faces:
        out.extend(
            struct.pack(
                "<BBBBBB",
                face["weight"],
                face["size"],
                min(255, face["ascent"]),
                min(255, face["descent"]),
                min(255, face["line_height"]),
                GLYPH_COUNT,
            )
        )
        for glyph in face["glyphs"]:
            if not (-128 <= glyph["offset_x"] <= 127 and -128 <= glyph["offset_y"] <= 127):
                raise SystemExit(f"glyph offset out of range: {glyph}")
            if glyph["width"] > 255 or glyph["height"] > 255:
                raise SystemExit(f"glyph bitmap too large: {glyph}")
            out.extend(
                struct.pack(
                    "<HbbBBI",
                    glyph["advance"],
                    glyph["offset_x"],
                    glyph["offset_y"],
                    glyph["width"],
                    glyph["height"],
                    glyph["data_offset"],
                )
            )
        for glyph in face["glyphs"]:
            out.extend(glyph["alpha"])

    OUTPUT.write_bytes(out)
    print(f"Wrote {OUTPUT} ({len(out)} bytes, {len(faces)} faces)")


if __name__ == "__main__":
    main()
