#!/usr/bin/env python3
"""Generate a compact native Font Awesome icon atlas for the TIXSEC dashboard."""
from pathlib import Path
import struct
from PIL import ImageFont

ROOT = Path(__file__).resolve().parent.parent
FONT_PATH = Path("/usr/share/fonts/opentype/font-awesome/FontAwesome.otf")
OUTPUT = ROOT / "assets" / "fa_atlas.bin"
SIZES = [16, 20, 24]
ICONS = [
    ("shield", 0xF132),
    ("shield_check", 0xF2F5),
    ("bolt", 0xF0E7),
    ("dashboard", 0xF0E4),
    ("history", 0xF1DA),
    ("user", 0xF007),
    ("cog", 0xF013),
    ("file", 0xF15B),
    ("folder", 0xF07B),
    ("lock", 0xF023),
    ("lock_open", 0xF09C),
    ("eye", 0xF06E),
    ("eye_off", 0xF070),
    ("bell", 0xF0F3),
    ("warning", 0xF071),
    ("check", 0xF00C),
    ("times", 0xF00D),
    ("info", 0xF05A),
    ("activity", 0xF21E),
    ("chart", 0xF080),
    ("network", 0xF0E8),
    ("desktop", 0xF108),
    ("search", 0xF002),
    ("clock", 0xF017),
    ("calendar", 0xF073),
    ("refresh", 0xF021),
    ("sun", 0xF185),
    ("moon", 0xF186),
    ("key", 0xF084),
    ("terminal", 0xF120),
    ("server", 0xF233),
    ("list", 0xF03A),
    ("play", 0xF04B),
    ("pause", 0xF04C),
    ("sliders", 0xF1DE),
    ("font", 0xF031),
    ("image", 0xF03E),
    ("sign_out", 0xF08B),
]


def main() -> None:
    faces = []
    for size in SIZES:
        font = ImageFont.truetype(str(FONT_PATH), size)
        glyphs = []
        for name, codepoint in ICONS:
            mask = font.getmask(chr(codepoint), mode="L")
            width, height = mask.size
            alpha = bytes(mask)
            if len(alpha) != width * height:
                raise SystemExit(f"icon {name} size {size}: mask size mismatch")
            glyphs.append(
                {
                    "name": name,
                    "offset_x": (size - width) // 2,
                    "offset_y": (size - height) // 2,
                    "width": width,
                    "height": height,
                    "alpha": alpha,
                }
            )
        faces.append({"size": size, "glyphs": glyphs})

    header_size = 12
    face_header_size = 4
    icon_metric_size = 8
    cursor = header_size
    for face in faces:
        face["pixel_start"] = cursor + face_header_size + len(ICONS) * icon_metric_size
        pixel_cursor = face["pixel_start"]
        for glyph in face["glyphs"]:
            glyph["data_offset"] = pixel_cursor
            pixel_cursor += len(glyph["alpha"])
        cursor = pixel_cursor

    out = bytearray()
    out.extend(b"TIXICON1")
    out.extend(struct.pack("<BBBB", 1, len(faces), len(ICONS), 0))
    for face in faces:
        out.extend(struct.pack("<BBH", face["size"], len(ICONS), 0))
        for glyph in face["glyphs"]:
            out.extend(
                struct.pack(
                    "<bbBBI",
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
    print(f"Wrote {OUTPUT} ({len(out)} bytes, {len(faces)} sizes, {len(ICONS)} icons)")


if __name__ == "__main__":
    main()
