use crate::core::error::{Error, Result};

const ATLAS_BYTES: &[u8] = include_bytes!("../../assets/roboto_atlas.bin");
const MAGIC: &[u8; 8] = b"TIXFONT1";
const FIRST_CHAR: u32 = 32;
const LAST_CHAR: u32 = 126;
const GLYPH_COUNT: usize = (LAST_CHAR - FIRST_CHAR + 1) as usize;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Glyph {
    pub advance: u16,
    pub offset_x: i8,
    pub offset_y: i8,
    pub width: u8,
    pub height: u8,
    pub data_offset: usize,
}

impl Glyph {
    pub fn alpha_len(&self) -> usize {
        self.width as usize * self.height as usize
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FontFace {
    pub bold: bool,
    pub size: u8,
    pub ascent: u8,
    pub descent: u8,
    pub line_height: u8,
    pub glyphs: Vec<Glyph>,
}

impl FontFace {
    pub fn glyph(&self, ch: char) -> Option<&Glyph> {
        let codepoint = ch as u32;
        if !(FIRST_CHAR..=LAST_CHAR).contains(&codepoint) {
            return None;
        }
        self.glyphs.get((codepoint - FIRST_CHAR) as usize)
    }
}

#[derive(Clone, Debug)]
pub struct FontAtlas {
    data: &'static [u8],
    faces: Vec<FontFace>,
}

impl FontAtlas {
    pub fn load() -> Result<Self> {
        Self::parse(ATLAS_BYTES)
    }

    pub fn parse(data: &'static [u8]) -> Result<Self> {
        if data.len() < 12 || &data[..8] != MAGIC {
            return Err(Error::lifecycle("embedded Roboto font atlas is invalid"));
        }
        if data[8] != 1 {
            return Err(Error::lifecycle(
                "embedded Roboto font atlas version is unsupported",
            ));
        }
        let face_count = data[9] as usize;
        let mut cursor = 12usize;
        let mut faces = Vec::with_capacity(face_count);
        for _ in 0..face_count {
            if cursor + 6 > data.len() {
                return Err(Error::lifecycle("Roboto font atlas face is truncated"));
            }
            let bold = match data[cursor] {
                0 => false,
                1 => true,
                _ => return Err(Error::lifecycle("Roboto font atlas weight is invalid")),
            };
            let size = data[cursor + 1];
            let ascent = data[cursor + 2];
            let descent = data[cursor + 3];
            let line_height = data[cursor + 4];
            let glyph_count = data[cursor + 5] as usize;
            if glyph_count != GLYPH_COUNT {
                return Err(Error::lifecycle(
                    "Roboto font atlas glyph count is unsupported",
                ));
            }
            cursor += 6;
            let metrics_start = cursor;
            let metrics_end = metrics_start + glyph_count * 10;
            if metrics_end > data.len() {
                return Err(Error::lifecycle("Roboto font glyph metrics are truncated"));
            }
            let mut glyphs = Vec::with_capacity(glyph_count);
            let mut next_face = metrics_end;
            for index in 0..glyph_count {
                let offset = metrics_start + index * 10;
                let advance = u16::from_le_bytes([data[offset], data[offset + 1]]);
                let offset_x = data[offset + 2] as i8;
                let offset_y = data[offset + 3] as i8;
                let width = data[offset + 4];
                let height = data[offset + 5];
                let data_offset = u32::from_le_bytes([
                    data[offset + 6],
                    data[offset + 7],
                    data[offset + 8],
                    data[offset + 9],
                ]) as usize;
                let data_end = data_offset
                    .checked_add(width as usize * height as usize)
                    .ok_or_else(|| Error::lifecycle("Roboto font glyph offset overflow"))?;
                if data_end > data.len() {
                    return Err(Error::lifecycle("Roboto font glyph bitmap is truncated"));
                }
                if data_end > next_face {
                    next_face = data_end;
                }
                glyphs.push(Glyph {
                    advance,
                    offset_x,
                    offset_y,
                    width,
                    height,
                    data_offset,
                });
            }
            cursor = next_face;
            faces.push(FontFace {
                bold,
                size,
                ascent,
                descent,
                line_height,
                glyphs,
            });
        }
        Ok(FontAtlas { data, faces })
    }

    pub fn face(&self, size: u8, bold: bool) -> Option<&FontFace> {
        self.faces
            .iter()
            .find(|face| face.size == size && face.bold == bold)
    }

    pub fn glyph_alpha(&self, glyph: &Glyph) -> &[u8] {
        let start = glyph.data_offset;
        let end = start + glyph.alpha_len();
        &self.data[start..end]
    }

    pub fn text_width(&self, text: &str, size: u8, bold: bool) -> usize {
        let Some(face) = self.face(size, bold) else {
            return 0;
        };
        text.chars()
            .filter_map(|ch| face.glyph(ch).or_else(|| face.glyph('?')))
            .map(|glyph| glyph.advance as usize)
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_roboto_atlas_loads_with_expected_faces() {
        let atlas = FontAtlas::load().expect("embedded Roboto atlas must load");
        for size in [12u8, 14, 16, 20, 26, 34] {
            assert!(atlas.face(size, false).is_some());
            assert!(atlas.face(size, true).is_some());
        }
        let face = atlas.face(16, false).unwrap();
        let glyph = face.glyph('A').unwrap();
        assert!(glyph.advance > 0);
        assert_eq!(
            atlas.glyph_alpha(glyph).len(),
            glyph.width as usize * glyph.height as usize
        );
        assert!(atlas.text_width("TIXSEC", 26, true) > 0);
    }
}
