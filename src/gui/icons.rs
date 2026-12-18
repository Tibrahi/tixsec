use crate::core::error::{Error, Result};
use crate::gui::canvas::Canvas;

const ATLAS_BYTES: &[u8] = include_bytes!("../../assets/fa_atlas.bin");
const MAGIC: &[u8; 8] = b"TIXICON1";
const ICON_COUNT: usize = 38;

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Icon {
    Shield,
    ShieldCheck,
    Bolt,
    Dashboard,
    History,
    User,
    Cog,
    File,
    Folder,
    Lock,
    LockOpen,
    Eye,
    EyeOff,
    Bell,
    Warning,
    Check,
    Times,
    Info,
    Activity,
    Chart,
    Network,
    Desktop,
    Search,
    Clock,
    Calendar,
    Refresh,
    Sun,
    Moon,
    Key,
    Terminal,
    Server,
    List,
    Play,
    Pause,
    Sliders,
    Font,
    Image,
    SignOut,
}

impl Icon {
    pub fn index(self) -> usize {
        self as usize
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct IconGlyph {
    offset_x: i8,
    offset_y: i8,
    width: u8,
    height: u8,
    data_offset: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct IconFace {
    size: u8,
    glyphs: Vec<IconGlyph>,
}

#[derive(Clone, Debug)]
pub struct IconAtlas {
    data: &'static [u8],
    faces: Vec<IconFace>,
}

impl IconAtlas {
    pub fn load() -> Result<Self> {
        Self::parse(ATLAS_BYTES)
    }

    pub fn parse(data: &'static [u8]) -> Result<Self> {
        if data.len() < 12 || &data[..8] != MAGIC {
            return Err(Error::lifecycle(
                "embedded Font Awesome icon atlas is invalid",
            ));
        }
        if data[8] != 1 {
            return Err(Error::lifecycle(
                "embedded Font Awesome icon atlas version is unsupported",
            ));
        }
        let size_count = data[9] as usize;
        let icon_count = data[10] as usize;
        if icon_count != ICON_COUNT {
            return Err(Error::lifecycle(
                "embedded Font Awesome icon count is unsupported",
            ));
        }
        let mut cursor = 12usize;
        let mut faces = Vec::with_capacity(size_count);
        for _ in 0..size_count {
            if cursor + 4 > data.len() {
                return Err(Error::lifecycle("Font Awesome icon face is truncated"));
            }
            let size = data[cursor];
            let count = data[cursor + 1] as usize;
            if count != ICON_COUNT {
                return Err(Error::lifecycle(
                    "Font Awesome icon face has an unsupported icon count",
                ));
            }
            cursor += 4;
            let metrics_start = cursor;
            let metrics_end = metrics_start + count * 8;
            if metrics_end > data.len() {
                return Err(Error::lifecycle("Font Awesome icon metrics are truncated"));
            }
            let mut glyphs = Vec::with_capacity(count);
            let mut next_face = metrics_end;
            for index in 0..count {
                let offset = metrics_start + index * 8;
                let glyph = IconGlyph {
                    offset_x: data[offset] as i8,
                    offset_y: data[offset + 1] as i8,
                    width: data[offset + 2],
                    height: data[offset + 3],
                    data_offset: u32::from_le_bytes([
                        data[offset + 4],
                        data[offset + 5],
                        data[offset + 6],
                        data[offset + 7],
                    ]) as usize,
                };
                let end = glyph
                    .data_offset
                    .checked_add(glyph.width as usize * glyph.height as usize)
                    .ok_or_else(|| Error::lifecycle("Font Awesome icon offset overflow"))?;
                if end > data.len() {
                    return Err(Error::lifecycle("Font Awesome icon bitmap is truncated"));
                }
                if end > next_face {
                    next_face = end;
                }
                glyphs.push(glyph);
            }
            cursor = next_face;
            faces.push(IconFace { size, glyphs });
        }
        Ok(IconAtlas { data, faces })
    }

    pub fn draw(&self, canvas: &mut Canvas, x: i32, y: i32, size: u8, icon: Icon, color: u32) {
        let Some(face) = self.faces.iter().find(|face| face.size == size) else {
            return;
        };
        let Some(glyph) = face.glyphs.get(icon.index()) else {
            return;
        };
        let width = glyph.width as usize;
        let height = glyph.height as usize;
        let start = glyph.data_offset;
        let end = start + width * height;
        let alpha = &self.data[start..end];
        let base_x = x + glyph.offset_x as i32;
        let base_y = y + glyph.offset_y as i32;
        for gy in 0..height {
            for gx in 0..width {
                let coverage = alpha[gy * width + gx];
                if coverage != 0 {
                    canvas.blend_pixel(base_x + gx as i32, base_y + gy as i32, color, coverage);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_font_awesome_atlas_draws_icons() {
        let atlas = IconAtlas::load().expect("embedded Font Awesome atlas must load");
        let mut canvas = Canvas::new(64, 64);
        atlas.draw(&mut canvas, 10, 10, 24, Icon::Shield, 0xffffff);
        assert!(canvas.pixels().iter().any(|pixel| *pixel != 0));
    }
}
