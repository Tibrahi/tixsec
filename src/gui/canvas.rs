use crate::gui::font::FontAtlas;

#[derive(Clone, Debug)]
pub struct Canvas {
    width: usize,
    height: usize,
    pixels: Vec<u32>,
    clip: Option<(i32, i32, i32, i32)>,
}

impl Canvas {
    pub fn new(width: usize, height: usize) -> Self {
        Canvas {
            width,
            height,
            pixels: vec![0; width * height],
            clip: None,
        }
    }

    pub fn set_clip(&mut self, x: i32, y: i32, width: i32, height: i32) {
        let x0 = x.max(0);
        let y0 = y.max(0);
        let x1 = (x + width).min(self.width as i32);
        let y1 = (y + height).min(self.height as i32);
        if x0 >= x1 || y0 >= y1 {
            self.clip = Some((0, 0, 0, 0));
        } else {
            self.clip = Some((x0, y0, x1, y1));
        }
    }

    pub fn clear_clip(&mut self) {
        self.clip = None;
    }

    pub fn width(&self) -> usize {
        self.width
    }

    pub fn height(&self) -> usize {
        self.height
    }

    pub fn pixels(&self) -> &[u32] {
        &self.pixels
    }

    pub fn clear(&mut self, color: u32) {
        self.pixels.fill(color & 0x00ff_ffff);
    }

    pub fn fill_rect(&mut self, x: i32, y: i32, width: i32, height: i32, color: u32) {
        self.fill_rect_alpha(x, y, width, height, color, 255);
    }

    pub fn fill_rect_alpha(
        &mut self,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        color: u32,
        alpha: u8,
    ) {
        if width <= 0 || height <= 0 || alpha == 0 {
            return;
        }
        let mut x0 = x.max(0);
        let mut y0 = y.max(0);
        let mut x1 = (x + width).min(self.width as i32).max(0);
        let mut y1 = (y + height).min(self.height as i32).max(0);
        if let Some((cx0, cy0, cx1, cy1)) = self.clip {
            x0 = x0.max(cx0);
            y0 = y0.max(cy0);
            x1 = x1.min(cx1);
            y1 = y1.min(cy1);
        }
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let x0 = x0 as usize;
        let y0 = y0 as usize;
        let x1 = x1 as usize;
        let y1 = y1 as usize;
        for py in y0..y1 {
            let row = py * self.width;
            for px in x0..x1 {
                let index = row + px;
                if alpha == 255 {
                    self.pixels[index] = color & 0x00ff_ffff;
                } else {
                    self.pixels[index] = blend_color(color, self.pixels[index], alpha);
                }
            }
        }
    }

    pub fn blend_pixel(&mut self, x: i32, y: i32, color: u32, alpha: u8) {
        if alpha == 0 || x < 0 || y < 0 || x >= self.width as i32 || y >= self.height as i32 {
            return;
        }
        if let Some((cx0, cy0, cx1, cy1)) = self.clip {
            if x < cx0 || y < cy0 || x >= cx1 || y >= cy1 {
                return;
            }
        }
        let index = y as usize * self.width + x as usize;
        self.pixels[index] = blend_color(color, self.pixels[index], alpha);
    }

    pub fn fill_vertical_gradient(
        &mut self,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        top: u32,
        bottom: u32,
    ) {
        if width <= 0 || height <= 1 {
            return;
        }
        for row in 0..height {
            let mix = ((row as f32 / (height - 1) as f32) * 255.0).round() as u8;
            let color = blend_color(bottom, top, mix);
            self.fill_rect(x, y + row, width, 1, color);
        }
    }

    pub fn draw_arc(
        &mut self,
        center_x: i32,
        center_y: i32,
        radius: i32,
        thickness: i32,
        start_deg: f32,
        end_deg: f32,
        color: u32,
    ) {
        if radius <= 0 || thickness <= 0 || end_deg <= start_deg {
            return;
        }
        let outer = radius as f32;
        let inner = (radius - thickness).max(0) as f32;
        let start = start_deg.rem_euclid(360.0);
        let sweep = (end_deg - start_deg).min(360.0);
        let pad = 1;
        for y in (center_y - radius - pad)..=(center_y + radius + pad) {
            for x in (center_x - radius - pad)..=(center_x + radius + pad) {
                let dx = (x as f32 + 0.5) - (center_x as f32 + 0.5);
                let dy = (y as f32 + 0.5) - (center_y as f32 + 0.5);
                let distance = (dx * dx + dy * dy).sqrt();
                let outer_coverage = (outer - distance + 0.5).clamp(0.0, 1.0);
                let inner_coverage = (distance - inner + 0.5).clamp(0.0, 1.0);
                let radial = outer_coverage * inner_coverage;
                if radial <= 0.0 {
                    continue;
                }
                let angle = dy.atan2(dx).to_degrees().rem_euclid(360.0);
                let relative = (angle - start).rem_euclid(360.0);
                if relative <= sweep {
                    let edge = ((sweep - relative).min(relative) + 0.5).clamp(0.0, 1.0);
                    let coverage = radial * if sweep >= 360.0 { 1.0 } else { edge };
                    if coverage > 0.0 {
                        self.blend_pixel(x, y, color, (coverage * 255.0).round() as u8);
                    }
                }
            }
        }
    }

    pub fn draw_rgba_scaled(
        &mut self,
        x: i32,
        y: i32,
        dst_width: usize,
        dst_height: usize,
        src_width: usize,
        src_height: usize,
        rgba: &[u8],
    ) {
        if dst_width == 0 || dst_height == 0 || src_width == 0 || src_height == 0 {
            return;
        }
        if rgba.len() != src_width * src_height * 4 {
            return;
        }
        for py in 0..dst_height {
            let sy = (py * src_height / dst_height).min(src_height - 1);
            for px in 0..dst_width {
                let sx = (px * src_width / dst_width).min(src_width - 1);
                let index = (sy * src_width + sx) * 4;
                let alpha = rgba[index + 3];
                if alpha == 0 {
                    continue;
                }
                let color = ((rgba[index] as u32) << 16)
                    | ((rgba[index + 1] as u32) << 8)
                    | rgba[index + 2] as u32;
                self.blend_pixel(x + px as i32, y + py as i32, color, alpha);
            }
        }
    }

    pub fn draw_ring(
        &mut self,
        center_x: i32,
        center_y: i32,
        radius: i32,
        thickness: i32,
        color: u32,
    ) {
        if radius <= 0 || thickness <= 0 {
            return;
        }
        let outer = radius as f32;
        let inner = (radius - thickness).max(0) as f32;
        for y in (center_y - radius - 1)..=(center_y + radius + 1) {
            for x in (center_x - radius - 1)..=(center_x + radius + 1) {
                let dx = (x as f32 + 0.5) - (center_x as f32 + 0.5);
                let dy = (y as f32 + 0.5) - (center_y as f32 + 0.5);
                let distance = (dx * dx + dy * dy).sqrt();
                let outer_coverage = (outer - distance + 0.5).clamp(0.0, 1.0);
                let inner_coverage = (distance - inner + 0.5).clamp(0.0, 1.0);
                let coverage = outer_coverage * inner_coverage;
                if coverage > 0.0 {
                    self.blend_pixel(x, y, color, (coverage * 255.0).round() as u8);
                }
            }
        }
    }

    pub fn fill_rounded_rect(
        &mut self,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        radius: i32,
        color: u32,
    ) {
        self.blend_rounded_rect(x, y, width, height, radius, color, 255);
    }

    pub fn blend_rounded_rect(
        &mut self,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        radius: i32,
        color: u32,
        alpha: u8,
    ) {
        if width <= 0 || height <= 0 || alpha == 0 {
            return;
        }
        let radius = radius.max(0).min(width / 2).min(height / 2);
        if radius == 0 {
            self.fill_rect_alpha(x, y, width, height, color, alpha);
            return;
        }
        let center_width = width - radius * 2;
        let center_height = height - radius * 2;
        if center_width > 0 {
            self.fill_rect_alpha(x + radius, y, center_width, radius, color, alpha);
            self.fill_rect_alpha(
                x + radius,
                y + height - radius,
                center_width,
                radius,
                color,
                alpha,
            );
        }
        if center_height > 0 {
            self.fill_rect_alpha(x, y + radius, radius, center_height, color, alpha);
            self.fill_rect_alpha(
                x + width - radius,
                y + radius,
                radius,
                center_height,
                color,
                alpha,
            );
        }
        if center_width > 0 && center_height > 0 {
            self.fill_rect_alpha(
                x + radius,
                y + radius,
                center_width,
                center_height,
                color,
                alpha,
            );
        }
        let radius_f = radius as f32;
        let base_alpha = alpha as f32 / 255.0;
        for dy in 0..radius {
            for dx in 0..radius {
                let px = dx as f32 + 0.5;
                let py = dy as f32 + 0.5;
                let distance = ((radius_f - px).powi(2) + (radius_f - py).powi(2)).sqrt();
                let coverage = (radius_f - distance + 0.5).clamp(0.0, 1.0) * base_alpha;
                if coverage <= 0.0 {
                    continue;
                }
                let corner_alpha = (coverage * 255.0).round() as u8;
                self.blend_pixel(x + dx, y + dy, color, corner_alpha);
                self.blend_pixel(x + width - 1 - dx, y + dy, color, corner_alpha);
                self.blend_pixel(x + dx, y + height - 1 - dy, color, corner_alpha);
                self.blend_pixel(x + width - 1 - dx, y + height - 1 - dy, color, corner_alpha);
            }
        }
    }

    pub fn stroke_rounded_rect(
        &mut self,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        radius: i32,
        border: u32,
        fill: u32,
    ) {
        self.fill_rounded_rect(x, y, width, height, radius, border);
        if width > 2 && height > 2 {
            self.fill_rounded_rect(
                x + 1,
                y + 1,
                width - 2,
                height - 2,
                (radius - 1).max(0),
                fill,
            );
        }
    }

    pub fn draw_text(
        &mut self,
        atlas: &FontAtlas,
        x: i32,
        y: i32,
        text: &str,
        size: u8,
        bold: bool,
        color: u32,
    ) {
        let Some(face) = atlas.face(size, bold) else {
            return;
        };
        let mut pen_x = x;
        for ch in text.chars() {
            let glyph = face.glyph(ch).or_else(|| face.glyph('?'));
            let Some(glyph) = glyph else {
                continue;
            };
            let alpha = atlas.glyph_alpha(glyph);
            let glyph_x = pen_x + glyph.offset_x as i32;
            let glyph_y = y + glyph.offset_y as i32;
            let glyph_width = glyph.width as usize;
            let glyph_height = glyph.height as usize;
            for gy in 0..glyph_height {
                for gx in 0..glyph_width {
                    let coverage = alpha[gy * glyph_width + gx];
                    if coverage != 0 {
                        self.blend_pixel(glyph_x + gx as i32, glyph_y + gy as i32, color, coverage);
                    }
                }
            }
            pen_x += glyph.advance as i32;
        }
    }

    pub fn draw_text_right(
        &mut self,
        atlas: &FontAtlas,
        right_x: i32,
        y: i32,
        text: &str,
        size: u8,
        bold: bool,
        color: u32,
    ) {
        let width = atlas.text_width(text, size, bold) as i32;
        self.draw_text(atlas, right_x - width, y, text, size, bold, color);
    }
}

pub fn blend_color(foreground: u32, background: u32, alpha: u8) -> u32 {
    if alpha == 255 {
        return foreground & 0x00ff_ffff;
    }
    if alpha == 0 {
        return background & 0x00ff_ffff;
    }
    let alpha = alpha as u32;
    let inverse = 255 - alpha;
    let fr = (foreground >> 16) & 0xff;
    let fg = (foreground >> 8) & 0xff;
    let fb = foreground & 0xff;
    let br = (background >> 16) & 0xff;
    let bg = (background >> 8) & 0xff;
    let bb = background & 0xff;
    let r = (fr * alpha + br * inverse) / 255;
    let g = (fg * alpha + bg * inverse) / 255;
    let b = (fb * alpha + bb * inverse) / 255;
    (r << 16) | (g << 8) | b
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::font::FontAtlas;

    #[test]
    fn rounded_rect_fills_center_and_rounds_corners() {
        let mut canvas = Canvas::new(100, 100);
        canvas.fill_rounded_rect(10, 10, 80, 80, 12, 0x123456);
        assert_eq!(canvas.pixels[50 * 100 + 50], 0x123456);
        assert_eq!(canvas.pixels[10 * 100 + 10], 0);
    }

    #[test]
    fn text_rendering_writes_roboto_pixels() {
        let atlas = FontAtlas::load().unwrap();
        let mut canvas = Canvas::new(200, 80);
        canvas.draw_text(&atlas, 10, 10, "TIXSEC", 26, true, 0xffffff);
        assert!(canvas.pixels.iter().any(|pixel| *pixel != 0));
    }

    #[test]
    fn clipping_restricts_rect_and_pixel_writes() {
        let mut canvas = Canvas::new(100, 100);
        canvas.set_clip(20, 20, 30, 30);
        canvas.fill_rect(0, 0, 100, 100, 0xff0000);
        assert_eq!(canvas.pixels[10 * 100 + 10], 0);
        assert_eq!(canvas.pixels[25 * 100 + 25], 0xff0000);
        assert_eq!(canvas.pixels[60 * 100 + 60], 0);
        canvas.clear_clip();
        canvas.fill_rect(0, 0, 100, 100, 0x00ff00);
        assert_eq!(canvas.pixels[10 * 100 + 10], 0x00ff00);
    }

    #[test]
    fn arc_draws_ring_segment() {
        let mut canvas = Canvas::new(80, 80);
        canvas.draw_arc(40, 40, 30, 8, 0.0, 90.0, 0x22d3ee);
        assert!(canvas.pixels[40 * 80 + 65] != 0);
        assert_eq!(canvas.pixels[40 * 80 + 15], 0);
    }
}
