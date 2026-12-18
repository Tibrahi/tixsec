use crate::core::error::{Error, Result};

pub const LOGO_GIF: &[u8] = include_bytes!("../../assets/tixsec-logo-eye-key-animated.gif");

#[derive(Clone, Debug)]
pub struct GifAnimation {
    pub width: usize,
    pub height: usize,
    pub frames: Vec<Vec<u8>>,
    pub delays_ms: Vec<u16>,
}

impl GifAnimation {
    pub fn frame_at(&self, elapsed_ms: u128) -> usize {
        if self.frames.is_empty() {
            return 0;
        }
        let total: u128 = self.delays_ms.iter().map(|delay| *delay as u128).sum();
        if total == 0 {
            return 0;
        }
        let mut position = elapsed_ms % total;
        for (index, delay) in self.delays_ms.iter().enumerate() {
            let delay = *delay as u128;
            if position < delay {
                return index;
            }
            position -= delay;
        }
        self.frames.len() - 1
    }
}

pub fn decode_logo(bytes: &[u8], target_size: usize) -> Result<GifAnimation> {
    let mut reader = Reader {
        data: bytes,
        pos: 0,
    };
    let header = reader
        .take(6)
        .ok_or_else(|| Error::lifecycle("embedded GIF logo is truncated"))?;
    if header != b"GIF87a" && header != b"GIF89a" {
        return Err(Error::lifecycle("embedded logo is not a GIF file"));
    }
    let width = reader
        .u16le()
        .ok_or_else(|| Error::lifecycle("GIF logical screen width is missing"))?
        as usize;
    let height = reader
        .u16le()
        .ok_or_else(|| Error::lifecycle("GIF logical screen height is missing"))?
        as usize;
    let packed = reader
        .u8()
        .ok_or_else(|| Error::lifecycle("GIF logical screen descriptor is missing"))?;
    let _background = reader.u8();
    let _aspect = reader.u8();
    if width == 0 || height == 0 || width > 4096 || height > 4096 {
        return Err(Error::lifecycle("GIF logo dimensions are unsupported"));
    }
    let global_colors = if packed & 0x80 != 0 {
        Some(read_color_table(&mut reader, 1usize << ((packed & 7) + 1))?)
    } else {
        None
    };
    let mut canvas = vec![0u8; width * height * 4];
    let mut frames = Vec::new();
    let mut delays = Vec::new();
    let mut gce = GraphicControl::default();
    loop {
        let block = reader
            .u8()
            .ok_or_else(|| Error::lifecycle("GIF logo ended without a trailer"))?;
        match block {
            0x3b => break,
            0x21 => {
                let label = reader
                    .u8()
                    .ok_or_else(|| Error::lifecycle("GIF extension label is missing"))?;
                if label == 0xf9 {
                    let blocks = reader
                        .read_sub_blocks()
                        .ok_or_else(|| Error::lifecycle("GIF control extension is truncated"))?;
                    if blocks.len() >= 4 {
                        let flags = blocks[0];
                        gce = GraphicControl {
                            disposal: (flags >> 2) & 7,
                            transparent: (flags & 1 != 0).then_some(blocks[3]),
                            delay: u16::from_le_bytes([blocks[1], blocks[2]]),
                        };
                    }
                } else {
                    reader
                        .skip_sub_blocks()
                        .ok_or_else(|| Error::lifecycle("GIF extension is truncated"))?;
                }
            }
            0x2c => {
                let left = reader
                    .u16le()
                    .ok_or_else(|| Error::lifecycle("GIF image left offset is missing"))?
                    as usize;
                let top = reader
                    .u16le()
                    .ok_or_else(|| Error::lifecycle("GIF image top offset is missing"))?
                    as usize;
                let image_width = reader
                    .u16le()
                    .ok_or_else(|| Error::lifecycle("GIF image width is missing"))?
                    as usize;
                let image_height = reader
                    .u16le()
                    .ok_or_else(|| Error::lifecycle("GIF image height is missing"))?
                    as usize;
                let image_packed = reader
                    .u8()
                    .ok_or_else(|| Error::lifecycle("GIF image descriptor is missing"))?;
                let colors = if image_packed & 0x80 != 0 {
                    Some(read_color_table(
                        &mut reader,
                        1usize << ((image_packed & 7) + 1),
                    )?)
                } else {
                    global_colors.clone()
                }
                .ok_or_else(|| Error::lifecycle("GIF image has no color table"))?;
                let interlaced = image_packed & 0x40 != 0;
                let min_code_size = reader
                    .u8()
                    .ok_or_else(|| Error::lifecycle("GIF LZW code size is missing"))?;
                let image_data = reader
                    .read_sub_blocks()
                    .ok_or_else(|| Error::lifecycle("GIF image data is truncated"))?;
                let indices = lzw_decode(&image_data, min_code_size, image_width * image_height)?;
                let control = std::mem::take(&mut gce);
                let saved = if control.disposal == 3 {
                    Some(canvas.clone())
                } else {
                    None
                };
                let mut source_row = 0usize;
                for _ in 0..image_height {
                    let destination_y = if interlaced {
                        interlaced_row(source_row, image_height)
                    } else {
                        source_row
                    };
                    for x in 0..image_width {
                        let index = indices[source_row * image_width + x] as usize;
                        if control.transparent == Some(index as u8) {
                            continue;
                        }
                        let color = colors.get(index).copied().unwrap_or([0, 0, 0]);
                        let destination_x = left + x;
                        let destination_y = top + destination_y;
                        if destination_x < width && destination_y < height {
                            let offset = (destination_y * width + destination_x) * 4;
                            canvas[offset] = color[0];
                            canvas[offset + 1] = color[1];
                            canvas[offset + 2] = color[2];
                            canvas[offset + 3] = 255;
                        }
                    }
                    source_row += 1;
                }
                frames.push(downscale_rgba(
                    &canvas,
                    width,
                    height,
                    target_size,
                    target_size,
                ));
                let delay = control.delay.max(2) * 10;
                delays.push(delay);
                if control.disposal == 2 {
                    for y in top..(top + image_height).min(height) {
                        for x in left..(left + image_width).min(width) {
                            let offset = (y * width + x) * 4;
                            canvas[offset..offset + 4].fill(0);
                        }
                    }
                } else if control.disposal == 3 {
                    if let Some(saved) = saved {
                        canvas = saved;
                    }
                }
            }
            _ => return Err(Error::lifecycle("GIF logo contains an unsupported block")),
        }
    }
    if frames.is_empty() {
        return Err(Error::lifecycle("GIF logo contains no frames"));
    }
    Ok(GifAnimation {
        width: target_size,
        height: target_size,
        frames,
        delays_ms: delays,
    })
}

#[derive(Clone, Copy, Debug, Default)]
struct GraphicControl {
    disposal: u8,
    transparent: Option<u8>,
    delay: u16,
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn u8(&mut self) -> Option<u8> {
        let value = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(value)
    }

    fn u16le(&mut self) -> Option<u16> {
        let bytes = self.take(2)?;
        Some(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(length)?;
        if end > self.data.len() {
            return None;
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Some(slice)
    }

    fn read_sub_blocks(&mut self) -> Option<Vec<u8>> {
        let mut output = Vec::new();
        loop {
            let length = self.u8()? as usize;
            if length == 0 {
                break;
            }
            output.extend_from_slice(self.take(length)?);
        }
        Some(output)
    }

    fn skip_sub_blocks(&mut self) -> Option<()> {
        loop {
            let length = self.u8()? as usize;
            if length == 0 {
                break;
            }
            self.take(length)?;
        }
        Some(())
    }
}

fn read_color_table(reader: &mut Reader<'_>, entries: usize) -> Result<Vec<[u8; 3]>> {
    if entries == 0 || entries > 256 {
        return Err(Error::lifecycle("GIF color table size is unsupported"));
    }
    let bytes = reader
        .take(entries * 3)
        .ok_or_else(|| Error::lifecycle("GIF color table is truncated"))?;
    let mut colors = Vec::with_capacity(entries);
    for chunk in bytes.chunks_exact(3) {
        colors.push([chunk[0], chunk[1], chunk[2]]);
    }
    Ok(colors)
}

fn interlaced_row(row: usize, height: usize) -> usize {
    let passes = [(0usize, 8usize), (4, 8), (2, 4), (1, 2)];
    let mut index = 0usize;
    for (start, step) in passes {
        let mut y = start;
        while y < height {
            if index == row {
                return y;
            }
            index += 1;
            y += step;
        }
    }
    row
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buffer: u32,
    bits: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader {
            data,
            pos: 0,
            buffer: 0,
            bits: 0,
        }
    }

    fn read(&mut self, count: u32) -> Option<u16> {
        while self.bits < count {
            if self.pos >= self.data.len() {
                return None;
            }
            self.buffer |= (self.data[self.pos] as u32) << self.bits;
            self.pos += 1;
            self.bits += 8;
        }
        let mask = (1u32 << count) - 1;
        let value = (self.buffer & mask) as u16;
        self.buffer >>= count;
        self.bits -= count;
        Some(value)
    }
}

fn lzw_decode(data: &[u8], min_code_size: u8, pixel_count: usize) -> Result<Vec<u8>> {
    if !(2..=11).contains(&min_code_size) {
        return Err(Error::lifecycle("GIF LZW code size is unsupported"));
    }
    let clear_code = 1u16 << min_code_size;
    let end_code = clear_code + 1;
    let mut code_size = min_code_size as u32 + 1;
    let mut next_code = end_code + 1;
    let mut prefix = [0u16; 4096];
    let mut suffix = [0u8; 4096];
    let mut first = [0u8; 4096];
    let mut length = [0u16; 4096];
    for code in 0..clear_code {
        suffix[code as usize] = code as u8;
        first[code as usize] = code as u8;
        length[code as usize] = 1;
    }
    let mut previous: Option<u16> = None;
    let mut output = Vec::with_capacity(pixel_count);
    let mut reader = BitReader::new(data);
    while output.len() < pixel_count {
        let Some(code) = reader.read(code_size) else {
            break;
        };
        if code == clear_code {
            next_code = end_code + 1;
            code_size = min_code_size as u32 + 1;
            previous = None;
            continue;
        }
        if code == end_code {
            break;
        }
        if code > next_code {
            return Err(Error::lifecycle("GIF LZW stream contains an invalid code"));
        }
        if code == next_code {
            let previous_code = previous
                .ok_or_else(|| Error::lifecycle("GIF LZW stream starts with an invalid code"))?;
            output_code(previous_code, &prefix, &suffix, &length, &mut output);
            output.push(first[previous_code as usize]);
            if (next_code as usize) < 4096 {
                let index = next_code as usize;
                prefix[index] = previous_code;
                suffix[index] = first[previous_code as usize];
                first[index] = first[previous_code as usize];
                length[index] = length[previous_code as usize].saturating_add(1);
                next_code += 1;
            }
        } else {
            output_code(code, &prefix, &suffix, &length, &mut output);
            if let Some(previous_code) = previous {
                if (next_code as usize) < 4096 {
                    let index = next_code as usize;
                    prefix[index] = previous_code;
                    suffix[index] = first[code as usize];
                    first[index] = first[previous_code as usize];
                    length[index] = length[previous_code as usize].saturating_add(1);
                    next_code += 1;
                }
            }
        }
        previous = Some(code);
        if next_code == (1u16 << code_size) && code_size < 12 {
            code_size += 1;
        }
    }
    output.truncate(pixel_count);
    Ok(output)
}

fn output_code(
    code: u16,
    prefix: &[u16; 4096],
    suffix: &[u8; 4096],
    length: &[u16; 4096],
    output: &mut Vec<u8>,
) {
    let count = length[code as usize] as usize;
    if count == 0 {
        return;
    }
    let start = output.len();
    output.resize(start + count, 0);
    let mut current = code as usize;
    for index in (start..start + count).rev() {
        output[index] = suffix[current];
        current = prefix[current] as usize;
    }
}

fn downscale_rgba(
    source: &[u8],
    source_width: usize,
    source_height: usize,
    target_width: usize,
    target_height: usize,
) -> Vec<u8> {
    let mut output = vec![0u8; target_width * target_height * 4];
    for target_y in 0..target_height {
        let y0 = target_y * source_height / target_height;
        let y1 = ((target_y + 1) * source_height / target_height).max(y0 + 1);
        for target_x in 0..target_width {
            let x0 = target_x * source_width / target_width;
            let x1 = ((target_x + 1) * source_width / target_width).max(x0 + 1);
            let mut sum_alpha = 0u64;
            let mut sum_red = 0u64;
            let mut sum_green = 0u64;
            let mut sum_blue = 0u64;
            let mut samples = 0u64;
            for y in y0..y1.min(source_height) {
                for x in x0..x1.min(source_width) {
                    let offset = (y * source_width + x) * 4;
                    let alpha = source[offset + 3] as u64;
                    sum_alpha += alpha;
                    sum_red += source[offset] as u64 * alpha;
                    sum_green += source[offset + 1] as u64 * alpha;
                    sum_blue += source[offset + 2] as u64 * alpha;
                    samples += 1;
                }
            }
            let output_offset = (target_y * target_width + target_x) * 4;
            if samples > 0 {
                output[output_offset + 3] = (sum_alpha / samples) as u8;
            }
            if sum_alpha > 0 {
                output[output_offset] = (sum_red / sum_alpha) as u8;
                output[output_offset + 1] = (sum_green / sum_alpha) as u8;
                output[output_offset + 2] = (sum_blue / sum_alpha) as u8;
            }
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn original_animated_gif_decodes_to_animated_logo_frames() {
        let animation = decode_logo(LOGO_GIF, 64).expect("embedded TIXSEC GIF must decode");
        assert_eq!(animation.width, 64);
        assert_eq!(animation.height, 64);
        assert_eq!(animation.frames.len(), 32);
        assert_eq!(animation.delays_ms.len(), 32);
        assert!(animation.frames[0].iter().any(|byte| *byte != 0));
        assert!(animation.frames[0]
            .chunks_exact(4)
            .any(|pixel| pixel[3] == 0));
        assert_ne!(animation.frames[0], animation.frames[1]);
        assert!(animation.frame_at(0) < animation.frames.len());
        assert!(animation.frame_at(10_000) < animation.frames.len());
    }
}
