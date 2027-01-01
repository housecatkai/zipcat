//! Procedural anti-aliased SDF renderer for the ZipCat logo:
//! a geometric white housecat with pointed orange inner ears, emerald eyes,
//! a dashed green-to-orange zipper track arc, and an orange zipper-pull nose
//! on a deep indigo rounded tile.

use std::f32::consts::PI;

const BG_TOP: [f32; 3] = [0x29 as f32 / 255.0, 0x2e as f32 / 255.0, 0x45 as f32 / 255.0];
const BG_BOTTOM: [f32; 3] = [0x14 as f32 / 255.0, 0x17 as f32 / 255.0, 0x26 as f32 / 255.0];
const CAT_FILL: [f32; 3] = [0xf2 as f32 / 255.0, 0xf5 as f32 / 255.0, 0xfa as f32 / 255.0];
const ORANGE: [f32; 3] = [0xf9 as f32 / 255.0, 0x73 as f32 / 255.0, 0x16 as f32 / 255.0];
const EYE_GREEN: [f32; 3] = [0x4f as f32 / 255.0, 0xc7 as f32 / 255.0, 0x78 as f32 / 255.0];
const PUPIL_DARK: [f32; 3] = [0x14 as f32 / 255.0, 0x17 as f32 / 255.0, 0x26 as f32 / 255.0];

const HEAD_CENTER: (f32, f32) = (0.50, 0.558);
const HEAD_RX: f32 = 0.289;
const HEAD_RY: f32 = 0.238;

const LEFT_EAR: [(f32, f32); 3] = [(0.230, 0.520), (0.238, 0.211), (0.441, 0.359)];
const RIGHT_EAR: [(f32, f32); 3] = [(0.770, 0.520), (0.762, 0.211), (0.559, 0.359)];
const LEFT_INNER_EAR: [(f32, f32); 3] = [(0.270, 0.469), (0.281, 0.281), (0.398, 0.379)];
const RIGHT_INNER_EAR: [(f32, f32); 3] = [(0.730, 0.469), (0.719, 0.281), (0.602, 0.379)];

const LEFT_EYE: (f32, f32) = (0.391, 0.539);
const RIGHT_EYE: (f32, f32) = (0.609, 0.539);
const EYE_R: f32 = 0.061;
const PUPIL_RX: f32 = 0.020;
const PUPIL_RY: f32 = 0.043;

const NOSE_TRI: [(f32, f32); 3] = [(0.457, 0.621), (0.543, 0.621), (0.500, 0.680)];

const ARC_CENTER: (f32, f32) = (0.50, 0.545);
const ARC_RADIUS: f32 = 0.371;
const ARC_RING: f32 = 0.055;
const ARC_START_DEG: f32 = -140.0;
const ARC_SPAN_DEG: f32 = 100.0;

fn mix(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
    [0, 1, 2].map(|i| a[i] + (b[i] - a[i]) * t)
}

fn cover(d: f32, px: f32) -> f32 {
    (0.5 - d / px).clamp(0.0, 1.0)
}

fn rounded_rect(x: f32, y: f32, cx: f32, cy: f32, hw: f32, hh: f32, r: f32) -> f32 {
    let qx = (x - cx).abs() - (hw - r);
    let qy = (y - cy).abs() - (hh - r);
    let outside = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt();
    outside + qx.max(qy).min(0.0) - r
}

fn ellipse(x: f32, y: f32, c: (f32, f32), rx: f32, ry: f32) -> f32 {
    let nx = (x - c.0) / rx;
    let ny = (y - c.1) / ry;
    let k0 = (nx * nx + ny * ny).sqrt();
    if k0 < 1e-6 {
        return -rx.min(ry);
    }
    let gx = nx / rx;
    let gy = ny / ry;
    let k1 = (gx * gx + gy * gy).sqrt();
    k0 * (k0 - 1.0) / k1
}

fn triangle(x: f32, y: f32, pts: [(f32, f32); 3]) -> f32 {
    let [p0, p1, p2] = pts;
    let e0 = (p1.0 - p0.0, p1.1 - p0.1);
    let e1 = (p2.0 - p1.0, p2.1 - p1.1);
    let e2 = (p0.0 - p2.0, p0.1 - p2.1);

    let v0 = (x - p0.0, y - p0.1);
    let v1 = (x - p1.0, y - p1.1);
    let v2 = (x - p2.0, y - p2.1);

    let proj = |v: (f32, f32), e: (f32, f32)| {
        let t = ((v.0 * e.0 + v.1 * e.1) / (e.0 * e.0 + e.1 * e.1)).clamp(0.0, 1.0);
        let dx = v.0 - e.0 * t;
        let dy = v.1 - e.1 * t;
        dx * dx + dy * dy
    };

    let d2 = proj(v0, e0).min(proj(v1, e1)).min(proj(v2, e2));
    let s = (e0.0 * e2.1 - e0.1 * e2.0).signum();
    let c0 = s * (v0.0 * e0.1 - v0.1 * e0.0);
    let c1 = s * (v1.0 * e1.1 - v1.1 * e1.0);
    let c2 = s * (v2.0 * e2.1 - v2.1 * e2.0);
    let inside = c0.min(c1).min(c2) >= 0.0;
    if inside { -d2.sqrt() } else { d2.sqrt() }
}

fn lower_arc_position(dx: f32, dy: f32) -> Option<f32> {
    let deg = (-dy).atan2(dx).to_degrees();
    let along = (deg - ARC_START_DEG).rem_euclid(360.0);
    (along <= ARC_SPAN_DEG).then_some(along / ARC_SPAN_DEG)
}

/// Unpremultiplied RGBA buffer of the ZipCat icon at `size` x `size` pixels.
pub fn rgba(size: u32) -> Vec<u8> {
    let px = 1.0 / size as f32;
    let mut out = Vec::with_capacity((size * size * 4) as usize);

    for row in 0..size {
        for col in 0..size {
            let x = (col as f32 + 0.5) * px;
            let y = (row as f32 + 0.5) * px;

            let tile = cover(rounded_rect(x, y, 0.5, 0.5, 0.5, 0.5, 0.219), px);
            let mut color = mix(BG_TOP, BG_BOTTOM, y);

            // Dashed zipper track arc underneath chin (7 teeth)
            let (adx, ady) = (x - ARC_CENTER.0, y - ARC_CENTER.1);
            if let Some(t) = lower_arc_position(adx, ady) {
                let teeth = 7.0;
                let phase = (t * teeth).fract();
                if phase < 0.62 {
                    let adist = (adx * adx + ady * ady).sqrt();
                    let ring = (adist - ARC_RADIUS).abs() - ARC_RING * 0.48;
                    let c = cover(ring, px);
                    if c > 0.0 {
                        let lit = mix(EYE_GREEN, ORANGE, t);
                        color = mix(color, lit, c);
                    }
                }
            } else {
                // End caps of the arc
                for end_t in [0.0_f32, 1.0_f32] {
                    let a = (ARC_START_DEG + ARC_SPAN_DEG * end_t) * PI / 180.0;
                    let cx = ARC_CENTER.0 + a.cos() * ARC_RADIUS;
                    let cy = ARC_CENTER.1 - a.sin() * ARC_RADIUS;
                    let d = ((x - cx).powi(2) + (y - cy).powi(2)).sqrt() - ARC_RING * 0.48;
                    let c = cover(d, px);
                    if c > 0.0 {
                        let lit = mix(EYE_GREEN, ORANGE, end_t);
                        color = mix(color, lit, c);
                    }
                }
            }

            // Cat head & pointed ears
            let head = ellipse(x, y, HEAD_CENTER, HEAD_RX, HEAD_RY);
            let ears = triangle(x, y, LEFT_EAR).min(triangle(x, y, RIGHT_EAR)) - 0.017;
            color = mix(color, CAT_FILL, cover(head.min(ears), px));

            // Orange inner ears
            let inner =
                triangle(x, y, LEFT_INNER_EAR).min(triangle(x, y, RIGHT_INNER_EAR)) - 0.008;
            color = mix(color, ORANGE, cover(inner, px));

            // Emerald eyes + slit pupils
            let le = ((x - LEFT_EYE.0).powi(2) + (y - LEFT_EYE.1).powi(2)).sqrt() - EYE_R;
            let re = ((x - RIGHT_EYE.0).powi(2) + (y - RIGHT_EYE.1).powi(2)).sqrt() - EYE_R;
            color = mix(color, EYE_GREEN, cover(le.min(re), px));

            let lp = ellipse(x, y, LEFT_EYE, PUPIL_RX, PUPIL_RY);
            let rp = ellipse(x, y, RIGHT_EYE, PUPIL_RX, PUPIL_RY);
            color = mix(color, PUPIL_DARK, cover(lp.min(rp), px));

            // Nose triangle + hanging zipper pull tab!
            let nose = triangle(x, y, NOSE_TRI) - 0.008;
            color = mix(color, ORANGE, cover(nose, px));

            let pull = rounded_rect(x, y, 0.50, 0.718, 0.024, 0.032, 0.014);
            color = mix(color, ORANGE, cover(pull, px));
            let pull_hole = ((x - 0.50).powi(2) + (y - 0.726).powi(2)).sqrt() - 0.010;
            color = mix(color, PUPIL_DARK, cover(pull_hole, px));

            out.extend(color.map(|c| (c.clamp(0.0, 1.0) * 255.0).round() as u8));
            out.push((tile * 255.0).round() as u8);
        }
    }
    out
}

/// Multi-resolution Windows `.ico` file bytes (16..256 px).
#[allow(dead_code)]
pub fn ico() -> Vec<u8> {
    const SIZES: [u32; 7] = [16, 24, 32, 48, 64, 128, 256];
    let images: Vec<Vec<u8>> = SIZES.iter().map(|&s| bmp(s)).collect();
    let mut out = Vec::new();
    out.extend(0u16.to_le_bytes());
    out.extend(1u16.to_le_bytes());
    out.extend((SIZES.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * SIZES.len() as u32;
    for (s, img) in SIZES.iter().zip(&images) {
        let dim = if *s >= 256 { 0 } else { *s as u8 };
        out.extend([dim, dim, 0, 0]);
        out.extend(1u16.to_le_bytes());
        out.extend(32u16.to_le_bytes());
        out.extend((img.len() as u32).to_le_bytes());
        out.extend(offset.to_le_bytes());
        offset += img.len() as u32;
    }
    for img in images {
        out.extend(img);
    }
    out
}

#[allow(dead_code)]
fn bmp(size: u32) -> Vec<u8> {
    let rgba = rgba(size);
    let mask_row = size.div_ceil(32) * 4;
    let mut out = Vec::new();
    out.extend(40u32.to_le_bytes());
    out.extend((size as i32).to_le_bytes());
    out.extend((size as i32 * 2).to_le_bytes());
    out.extend(1u16.to_le_bytes());
    out.extend(32u16.to_le_bytes());
    out.extend([0u8; 24]);
    for row in (0..size).rev() {
        for col in 0..size {
            let i = ((row * size + col) * 4) as usize;
            out.extend([rgba[i + 2], rgba[i + 1], rgba[i], rgba[i + 3]]);
        }
    }
    out.extend(std::iter::repeat_n(0u8, (mask_row * size) as usize));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_zipcat_icon_and_ico() {
        let buf = rgba(64);
        assert_eq!(buf.len(), 64 * 64 * 4);
        assert_eq!(buf[3], 0, "top-left corner outside rounded rect is transparent");
        let center_alpha = buf[(32 * 64 + 32) * 4 + 3];
        assert_eq!(center_alpha, 255);

        let ico_bytes = ico();
        assert_eq!(&ico_bytes[0..4], &[0, 0, 1, 0]);
    }

    #[test]
    #[ignore = "writes assets/zipcat.ico when invoked explicitly"]
    fn write_ico_asset() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets/zipcat.ico");
        std::fs::write(path, ico()).unwrap();
    }
}
