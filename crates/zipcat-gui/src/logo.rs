//! Procedural anti-aliased SDF renderers for ZipCat's two product icons:
//! 1. `rgba(size)` / `ico()` — Main **ZipCat** application icon (Housecat face on a Zipped Folder).
//! 2. `archive_rgba(size)` / `archive_ico()` — Custom **Zipped Folder** filetype icon
//!    displayed in Windows Explorer whenever ZipCat is the default archive handler.

const BG_TOP: [f32; 3] = [0x29 as f32 / 255.0, 0x2e as f32 / 255.0, 0x45 as f32 / 255.0];
const BG_BOTTOM: [f32; 3] = [0x14 as f32 / 255.0, 0x17 as f32 / 255.0, 0x26 as f32 / 255.0];
const CAT_FILL: [f32; 3] = [0xf2 as f32 / 255.0, 0xf5 as f32 / 255.0, 0xfa as f32 / 255.0];
const ORANGE: [f32; 3] = [0xf9 as f32 / 255.0, 0x73 as f32 / 255.0, 0x16 as f32 / 255.0];
const ORANGE_DEEP: [f32; 3] = [0xb8 as f32 / 255.0, 0x4d as f32 / 255.0, 0x11 as f32 / 255.0];
const EYE_GREEN: [f32; 3] = [0x4f as f32 / 255.0, 0xc7 as f32 / 255.0, 0x78 as f32 / 255.0];
const PUPIL_DARK: [f32; 3] = [0x14 as f32 / 255.0, 0x17 as f32 / 255.0, 0x26 as f32 / 255.0];

// Housecat face geometry (same proportions as the Housecat mascot, scaled cleanly onto the folder pocket)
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

/// Unpremultiplied RGBA buffer of the main **ZipCat** application icon at `size` x `size`:
/// Housecat's signature cat face placed cleanly on a sleek Housecat Orange & Obsidian zipped folder
/// with a horizontal metallic zipper seam and orange zipper pull-tab clasp — immediately distinct
/// from TaskCat in the Windows taskbar, Start Menu, and Desktop.
pub fn rgba(size: u32) -> Vec<u8> {
    let px = 1.0 / size as f32;
    let mut out = Vec::with_capacity((size * size * 4) as usize);

    const TRACK_DARK: [f32; 3] = [0x0d as f32 / 255.0, 0x0f as f32 / 255.0, 0x18 as f32 / 255.0];
    const TOOTH_LIGHT: [f32; 3] = [0xe4 as f32 / 255.0, 0xe8 as f32 / 255.0, 0xf2 as f32 / 255.0];

    // Cat face transform: centered slightly left of the right-side zipper pull on the front pocket
    const CAT_SCALE: f32 = 0.68;
    const CAT_OX: f32 = 0.455;
    const CAT_OY: f32 = 0.640;
    let cat_px = px / CAT_SCALE;

    for row in 0..size {
        for col in 0..size {
            let x = (col as f32 + 0.5) * px;
            let y = (row as f32 + 0.5) * px;

            // 1. Zipped folder back plate + top-left tab
            let back_body = rounded_rect(x, y, 0.50, 0.52, 0.45, 0.35, 0.080);
            let back_tab = rounded_rect(x, y, 0.255, 0.21, 0.195, 0.105, 0.055);
            let back_d = back_body.min(back_tab);

            // 2. Obsidian front folder pocket
            let front_d = rounded_rect(x, y, 0.50, 0.605, 0.45, 0.295, 0.082);

            let union_d = back_d.min(front_d);
            let alpha = cover(union_d, px);
            if alpha <= 0.0 {
                out.extend([0, 0, 0, 0]);
                continue;
            }

            // Warm Housecat Orange gradient on back folder plate & tab
            let back_t = ((y - 0.10) / 0.50).clamp(0.0, 1.0);
            let mut color = mix(ORANGE, ORANGE_DEEP, back_t);

            // Crisp white document edge peeking above the front pocket
            let paper_d = rounded_rect(x, y, 0.535, 0.295, 0.355, 0.062, 0.024);
            color = mix(color, CAT_FILL, cover(paper_d, px) * 0.94);

            // Front Obsidian-slate pocket
            let front_cov = cover(front_d, px);
            if front_cov > 0.0 {
                let ft = ((y - 0.31) / 0.59).clamp(0.0, 1.0);
                let mut front_col = mix(BG_TOP, BG_BOTTOM, ft);

                // Horizontal recessed zipper channel along the top lip of the front pocket
                let track_d = rounded_rect(x, y, 0.50, 0.355, 0.44, 0.038, 0.014);
                let track_cov = cover(track_d, px);
                if track_cov > 0.0 {
                    front_col = mix(front_col, TRACK_DARK, track_cov * 0.95);
                    if (0.09..=0.80).contains(&x) {
                        let step = 0.048;
                        let idx = ((x - 0.09) / step).floor() as i32;
                        let tooth_cx = 0.09 + (idx as f32 + 0.5) * step;
                        let tooth_cy = if idx % 2 == 0 { 0.343 } else { 0.367 };
                        let tooth_d = rounded_rect(x, y, tooth_cx, tooth_cy, 0.015, 0.016, 0.005);
                        front_col = mix(front_col, TOOTH_LIGHT, cover(tooth_d, px) * 0.94);
                    }
                }

                // Zipper slider & hanging orange pull-tab clasp on the right end of the zipper
                let slider_d = rounded_rect(x, y, 0.835, 0.358, 0.044, 0.040, 0.016);
                front_col = mix(front_col, CAT_FILL, cover(slider_d, px));

                let pull_d = rounded_rect(x, y, 0.835, 0.455, 0.034, 0.064, 0.018);
                front_col = mix(front_col, ORANGE, cover(pull_d, px));

                let hole_d = ((x - 0.835).powi(2) + (y - 0.474).powi(2)).sqrt() - 0.014;
                front_col = mix(front_col, TRACK_DARK, cover(hole_d, px));

                // Signature Housecat face rendered onto the Obsidian front folder pocket
                let cx = (x - CAT_OX) / CAT_SCALE + 0.50;
                let cy = (y - CAT_OY) / CAT_SCALE + 0.558;

                let head = ellipse(cx, cy, HEAD_CENTER, HEAD_RX, HEAD_RY);
                let ears = triangle(cx, cy, LEFT_EAR).min(triangle(cx, cy, RIGHT_EAR)) - 0.017;
                front_col = mix(front_col, CAT_FILL, cover(head.min(ears), cat_px));

                let inner = triangle(cx, cy, LEFT_INNER_EAR)
                    .min(triangle(cx, cy, RIGHT_INNER_EAR))
                    - 0.008;
                front_col = mix(front_col, ORANGE, cover(inner, cat_px));

                let le = ((cx - LEFT_EYE.0).powi(2) + (cy - LEFT_EYE.1).powi(2)).sqrt() - EYE_R;
                let re = ((cx - RIGHT_EYE.0).powi(2) + (cy - RIGHT_EYE.1).powi(2)).sqrt() - EYE_R;
                front_col = mix(front_col, EYE_GREEN, cover(le.min(re), cat_px));

                let lp = ellipse(cx, cy, LEFT_EYE, PUPIL_RX, PUPIL_RY);
                let rp = ellipse(cx, cy, RIGHT_EYE, PUPIL_RX, PUPIL_RY);
                front_col = mix(front_col, PUPIL_DARK, cover(lp.min(rp), cat_px));

                let nose = triangle(cx, cy, NOSE_TRI) - 0.008;
                front_col = mix(front_col, ORANGE, cover(nose, cat_px));

                color = mix(color, front_col, front_cov);
            }

            out.extend(color.map(|c| (c.clamp(0.0, 1.0) * 255.0).round() as u8));
            out.push((alpha * 255.0).round() as u8);
        }
    }
    out
}

/// Unpremultiplied RGBA buffer of the custom **Zipped Folder** archive filetype icon:
/// - Warm orange-amber back folder plate & raised top-left folder tab
/// - Crisp white document sheet peeking from inside the folder
/// - Sleek Obsidian dark-slate front folder pocket with orange top rim highlight
/// - Vertical recessed zipper channel with interlocking metallic zipper teeth
/// - Prominent orange zipper slider & pull-tab clasp in the center.
pub fn archive_rgba(size: u32) -> Vec<u8> {
    let px = 1.0 / size as f32;
    let mut out = Vec::with_capacity((size * size * 4) as usize);

    const SLATE_TOP: [f32; 3] = [0x2a as f32 / 255.0, 0x2f as f32 / 255.0, 0x44 as f32 / 255.0];
    const SLATE_BOT: [f32; 3] = [0x17 as f32 / 255.0, 0x1a as f32 / 255.0, 0x28 as f32 / 255.0];
    const TRACK_DARK: [f32; 3] = [0x0e as f32 / 255.0, 0x10 as f32 / 255.0, 0x18 as f32 / 255.0];
    const TOOTH_LIGHT: [f32; 3] = [0xe4 as f32 / 255.0, 0xe8 as f32 / 255.0, 0xf2 as f32 / 255.0];

    for row in 0..size {
        for col in 0..size {
            let x = (col as f32 + 0.5) * px;
            let y = (row as f32 + 0.5) * px;

            // 1. Folder back plate + top-left folder tab union
            let back_body = rounded_rect(x, y, 0.50, 0.52, 0.44, 0.34, 0.075);
            let back_tab = rounded_rect(x, y, 0.255, 0.22, 0.185, 0.10, 0.055);
            let back_d = back_body.min(back_tab);

            // 2. Front folder pocket (slightly lower, wider face)
            let front_d = rounded_rect(x, y, 0.50, 0.60, 0.44, 0.29, 0.080);

            let union_d = back_d.min(front_d);
            let alpha = cover(union_d, px);
            if alpha <= 0.0 {
                out.extend([0, 0, 0, 0]);
                continue;
            }

            // Base back folder color (warm amber-orange gradient)
            let back_t = ((y - 0.12) / 0.50).clamp(0.0, 1.0);
            let mut color = mix(ORANGE, ORANGE_DEEP, back_t);

            // Crisp white paper sheet peeking out above the front pocket
            let paper_d = rounded_rect(x, y, 0.53, 0.31, 0.35, 0.07, 0.025);
            let paper_cov = cover(paper_d, px);
            if paper_cov > 0.0 {
                color = mix(color, CAT_FILL, paper_cov * 0.95);
            }

            // Front Obsidian-slate pocket
            let front_cov = cover(front_d, px);
            if front_cov > 0.0 {
                let ft = ((y - 0.31) / 0.58).clamp(0.0, 1.0);
                let mut front_col = mix(SLATE_TOP, SLATE_BOT, ft);

                // Top-edge Housecat Orange rim accent along the pocket lip (y ~ 0.31..0.345)
                let lip_d = rounded_rect(x, y, 0.50, 0.326, 0.425, 0.016, 0.010);
                front_col = mix(front_col, ORANGE, cover(lip_d, px) * 0.92);

                // Vertical recessed zipper channel down the center of the folder
                let track_d = rounded_rect(x, y, 0.50, 0.60, 0.068, 0.285, 0.020);
                let track_cov = cover(track_d, px);
                if track_cov > 0.0 {
                    front_col = mix(front_col, TRACK_DARK, track_cov);

                    // Interlocking left/right metallic zipper teeth along the channel
                    if (0.35..=0.85).contains(&y) {
                        let step = 0.048;
                        let idx = ((y - 0.35) / step).floor() as i32;
                        let tooth_cy = 0.35 + (idx as f32 + 0.5) * step;
                        let tooth_cx = if idx % 2 == 0 { 0.478 } else { 0.522 };
                        let tooth_d = rounded_rect(x, y, tooth_cx, tooth_cy, 0.032, 0.014, 0.006);
                        front_col = mix(front_col, TOOTH_LIGHT, cover(tooth_d, px) * 0.92);
                    }
                }

                // Zipper slider & hanging orange pull-tab clasp in the middle of the folder
                let slider_d = rounded_rect(x, y, 0.50, 0.535, 0.062, 0.052, 0.022);
                front_col = mix(front_col, CAT_FILL, cover(slider_d, px));

                let pull_d = rounded_rect(x, y, 0.50, 0.635, 0.048, 0.068, 0.024);
                front_col = mix(front_col, ORANGE, cover(pull_d, px));

                let hole_d = ((x - 0.50).powi(2) + (y - 0.652).powi(2)).sqrt() - 0.019;
                front_col = mix(front_col, TRACK_DARK, cover(hole_d, px));

                // Small emerald status pip on bottom-right corner of folder
                let pip_d = ((x - 0.80).powi(2) + (y - 0.77).powi(2)).sqrt() - 0.034;
                front_col = mix(front_col, EYE_GREEN, cover(pip_d, px));

                color = mix(color, front_col, front_cov);
            }

            out.extend(color.map(|c| (c.clamp(0.0, 1.0) * 255.0).round() as u8));
            out.push((alpha * 255.0).round() as u8);
        }
    }
    out
}

/// Multi-resolution Windows `.ico` file bytes for the main ZipCat app icon.
#[allow(dead_code)]
pub fn ico() -> Vec<u8> {
    encode_ico(rgba)
}

/// Multi-resolution Windows `.ico` file bytes for the Zipped Folder archive filetype icon.
#[allow(dead_code)]
pub fn archive_ico() -> Vec<u8> {
    encode_ico(archive_rgba)
}

#[allow(dead_code)]
fn encode_ico(render: fn(u32) -> Vec<u8>) -> Vec<u8> {
    const SIZES: [u32; 7] = [16, 24, 32, 48, 64, 128, 256];
    let images: Vec<Vec<u8>> = SIZES.iter().map(|&s| bmp(s, render)).collect();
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
fn bmp(size: u32, render: fn(u32) -> Vec<u8>) -> Vec<u8> {
    let rgba = render(size);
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
    fn renders_both_app_and_archive_icons() {
        let app_buf = rgba(64);
        assert_eq!(app_buf.len(), 64 * 64 * 4);
        assert_eq!(app_buf[3], 0);
        assert_eq!(app_buf[(32 * 64 + 32) * 4 + 3], 255);

        let arch_buf = archive_rgba(64);
        assert_eq!(arch_buf.len(), 64 * 64 * 4);
        assert_eq!(arch_buf[3], 0, "outside folder silhouette is transparent");
        assert_eq!(
            arch_buf[(36 * 64 + 32) * 4 + 3],
            255,
            "folder center is opaque"
        );

        assert_eq!(&ico()[0..4], &[0, 0, 1, 0]);
        assert_eq!(&archive_ico()[0..4], &[0, 0, 1, 0]);
    }

    #[test]
    #[ignore = "writes assets/zipcat.ico and assets/zipcat-archive.ico when invoked explicitly"]
    fn write_ico_assets() {
        let assets_dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets");
        std::fs::write(format!("{assets_dir}/zipcat.ico"), ico()).unwrap();
        std::fs::write(format!("{assets_dir}/zipcat-archive.ico"), archive_ico()).unwrap();
    }
}
