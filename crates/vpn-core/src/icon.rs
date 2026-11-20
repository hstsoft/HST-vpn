//! The app icon, drawn in code: a rounded square with a white padlock.
//! The build scripts include this file to embed vpn.ico, the GUI draws state colored versions.

/// default icon color (Windows 11 default accent)
pub const BLUE: [u8; 3] = [0x00, 0x67, 0xc0];
pub const GREEN: [u8; 3] = [0x10, 0x7c, 0x10];
pub const GRAY: [u8; 3] = [0x6e, 0x6e, 0x6e];
pub const AMBER: [u8; 3] = [0xc2, 0x7c, 0x0e];

/// signed distance to a rounded rectangle (negative inside)
fn rounded_rect(p: (f32, f32), c: (f32, f32), half: (f32, f32), r: f32) -> f32 {
    let qx = (p.0 - c.0).abs() - (half.0 - r);
    let qy = (p.1 - c.1).abs() - (half.1 - r);
    let outside = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt();
    outside + qx.max(qy).min(0.0) - r
}

/// RGBA pixels, unpremultiplied alpha
pub fn rgba(size: u32, bg: [u8; 3]) -> Vec<u8> {
    let s = size as f32;
    let cover = |d: f32| (0.5 - d * s).clamp(0.0, 1.0);
    let mut out = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let p = ((x as f32 + 0.5) / s, (y as f32 + 0.5) / s);
            let back = cover(rounded_rect(p, (0.5, 0.5), (0.48, 0.48), 0.2));
            let body = rounded_rect(p, (0.5, 0.64), (0.25, 0.19), 0.05);
            // shackle: upper half of a ring, its legs end inside the body
            let (cx, cy, radius, width) = (0.5, 0.45, 0.145, 0.075);
            let ring = if p.1 <= cy {
                (((p.0 - cx).powi(2) + (p.1 - cy).powi(2)).sqrt() - radius).abs() - width / 2.0
            } else {
                ((p.0 - cx).abs() - radius).abs() - width / 2.0
            };
            let mut lock = cover(body.min(if p.1 <= 0.64 { ring } else { 1.0 }));
            if size >= 32 {
                let hole = ((p.0 - 0.5).powi(2) + (p.1 - 0.61).powi(2)).sqrt() - 0.045;
                let slot = rounded_rect(p, (0.5, 0.68), (0.02, 0.06), 0.01);
                lock *= 1.0 - cover(hole.min(slot));
            }
            for ch in bg {
                out.push((ch as f32 + (255.0 - ch as f32) * lock).round() as u8);
            }
            out.push((back * 255.0).round() as u8);
        }
    }
    out
}

/// resource script for rc.exe: icon + version info shown in Explorer's file properties
pub fn resource_script(ico: &str, description: &str, file: &str, version: &str) -> String {
    let mut nums: Vec<&str> = version.split('.').collect();
    nums.resize(4, "0");
    let v = nums.join(",");
    let ico = ico.replace('\\', "\\\\");
    format!(
        "1 ICON \"{ico}\"\n\
         1 VERSIONINFO\nFILEVERSION {v}\nPRODUCTVERSION {v}\nFILEOS 0x40004\nFILETYPE 0x1\nBEGIN\n\
         BLOCK \"StringFileInfo\"\nBEGIN\nBLOCK \"040904B0\"\nBEGIN\n\
         VALUE \"FileDescription\", \"{description}\"\nVALUE \"FileVersion\", \"{version}\"\n\
         VALUE \"ProductName\", \"HST-vpn\"\nVALUE \"ProductVersion\", \"{version}\"\n\
         VALUE \"OriginalFilename\", \"{file}\"\nVALUE \"InternalName\", \"{file}\"\nEND\nEND\n\
         BLOCK \"VarFileInfo\"\nBEGIN\nVALUE \"Translation\", 0x409, 1200\nEND\nEND\n"
    )
}

/// one 32 bit icon image as stored in .ico files and read by CreateIconFromResourceEx
pub fn dib(n: u32, bg: [u8; 3]) -> Vec<u8> {
    let px = rgba(n, bg);
    let mask_row = n.div_ceil(32) * 4;
    let mut img = Vec::new();
    for v in [40u32, n, n * 2] {
        img.extend_from_slice(&v.to_le_bytes());
    }
    img.extend_from_slice(&1u16.to_le_bytes());
    img.extend_from_slice(&32u16.to_le_bytes());
    for v in [0u32, n * n * 4 + mask_row * n, 0, 0, 0, 0] {
        img.extend_from_slice(&v.to_le_bytes());
    }
    // bottom-up BGRA rows
    for y in (0..n).rev() {
        for x in 0..n {
            let i = ((y * n + x) * 4) as usize;
            img.extend_from_slice(&[px[i + 2], px[i + 1], px[i], px[i + 3]]);
        }
    }
    // AND mask unused with alpha, all zero
    img.extend(std::iter::repeat_n(0u8, (mask_row * n) as usize));
    img
}

/// .ico file with the given sizes
pub fn ico(sizes: &[u32], bg: [u8; 3]) -> Vec<u8> {
    let images: Vec<Vec<u8>> = sizes.iter().map(|&n| dib(n, bg)).collect();
    let mut out = Vec::new();
    out.extend_from_slice(&[0, 0, 1, 0]);
    out.extend_from_slice(&(sizes.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * sizes.len() as u32;
    for (&n, img) in sizes.iter().zip(&images) {
        let dim = if n >= 256 { 0 } else { n as u8 };
        out.extend_from_slice(&[dim, dim, 0, 0]);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&32u16.to_le_bytes());
        out.extend_from_slice(&(img.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += img.len() as u32;
    }
    for img in images {
        out.extend_from_slice(&img);
    }
    out
}
