//! The icon, drawn in code so the repository needs no binary files.

use eframe::egui::IconData;

pub fn shield(size: usize) -> IconData {
    let mut rgba = Vec::with_capacity(size * size * 4);
    for y in 0..size {
        for x in 0..size {
            // Four samples per pixel for smooth edges.
            let (mut shield, mut check) = (0u32, 0u32);
            for (dx, dy) in [(0.25, 0.25), (0.75, 0.25), (0.25, 0.75), (0.75, 0.75)] {
                let px = (x as f32 + dx) / size as f32 * 2.0 - 1.0;
                let py = (y as f32 + dy) / size as f32 * 2.0 - 1.0;
                shield += u32::from(in_shield(px, py));
                check += u32::from(in_shield(px, py) && in_check(px, py));
            }
            let mix = |a: u32, b: u32| ((a * (4 - check) + b * check) / 4) as u8;
            rgba.extend([mix(38, 255), mix(110, 255), mix(120, 255), (shield * 255 / 4) as u8]);
        }
    }
    IconData { rgba, width: size as u32, height: size as u32 }
}

/// Coordinates go from -1 to 1, with y pointing down.
fn in_shield(x: f32, y: f32) -> bool {
    let half = if y < 0.0 { 0.72 } else { 0.72 * (1.0 - (y / 0.9).powi(2)).max(0.0).sqrt() };
    (-0.82..0.9).contains(&y) && x.abs() <= half
}

fn in_check(x: f32, y: f32) -> bool {
    near(x, y, (-0.34, -0.02), (-0.08, 0.26)) || near(x, y, (-0.08, 0.26), (0.38, -0.32))
}

fn near(x: f32, y: f32, a: (f32, f32), b: (f32, f32)) -> bool {
    let (dx, dy) = (b.0 - a.0, b.1 - a.1);
    let t = (((x - a.0) * dx + (y - a.1) * dy) / (dx * dx + dy * dy)).clamp(0.0, 1.0);
    (x - a.0 - t * dx).hypot(y - a.1 - t * dy) < 0.09
}
