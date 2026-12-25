//! Brand mark geometry, animated vector rendering and window icon.
//!
//! The mark is a detailed geometric panda head on the same 32-unit grid as
//! `assets/logo-mark.svg` and `assets/logo.svg`: layered ears, sculpted cheek
//! shield, angled eye patches, chartreuse signal-node diamond eyes with dark
//! iris core and bone catchlight, nose highlight and split muzzle curve. When
//! live, `MarkMotion` adds a restrained blink, subtle eye glance, ear twitch
//! and live signal arc; paused and tiny (<20 px) renders stay crisp and static.

use super::theme;
use eframe::egui::{self, Painter, Pos2, Shape, Stroke, Vec2};
use std::sync::Arc;

/// Geometry unit: the mark is laid out on a 32 x 32 grid centred at `c`.
fn p(c: Pos2, scale: f32, x: f32, y: f32) -> Pos2 {
    c + Vec2::new((x - 16.0) * scale, (y - 16.0) * scale)
}

#[allow(clippy::too_many_arguments)] // geometry inputs are kept explicit for SVG parity
fn sample_cubic(
    out: &mut Vec<Pos2>,
    c: Pos2,
    s: f32,
    p0: (f32, f32),
    p1: (f32, f32),
    p2: (f32, f32),
    p3: (f32, f32),
    steps: usize,
) {
    for i in 1..=steps {
        let t = i as f32 / steps as f32;
        let u = 1.0 - t;
        let x = u * u * u * p0.0
            + 3.0 * u * u * t * p1.0
            + 3.0 * u * t * t * p2.0
            + t * t * t * p3.0;
        let y = u * u * u * p0.1
            + 3.0 * u * u * t * p1.1
            + 3.0 * u * t * t * p2.1
            + t * t * t * p3.1;
        out.push(p(c, s, x, y));
    }
}

/// Rounded rectangle as a convex polygon, rotated by `deg` around its centre.
#[allow(clippy::too_many_arguments)]
fn rounded_rect(
    c: Pos2,
    s: f32,
    cx: f32,
    cy: f32,
    w: f32,
    h: f32,
    r: f32,
    deg: f32,
) -> Vec<Pos2> {
    let (hw, hh) = (w * 0.5, h * 0.5);
    let rad = r.min(hw).min(hh);
    let corners = [
        (cx + hw - rad, cy - hh + rad, -90.0_f32),
        (cx + hw - rad, cy + hh - rad, 0.0),
        (cx - hw + rad, cy + hh - rad, 90.0),
        (cx - hw + rad, cy - hh + rad, 180.0),
    ];
    let (sin_a, cos_a) = deg.to_radians().sin_cos();
    let mut pts = Vec::with_capacity(24);
    for (ox, oy, start) in corners {
        for k in 0..=5 {
            let a = (start + k as f32 * 18.0).to_radians();
            let x = ox + rad * a.cos();
            let y = oy + rad * a.sin();
            let dx = x - cx;
            let dy = y - cy;
            let rx = cx + dx * cos_a - dy * sin_a;
            let ry = cy + dx * sin_a + dy * cos_a;
            pts.push(p(c, s, rx, ry));
        }
    }
    pts
}

/// Deterministic animation state for the panda mark.
#[derive(Clone, Copy, Debug, Default)]
pub struct MarkMotion {
    pub time: f64,
    pub live: bool,
    /// Normalized traffic activity 0.0..=1.0.
    pub activity: f32,
    /// True when active high/critical findings exist.
    pub alert: bool,
}

fn diamond_scaled(c: Pos2, s: f32, cx: f32, cy: f32, hx: f32, hy: f32) -> Vec<Pos2> {
    vec![
        p(c, s, cx, cy - hy),
        p(c, s, cx + hx, cy),
        p(c, s, cx, cy + hy),
        p(c, s, cx - hx, cy),
    ]
}

fn sample_quad(
    out: &mut Vec<Pos2>,
    c: Pos2,
    s: f32,
    p0: (f32, f32),
    p1: (f32, f32),
    p2: (f32, f32),
    steps: usize,
) {
    for i in 0..=steps {
        let t = i as f32 / steps as f32;
        let u = 1.0 - t;
        let x = u * u * p0.0 + 2.0 * u * t * p1.0 + t * t * p2.0;
        let y = u * u * p0.1 + 2.0 * u * t * p1.1 + t * t * p2.1;
        out.push(p(c, s, x, y));
    }
}

#[allow(clippy::too_many_arguments)]
fn arc_points(c: Pos2, s: f32, cx: f32, cy: f32, r: f32, a0_deg: f32, a1_deg: f32, steps: usize) -> Vec<Pos2> {
    (0..=steps)
        .map(|i| {
            let a = (a0_deg + (a1_deg - a0_deg) * (i as f32 / steps as f32)).to_radians();
            p(c, s, cx + r * a.cos(), cy + r * a.sin())
        })
        .collect()
}

/// Compute eye openness (0.12..=1.0), horizontal pupil glance (-0.35..=0.35),
/// ear twitch offset (grid units), and subtle breath pulse (0.0..=1.0).
fn motion_params(m: MarkMotion) -> (f32, f32, f32, f32) {
    if !m.live {
        return (1.0, 0.0, 0.0, 0.0);
    }
    let t = m.time.max(0.0);
    let cycle = t % 4.6;
    let blink = if cycle > 4.22 && cycle < 4.44 {
        let u = ((cycle - 4.22) / 0.22) as f32;
        1.0 - 0.88 * (u * std::f32::consts::PI).sin()
    } else {
        1.0
    };
    let glance = ((t * 0.65).sin() * 0.30 + (t * 1.37).sin() * 0.08) as f32;
    let ear_cycle = t % 6.8;
    let twitch = if ear_cycle > 6.35 && ear_cycle < 6.65 {
        let u = ((ear_cycle - 6.35) / 0.30) as f32;
        0.48 * (u * std::f32::consts::PI).sin()
    } else {
        0.0
    };
    let pulse = (0.5 + 0.5 * (t * (1.8 + m.activity.clamp(0.0, 1.0) as f64 * 1.8)).sin()) as f32;
    (blink.clamp(0.12, 1.0), glance.clamp(-0.35, 0.35), twitch, pulse)
}

/// Build the panda mark shapes on the 32-unit grid, scaled by `s` around `c`.
/// `draw_logo_mark` paints exactly this list, and the geometry test walks the
/// same shapes so a moved component cannot drift outside the unit box.
fn mark_shapes(c: Pos2, s: f32, motion: MarkMotion) -> Vec<Shape> {
    // Panda face always stays crisp ivory/sumi regardless of light/dark chrome,
    // while signal-node eyes adapt cleanly to the active theme accent.
    let bone = egui::Color32::from_rgb(0xF3, 0xEF, 0xE9);
    let bone_hi = egui::Color32::from_rgb(0xFB, 0xF9, 0xF6);
    let bone_soft = egui::Color32::from_rgb(0xE3, 0xDD, 0xD4);
    let muzzle = egui::Color32::from_rgb(0xFA, 0xF7, 0xF2);
    let ink = egui::Color32::from_rgb(0x13, 0x10, 0x15);
    let rim = egui::Color32::from_rgb(0x43, 0x3A, 0x4B);
    let signal = if theme::is_light() {
        theme::OBSIDIAN.accent
    } else {
        theme::accent()
    };
    let size = s * 32.0;
    let detailed = size >= 22.0;
    let animate = motion.live && size >= 20.0;
    let (blink, glance, twitch, pulse) = if animate {
        motion_params(motion)
    } else {
        (1.0, 0.0, 0.0, 0.0)
    };
    let mut shapes = Vec::with_capacity(28);

    // Ears sit behind the head; inner recess matches BG so they read at 16-256px.
    let light_outline = if theme::is_light() {
        Stroke::new((0.85 * s).max(0.75), theme::alpha(ink, 170))
    } else {
        Stroke::NONE
    };
    for (idx, x) in [7.5_f32, 24.5].iter().enumerate() {
        let dy = if idx == 1 { -twitch } else { 0.0 };
        shapes.push(Shape::circle_filled(p(c, s, *x, 8.2 + dy), 4.35 * s, bone));
        if theme::is_light() {
            shapes.push(Shape::circle_stroke(p(c, s, *x, 8.2 + dy), 4.25 * s, light_outline));
        }
        shapes.push(Shape::circle_filled(p(c, s, *x, 8.2 + dy), 2.85 * s, ink));
        if detailed {
            let (a0, a1) = if idx == 0 { (210.0, 290.0) } else { (250.0, 330.0) };
            shapes.push(Shape::line(
                arc_points(c, s, *x, 8.2 + dy, 2.35, a0, a1, 5),
                Stroke::new((0.65 * s).max(0.55), rim),
            ));
        }
    }

    // Subtle live radar arc near right ear when actively capturing.
    if animate {
        let arc_col = if motion.alert {
            theme::alpha(theme::critical(), (95.0 + 115.0 * pulse) as u8)
        } else {
            theme::alpha(theme::accent(), (80.0 + 120.0 * pulse) as u8)
        };
        let phase = (motion.time * 1.45).sin() as f32 * 0.5 + 0.5;
        let arc_start = 285.0 + 42.0 * phase;
        let arc_end = (arc_start + 34.0).min(355.0);
        shapes.push(Shape::line(
            arc_points(c, s, 24.5, 8.2 - twitch, 5.45, arc_start, arc_end, 6),
            Stroke::new((0.95 * s).max(0.8), arc_col),
        ));
    }

    // Wide iconic panda head silhouette (sampled from the SVG master).
    let mut head = vec![p(c, s, 16.0, 5.2)];
    sample_cubic(&mut head, c, s, (16.0, 5.2), (21.4, 5.2), (25.6, 7.7), (26.9, 12.5), 7);
    head.push(p(c, s, 27.6, 16.3));
    sample_cubic(&mut head, c, s, (27.6, 16.3), (28.05, 19.0), (27.35, 21.7), (25.5, 23.5), 6);
    sample_cubic(&mut head, c, s, (25.5, 23.5), (23.5, 25.45), (20.2, 26.6), (16.0, 26.6), 7);
    sample_cubic(&mut head, c, s, (16.0, 26.6), (11.8, 26.6), (8.5, 25.45), (6.5, 23.5), 7);
    sample_cubic(&mut head, c, s, (6.5, 23.5), (4.65, 21.7), (3.95, 19.0), (4.4, 16.3), 6);
    head.push(p(c, s, 5.1, 12.5));
    sample_cubic(&mut head, c, s, (5.1, 12.5), (6.4, 7.7), (10.6, 5.2), (16.0, 5.2), 7);
    shapes.push(Shape::convex_polygon(head, bone, light_outline));

    if detailed {
        // Subtle lower-cheek contour band for sculpted depth.
        let mut jaw = Vec::with_capacity(14);
        sample_cubic(&mut jaw, c, s, (6.0, 21.8), (8.2, 24.8), (12.0, 26.6), (16.0, 26.6), 5);
        sample_cubic(&mut jaw, c, s, (16.0, 26.6), (20.0, 26.6), (23.8, 24.8), (26.0, 21.8), 5);
        sample_cubic(&mut jaw, c, s, (26.0, 21.8), (23.2, 23.6), (19.8, 24.3), (16.0, 24.3), 4);
        sample_cubic(&mut jaw, c, s, (16.0, 24.3), (12.2, 24.3), (8.8, 23.6), (6.0, 21.8), 4);
        shapes.push(Shape::convex_polygon(jaw, bone_soft, Stroke::NONE));
        // Subtle upper crown highlight + muzzle cushion matching SVG masters.
        let mut crown = Vec::with_capacity(12);
        sample_cubic(&mut crown, c, s, (7.4, 8.8), (10.2, 6.2), (13.2, 5.6), (16.0, 5.6), 4);
        sample_cubic(&mut crown, c, s, (16.0, 5.6), (18.8, 5.6), (21.8, 6.2), (24.6, 8.8), 4);
        sample_cubic(&mut crown, c, s, (24.6, 8.8), (21.4, 7.1), (18.6, 6.8), (16.0, 6.8), 4);
        sample_cubic(&mut crown, c, s, (16.0, 6.8), (13.4, 6.8), (10.6, 7.1), (7.4, 8.8), 4);
        shapes.push(Shape::convex_polygon(crown, theme::alpha(bone_hi, 210), Stroke::NONE));
    }

    // Sculpted angled eye patches (calm +/-15 deg slant).
    shapes.push(Shape::convex_polygon(
        rounded_rect(c, s, 10.45, 14.95, 6.5, 7.7, 2.9, -15.0),
        ink,
        Stroke::NONE,
    ));
    shapes.push(Shape::convex_polygon(
        rounded_rect(c, s, 21.55, 14.95, 6.5, 7.7, 2.9, 15.0),
        ink,
        Stroke::NONE,
    ));

    // Signal-node diamond eyes with subtle live glow ring, iris & catchlight.
    let hy = 2.2 * blink;
    let hx = 2.2;
    for ex in [11.35_f32, 20.65] {
        if animate {
            shapes.push(Shape::circle_filled(
                p(c, s, ex + glance * 0.4, 15.1),
                (2.65 + 0.35 * pulse) * s,
                theme::alpha(signal, (24.0 + 38.0 * pulse) as u8),
            ));
        }
        shapes.push(Shape::convex_polygon(
            diamond_scaled(c, s, ex + glance * 0.4, 15.1, hx, hy),
            signal,
            Stroke::NONE,
        ));
        if detailed && blink > 0.38 {
            shapes.push(Shape::circle_filled(
                p(c, s, ex + glance, 15.1),
                0.88 * s,
                ink,
            ));
            shapes.push(Shape::circle_filled(
                p(c, s, ex + glance - 0.5, 14.45),
                0.42 * s,
                bone,
            ));
        }
    }

    if detailed {
        // Crisp muzzle cushion (ellipse sampled on the 32-unit grid).
        let mut mpts = Vec::with_capacity(16);
        for k in 0..16 {
            let a = (k as f32 / 16.0) * std::f32::consts::TAU;
            mpts.push(p(c, s, 16.0 + 5.1 * a.cos(), 21.5 + 3.1 * a.sin()));
        }
        shapes.push(Shape::convex_polygon(mpts, muzzle, Stroke::NONE));
    }

    // Rounded button nose with subtle bevel highlight.
    shapes.push(Shape::convex_polygon(
        vec![
            p(c, s, 14.0, 19.25),
            p(c, s, 18.0, 19.25),
            p(c, s, 18.2, 19.95),
            p(c, s, 16.0, 21.65),
            p(c, s, 13.8, 19.95),
        ],
        ink,
        Stroke::NONE,
    ));
    if detailed {
        shapes.push(Shape::line_segment(
            [p(c, s, 14.75, 19.55), p(c, s, 17.25, 19.55)],
            Stroke::new((0.55 * s).max(0.5), rim),
        ));
    }

    // Split panda muzzle smile.
    let mouth_stroke = Stroke::new((0.95 * s).max(0.75), ink);
    shapes.push(Shape::line_segment(
        [p(c, s, 16.0, 21.6), p(c, s, 16.0, 22.95)],
        mouth_stroke,
    ));
    let mut ml = Vec::with_capacity(6);
    sample_quad(&mut ml, c, s, (16.0, 22.95), (14.95, 23.8), (13.6, 23.43), 5);
    shapes.push(Shape::line(ml, mouth_stroke));
    let mut mr = Vec::with_capacity(6);
    sample_quad(&mut mr, c, s, (16.0, 22.95), (17.05, 23.8), (18.4, 23.43), 5);
    shapes.push(Shape::line(mr, mouth_stroke));
    shapes
}

/// Draw the networkpanda mark with its optical centre at `c` and overall
/// height `size` points. Pass `MarkMotion::default()` for a crisp static mark.
pub fn draw_logo_mark(painter: &Painter, c: Pos2, size: f32, motion: MarkMotion) {
    let s = size / 32.0;
    for shape in mark_shapes(c, s, motion) {
        painter.add(shape);
    }
}

/// Decode the embedded 128 px PNG icon into egui's window icon format.
pub fn window_icon() -> Option<Arc<egui::IconData>> {
    const PNG: &[u8] = include_bytes!("../../../../assets/icon-128.png");
    let mut decoder = png::Decoder::new(std::io::Cursor::new(PNG));
    decoder.set_transformations(png::Transformations::EXPAND);
    let mut reader = decoder.read_info().ok()?;
    let mut buf = vec![0u8; reader.output_buffer_size()?];
    let info = reader.next_frame(&mut buf).ok()?;
    let bytes = &buf[..info.buffer_size()];
    let rgba = match info.color_type {
        png::ColorType::Rgba => bytes.to_vec(),
        png::ColorType::Rgb => bytes
            .chunks_exact(3)
            .flat_map(|c| [c[0], c[1], c[2], 255])
            .collect(),
        png::ColorType::GrayscaleAlpha => bytes
            .chunks_exact(2)
            .flat_map(|c| [c[0], c[0], c[0], c[1]])
            .collect(),
        png::ColorType::Grayscale => bytes
            .iter()
            .flat_map(|&v| [v, v, v, 255])
            .collect(),
        _ => return None,
    };
    if rgba.len() != (info.width * info.height * 4) as usize {
        return None;
    }
    Some(Arc::new(egui::IconData {
        rgba,
        width: info.width,
        height: info.height,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui::Color32;

    #[test]
    fn embedded_window_icon_decodes_to_square_rgba() {
        let icon = window_icon().expect("icon decodes");
        assert_eq!(icon.width, 128);
        assert_eq!(icon.height, 128);
        assert_eq!(icon.rgba.len(), 128 * 128 * 4);
        assert!(icon.rgba.chunks_exact(4).any(|px| px[3] > 0));
    }

    #[test]
    fn mark_geometry_stays_inside_its_unit_box() {
        let c = Pos2::new(100.0, 100.0);
        let s = 0.5;
        // The 32-unit logo grid maps to ±(16 * s) points around `c`.
        let half = 16.0 * s;
        let mut checked = 0usize;
        let mut check = |pt: Pos2| {
            assert!(
                pt.x >= c.x - half - 1e-3 && pt.x <= c.x + half + 1e-3,
                "x {} outside [{}, {}]",
                pt.x,
                c.x - half,
                c.x + half
            );
            assert!(
                pt.y >= c.y - half - 1e-3 && pt.y <= c.y + half + 1e-3,
                "y {} outside [{}, {}]",
                pt.y,
                c.y - half,
                c.y + half
            );
            checked += 1;
        };

        // Walk the exact shapes `draw_logo_mark` paints, including stroke
        // extents, so moving a production component outside the grid fails.
        let shapes = mark_shapes(c, s, MarkMotion::default());
        assert!(shapes.len() >= 10, "expected full mark, got {} shapes", shapes.len());
        for shape in shapes {
            match shape {
                Shape::Circle(circle) => {
                    let extent = circle.radius + circle.stroke.width * 0.5;
                    check(circle.center + Vec2::new(-extent, 0.0));
                    check(circle.center + Vec2::new(extent, 0.0));
                    check(circle.center + Vec2::new(0.0, -extent));
                    check(circle.center + Vec2::new(0.0, extent));
                }
                Shape::Path(path) => {
                    let extent = path.stroke.width * 0.5;
                    assert!(!path.points.is_empty());
                    for pt in path.points {
                        check(pt + Vec2::new(-extent, -extent));
                        check(pt + Vec2::new(extent, extent));
                    }
                }
                Shape::LineSegment { points, stroke } => {
                    let extent = stroke.width * 0.5;
                    for pt in points {
                        check(pt + Vec2::new(-extent, -extent));
                        check(pt + Vec2::new(extent, extent));
                    }
                }
                other => panic!("unexpected mark shape: {other:?}"),
            }
        }

        // Sanity: the test actually walked the full mark, not an empty set.
        assert!(checked >= 100, "checked only {checked} points");
    }

    #[test]
    fn brand_tokens_match_the_logo_master() {
        assert_eq!(theme::OBSIDIAN.accent, Color32::from_rgb(0xD8, 0xF2, 0x5A));
        assert_eq!(theme::OBSIDIAN.bg, Color32::from_rgb(0x13, 0x10, 0x15));
    }
}
