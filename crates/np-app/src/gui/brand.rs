//! Brand mark geometry, vector rendering and window icon.
//!
//! The mark is a geometric panda head: bone ears and shield, ink eye patches,
//! and two acid-chartreuse signal-node eyes. It is drawn from the same 32-unit
//! grid as `assets/logo.svg`; `assets/icon-128.png` is the raster master used
//! for the OS window icon.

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

fn diamond(c: Pos2, s: f32, cx: f32, cy: f32, half: f32) -> Vec<Pos2> {
    vec![
        p(c, s, cx, cy - half),
        p(c, s, cx + half, cy),
        p(c, s, cx, cy + half),
        p(c, s, cx - half, cy),
    ]
}

/// Build the panda mark shapes on the 32-unit grid, scaled by `s` around `c`.
/// `draw_logo_mark` paints exactly this list, and the geometry test walks the
/// same shapes so a moved component cannot drift outside the unit box.
fn mark_shapes(c: Pos2, s: f32) -> Vec<Shape> {
    let bone = theme::TEXT;
    let ink = theme::DEEP;
    let signal = theme::ACCENT;
    let mut shapes = Vec::with_capacity(12);

    // Ears sit behind the head; inner cutouts match the dark rail ground.
    for x in [7.9_f32, 24.1] {
        shapes.push(Shape::circle_filled(p(c, s, x, 8.3), 4.0 * s, bone));
        shapes.push(Shape::circle_filled(p(c, s, x, 8.3), 2.35 * s, ink));
    }

    // Head: convex rounded shield sampled from the SVG path.
    let mut head = vec![p(c, s, 16.0, 4.8)];
    sample_cubic(
        &mut head,
        c,
        s,
        (16.0, 4.8),
        (21.2, 4.8),
        (25.6, 7.5),
        (26.9, 12.5),
        7,
    );
    head.push(p(c, s, 25.0, 20.7));
    sample_cubic(
        &mut head,
        c,
        s,
        (25.0, 20.7),
        (23.9, 24.3),
        (20.2, 26.6),
        (16.0, 26.6),
        7,
    );
    sample_cubic(
        &mut head,
        c,
        s,
        (16.0, 26.6),
        (11.8, 26.6),
        (8.1, 24.3),
        (7.0, 20.7),
        7,
    );
    head.push(p(c, s, 5.1, 12.5));
    sample_cubic(
        &mut head,
        c,
        s,
        (5.1, 12.5),
        (6.4, 7.5),
        (10.8, 4.8),
        (16.0, 4.8),
        7,
    );
    shapes.push(Shape::convex_polygon(head, bone, Stroke::NONE));

    // Angled eye patches and diamond signal eyes.
    shapes.push(Shape::convex_polygon(
        rounded_rect(c, s, 11.85, 14.9, 5.8, 7.9, 2.2, -22.0),
        ink,
        Stroke::NONE,
    ));
    shapes.push(Shape::convex_polygon(
        rounded_rect(c, s, 20.15, 14.9, 5.8, 7.9, 2.2, 22.0),
        ink,
        Stroke::NONE,
    ));
    shapes.push(Shape::convex_polygon(
        diamond(c, s, 12.25, 15.9, 2.45),
        signal,
        Stroke::NONE,
    ));
    shapes.push(Shape::convex_polygon(
        diamond(c, s, 19.75, 15.9, 2.45),
        signal,
        Stroke::NONE,
    ));

    // Nose and neutral mouth.
    shapes.push(Shape::convex_polygon(
        vec![
            p(c, s, 14.4, 21.0),
            p(c, s, 17.6, 21.0),
            p(c, s, 16.0, 23.3),
        ],
        ink,
        Stroke::NONE,
    ));
    shapes.push(Shape::line_segment(
        [p(c, s, 14.0, 25.0), p(c, s, 18.0, 25.0)],
        Stroke::new((1.3 * s).max(0.8), ink),
    ));
    shapes
}

/// Draw the networkpanda mark with its optical centre at `c` and overall
/// height `size` points. The inner-ear cutouts assume the dark `DEEP` rail.
pub fn draw_logo_mark(painter: &Painter, c: Pos2, size: f32) {
    let s = size / 32.0;
    for shape in mark_shapes(c, s) {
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

/// A small square texture-friendly color for the mark tile when needed.
pub fn mark_on_tile(painter: &Painter, rect: egui::Rect) {
    painter.rect_filled(rect, egui::CornerRadius::same(6), theme::PANEL);
    painter.rect_stroke(
        rect,
        egui::CornerRadius::same(6),
        Stroke::new(1.0, theme::BORDER),
        egui::StrokeKind::Inside,
    );
    let c = rect.center();
    draw_logo_mark(painter, c, rect.width() * 0.72);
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
        let shapes = mark_shapes(c, s);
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
        assert_eq!(theme::ACCENT, Color32::from_rgb(0xC8, 0xFF, 0x4D));
    }
}
