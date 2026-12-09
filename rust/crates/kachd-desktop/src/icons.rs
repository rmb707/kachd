//! Vector icons drawn with the egui painter (no emoji, no icon font, no images).
//! Every icon lives in a unit square and is stroked in a single colour.

use eframe::egui::{self, pos2, Color32, CornerRadius, Painter, Pos2, Rect, Response, Sense, Shape, Stroke, StrokeKind, Ui, Vec2};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Home,
    Chat,
    People,
    Vault,
    Bell,
    Gear,
    Plus,
    Search,
    Close,
    Phone,
    Video,
    Hash,
    Speaker,
    Megaphone,
    File,
    Send,
    Clip,
    Pin,
    Reply,
    Pencil,
    Trash,
    Download,
    Upload,
    Check,
    ChevronLeft,
    ChevronRight,
    ChevronDown,
    More,
    Thread,
    Poll,
    Lock,
    Compass,
    Link,
    Shield,
    Smile,
    Mic,
    MicOff,
}

/// Paints `icon` into `rect`.
pub fn paint(painter: &Painter, rect: Rect, icon: Icon, color: Color32) {
    let s = Stroke::new((rect.width() / 12.0).clamp(1.4, 2.2), color);
    let r = rect.shrink(rect.width() * 0.16);
    let p = |x: f32, y: f32| pos2(r.min.x + x * r.width(), r.min.y + y * r.height());
    let line = |pts: &[(f32, f32)]| {
        painter.add(Shape::line(pts.iter().map(|&(x, y)| p(x, y)).collect(), s));
    };
    let poly = |pts: &[(f32, f32)]| {
        painter.add(Shape::closed_line(pts.iter().map(|&(x, y)| p(x, y)).collect(), s));
    };
    let circle = |x: f32, y: f32, rad: f32| {
        painter.circle_stroke(p(x, y), rad * r.width(), s);
    };
    let dot = |x: f32, y: f32, rad: f32| {
        painter.circle_filled(p(x, y), rad * r.width(), color);
    };
    let boxed = |x0: f32, y0: f32, x1: f32, y1: f32, rad: u8| {
        painter.rect_stroke(Rect::from_two_pos(p(x0, y0), p(x1, y1)), CornerRadius::same(rad), s, StrokeKind::Middle);
    };
    match icon {
        Icon::Home => {
            poly(&[(0.5, 0.05), (0.97, 0.47), (0.82, 0.47), (0.82, 0.95), (0.18, 0.95), (0.18, 0.47), (0.03, 0.47)]);
        }
        Icon::Chat => {
            poly(&[(0.05, 0.12), (0.95, 0.12), (0.95, 0.72), (0.45, 0.72), (0.2, 0.95), (0.22, 0.72), (0.05, 0.72)]);
        }
        Icon::People => {
            circle(0.38, 0.3, 0.17);
            line(&[(0.05, 0.92), (0.08, 0.68), (0.38, 0.58), (0.68, 0.68), (0.71, 0.92)]);
            circle(0.78, 0.36, 0.12);
            line(&[(0.82, 0.58), (0.96, 0.66), (0.97, 0.85)]);
        }
        Icon::Vault => {
            boxed(0.06, 0.1, 0.94, 0.9, 3);
            circle(0.5, 0.5, 0.2);
            dot(0.5, 0.5, 0.05);
        }
        Icon::Bell => {
            line(&[(0.14, 0.78), (0.2, 0.7), (0.2, 0.4), (0.3, 0.2), (0.5, 0.12), (0.7, 0.2), (0.8, 0.4), (0.8, 0.7), (0.86, 0.78), (0.14, 0.78)]);
            line(&[(0.4, 0.9), (0.5, 0.96), (0.6, 0.9)]);
        }
        Icon::Gear => {
            circle(0.5, 0.5, 0.17);
            for i in 0..8 {
                let a = i as f32 * std::f32::consts::FRAC_PI_4;
                let (c, sn) = (a.cos(), a.sin());
                line(&[(0.5 + 0.31 * c, 0.5 + 0.31 * sn), (0.5 + 0.45 * c, 0.5 + 0.45 * sn)]);
            }
            circle(0.5, 0.5, 0.31);
        }
        Icon::Plus => {
            line(&[(0.5, 0.1), (0.5, 0.9)]);
            line(&[(0.1, 0.5), (0.9, 0.5)]);
        }
        Icon::Search => {
            circle(0.42, 0.42, 0.3);
            line(&[(0.65, 0.65), (0.94, 0.94)]);
        }
        Icon::Close => {
            line(&[(0.15, 0.15), (0.85, 0.85)]);
            line(&[(0.85, 0.15), (0.15, 0.85)]);
        }
        Icon::Phone => {
            line(&[(0.2, 0.08), (0.38, 0.08), (0.45, 0.32), (0.34, 0.42), (0.58, 0.66), (0.68, 0.55), (0.92, 0.62), (0.92, 0.8), (0.75, 0.92), (0.4, 0.8), (0.12, 0.45), (0.2, 0.08)]);
        }
        Icon::Video => {
            boxed(0.04, 0.22, 0.68, 0.78, 3);
            poly(&[(0.68, 0.45), (0.96, 0.28), (0.96, 0.72), (0.68, 0.55)]);
        }
        Icon::Hash => {
            line(&[(0.38, 0.1), (0.28, 0.9)]);
            line(&[(0.72, 0.1), (0.62, 0.9)]);
            line(&[(0.1, 0.36), (0.92, 0.36)]);
            line(&[(0.08, 0.66), (0.9, 0.66)]);
        }
        Icon::Speaker => {
            poly(&[(0.05, 0.38), (0.28, 0.38), (0.55, 0.14), (0.55, 0.86), (0.28, 0.62), (0.05, 0.62)]);
            line(&[(0.72, 0.36), (0.8, 0.5), (0.72, 0.64)]);
            line(&[(0.84, 0.22), (0.96, 0.5), (0.84, 0.78)]);
        }
        Icon::Megaphone => {
            poly(&[(0.08, 0.4), (0.3, 0.4), (0.82, 0.12), (0.82, 0.88), (0.3, 0.6), (0.08, 0.6)]);
            line(&[(0.3, 0.6), (0.38, 0.9), (0.5, 0.9), (0.46, 0.68)]);
        }
        Icon::File => {
            line(&[(0.2, 0.05), (0.62, 0.05), (0.84, 0.27), (0.84, 0.95), (0.2, 0.95), (0.2, 0.05)]);
            line(&[(0.62, 0.05), (0.62, 0.27), (0.84, 0.27)]);
        }
        Icon::Send => {
            poly(&[(0.04, 0.5), (0.96, 0.08), (0.7, 0.92), (0.46, 0.58)]);
            line(&[(0.46, 0.58), (0.96, 0.08)]);
        }
        Icon::Clip => {
            // Feather "paperclip", flattened: three straight runs joined by semicircles.
            let arc = |cx: f32, cy: f32, rad: f32, a0: f32, a1: f32| -> Vec<(f32, f32)> {
                (0..=10)
                    .map(|i| {
                        let a = (a0 + (a1 - a0) * i as f32 / 10.0).to_radians();
                        ((cx + rad * a.cos()) / 24.0, (cy + rad * a.sin()) / 24.0)
                    })
                    .collect()
            };
            let mut pts = vec![(21.44 / 24.0, 11.05 / 24.0)];
            pts.extend(arc(8.005, 15.995, 6.0, 45.0, 225.0));
            pts.extend(arc(15.78, 5.39, 4.0, 225.0, 405.0));
            pts.extend(arc(7.995, 15.995, 2.0, 45.0, 225.0));
            pts.push((15.07 / 24.0, 6.10 / 24.0));
            line(&pts);
        }
        Icon::Pin => {
            poly(&[(0.3, 0.1), (0.7, 0.1), (0.62, 0.45), (0.8, 0.6), (0.2, 0.6), (0.38, 0.45)]);
            line(&[(0.5, 0.6), (0.5, 0.95)]);
        }
        Icon::Reply => {
            line(&[(0.4, 0.15), (0.08, 0.45), (0.4, 0.75)]);
            line(&[(0.08, 0.45), (0.6, 0.45), (0.92, 0.6), (0.92, 0.9)]);
        }
        Icon::Pencil => {
            poly(&[(0.12, 0.88), (0.18, 0.6), (0.65, 0.13), (0.87, 0.35), (0.4, 0.82)]);
            line(&[(0.55, 0.23), (0.77, 0.45)]);
        }
        Icon::Trash => {
            line(&[(0.1, 0.22), (0.9, 0.22)]);
            line(&[(0.38, 0.22), (0.38, 0.08), (0.62, 0.08), (0.62, 0.22)]);
            line(&[(0.2, 0.22), (0.26, 0.94), (0.74, 0.94), (0.8, 0.22)]);
        }
        Icon::Download => {
            line(&[(0.5, 0.05), (0.5, 0.68)]);
            line(&[(0.24, 0.45), (0.5, 0.72), (0.76, 0.45)]);
            line(&[(0.1, 0.92), (0.9, 0.92)]);
        }
        Icon::Upload => {
            line(&[(0.5, 0.72), (0.5, 0.08)]);
            line(&[(0.24, 0.32), (0.5, 0.05), (0.76, 0.32)]);
            line(&[(0.1, 0.92), (0.9, 0.92)]);
        }
        Icon::Check => {
            line(&[(0.1, 0.52), (0.4, 0.8), (0.92, 0.2)]);
        }
        Icon::ChevronLeft => line(&[(0.66, 0.1), (0.3, 0.5), (0.66, 0.9)]),
        Icon::ChevronRight => line(&[(0.34, 0.1), (0.7, 0.5), (0.34, 0.9)]),
        Icon::ChevronDown => line(&[(0.1, 0.34), (0.5, 0.7), (0.9, 0.34)]),
        Icon::More => {
            dot(0.15, 0.5, 0.07);
            dot(0.5, 0.5, 0.07);
            dot(0.85, 0.5, 0.07);
        }
        Icon::Thread => {
            poly(&[(0.05, 0.1), (0.95, 0.1), (0.95, 0.72), (0.45, 0.72), (0.2, 0.95), (0.22, 0.72), (0.05, 0.72)]);
            line(&[(0.22, 0.33), (0.78, 0.33)]);
            line(&[(0.22, 0.52), (0.58, 0.52)]);
        }
        Icon::Poll => {
            // Horizontal result bars of different lengths.
            line(&[(0.1, 0.2), (0.9, 0.2)]);
            line(&[(0.1, 0.5), (0.62, 0.5)]);
            line(&[(0.1, 0.8), (0.4, 0.8)]);
        }
        Icon::Lock => {
            boxed(0.18, 0.44, 0.82, 0.92, 3);
            line(&[(0.3, 0.44), (0.3, 0.3), (0.38, 0.12), (0.62, 0.12), (0.7, 0.3), (0.7, 0.44)]);
        }
        Icon::Compass => {
            circle(0.5, 0.5, 0.44);
            poly(&[(0.7, 0.3), (0.56, 0.56), (0.3, 0.7), (0.44, 0.44)]);
        }
        Icon::Link => {
            boxed(0.04, 0.34, 0.56, 0.66, 4);
            boxed(0.44, 0.34, 0.96, 0.66, 4);
        }
        Icon::Shield => {
            poly(&[(0.5, 0.05), (0.9, 0.2), (0.88, 0.58), (0.5, 0.95), (0.12, 0.58), (0.1, 0.2)]);
        }
        Icon::Smile => {
            circle(0.5, 0.5, 0.44);
            dot(0.36, 0.42, 0.04);
            dot(0.64, 0.42, 0.04);
            line(&[(0.3, 0.62), (0.5, 0.76), (0.7, 0.62)]);
        }
        Icon::Mic => {
            boxed(0.36, 0.05, 0.64, 0.55, 6);
            line(&[(0.2, 0.42), (0.2, 0.55), (0.5, 0.78), (0.8, 0.55), (0.8, 0.42)]);
            line(&[(0.5, 0.78), (0.5, 0.95)]);
        }
        Icon::MicOff => {
            boxed(0.36, 0.05, 0.64, 0.55, 6);
            line(&[(0.2, 0.42), (0.2, 0.55), (0.5, 0.78), (0.8, 0.55), (0.8, 0.42)]);
            line(&[(0.1, 0.1), (0.9, 0.92)]);
        }
    }
}

/// Allocates a square and draws the icon.
pub fn icon(ui: &mut Ui, icon: Icon, size: f32, color: Color32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    if ui.is_rect_visible(rect) {
        paint(ui.painter(), rect, icon, color);
    }
    resp
}

/// Centre of a rect as a Pos2 (tiny helper for callers drawing badges).
pub fn center(rect: Rect) -> Pos2 {
    rect.center()
}

#[allow(dead_code)]
fn _assert_types(_: &egui::Context) {}
