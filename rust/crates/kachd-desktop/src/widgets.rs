//! Shared Obsidian Craft widgets. Every corner radius flows through `theme::radius`.

use eframe::egui::{
    self, vec2, Align, Align2, Color32, Context, FontId, Frame, Id, InnerResponse, Layout, Margin, Rect, Response, RichText, Sense, Stroke,
    StrokeKind, TextEdit, Ui, Vec2,
};

use crate::{
    format,
    icons::{self, Icon},
    theme::{self, radius},
};

// ── Containers ─────────────────────────────────────────────────────────────

/// Elevated monolith with a hairline perimeter and a one-pixel top catchlight.
pub fn monolith_card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
    let inner = Frame::new()
        .fill(theme::SURFACE_2)
        .stroke(Stroke::new(1.0_f32, theme::HAIRLINE))
        .corner_radius(radius(theme::R_CARD))
        .inner_margin(Margin::same(20))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        });
    top_light(ui, inner.response.rect, theme::R_CARD);
    inner
}

pub fn top_light(ui: &Ui, rect: Rect, corner: u8) {
    let inset = f32::from(corner).min(rect.width() / 2.0);
    ui.painter().hline((rect.left() + inset)..=(rect.right() - inset), rect.top() + 0.5, Stroke::new(1.0_f32, theme::HAIRLINE_TOP));
}

pub fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
    monolith_card(ui, add)
}

/// Quiet surface without a border, used for inset groups.
pub fn surface<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
    Frame::new().fill(theme::SURFACE).corner_radius(radius(theme::R_CARD)).inner_margin(Margin::same(16)).show(ui, add)
}

/// A dialog (16 px corners). Returns `true` when the user dismissed it (Esc, backdrop, X).
pub fn dialog(ctx: &Context, id: &str, title: &str, width: f32, add: impl FnOnce(&mut Ui)) -> bool {
    let frame = Frame::new()
        .fill(theme::CARD)
        .stroke(Stroke::new(1.0_f32, theme::BORDER))
        .corner_radius(radius(theme::R_DIALOG))
        .inner_margin(Margin::same(24))
        .shadow(ctx.style().visuals.window_shadow);
    let mut close_clicked = false;
    let modal = egui::Modal::new(Id::new(id)).frame(frame).show(ctx, |ui| {
        ui.set_width(width.min(ctx.screen_rect().width() - 64.0));
        ui.horizontal(|ui| {
            ui.label(theme::heading(title));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if icon_button(ui, Icon::Close, "Close").clicked() {
                    close_clicked = true;
                }
            });
        });
        ui.add_space(8.0);
        add(ui);
    });
    close_clicked || modal.should_close()
}

// ── Buttons ────────────────────────────────────────────────────────────────

fn button_text(label: &str, color: Color32) -> RichText {
    RichText::new(label).color(color).strong()
}

/// The singular hero action. Set `wide` for full-width authentication forms.
pub fn inverse_button(ui: &mut Ui, label: &str, enabled: bool, wide: bool) -> Response {
    let width = if wide { ui.available_width() } else { 0.0 };
    ui.add_enabled(
        enabled,
        egui::Button::new(button_text(label, theme::ON_ACTION_INVERSE))
            .fill(theme::ACTION_INVERSE)
            .stroke(Stroke::NONE)
            .corner_radius(radius(theme::R_CONTROL))
            .min_size(vec2(width, 40.0)),
    )
}

pub fn primary_button(ui: &mut Ui, label: &str) -> Response {
    ui.scope(|ui| {
        let widgets = &mut ui.visuals_mut().widgets;
        widgets.inactive.weak_bg_fill = theme::PRIMARY;
        widgets.hovered.weak_bg_fill = theme::PRIMARY_HOVER;
        widgets.active.weak_bg_fill = theme::PRIMARY_PRESSED;
        widgets.inactive.bg_stroke = Stroke::NONE;
        widgets.hovered.bg_stroke = Stroke::NONE;
        widgets.active.bg_stroke = Stroke::NONE;
        ui.add(egui::Button::new(button_text(label, theme::ON_PRIMARY)).corner_radius(radius(theme::R_CONTROL)).min_size(vec2(0.0, 34.0)))
    })
    .inner
}

pub fn secondary_button(ui: &mut Ui, label: &str) -> Response {
    ui.add(
        egui::Button::new(RichText::new(label).color(theme::TEXT))
            .fill(theme::SURFACE_3)
            .stroke(Stroke::new(1.0_f32, theme::HAIRLINE))
            .corner_radius(radius(theme::R_CONTROL))
            .min_size(vec2(0.0, 34.0)),
    )
}

pub fn ghost_button(ui: &mut Ui, label: &str) -> Response {
    ui.add(
        egui::Button::new(RichText::new(label).color(theme::INK_SECONDARY))
            .fill(Color32::TRANSPARENT)
            .stroke(Stroke::NONE)
            .corner_radius(radius(theme::R_ROW))
            .min_size(vec2(0.0, 30.0)),
    )
}

/// Destructive action with a quiet danger tint.
pub fn danger_button(ui: &mut Ui, label: &str) -> Response {
    ui.add(
        egui::Button::new(button_text(label, theme::DANGER))
            .fill(theme::DANGER.gamma_multiply(0.12))
            .stroke(Stroke::new(1.0_f32, theme::DANGER.gamma_multiply(0.28)))
            .corner_radius(radius(theme::R_CONTROL))
            .min_size(vec2(0.0, 34.0)),
    )
}

/// Full-width primary button used on forms.
pub fn primary_wide(ui: &mut Ui, label: &str, enabled: bool) -> Response {
    ui.add_enabled(
        enabled,
        egui::Button::new(button_text(label, theme::ON_PRIMARY))
            .fill(theme::PRIMARY)
            .corner_radius(radius(theme::R_CONTROL))
            .min_size(vec2(ui.available_width(), 34.0)),
    )
}

/// Circular accent send button (icon only). Callers must check `enabled` before acting on a click.
pub fn send_button(ui: &mut Ui, enabled: bool) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(30.0), Sense::click());
    let (fill, tint) = if !enabled {
        (theme::HOVER, theme::TEXT_FAINT)
    } else if resp.is_pointer_button_down_on() {
        (theme::PRIMARY_PRESSED, theme::ON_PRIMARY)
    } else if resp.hovered() {
        (theme::PRIMARY_HOVER, theme::ON_PRIMARY)
    } else {
        (theme::ACCENT, theme::ON_ACCENT)
    };
    ui.painter().rect_filled(rect, radius(theme::R_CONTROL), fill);
    icons::paint(ui.painter(), Rect::from_center_size(rect.center(), Vec2::splat(18.0)), Icon::Send, tint);
    resp.on_hover_text("Send").on_hover_cursor(if enabled { egui::CursorIcon::PointingHand } else { egui::CursorIcon::Default })
}

pub fn icon_button(ui: &mut Ui, icon: Icon, tooltip: &str) -> Response {
    icon_button_colored(ui, icon, tooltip, theme::TEXT_MUTED)
}

pub fn icon_button_colored(ui: &mut Ui, icon: Icon, tooltip: &str, color: Color32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(32.0), Sense::click());
    if resp.hovered() {
        ui.painter().rect_filled(rect, radius(theme::R_CONTROL), theme::HOVER);
    }
    let tint = if resp.hovered() { theme::TEXT } else { color };
    icons::paint(ui.painter(), Rect::from_center_size(rect.center(), Vec2::splat(20.0)), icon, tint);
    resp.on_hover_text(tooltip).on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Neutral segmented chip (8 px corners).
pub fn chip(ui: &mut Ui, label: &str, selected: bool) -> Response {
    let (fill, text, stroke) = if selected {
        (theme::SURFACE_3, theme::INK, Stroke::new(1.0_f32, theme::HAIRLINE_TOP))
    } else {
        (theme::CANVAS, theme::INK_SECONDARY, Stroke::new(1.0_f32, theme::HAIRLINE))
    };
    ui.add(
        egui::Button::new(RichText::new(label).color(text))
            .fill(fill)
            .stroke(stroke)
            .corner_radius(radius(theme::R_CONTROL))
            .min_size(vec2(0.0, 32.0)),
    )
}

// ── Badges, avatars, status ────────────────────────────────────────────────

/// Unread count pill (full pill, accent fill, tabular digits).
pub fn count_pill(ui: &mut Ui, n: i64) -> Response {
    unread_pill(ui, n)
}

pub fn unread_pill(ui: &mut Ui, n: i64) -> Response {
    let text = format::badge_count(n);
    let galley = ui.painter().layout_no_wrap(text, theme::tabular_font(11.5), theme::ON_ACCENT);
    let size = vec2((galley.size().x + 14.0).max(22.0), 20.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::hover());
    ui.painter().rect_filled(rect, radius(theme::R_PILL), theme::ACCENT);
    ui.painter().galley(rect.center() - galley.size() / 2.0, galley, theme::ON_ACCENT);
    resp
}

/// Small outlined label pill, e.g. "Private conversation".
pub fn label_pill(ui: &mut Ui, text: &str, icon: Option<Icon>) -> Response {
    let font = FontId::proportional(11.5);
    let galley = ui.painter().layout_no_wrap(text.to_string(), font, theme::TEXT_MUTED);
    let icon_w = if icon.is_some() { 16.0 } else { 0.0 };
    let size = vec2(galley.size().x + 18.0 + icon_w, 22.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::hover());
    ui.painter().rect_stroke(rect, radius(theme::R_PILL), Stroke::new(1.0_f32, theme::BORDER), StrokeKind::Inside);
    let mut x = rect.min.x + 9.0;
    if let Some(i) = icon {
        icons::paint(
            ui.painter(),
            Rect::from_center_size(egui::pos2(x + 6.0, rect.center().y), Vec2::splat(13.0)),
            i,
            if i == Icon::Lock { theme::STATUS_ENCRYPTED } else { theme::TEXT_MUTED },
        );
        x += 16.0;
    }
    ui.painter().galley(egui::pos2(x, rect.center().y - galley.size().y / 2.0), galley, theme::TEXT_MUTED);
    resp
}

/// Physical command-key chrome; metadata stays fixed-width.
pub fn keycap_badge(ui: &mut Ui, text: &str) -> Response {
    let inner = Frame::new()
        .fill(theme::SURFACE_3)
        .stroke(Stroke::new(1.0_f32, theme::HAIRLINE_TOP))
        .corner_radius(radius(theme::R_KEYCAP))
        .inner_margin(Margin::symmetric(5, 2))
        .show(ui, |ui| ui.label(RichText::new(text).font(theme::tabular_font(11.0)).color(theme::INK_SECONDARY)));
    inner.response
}

/// This badge is reserved for conversations whose actual mode is OpenMLS.
pub fn encryption_badge(ui: &mut Ui) -> Response {
    Frame::new()
        .fill(theme::ENCRYPTED_TINT)
        .stroke(Stroke::new(1.0_f32, theme::STATUS_ENCRYPTED.gamma_multiply(0.24)))
        .corner_radius(radius(theme::R_KEYCAP))
        .inner_margin(Margin::symmetric(7, 3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                icons::icon(ui, Icon::Lock, 12.0, theme::STATUS_ENCRYPTED);
                ui.label(RichText::new("OpenMLS E2EE").font(theme::tabular_font(11.0)).color(theme::STATUS_ENCRYPTED));
            })
        })
        .response
}

/// Compact context navigation, with a two-pixel indigo selection indicator.
pub fn sidebar_row(ui: &mut Ui, label: &str, icon: Icon, selected: bool, unread: i64) -> Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 32.0), Sense::click());
    if selected || resp.hovered() {
        ui.painter().rect_filled(rect, radius(theme::R_ROW), theme::SURFACE_3);
    }
    if selected {
        let bar = Rect::from_min_size(rect.min + vec2(0.0, 7.0), vec2(2.0, 18.0));
        ui.painter().rect_filled(bar, radius(theme::R_KEYCAP), theme::PRIMARY);
    }
    let ink = if selected { theme::INK } else { theme::INK_SECONDARY };
    icons::paint(ui.painter(), Rect::from_center_size(rect.left_center() + vec2(17.0, 0.0), Vec2::splat(15.0)), icon, ink);
    let text_rect = Rect::from_min_max(rect.min + vec2(32.0, 0.0), rect.max - vec2(if unread > 0 { 42.0 } else { 8.0 }, 0.0));
    let painter = ui.painter().with_clip_rect(text_rect);
    painter.text(text_rect.left_center(), Align2::LEFT_CENTER, label, FontId::proportional(13.0), ink);
    if unread > 0 {
        let pill = Rect::from_center_size(rect.right_center() - vec2(20.0, 0.0), vec2(30.0, 18.0));
        ui.painter().rect_filled(pill, radius(theme::R_PILL), theme::PRIMARY);
        ui.painter().text(pill.center(), Align2::CENTER_CENTER, format::badge_count(unread), theme::tabular_font(10.0), theme::ON_PRIMARY);
    }
    resp.on_hover_text(label).on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// The only place the status teal is used: online/active dots.
pub fn status_dot(painter: &egui::Painter, center: egui::Pos2, radius_px: f32, status: &str, ring: Color32) {
    painter.circle_filled(center, radius_px + 2.0, ring);
    if format::is_active_status(status) {
        painter.circle_filled(center, radius_px, theme::STATUS_TEAL);
    } else if status == "dnd" {
        painter.circle_filled(center, radius_px, theme::STATUS_WARNING);
    } else if status == "idle" {
        painter.circle_filled(center, radius_px, theme::TEXT_MUTED);
    } else {
        painter.circle_stroke(center, radius_px - 0.75, Stroke::new(1.5_f32, theme::TEXT_FAINT));
    }
}

/// Round initials avatar with an optional presence dot.
pub fn avatar(ui: &mut Ui, name: &str, size: f32, status: Option<&str>) -> Response {
    avatar_on(ui, name, size, status, theme::CARD)
}

pub fn avatar_on(ui: &mut Ui, name: &str, size: f32, status: Option<&str>, ring: Color32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    ui.painter().rect_filled(rect, radius(theme::R_PILL), theme::INPUT);
    ui.painter().text(rect.center(), Align2::CENTER_CENTER, format::initials(name), theme::display_font(size * 0.38), theme::TEXT);
    if let Some(st) = status {
        let r = (size * 0.12).max(3.5);
        status_dot(ui.painter(), rect.right_bottom() - vec2(r + 1.0, r + 1.0), r, st, ring);
    }
    resp
}

// ── Inputs ─────────────────────────────────────────────────────────────────

pub fn text_input(ui: &mut Ui, value: &mut String, hint: &str) -> Response {
    ui.add(TextEdit::singleline(value).hint_text(hint).desired_width(f32::INFINITY).margin(Margin::symmetric(12, 10)))
}

pub fn password_input(ui: &mut Ui, value: &mut String, hint: &str) -> Response {
    ui.add(TextEdit::singleline(value).password(true).hint_text(hint).desired_width(f32::INFINITY).margin(Margin::symmetric(12, 10)))
}

pub fn multiline_input(ui: &mut Ui, value: &mut String, hint: &str, rows: usize) -> Response {
    ui.add(TextEdit::multiline(value).hint_text(hint).desired_rows(rows).desired_width(f32::INFINITY).margin(Margin::symmetric(12, 10)))
}

/// Labelled form field.
pub fn field(ui: &mut Ui, label: &str, add: impl FnOnce(&mut Ui) -> Response) -> Response {
    ui.label(theme::muted(label).size(12.5));
    add(ui)
}

/// Search field with a leading magnifier. Returns the text-edit response.
pub fn search_bar(ui: &mut Ui, value: &mut String, hint: &str) -> Response {
    let mut resp = None;
    Frame::new().fill(theme::INPUT).corner_radius(radius(theme::R_CONTROL)).inner_margin(Margin::symmetric(10, 2)).show(ui, |ui| {
        ui.horizontal(|ui| {
            icons::icon(ui, Icon::Search, 16.0, theme::TEXT_FAINT);
            let r = ui
                .add(TextEdit::singleline(value).hint_text(hint).frame(false).desired_width(f32::INFINITY).margin(Margin::symmetric(0, 8)));
            resp = Some(r);
        });
    });
    resp.expect("search bar always renders")
}

/// Pill switch. Returns `true` when toggled this frame.
pub fn toggle_switch(ui: &mut Ui, on: &mut bool) -> bool {
    let size = vec2(40.0, 24.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let mut changed = false;
    if resp.clicked() {
        *on = !*on;
        changed = true;
    }
    let t = ui.ctx().animate_bool(resp.id, *on);
    let track = if *on { theme::ACCENT } else { theme::INPUT };
    ui.painter().rect_filled(rect, radius(theme::R_PILL), track);
    if !*on {
        ui.painter().rect_stroke(rect, radius(theme::R_PILL), Stroke::new(1.0_f32, theme::BORDER), StrokeKind::Inside);
    }
    let x = egui::lerp((rect.min.x + 12.0)..=(rect.max.x - 12.0), t);
    let knob = if *on { theme::ON_ACCENT } else { theme::TEXT_MUTED };
    ui.painter().circle_filled(egui::pos2(x, rect.center().y), 8.0, knob);
    changed
}

// ── Feedback & states ──────────────────────────────────────────────────────

fn banner(ui: &mut Ui, text: &str, color: Color32, fill: Color32) {
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, color.gamma_multiply(0.5)))
        .corner_radius(radius(theme::R_CONTROL))
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(text).color(color));
        });
}

/// Returns true when dismissed; retry is set only by an explicit click.
pub fn error_banner(ui: &mut Ui, text: &str, mut retry: Option<&mut bool>) -> bool {
    let id = ui.make_persistent_id(("error_banner", text));
    if ui.ctx().data(|data| data.get_temp::<bool>(id).unwrap_or(false)) {
        return true;
    }
    let mut dismissed = false;
    Frame::new()
        .fill(theme::DANGER.gamma_multiply(0.12))
        .stroke(Stroke::new(1.0_f32, theme::DANGER.gamma_multiply(0.28)))
        .corner_radius(radius(theme::R_CONTROL))
        .inner_margin(10)
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(text).color(theme::DANGER));
                if let Some(retry) = retry.as_mut() {
                    if ghost_button(ui, "Try Again").clicked() {
                        **retry = true;
                    }
                }
                dismissed = icon_button(ui, Icon::Close, "Close").clicked();
            });
        });
    if dismissed {
        ui.ctx().data_mut(|data| data.insert_temp(id, true));
    }
    dismissed
}

pub fn info_banner(ui: &mut Ui, text: &str) {
    banner(ui, text, theme::TEXT_MUTED, theme::SURFACE);
}

pub fn loading(ui: &mut Ui, label: &str) {
    ui.label(theme::faint(label));
    for fraction in [0.88, 0.66, 0.78] {
        let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 42.0), Sense::hover());
        ui.painter().rect_filled(
            Rect::from_min_size(rect.min + vec2(0.0, 8.0), vec2(rect.width() * fraction, 12.0)),
            radius(theme::R_KEYCAP),
            theme::SURFACE_3,
        );
        ui.painter().hline(rect.x_range(), rect.bottom(), Stroke::new(1.0_f32, theme::HAIRLINE));
    }
}

/// Failed state with a retry action. Returns `true` when retry was pressed.
pub fn failed(ui: &mut Ui, message: &str) -> bool {
    let mut retry = false;
    ui.add_space(24.0);
    ui.vertical_centered(|ui| {
        ui.label(theme::subheading("Couldn't load this"));
        ui.label(theme::muted(message));
        ui.add_space(8.0);
        retry = secondary_button(ui, "Try Again").clicked();
    });
    retry
}

/// Composed empty state: title, a sentence, and an optional next action.
pub fn empty_state(ui: &mut Ui, title: &str, _body: &str, action: Option<&str>) -> bool {
    let mut clicked = false;
    ui.add_space(16.0);
    ui.vertical_centered(|ui| {
        ui.label(theme::subheading(title));
        if let Some(a) = action {
            ui.add_space(10.0);
            clicked = secondary_button(ui, a).clicked();
        }
    });
    clicked
}

/// Clickable list row with hover/selected background. `add` draws the row content.
pub fn list_row(ui: &mut Ui, selected: bool, add: impl FnOnce(&mut Ui)) -> Response {
    let id = ui.next_auto_id();
    let hovered = ui.ctx().read_response(id.with("row")).is_some_and(|r| r.hovered());
    let pressed = ui.ctx().read_response(id.with("row")).is_some_and(|r| r.is_pointer_button_down_on());
    let fill = if pressed {
        theme::SURFACE_4
    } else if selected {
        theme::SURFACE_3
    } else if hovered {
        theme::HOVER
    } else {
        Color32::TRANSPARENT
    };
    let inner = Frame::new().fill(fill).corner_radius(radius(theme::R_ROW)).inner_margin(Margin::symmetric(10, 6)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        add(ui);
    });
    if selected {
        let rect = inner.response.rect;
        ui.painter().rect_filled(
            Rect::from_min_size(rect.left_top() + vec2(0.0, 7.0), vec2(2.0, (rect.height() - 14.0).max(4.0))),
            radius(theme::R_KEYCAP),
            theme::PRIMARY,
        );
    }
    let resp = ui.interact(inner.response.rect, id.with("row"), Sense::click());
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Whole-card tap target: quiet surface that lifts to `CARD` with a hairline on hover.
pub fn tappable_card(ui: &mut Ui, add: impl FnOnce(&mut Ui)) -> Response {
    let id = ui.next_auto_id();
    let hovered = ui.ctx().read_response(id.with("tap")).is_some_and(|r| r.hovered());
    let (fill, stroke) = if hovered {
        (theme::CARD, Stroke::new(1.0_f32, theme::BORDER))
    } else {
        (theme::SURFACE, Stroke::new(1.0_f32, theme::BORDER.gamma_multiply(0.4)))
    };
    let inner = Frame::new().fill(fill).stroke(stroke).corner_radius(radius(theme::R_CARD)).inner_margin(Margin::same(16)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        add(ui);
    });
    ui.interact(inner.response.rect, id.with("tap"), Sense::click()).on_hover_cursor(egui::CursorIcon::PointingHand)
}

pub fn separator(ui: &mut Ui) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 1.0), Sense::hover());
    ui.painter().rect_filled(rect, 0.0, theme::HAIRLINE);
}

/// Fixed 36px icon target in the 56px deep navigation rail.
pub fn rail_item(ui: &mut Ui, icon: Icon, label: &str, selected: bool, badge: i64) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(36.0), Sense::click());
    if selected || resp.hovered() {
        ui.painter().rect_filled(rect, radius(theme::R_CONTROL), theme::SURFACE_3);
    }
    if selected {
        ui.painter().rect_filled(
            Rect::from_min_size(rect.left_center() - vec2(10.0, 9.0), vec2(3.0, 18.0)),
            radius(theme::R_KEYCAP),
            theme::PRIMARY,
        );
    }
    icons::paint(
        ui.painter(),
        Rect::from_center_size(rect.center(), Vec2::splat(20.0)),
        icon,
        if selected || resp.hovered() { theme::INK } else { theme::INK_SECONDARY },
    );
    if badge > 0 {
        let galley = ui.painter().layout_no_wrap(format::badge_count(badge), theme::tabular_font(9.0), theme::ON_PRIMARY);
        let pill = Rect::from_center_size(rect.right_top() - vec2(1.0, -3.0), vec2((galley.size().x + 6.0).max(14.0), 14.0));
        ui.painter().rect_filled(pill, radius(theme::R_PILL), theme::PRIMARY);
        ui.painter().galley(pill.center() - galley.size() / 2.0, galley, theme::ON_PRIMARY);
    }
    resp.on_hover_text(label).on_hover_cursor(egui::CursorIcon::PointingHand)
}

pub fn community_squircle(ui: &mut Ui, name: &str, selected: bool, unread: i64) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(36.0), Sense::click());
    ui.painter().rect_filled(rect, radius(theme::R_CONTROL), if selected || resp.hovered() { theme::SURFACE_4 } else { theme::SURFACE_2 });
    ui.painter().rect_stroke(rect, radius(theme::R_CONTROL), Stroke::new(1.0_f32, theme::HAIRLINE), StrokeKind::Inside);
    ui.painter().text(rect.center(), Align2::CENTER_CENTER, format::initials(name), theme::display_font(13.0), theme::INK_SECONDARY);
    if selected {
        ui.painter().rect_filled(
            Rect::from_min_size(rect.left_center() - vec2(10.0, 9.0), vec2(3.0, 18.0)),
            radius(theme::R_KEYCAP),
            theme::PRIMARY,
        );
    } else if unread > 0 {
        ui.painter().circle_filled(rect.right_top() - vec2(1.0, -1.0), 3.0, theme::PRIMARY);
    }
    resp.on_hover_text(name).on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Click-to-open popup menu anchored below `anchor` (closes on any click inside or outside).
pub fn popup_menu(ui: &mut Ui, anchor: &Response, add: impl FnOnce(&mut Ui)) {
    let id = anchor.id.with("popup");
    if anchor.clicked() {
        ui.memory_mut(|m| m.toggle_popup(id));
    }
    egui::popup::popup_below_widget(ui, id, anchor, egui::PopupCloseBehavior::CloseOnClick, add);
}

/// Section title row used inside panes.
pub fn pane_header(ui: &mut Ui, title: &str, trailing: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        ui.label(theme::heading(title));
        ui.with_layout(Layout::right_to_left(Align::Center), trailing);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dot_uses_teal_only_for_active_states() {
        // Rendering is exercised in the app; here we assert the status classification.
        assert!(format::is_active_status("online"));
        assert!(!format::is_active_status("idle"));
        assert!(!format::is_active_status("dnd"));
        assert!(!format::is_active_status("offline"));
    }
}

/// A compact segmented mode control on the canvas track.
pub fn segmented(ui: &mut Ui, labels: &[&str], selected: &mut usize) {
    Frame::new().fill(theme::CANVAS).corner_radius(radius(theme::R_CONTROL)).inner_margin(3).show(ui, |ui| {
        ui.horizontal(|ui| {
            for (index, label) in labels.iter().enumerate() {
                if ui
                    .add(
                        egui::Button::new(*label)
                            .fill(if index == *selected { theme::SURFACE_3 } else { Color32::TRANSPARENT })
                            .stroke(Stroke::NONE),
                    )
                    .clicked()
                {
                    *selected = index;
                }
            }
        });
    });
}

pub fn community_avatar(ui: &mut Ui, name: &str) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(32.0), Sense::hover());
    ui.painter().rect_filled(rect, radius(theme::R_CONTROL), theme::SURFACE_3);
    ui.painter().text(rect.center(), Align2::CENTER_CENTER, format::initials(name), egui::FontId::proportional(13.0), theme::INK);
}
