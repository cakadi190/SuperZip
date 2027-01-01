//! The custom title bar: app mark, menus, window title, search and the
//! minimise / maximise / close buttons, in one strip (the native caption is
//! switched off). Also the resize handles the native frame used to provide.

use eframe::egui::{
    self, Align, Align2, Color32, CursorIcon, FontId, Pos2, Rect, ResizeDirection, Sense, Stroke, Ui,
    Vec2, ViewportCommand,
};

use super::anim;
use crate::theme::Palette;
use crate::tr;

/// Height of the title bar.
pub const HEIGHT: f32 = 40.0;

/// Size of one caption button, as on Windows 11.
const BUTTON: Vec2 = Vec2::new(46.0, HEIGHT);

#[derive(Clone, Copy, PartialEq)]
enum Caption {
    Minimize,
    Maximize,
    Restore,
    Close,
}

fn caption_button(ui: &mut Ui, p: &Palette, kind: Caption) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(BUTTON, Sense::click());
    let label = match kind {
        Caption::Minimize => tr!("Minimize"),
        Caption::Maximize => tr!("Maximize"),
        Caption::Restore => tr!("Restore"),
        Caption::Close => tr!("Close"),
    };
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label));
    let t = anim::hover_t(ui.ctx(), resp.id.with("hov"), resp.hovered());
    let close = kind == Caption::Close;
    let fill = if close { Color32::from_rgb(196, 43, 28) } else { p.hover };
    ui.painter().rect_filled(rect, 0, anim::with_alpha(fill, t));
    let color = if close { anim::lerp_color(p.text, Color32::WHITE, t) } else { p.text };

    // Drawn rather than taken from the icon font: caption glyphs are hairlines.
    let painter = ui.painter();
    let line = Stroke::new(1.0_f32, color);
    let r = Rect::from_center_size(rect.center(), Vec2::splat(10.0));
    match kind {
        Caption::Minimize => {
            painter.line_segment([r.left_center(), r.right_center()], line);
        }
        Caption::Maximize => {
            painter.rect_stroke(r, 1.5, line, egui::StrokeKind::Inside);
        }
        Caption::Restore => {
            let front = Rect::from_min_max(r.min + Vec2::new(0.0, 2.0), r.max - Vec2::new(2.0, 0.0));
            painter.rect_stroke(front, 1.5, line, egui::StrokeKind::Inside);
            painter.add(egui::Shape::line(
                vec![
                    Pos2::new(r.min.x + 2.0, r.min.y),
                    r.right_top(),
                    Pos2::new(r.max.x, r.max.y - 2.0),
                ],
                line,
            ));
        }
        Caption::Close => {
            painter.line_segment([r.left_top(), r.right_bottom()], line);
            painter.line_segment([r.right_top(), r.left_bottom()], line);
        }
    }
    resp
}

/// Minimise, maximise / restore and close. Call inside an end-to-start
/// layout, so close lands on the outer edge.
pub fn caption_buttons(ui: &mut Ui, p: &Palette) {
    let maximized = ui.input(|i| i.viewport().maximized.unwrap_or(false));
    ui.spacing_mut().item_spacing.x = 0.0;
    if caption_button(ui, p, Caption::Close).clicked() {
        ui.ctx().send_viewport_cmd(ViewportCommand::Close);
    }
    let middle = if maximized { Caption::Restore } else { Caption::Maximize };
    if caption_button(ui, p, middle).clicked() {
        ui.ctx().send_viewport_cmd(ViewportCommand::Maximized(!maximized));
    }
    if caption_button(ui, p, Caption::Minimize).clicked() {
        ui.ctx().send_viewport_cmd(ViewportCommand::Minimized(true));
    }
}

/// Make the whole strip move the window, and double-click toggle maximise.
/// Call before adding widgets, so they take the pointer first.
pub fn drag_area(ui: &mut Ui) {
    let resp = ui.interact(ui.max_rect(), ui.id().with("title_drag"), Sense::click_and_drag());
    if resp.double_clicked() {
        let maximized = ui.input(|i| i.viewport().maximized.unwrap_or(false));
        ui.ctx().send_viewport_cmd(ViewportCommand::Maximized(!maximized));
    } else if resp.drag_started_by(egui::PointerButton::Primary) {
        ui.ctx().send_viewport_cmd(ViewportCommand::StartDrag);
    }
}

/// The window title, centred in whatever room is left between the menus and
/// the search box.
pub fn title_text(ui: &Ui, p: &Palette, title: &str) {
    let room = ui.available_rect_before_wrap().shrink2(Vec2::new(8.0, 0.0));
    if room.width() < 60.0 {
        return;
    }
    let text = super::ellipsize(ui, title, 12.0, room.width());
    ui.painter().text(
        Pos2::new(room.center().x, room.center().y),
        Align2::CENTER_CENTER,
        text,
        FontId::proportional(12.0),
        p.text_muted,
    );
}

/// Invisible strips along the window edges that start a native resize.
pub fn resize_handles(ctx: &egui::Context) {
    let (maximized, fullscreen) = ctx.input(|i| {
        let v = i.viewport();
        (v.maximized.unwrap_or(false), v.fullscreen.unwrap_or(false))
    });
    if maximized || fullscreen {
        return;
    }
    const EDGE: f32 = 4.0;
    const CORNER: f32 = 8.0;
    let s = ctx.content_rect();
    let (l, t, r, b) = (s.left(), s.top(), s.right(), s.bottom());
    let rect = |x0: f32, y0: f32, x1: f32, y1: f32| Rect::from_min_max(Pos2::new(x0, y0), Pos2::new(x1, y1));
    use ResizeDirection::*;
    let handles = [
        (North, CursorIcon::ResizeNorth, rect(l + CORNER, t, r - CORNER, t + EDGE)),
        (South, CursorIcon::ResizeSouth, rect(l + CORNER, b - EDGE, r - CORNER, b)),
        (West, CursorIcon::ResizeWest, rect(l, t + CORNER, l + EDGE, b - CORNER)),
        (East, CursorIcon::ResizeEast, rect(r - EDGE, t + CORNER, r, b - CORNER)),
        (NorthWest, CursorIcon::ResizeNorthWest, rect(l, t, l + CORNER, t + CORNER)),
        (NorthEast, CursorIcon::ResizeNorthEast, rect(r - CORNER, t, r, t + CORNER)),
        (SouthWest, CursorIcon::ResizeSouthWest, rect(l, b - CORNER, l + CORNER, b)),
        (SouthEast, CursorIcon::ResizeSouthEast, rect(r - CORNER, b - CORNER, r, b)),
    ];
    for (n, (dir, cursor, area)) in handles.into_iter().enumerate() {
        egui::Area::new(egui::Id::new(("resize", n)))
            .order(egui::Order::Foreground)
            .fixed_pos(area.min)
            .show(ctx, |ui| {
                let (_, resp) = ui.allocate_exact_size(area.size(), Sense::drag());
                if resp.hovered() || resp.dragged() {
                    ui.ctx().set_cursor_icon(cursor);
                }
                if resp.drag_started_by(egui::PointerButton::Primary) {
                    ui.ctx().send_viewport_cmd(ViewportCommand::BeginResize(dir));
                }
            });
    }
}

/// The part of the window below the title bar: what overlays may cover, so
/// the window can still be moved, minimised and closed while a dialog is up.
pub fn body_rect(ctx: &egui::Context) -> Rect {
    let mut rect = ctx.content_rect();
    let bar = ctx.data(|d| d.get_temp::<f32>(egui::Id::new("title_bar_height"))).unwrap_or(0.0);
    rect.min.y += bar;
    rect
}

/// Record that this window has a custom title bar, for [`body_rect`].
pub fn reserve(ctx: &egui::Context) {
    ctx.data_mut(|d| d.insert_temp(egui::Id::new("title_bar_height"), HEIGHT));
}

/// Vertically centred, start-to-end row that fills the bar.
pub fn row_layout() -> egui::Layout {
    super::start_to_end(Align::Center)
}
