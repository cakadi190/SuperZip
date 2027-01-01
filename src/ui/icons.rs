//! Interface icons.
//!
//! Icons are Font Awesome Free (solid), embedded in the program so they look
//! the same on every Windows version. Font licence (SIL OFL 1.1):
//! `assets/fontawesome-LICENSE.txt`.

use eframe::egui::{self, Align2, Color32, FontFamily, FontId, Pos2, Rect, Ui, Vec2};

/// Font family name the icon font is registered under.
pub const FAMILY: &str = "icons";

/// The icon font itself, registered by `theme::install_fonts`.
pub const FONT_DATA: &[u8] = include_bytes!("../../assets/fa-solid-900.ttf");

/// Font Awesome fills more of the em box than the text around it; this keeps
/// an icon visually inside its rect.
const SCALE: f32 = 0.9;

pub fn font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(FAMILY.into()))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Icon {
    Open,
    Extract,
    New,
    Add,
    Delete,
    Test,
    Find,
    Columns,
    Refresh,
    Gear,
    Sun,
    Moon,
    Home,
    Desktop,
    Documents,
    Downloads,
    Folder,
    ChevronRight,
    ChevronLeft,
    ChevronDown,
    Close,
    Check,
    Lock,
    Archive,
    Search,
    Info,
    Save,
    Edit,
    Plus,
    Minus,
    Grid,
    Rows,
    ArrowUp,
    Back,
    Forward,
    View,
    PreviewPane,
    DetailsPane,
    ViewDetails,
    ViewSmall,
    ViewMedium,
    ViewLarge,
    ViewXL,
    Copy,
    Cut,
    Paste,
    SelectAll,
    Sort,
    Filter,
    More,
    Help,
    Key,
    Comment,
    Warning,
    Rename,
    Picture,
    Music,
    Video,
    Document,
    Wrench,
    Palette,
    Globe,
    Shield,
    Exit,
    History,
    Play,
    Pause,
    ZoomIn,
    ZoomOut,
    Fullscreen,
    Bullet,
    Volume,
    Mute,
}

impl Icon {
    /// Codepoint in Font Awesome Free solid.
    pub fn glyph(self) -> char {
        match self {
            Icon::Open => '\u{f07c}',
            Icon::Extract => '\u{f49e}',
            Icon::New => '\u{f1c6}',
            Icon::Add => '\u{e494}',
            Icon::Delete => '\u{f2ed}',
            Icon::Test => '\u{f46c}',
            Icon::Find => '\u{f002}',
            Icon::Columns => '\u{f0db}',
            Icon::Refresh => '\u{f2f9}',
            Icon::Gear => '\u{f013}',
            Icon::Sun => '\u{f185}',
            Icon::Moon => '\u{f186}',
            Icon::Home => '\u{f015}',
            Icon::Desktop => '\u{f390}',
            Icon::Documents => '\u{f15c}',
            Icon::Downloads => '\u{f019}',
            Icon::Folder => '\u{f07b}',
            Icon::ChevronRight => '\u{f054}',
            Icon::ChevronLeft => '\u{f053}',
            Icon::ChevronDown => '\u{f078}',
            Icon::Close => '\u{f00d}',
            Icon::Check => '\u{f00c}',
            Icon::Lock => '\u{f023}',
            Icon::Archive => '\u{f187}',
            Icon::Search => '\u{f002}',
            Icon::Info => '\u{f05a}',
            Icon::Save => '\u{f0c7}',
            Icon::Edit => '\u{f304}',
            Icon::Plus => '\u{2b}',
            Icon::Minus => '\u{f068}',
            Icon::Grid => '\u{f009}',
            Icon::Rows => '\u{f03a}',
            Icon::ArrowUp => '\u{f062}',
            Icon::Back => '\u{f060}',
            Icon::Forward => '\u{f061}',
            Icon::View => '\u{f06e}',
            Icon::PreviewPane => '\u{f2d0}',
            Icon::DetailsPane => '\u{f802}',
            Icon::ViewDetails => '\u{f00b}',
            Icon::ViewSmall => '\u{f00a}',
            Icon::ViewMedium => '\u{f009}',
            Icon::ViewLarge => '\u{f03e}',
            Icon::ViewXL => '\u{f302}',
            Icon::Copy => '\u{f0c5}',
            Icon::Cut => '\u{f0c4}',
            Icon::Paste => '\u{f0ea}',
            Icon::SelectAll => '\u{f247}',
            Icon::Sort => '\u{f07d}',
            Icon::Filter => '\u{f0b0}',
            Icon::More => '\u{f141}',
            Icon::Help => '\u{f059}',
            Icon::Key => '\u{f084}',
            Icon::Comment => '\u{f075}',
            Icon::Warning => '\u{f071}',
            Icon::Rename => '\u{f246}',
            Icon::Picture => '\u{f03e}',
            Icon::Music => '\u{f001}',
            Icon::Video => '\u{f008}',
            Icon::Document => '\u{f15b}',
            Icon::Wrench => '\u{f0ad}',
            Icon::Palette => '\u{f53f}',
            Icon::Globe => '\u{f0ac}',
            Icon::Shield => '\u{f3ed}',
            Icon::Exit => '\u{f2f5}',
            Icon::History => '\u{f1da}',
            Icon::Play => '\u{f04b}',
            Icon::Pause => '\u{f04c}',
            Icon::ZoomIn => '\u{f00e}',
            Icon::ZoomOut => '\u{f010}',
            Icon::Fullscreen => '\u{f065}',
            Icon::Bullet => '\u{f111}',
            Icon::Volume => '\u{f028}',
            Icon::Mute => '\u{f6a9}',
        }
    }
}

/// Paint `icon` centred inside `rect`.
pub fn paint(ui: &Ui, rect: Rect, icon: Icon, color: Color32) {
    paint_with(ui.painter(), rect, icon, color);
}

/// Same as [`paint`], on any painter (layers, overlays).
pub fn paint_with(p: &egui::Painter, rect: Rect, icon: Icon, color: Color32) {
    let size = rect.width().min(rect.height()).max(1.0) * SCALE;
    p.text(rect.center(), Align2::CENTER_CENTER, icon.glyph(), font(size), color);
}

/// Paint `icon` rotated by `angle` radians about the centre of `rect`.
pub fn paint_rotated(p: &egui::Painter, rect: Rect, icon: Icon, color: Color32, angle: f32) {
    if angle.abs() < 1e-3 {
        paint_with(p, rect, icon, color);
        return;
    }
    let size = rect.width().min(rect.height()).max(1.0) * SCALE;
    let galley = p.layout_no_wrap(icon.glyph().to_string(), font(size), color);
    let half = galley.size() * 0.5;
    let rot = egui::emath::Rot2::from_angle(angle);
    let pos = rect.center() - rot * half;
    p.add(egui::epaint::TextShape::new(pos, galley, color).with_angle(angle));
}

/// Convenience: an interactive icon button.
pub fn icon_button(
    ui: &mut Ui,
    icon: Icon,
    size: Vec2,
    fg: Color32,
    hover_bg: Color32,
) -> eframe::egui::Response {
    let (rect, resp) = ui.allocate_exact_size(size, eframe::egui::Sense::click());
    let t = super::hover_fill(ui, rect, resp.id.with("hov"), resp.hovered(), 6, hover_bg);
    let pt = super::anim::hover_t_with(ui.ctx(), resp.id.with("press"), resp.is_pointer_button_down_on(), 0.08);
    let edge = (rect.width().min(rect.height()) - 10.0).clamp(10.0, 18.0) - 1.5 * pt;
    let inner = Rect::from_center_size(rect.center(), Vec2::splat(edge));
    paint(ui, inner, icon, super::anim::lerp_color(fg, ui.visuals().override_text_color.unwrap_or(fg), t));
    super::focus_ring(ui, &resp, rect);
    resp
}

/// Draw an icon and a label in a row, returning the response.
pub fn labelled(
    ui: &mut Ui,
    icon: Icon,
    label: &str,
    fg: Color32,
    text: Color32,
    size: Vec2,
) -> eframe::egui::Response {
    let (rect, resp) = ui.allocate_exact_size(size, eframe::egui::Sense::click());
    let icon_rect = Rect::from_center_size(
        Pos2::new(rect.min.x + size.y * 0.5, rect.center().y),
        Vec2::splat(size.y * 0.5),
    );
    paint(ui, icon_rect, icon, fg);
    ui.painter().text(
        Pos2::new(icon_rect.max.x + 6.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        eframe::egui::FontId::proportional(12.0),
        text,
    );
    resp
}
