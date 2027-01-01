//! The command bar, in the style of Windows 11 File Explorer: a slim row of
//! commands in groups, the main ones labelled, and a "…" menu that takes
//! whatever does not fit.

use eframe::egui::{self, Align, Align2, FontId, Pos2, Rect, Sense, Ui, Vec2};

use super::anim;
use super::icons::{self, Icon};
use crate::app::App;
use crate::settings::ToolbarSize;
use crate::theme::Palette;
use crate::tr;

#[derive(Clone, Copy, PartialEq)]
enum Cmd {
    Open,
    Extract,
    New,
    Add,
    Rename,
    Delete,
    Test,
    Find,
}

struct Item {
    cmd: Cmd,
    icon: Icon,
    label: &'static str,
    /// Show the label beside the icon (large toolbar only).
    labelled: bool,
    enabled: bool,
    /// Items in different groups are parted by a separator.
    group: u8,
}

const HEIGHT: f32 = 32.0;
const ICON_ONLY: f32 = 36.0;
const SEPARATOR: f32 = 9.0;
const GAP: f32 = 2.0;

fn width_of(ui: &Ui, item: &Item, large: bool) -> f32 {
    if large && item.labelled {
        36.0 + super::text_width(ui, item.label, 12.5) + 10.0
    } else {
        ICON_ONLY
    }
}

fn button(ui: &mut Ui, p: &Palette, item_icon: Icon, label: &str, width: f32, enabled: bool) -> egui::Response {
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, HEIGHT), sense);
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, label));
    let t = super::hover_fill(ui, rect, resp.id.with("hov"), enabled && resp.hovered(), 6, p.hover);
    let color = if enabled { p.text } else { anim::with_alpha(p.text_faint, 0.6) };
    let tint = if enabled { anim::lerp_color(p.text, p.accent, t) } else { color };
    let press = if enabled && resp.is_pointer_button_down_on() { 0.9 } else { 1.0 };
    let with_text = width > ICON_ONLY;
    // Mirrored layouts put the icon on the right of its label.
    let rtl = super::rtl();
    let icon_x = if !with_text {
        rect.center().x
    } else if rtl {
        rect.right() - 18.0
    } else {
        rect.left() + 18.0
    };
    icons::paint(
        ui,
        Rect::from_center_size(Pos2::new(icon_x, rect.center().y), Vec2::splat(17.0 * press)),
        item_icon,
        tint,
    );
    if with_text {
        let (x, align) = if rtl {
            (rect.right() - 32.0, Align2::RIGHT_CENTER)
        } else {
            (rect.left() + 32.0, Align2::LEFT_CENTER)
        };
        ui.painter().text(Pos2::new(x, rect.center().y), align, label, FontId::proportional(12.5), color);
    }
    super::focus_ring(ui, &resp, rect);
    if with_text {
        resp
    } else {
        resp.on_hover_text(label)
    }
}

fn separator(ui: &mut Ui, p: &Palette) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(SEPARATOR, HEIGHT), Sense::hover());
    ui.painter().rect_filled(Rect::from_center_size(rect.center(), Vec2::new(1.0, 20.0)), 0, p.border_strong);
}

impl App {
    pub fn ui_toolbar(&mut self, ctx: &egui::Context) {
        if self.settings.show_toolbar == ToolbarSize::Hidden {
            return;
        }
        let p = self.palette.clone();
        let large = self.settings.show_toolbar == ToolbarSize::Large;
        egui::TopBottomPanel::top("toolbar")
            .exact_height(if large { 46.0 } else { 38.0 })
            .frame(egui::Frame::new().fill(p.bg).inner_margin(egui::Margin::symmetric(8, 0)))
            .show(ctx, |ui| {
                super::dir_root(ui, |ui| {
                    ui.horizontal_centered(|ui| {
                        ui.spacing_mut().item_spacing.x = GAP;
                        // The view controls sit at the far end; commands get
                        // the room that is left.
                        ui.with_layout(super::end_to_start(Align::Center), |ui| {
                            let preview = self.settings.show_preview;
                            if button(ui, &p, Icon::PreviewPane, tr!("Preview pane"), ICON_ONLY, true).clicked() {
                                self.settings.show_preview = !preview;
                            }
                            if button(ui, &p, Icon::Refresh, tr!("Refresh"), ICON_ONLY, true).clicked() {
                                self.reload_after_change();
                            }
                            separator(ui, &p);
                            self.view_dropdown(ui, &p);
                            self.sort_dropdown(ui, &p);
                            separator(ui, &p);
                            ui.with_layout(super::start_to_end(Align::Center), |ui| {
                                self.command_items(ui, &p, large);
                            });
                        });
                    });
                })
            });
    }

    fn command_items(&mut self, ui: &mut Ui, p: &Palette, large: bool) {
        let modify = self.can_modify();
        let archive = self.has_archive();
        let item = |cmd, icon, label, labelled, enabled, group| Item { cmd, icon, label, labelled, enabled, group };
        let items = [
            item(Cmd::Open, Icon::Open, tr!("Open"), true, true, 0),
            item(Cmd::Extract, Icon::Extract, tr!("Extract"), true, true, 0),
            item(Cmd::New, Icon::New, tr!("New"), true, true, 0),
            item(Cmd::Add, Icon::Add, tr!("Add"), false, modify, 1),
            item(Cmd::Rename, Icon::Rename, tr!("Rename"), false, modify, 1),
            item(Cmd::Delete, Icon::Delete, tr!("Delete"), false, modify, 1),
            item(Cmd::Test, Icon::Test, tr!("Test"), false, archive, 2),
            item(Cmd::Find, Icon::Find, tr!("Find"), false, true, 2),
        ];

        // How many fit, keeping room for the "…" button.
        let room = ui.available_width() - ICON_ONLY - SEPARATOR - 3.0 * GAP;
        let mut used = 0.0;
        let mut shown = 0;
        let mut group = 0;
        for it in &items {
            let mut w = width_of(ui, it, large) + GAP;
            if it.group != group {
                w += SEPARATOR + GAP;
            }
            if used + w > room {
                break;
            }
            used += w;
            group = it.group;
            shown += 1;
        }

        let mut run = None;
        let mut group = 0;
        for it in &items[..shown] {
            if it.group != group {
                separator(ui, p);
                group = it.group;
            }
            let w = width_of(ui, it, large);
            if button(ui, p, it.icon, it.label, w, it.enabled).clicked() {
                run = Some(it.cmd);
            }
        }

        separator(ui, p);
        let more = button(ui, p, Icon::More, tr!("More"), ICON_ONLY, true);
        egui::Popup::menu(&more).gap(4.0).show(|ui| {
            super::menu_enter(ui);
            for it in &items[shown..] {
                if super::menu_row(ui, Some(it.icon), it.label, super::MenuMark::None, it.enabled).clicked() {
                    run = Some(it.cmd);
                    ui.close();
                }
            }
            if shown < items.len() {
                super::menu_sep(ui);
            }
            let c = &mut self.settings.columns;
            let all_on = c.method && c.crc && c.encryption;
            if super::menu_row(ui, Some(Icon::Columns), "Columns", super::MenuMark::Check(all_on), true).clicked() {
                c.method = !all_on;
                c.crc = !all_on;
                c.encryption = !all_on;
                ui.close();
            }
        });

        match run {
            Some(Cmd::Open) => self.open_archive_dialog(),
            Some(Cmd::Extract) => self.open_extract_dialog(false),
            Some(Cmd::New) => self.open_create_dialog(Vec::new()),
            Some(Cmd::Add) => self.add_files_pressed(),
            Some(Cmd::Rename) => self.rename_selected(),
            Some(Cmd::Delete) => self.delete_selected(),
            Some(Cmd::Test) => self.test_archive(),
            Some(Cmd::Find) => {
                self.dialogs.find = true;
                self.find.active = true;
            }
            None => {}
        }
    }
}
