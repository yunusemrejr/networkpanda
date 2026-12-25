use eframe::egui::{self, Align2, Ui, Vec2};

use super::{theme, UiState};

pub(crate) fn draw_help(ui: &mut Ui, state: &mut UiState) {
    let ctx = ui.ctx().clone();
    let mut open = true;
    let mut close = false;
    egui::Window::new("Shortcuts & navigation")
        .anchor(Align2::CENTER_CENTER, Vec2::new(0.0, -20.0))
        .collapsible(false)
        .resizable(false)
        .default_width(580.0)
        .open(&mut open)
        .show(&ctx, |ui| {
            ui.set_min_width(560.0);
            let heading = |ui: &mut Ui, text: &str| {
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(text)
                        .font(theme::sans_bd(11.0))
                        .color(theme::accent()),
                );
            };
            let row = |ui: &mut Ui, keys: &str, desc: &str| {
                ui.horizontal(|ui| {
                    ui.add_sized(
                        [134.0, 20.0],
                        egui::Label::new(
                            egui::RichText::new(keys)
                                .font(theme::data_md(11.0))
                                .color(theme::text()),
                        ),
                    );
                    ui.label(
                        egui::RichText::new(desc)
                            .font(theme::sans(12.0))
                            .color(theme::dim()),
                    );
                });
            };
            heading(ui, "MOVE");
            row(
                ui,
                "1 – 8",
                "Overview, Devices, Traffic, Threats, Network, Timeline, Patterns, Dashboards",
            );
            row(ui, "D", "Open Dashboards Studio (8 built-in presets + custom boards)");
            row(
                ui,
                "Ctrl + K",
                "Omni-search across devices, flows, findings, patterns, dashboards & interfaces",
            );
            row(ui, "/", "Focus the search bar on the current view");
            row(
                ui,
                "Ctrl + / − / 0",
                "Zoom interface 80–150% or reset to 100% (saved locally)",
            );
            row(
                ui,
                "Esc",
                "Close overlay, clear flow, clear filters, clear selection",
            );
            heading(ui, "ACT");
            row(ui, "S", "Scan local subnets for devices and open ports");
            row(
                ui,
                "Space",
                "Pause or resume the live view without losing data",
            );
            row(
                ui,
                "T",
                "Cycle theme (Obsidian / Alabaster / High contrast, saved locally)",
            );
            row(ui, "Report", "Write an offline HTML report with SVG trend charts");
            heading(ui, "INVESTIGATE");
            row(
                ui,
                "Traffic",
                "Click a flow to open its full inspector; click headers or class bars to filter",
            );
            row(
                ui,
                "Network",
                "Hover a node to trace links; click to focus; double-click to inspect",
            );
            row(
                ui,
                "Devices",
                "Rename a device, open its flows, or jump to its Timeline",
            );
            row(
                ui,
                "Patterns",
                "Filter by rhythm or click heatmap cells to inspect service cadence",
            );
            row(
                ui,
                "Threats",
                "Mute noisy findings; mute state is saved locally",
            );
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("Close").clicked() {
                    close = true;
                }
            });
        });
    if close || !open {
        state.help_open = false;
    }
}

pub(crate) fn draw_rename(ui: &mut Ui, state: &mut UiState) {
    let Some((ip, mut name)) = state.rename_device.take() else {
        return;
    };
    let ctx = ui.ctx().clone();
    let focus = state.rename_focus;
    state.rename_focus = false;
    let mut save = false;
    let mut cancel = false;
    let mut reset = false;
    egui::Window::new("Rename device")
        .anchor(Align2::CENTER_CENTER, Vec2::new(0.0, -50.0))
        .collapsible(false)
        .resizable(false)
        .default_width(360.0)
        .show(&ctx, |ui| {
            ui.set_min_width(340.0);
            ui.label(
                egui::RichText::new(format!("{ip} · local alias"))
                    .font(theme::sans(11.0))
                    .color(theme::dim()),
            );
            ui.add_space(6.0);
            let resp = ui.add(
                egui::TextEdit::singleline(&mut name)
                    .id(egui::Id::unique("np-rename-input"))
                    .hint_text("e.g. Living room TV")
                    .desired_width(340.0)
                    .font(theme::sans(13.0)),
            );
            if focus {
                resp.request_focus();
            }
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(
                    "Stored only on this machine. Leave empty to use the discovered name.",
                )
                .font(theme::sans(10.5))
                .color(theme::faint()),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Save").clicked() {
                    save = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
                if ui.button("Reset name").clicked() {
                    reset = true;
                }
            });
        });
    if save {
        if state.profile.set_device_name(ip, &name) {
            state.toast(format!("Saved name for {ip}"));
        }
        state.rename_device = None;
        ctx.memory_mut(|m| m.stop_text_input());
    } else if reset {
        if state.profile.set_device_name(ip, "") {
            state.toast(format!("Reset name for {ip}"));
        }
        state.rename_device = None;
        ctx.memory_mut(|m| m.stop_text_input());
    } else if cancel {
        state.rename_device = None;
        ctx.memory_mut(|m| m.stop_text_input());
    } else {
        state.rename_device = Some((ip, name));
    }
}
