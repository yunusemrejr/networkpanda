//! Built-in & dynamic Dashboards Studio: 8 NOC presets, 22 live telemetry widgets,
//! responsive 12-column grid, device scoping, search, and custom board builder.

use crate::gui::charts::{self, RankBarRow, SeriesInput};
use crate::gui::dashboards_model::{self, DashboardDef, WidgetKind, WidgetSpec};
use crate::gui::views::search_box;
use crate::gui::{theme, widgets as w, UiState, View};
use crate::profile::{Profile, MAX_WIDGETS_PER_DASHBOARD};
use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, CursorIcon, Layout, Painter, Pos2, Rect, Sense,
    Stroke, StrokeKind, Ui, UiBuilder, Vec2,
};
use np_core::model::{Device, Finding, LanMatrixEntry, NetworkPattern, Severity, Snapshot};

const CATALOG_CATEGORIES: [&str; 6] = [
    "Operations",
    "Capacity",
    "Transport",
    "DNS & TLS",
    "Security",
    "Infrastructure",
];

/// Pure 12-column row packer. Collapses to 1 widget/row when `compact` (< 760px).
pub fn pack_widget_rows(widgets: &[WidgetSpec], compact: bool) -> Vec<Vec<usize>> {
    let all: Vec<usize> = (0..widgets.len()).collect();
    pack_widget_indices(widgets, &all, compact)
}

fn pack_widget_indices(widgets: &[WidgetSpec], indices: &[usize], compact: bool) -> Vec<Vec<usize>> {
    if indices.is_empty() {
        return Vec::new();
    }
    if compact {
        return indices.iter().map(|&i| vec![i]).collect();
    }
    let mut rows: Vec<Vec<usize>> = Vec::new();
    let mut cur: Vec<usize> = Vec::new();
    let mut cur_span: u16 = 0;
    for &idx in indices {
        let span = widgets[idx].span.clamp(3, 12) as u16;
        if !cur.is_empty() && cur_span + span > 12 {
            rows.push(std::mem::take(&mut cur));
            cur_span = 0;
        }
        cur.push(idx);
        cur_span += span;
    }
    if !cur.is_empty() {
        rows.push(cur);
    }
    rows
}

/// Match widget title override, canonical title, category, or kind id.
pub fn widget_matches_search(spec: &WidgetSpec, query: &str) -> bool {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return true;
    }
    if let Some(ref custom_title) = spec.title_override {
        if custom_title.to_ascii_lowercase().contains(&q) {
            return true;
        }
    }
    spec.kind.title().to_ascii_lowercase().contains(&q)
        || spec.kind.category().to_ascii_lowercase().contains(&q)
        || spec.kind.id().to_ascii_lowercase().contains(&q)
}

pub fn next_span(span: u8) -> u8 {
    match span {
        0..=3 => 4,
        4 => 6,
        5..=6 => 8,
        7..=8 => 12,
        _ => 4,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WidgetEditAction {
    Add(WidgetKind),
    Remove(usize),
    MoveLeft(usize),
    MoveRight(usize),
    CycleSpan(usize),
    Rename(String),
    ResetWidgets,
}

pub fn clone_dashboard_to_custom(
    profile: &mut Profile,
    source: &DashboardDef,
    preferred_title: Option<&str>,
) -> Option<DashboardDef> {
    let title = match preferred_title.map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) => t.chars().take(64).collect::<String>(),
        None if source.builtin => format!("{} (custom)", source.title),
        None => format!("{} copy", source.title),
    };
    let id = dashboards_model::next_custom_id(profile, &title);
    let cloned = DashboardDef {
        id: id.clone(),
        title,
        subtitle: source.subtitle.clone(),
        builtin: false,
        widgets: source.widgets.clone(),
    };
    if !profile.upsert_custom_dashboard(cloned.to_saved()) {
        return None;
    }
    profile.set_active_dashboard(Some(id));
    Some(cloned)
}

pub fn mutate_dashboard(
    profile: &mut Profile,
    current: &DashboardDef,
    action: WidgetEditAction,
) -> Result<(DashboardDef, bool), &'static str> {
    let (mut target, cloned) = if current.builtin {
        let c = clone_dashboard_to_custom(profile, current, None)
            .ok_or("Maximum custom dashboards reached (16)")?;
        (c, true)
    } else {
        (current.clone(), false)
    };
    match action {
        WidgetEditAction::Add(kind) => {
            if target.widgets.len() >= MAX_WIDGETS_PER_DASHBOARD {
                return Err("Dashboard reached maximum of 24 widgets");
            }
            target.widgets.push(WidgetSpec::new(kind, kind.default_span()));
        }
        WidgetEditAction::Remove(idx) => {
            if idx < target.widgets.len() {
                target.widgets.remove(idx);
            }
        }
        WidgetEditAction::MoveLeft(idx) => {
            if idx > 0 && idx < target.widgets.len() {
                target.widgets.swap(idx - 1, idx);
            }
        }
        WidgetEditAction::MoveRight(idx) => {
            if idx + 1 < target.widgets.len() {
                target.widgets.swap(idx, idx + 1);
            }
        }
        WidgetEditAction::CycleSpan(idx) => {
            if let Some(w) = target.widgets.get_mut(idx) {
                w.span = next_span(w.span);
            }
        }
        WidgetEditAction::Rename(new_title) => {
            let trimmed = new_title.trim();
            if trimmed.is_empty() {
                return Err("Dashboard title cannot be empty");
            }
            target.title = trimmed.chars().take(64).collect();
        }
        WidgetEditAction::ResetWidgets => {
            let builtins = dashboards_model::builtin_dashboards();
            let base = builtins
                .iter()
                .find(|b| b.subtitle == target.subtitle)
                .unwrap_or(&builtins[0]);
            target.widgets = base.widgets.clone();
        }
    }
    profile.upsert_custom_dashboard(target.to_saved());
    profile.set_active_dashboard(Some(target.id.clone()));
    Ok((target, cloned))
}

pub fn delete_custom_dashboard(profile: &mut Profile, id: &str) -> Option<String> {
    if !profile.delete_custom_dashboard(id) {
        return None;
    }
    let fallback = "noc-command".to_owned();
    profile.set_active_dashboard(Some(fallback.clone()));
    Some(fallback)
}

fn apply_edit_action(state: &mut UiState, current: &DashboardDef, action: WidgetEditAction, label: &str) {
    match mutate_dashboard(&mut state.profile, current, action) {
        Ok((updated, cloned)) => {
            state.active_dashboard = updated.id.clone();
            if cloned {
                state.toast(format!("Cloned to {} · {label}", updated.title));
            } else {
                state.toast(label.to_owned());
            }
        }
        Err(msg) => state.toast(msg),
    }
}

fn history_span_secs<T, F>(slice: &[T], win_secs: u16, ts: F) -> f32
where
    F: Fn(&T) -> f64,
{
    if win_secs > 0 {
        return win_secs as f32;
    }
    if slice.len() >= 2 {
        let dt = (ts(&slice[slice.len() - 1]) - ts(&slice[0])).max(1.0);
        if dt.is_finite() {
            return dt as f32;
        }
    }
    (slice.len().saturating_sub(1).max(1)) as f32
}

fn open_traffic_search(state: &mut UiState, query: impl Into<String>) {
    state.traffic_search = query.into();
    state.traffic_class = None;
    state.traffic_proto = None;
    state.traffic_tls_only = false;
    state.traffic_problems_only = false;
    state.selected_flow = None;
    state.view = View::Traffic;
}

fn open_traffic_proto(state: &mut UiState, proto: impl Into<String>) {
    state.traffic_search.clear();
    state.traffic_class = None;
    state.traffic_proto = Some(proto.into());
    state.traffic_tls_only = false;
    state.traffic_problems_only = false;
    state.selected_flow = None;
    state.view = View::Traffic;
}

pub fn show(ui: &mut Ui, rect: Rect, snap: &Snapshot, state: &mut UiState, _time: f64) {
    if rect.width() < 260.0 || rect.height() < 180.0 {
        return;
    }
    let compact = rect.width() < 760.0;
    let area = if compact {
        rect.shrink2(Vec2::new(12.0, 10.0))
    } else {
        rect.shrink2(Vec2::new(20.0, 12.0))
    };
    if area.width() < 220.0 || area.height() < 140.0 {
        return;
    }

    let all = dashboards_model::all_dashboards(&state.profile);
    let active = dashboards_model::resolve_dashboard(&state.profile, &state.active_dashboard);
    if state.active_dashboard != active.id {
        state.active_dashboard = active.id.clone();
    }

    // ---- Row 1: Preset & Custom Dashboard Tabs ----
    let tabs_rect = Rect::from_min_size(area.min, Vec2::new(area.width(), 120.0));
    let mut tabs_h = 26.0_f32;
    let mut switch_to: Option<String> = None;
    ui.scope_builder(
        UiBuilder::new()
            .max_rect(tabs_rect)
            .layout(Layout::top_down(Align::LEFT)),
        |ui| {
            ui.spacing_mut().item_spacing = Vec2::new(4.0, 4.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(4.0, 4.0);
                for dash in &all {
                    let is_active = dash.id == active.id;
                    let accent = if dash.builtin { theme::accent() } else { theme::info() };
                    if w::tab_item(ui, &dash.title, is_active, accent, Some(&dash.subtitle)).clicked() {
                        switch_to = Some(dash.id.clone());
                    }
                }
            });
            let baseline_y = ui.min_rect().bottom();
            ui.painter().line_segment(
                [Pos2::new(tabs_rect.left(), baseline_y), Pos2::new(tabs_rect.right(), baseline_y)],
                Stroke::new(1.0, theme::border()),
            );
            tabs_h = ui.min_rect().height().max(26.0);
        },
    );
    if let Some(id) = switch_to {
        state.open_dashboard(id);
    }

    // ---- Row 2: Scope & Builder Controls ----
    let mut y = area.top() + tabs_h + 8.0;
    let controls_h = draw_scope_controls(ui, Rect::from_min_size(Pos2::new(area.left(), y), Vec2::new(area.width(), 64.0)), snap, state, &active, compact);
    y += controls_h + 8.0;

    // ---- Customize Action Strip (when Customize mode is active) ----
    if state.dashboard_edit_mode {
        let edit_h = draw_edit_bar(ui, Rect::from_min_size(Pos2::new(area.left(), y), Vec2::new(area.width(), 64.0)), state, &active, compact);
        y += edit_h + 8.0;
    }

    // ---- Scrollable Catalog Picker + 12-Column Widget Grid ----
    let body_rect = Rect::from_min_max(Pos2::new(area.left(), y), area.max);
    if body_rect.height() >= 48.0 {
        let current_now = dashboards_model::resolve_dashboard(&state.profile, &state.active_dashboard);
        ui.scope_builder(
            UiBuilder::new()
                .max_rect(body_rect)
                .layout(Layout::top_down(Align::LEFT)),
            |ui| {
                egui::ScrollArea::vertical()
                    .id_salt(("dash_grid_scroll", &current_now.id))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let content_w = (ui.available_width() - 8.0).max(200.0);
                        if state.dashboard_edit_mode && state.dashboard_add_picker_open {
                            draw_widget_catalog(ui, content_w, state, &current_now);
                            ui.add_space(10.0);
                        }
                        draw_widget_grid(ui, content_w, snap, state, &current_now, compact);
                        ui.add_space(12.0);
                    });
            },
        );
    }

    if state.dashboard_rename_buf.is_some() {
        draw_rename_modal(ui, state);
    }
}

fn draw_scope_controls(
    ui: &mut Ui,
    rect: Rect,
    snap: &Snapshot,
    state: &mut UiState,
    active: &DashboardDef,
    compact: bool,
) -> f32 {
    let mut used_h = 28.0_f32;
    let mut action_clone_new = false;
    ui.scope_builder(
        UiBuilder::new()
            .max_rect(rect)
            .layout(Layout::top_down(Align::LEFT)),
        |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                ui.spacing_mut().interact_size.y = 26.0;
                ui.spacing_mut().button_padding = Vec2::new(8.0, 4.0);

                // Search box
                let sw = if compact { 148.0 } else { 188.0 };
                let (srect, _) = ui.allocate_exact_size(Vec2::new(sw, 26.0), Sense::hover());
                search_box(ui, srect, &mut state.dashboard_search, "Filter widgets…", &mut state.focus_dashboard_search);

                // Device scope selector
                let current_dev_lbl = match state.dashboard_device_filter {
                    Some(ip) => snap
                        .devices
                        .iter()
                        .find(|d| d.ip == ip)
                        .map(|d| state.device_label(d))
                        .unwrap_or_else(|| ip.to_string()),
                    None => "All devices".to_owned(),
                };
                ui.add_space(8.0);
                ui.scope(|ui| {
                    let vis = ui.visuals_mut();
                    vis.widgets.inactive.weak_bg_fill = theme::panel();
                    vis.widgets.inactive.bg_fill = theme::panel();
                    vis.widgets.inactive.bg_stroke = Stroke::new(1.0, theme::border());
                    vis.widgets.inactive.corner_radius = CornerRadius::same(2);
                    vis.widgets.hovered.weak_bg_fill = theme::raised();
                    vis.widgets.hovered.bg_fill = theme::raised();
                    vis.widgets.hovered.bg_stroke = Stroke::new(1.0, theme::accent());
                    vis.widgets.hovered.corner_radius = CornerRadius::same(2);
                    vis.widgets.open.weak_bg_fill = theme::raised();
                    vis.widgets.open.bg_stroke = Stroke::new(1.0, theme::accent());
                    vis.widgets.open.corner_radius = CornerRadius::same(2);
                    ui.spacing_mut().interact_size.y = 26.0;
                    ui.spacing_mut().button_padding = Vec2::new(8.0, 3.0);
                    egui::ComboBox::from_id_salt("dash_device_scope")
                        .width(if compact { 126.0 } else { 156.0 })
                        .height(260.0)
                        .selected_text(w::truncate_chars(&current_dev_lbl, 20))
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut state.dashboard_device_filter, None, "All devices");
                            for d in &snap.devices {
                                let lbl = format!("{} ({})", state.device_label(d), d.ip);
                                ui.selectable_value(&mut state.dashboard_device_filter, Some(d.ip), lbl);
                            }
                        });
                });

                // Active-only Clear filters
                let p = ui.painter().clone();
                if state.dashboard_device_filter.is_some() || !state.dashboard_search.is_empty() {
                    let (cr, _) = ui.allocate_exact_size(Vec2::new(84.0, 26.0), Sense::hover());
                    if w::clear_filters_button(ui, &p, cr, "dash_clear_filters") {
                        state.dashboard_device_filter = None;
                        state.dashboard_search.clear();
                    }
                }

                // Customize toggle
                let (ed_r, _) = ui.allocate_exact_size(Vec2::new(82.0, 26.0), Sense::hover());
                if w::filter_tab(ui, &p, ed_r, if state.dashboard_edit_mode { "Done" } else { "Customize" }, state.dashboard_edit_mode, theme::accent(), "dash_edit_toggle") {
                    state.dashboard_edit_mode = !state.dashboard_edit_mode;
                    if !state.dashboard_edit_mode {
                        state.dashboard_add_picker_open = false;
                    }
                }

                // + New custom dashboard
                let (nr, _) = ui.allocate_exact_size(Vec2::new(62.0, 26.0), Sense::hover());
                if w::filter_tab(ui, &p, nr, "+ New", false, theme::info(), "dash_new_btn") {
                    action_clone_new = true;
                }
            });
            used_h = ui.min_rect().height().max(28.0);
        },
    );
    if action_clone_new {
        if let Some(created) = clone_dashboard_to_custom(&mut state.profile, active, None) {
            state.active_dashboard = created.id.clone();
            state.dashboard_edit_mode = true;
            state.dashboard_add_picker_open = false;
            state.toast(format!("Created {}", created.title));
        } else {
            state.toast("Maximum custom dashboards reached (16)");
        }
    }
    used_h
}

fn draw_edit_bar(
    ui: &mut Ui,
    rect: Rect,
    state: &mut UiState,
    active: &DashboardDef,
    compact: bool,
) -> f32 {
    let mut used_h = 32.0_f32;
    let mut pending_clone = false;
    let mut pending_reset = false;
    let mut pending_delete = false;
    let mut pending_rename = false;
    ui.scope_builder(
        UiBuilder::new()
            .max_rect(rect)
            .layout(Layout::top_down(Align::LEFT)),
        |ui| {
            let bg_rect = Rect::from_min_size(rect.min, Vec2::new(rect.width(), if compact { 58.0 } else { 32.0 }));
            ui.painter().rect_filled(bg_rect, CornerRadius::same(2), theme::panel2());
            ui.painter().rect_stroke(bg_rect, CornerRadius::same(2), Stroke::new(1.0, theme::alpha(theme::accent(), 110)), StrokeKind::Inside);
            ui.add_space(3.0);
            ui.horizontal_wrapped(|ui| {
                ui.add_space(8.0);
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 4.0);
                let p = ui.painter().clone();
                if active.builtin {
                    ui.label(egui::RichText::new("Built-in preset · any change clones into a saved custom board").font(theme::sans(11.0)).color(theme::dim()));
                    let (cr, _) = ui.allocate_exact_size(Vec2::new(126.0, 24.0), Sense::hover());
                    if w::filter_tab(ui, &p, cr, "Clone to customize", false, theme::accent(), "dash_clone_edit") {
                        pending_clone = true;
                    }
                } else {
                    ui.label(egui::RichText::new(format!("Editing {} · {}/{} widgets", active.title, active.widgets.len(), MAX_WIDGETS_PER_DASHBOARD)).font(theme::sans_md(11.0)).color(theme::text()));
                    let (rr, _) = ui.allocate_exact_size(Vec2::new(68.0, 24.0), Sense::hover());
                    if w::filter_tab(ui, &p, rr, "Rename", false, theme::accent(), "dash_rename_btn") {
                        pending_rename = true;
                    }
                }
                let (ar, _) = ui.allocate_exact_size(Vec2::new(98.0, 24.0), Sense::hover());
                if w::filter_tab(ui, &p, ar, if state.dashboard_add_picker_open { "Hide catalog" } else { "+ Add widget" }, state.dashboard_add_picker_open, theme::accent(), "dash_add_picker_btn") {
                    state.dashboard_add_picker_open = !state.dashboard_add_picker_open;
                }
                if !active.builtin {
                    let (rsr, _) = ui.allocate_exact_size(Vec2::new(56.0, 24.0), Sense::hover());
                    if w::filter_tab(ui, &p, rsr, "Reset", false, theme::warn(), "dash_reset_btn") {
                        pending_reset = true;
                    }
                    let (dr, _) = ui.allocate_exact_size(Vec2::new(58.0, 24.0), Sense::hover());
                    if w::filter_tab(ui, &p, dr, "Delete", false, theme::critical(), "dash_delete_btn") {
                        pending_delete = true;
                    }
                }
            });
            used_h = ui.min_rect().height().max(32.0);
        },
    );
    if pending_clone {
        if let Some(created) = clone_dashboard_to_custom(&mut state.profile, active, None) {
            state.active_dashboard = created.id.clone();
            state.toast(format!("Cloned to {}", created.title));
        } else {
            state.toast("Maximum custom dashboards reached (16)");
        }
    }
    if pending_rename {
        state.dashboard_rename_buf = Some((active.id.clone(), active.title.clone()));
    }
    if pending_reset {
        apply_edit_action(state, active, WidgetEditAction::ResetWidgets, "Restored default widgets");
    }
    if pending_delete {
        if let Some(fallback) = delete_custom_dashboard(&mut state.profile, &active.id) {
            state.active_dashboard = fallback;
            state.dashboard_edit_mode = false;
            state.dashboard_add_picker_open = false;
            state.toast(format!("Deleted {}", active.title));
        }
    }
    used_h
}

fn draw_rename_modal(ui: &mut Ui, state: &mut UiState) {
    let Some((dash_id, mut buf)) = state.dashboard_rename_buf.take() else {
        return;
    };
    let active = dashboards_model::resolve_dashboard(&state.profile, &dash_id);
    let mut open = true;
    let mut save = false;
    let mut cancel = false;
    egui::Window::new("Rename dashboard")
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .collapsible(false)
        .resizable(false)
        .default_width(360.0)
        .open(&mut open)
        .show(ui.ctx(), |ui| {
            ui.label(egui::RichText::new("Dashboard title").font(theme::sans_md(12.0)).color(theme::dim()));
            ui.add_space(4.0);
            let resp = ui.add(
                egui::TextEdit::singleline(&mut buf)
                    .char_limit(64)
                    .desired_width(330.0)
                    .font(theme::sans(13.0)),
            );
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                save = true;
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("Save").clicked() {
                    save = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
            });
        });
    if save {
        apply_edit_action(state, &active, WidgetEditAction::Rename(buf), "Renamed dashboard");
    } else if !cancel && open {
        state.dashboard_rename_buf = Some((dash_id, buf));
    }
}

fn draw_widget_catalog(ui: &mut Ui, width: f32, state: &mut UiState, active: &DashboardDef) {
    let mut add_kind: Option<WidgetKind> = None;
    egui::Frame::NONE
        .fill(theme::panel())
        .stroke(Stroke::new(1.0, theme::border()))
        .corner_radius(CornerRadius::same(2))
        .inner_margin(egui::Margin::same(10))
        .show(ui, |ui| {
            ui.set_width((width - 22.0).max(180.0));
            ui.label(
                egui::RichText::new(format!("Widget catalog · {} telemetry panels", WidgetKind::ALL.len()))
                    .font(theme::sans_sb(12.0))
                    .color(theme::text()),
            );
            ui.add_space(6.0);
            for cat in CATALOG_CATEGORIES {
                ui.label(egui::RichText::new(cat).font(theme::sans_sb(10.5)).color(theme::accent()));
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(6.0, 5.0);
                    for &kind in WidgetKind::ALL.iter().filter(|k| k.category() == cat) {
                        let lbl = format!("+ {}", kind.title());
                        let tw = (w::measure(ui.painter(), &lbl, &theme::sans_md(11.0)) + 16.0).min(width - 28.0);
                        let (r, _) = ui.allocate_exact_size(Vec2::new(tw, 24.0), Sense::hover());
                        let p = ui.painter().clone();
                        if w::filter_tab(ui, &p, r, &lbl, false, theme::info(), &format!("cat_add_{}", kind.id())) {
                            add_kind = Some(kind);
                        }
                    }
                });
                ui.add_space(4.0);
            }
        });
    if let Some(kind) = add_kind {
        apply_edit_action(state, active, WidgetEditAction::Add(kind), &format!("Added {}", kind.title()));
    }
}

fn draw_widget_grid(
    ui: &mut Ui,
    width: f32,
    snap: &Snapshot,
    state: &mut UiState,
    dash: &DashboardDef,
    compact: bool,
) {
    let matching: Vec<usize> = dash
        .widgets
        .iter()
        .enumerate()
        .filter(|(_, w)| widget_matches_search(w, &state.dashboard_search))
        .map(|(i, _)| i)
        .collect();

    if matching.is_empty() {
        let (er, _) = ui.allocate_exact_size(Vec2::new(width, 140.0), Sense::hover());
        w::panel_bg(ui.painter(), er, theme::panel(), theme::border());
        let title = if dash.widgets.is_empty() {
            "This dashboard has no widgets"
        } else {
            "No widgets match the current filter"
        };
        let detail = if dash.widgets.is_empty() {
            "Enable Customize and pick widgets from the catalog above"
        } else {
            "Clear the search box to restore all panels"
        };
        w::empty_state(ui.painter(), er, title, detail);
        return;
    }

    let rows = pack_widget_indices(&dash.widgets, &matching, compact);
    let gap = 8.0_f32;
    let mut pending_edit: Option<(WidgetEditAction, &'static str)> = None;

    for row in rows {
        let total_span: f32 = if compact {
            12.0
        } else {
            row.iter().map(|&i| dash.widgets[i].span.clamp(3, 12) as f32).sum::<f32>().max(1.0)
        };
        let row_h = row
            .iter()
            .map(|&i| {
                let kind = dash.widgets[i].kind;
                if compact && kind == WidgetKind::KpiStrip {
                    122.0
                } else {
                    kind.min_height()
                }
            })
            .fold(68.0_f32, f32::max);
        let (row_rect, _) = ui.allocate_exact_size(Vec2::new(width, row_h), Sense::hover());
        let usable_w = (width - gap * (row.len().saturating_sub(1) as f32)).max(120.0);
        let mut x = row_rect.left();

        for &idx in &row {
            let spec = &dash.widgets[idx];
            let w_px = if compact {
                width
            } else {
                (usable_w * (spec.span.clamp(3, 12) as f32 / total_span)).floor()
            };
            let card = Rect::from_min_size(Pos2::new(x, row_rect.top()), Vec2::new(w_px, row_h));
            x += w_px + gap;

            ui.push_id(("dash_widget", &dash.id, idx, spec.kind.id()), |ui| {
                let title = spec.title_override.as_deref().unwrap_or_else(|| spec.kind.title());
                let summary = if state.dashboard_edit_mode {
                    None
                } else {
                    Some(widget_header_summary(spec.kind, snap, state))
                };
                let accent = match spec.kind.category() {
                    "Security" => theme::warn(),
                    "Transport" => theme::download(),
                    "DNS & TLS" => theme::info(),
                    _ => theme::accent(),
                };
                let content = if spec.kind == WidgetKind::KpiStrip && !state.dashboard_edit_mode {
                    ui.painter().line_segment(
                        [Pos2::new(card.left(), card.bottom() - 0.5), Pos2::new(card.right(), card.bottom() - 0.5)],
                        Stroke::new(1.0, theme::border()),
                    );
                    Rect::from_min_max(card.min, Pos2::new(card.right(), card.bottom() - 4.0))
                } else {
                    w::panel_with_header(ui.painter(), card, title, summary.as_deref(), accent)
                };
                if state.dashboard_edit_mode {
                    let mut bx = card.right() - 8.0;
                    let by = card.top() + 5.0;
                    let bh = 20.0;
                    let p = ui.painter().clone();
                    let mut ctrl = |lbl: &str, bw: f32, col: Color32, salt: &str| -> bool {
                        bx -= bw;
                        let r = Rect::from_min_size(Pos2::new(bx, by), Vec2::new(bw, bh));
                        bx -= 4.0;
                        w::filter_tab(ui, &p, r, lbl, false, col, salt)
                    };
                    if ctrl("×", 22.0, theme::critical(), "w_rm") {
                        pending_edit = Some((WidgetEditAction::Remove(idx), "Removed widget"));
                    }
                    if ctrl(&format!("{}c", spec.span), 34.0, theme::accent(), "w_span") {
                        pending_edit = Some((WidgetEditAction::CycleSpan(idx), "Resized widget"));
                    }
                    if idx + 1 < dash.widgets.len() && ctrl("→", 22.0, theme::dim(), "w_mr") {
                        pending_edit = Some((WidgetEditAction::MoveRight(idx), "Moved widget right"));
                    }
                    if idx > 0 && ctrl("←", 22.0, theme::dim(), "w_ml") {
                        pending_edit = Some((WidgetEditAction::MoveLeft(idx), "Moved widget left"));
                    }
                }
                draw_widget_body(ui, content, spec.kind, snap, state, idx);
            });
        }
        ui.add_space(gap);
    }

    if let Some((action, label)) = pending_edit {
        apply_edit_action(state, dash, action, label);
    }
}

fn widget_supports_device_scope(kind: WidgetKind) -> bool {
    matches!(
        kind,
        WidgetKind::ThroughputOscilloscope
            | WidgetKind::TopDnsClients
            | WidgetKind::LanMatrixHeatmap
            | WidgetKind::PriorityFindings
            | WidgetKind::TopTalkers
            | WidgetKind::ServiceHeatmap
    )
}

fn widget_header_summary(kind: WidgetKind, snap: &Snapshot, state: &UiState) -> String {
    let win = state.time_window.label();
    let scoped = state.dashboard_device_filter.is_some();
    let base = match kind {
        WidgetKind::KpiStrip => format!("{} hosts · {} flows", snap.devices.len(), snap.flows.len()),
        WidgetKind::ThroughputOscilloscope => {
            if let Some(ip) = state.dashboard_device_filter {
                if let Some(d) = snap.devices.iter().find(|d| d.ip == ip) {
                    format!("{} · ↓{} ↑{}", state.device_label(d), w::mbps(d.down_mbps), w::mbps(d.up_mbps))
                } else {
                    format!("↓{} ↑{} · {win}", w::mbps(snap.totals.down_mbps), w::mbps(snap.totals.up_mbps))
                }
            } else {
                format!("↓{} ↑{} · {win}", w::mbps(snap.totals.down_mbps), w::mbps(snap.totals.up_mbps))
            }
        }
        WidgetKind::ClassStackArea => format!("{} classes · {win}", snap.class_totals.len()),
        WidgetKind::PacketRate => format!("{} pkt/s · {win}", w::compact_count(snap.capture.packet_rate.round() as u64)),
        WidgetKind::TcpRttSeries => format!("p50 {} · p95 {}", w::format_ms(snap.transport.rtt_ms_p50), w::format_ms(snap.transport.rtt_ms_p95)),
        WidgetKind::TcpAnomaliesBars => format!("retx {:.2}% · {} RST", snap.transport.retransmit_rate * 100.0, snap.transport.rst_count),
        WidgetKind::L4ProtocolMix => format!("{} protocols", snap.transport.l4_protocols.len()),
        WidgetKind::TopPorts => format!("{} ports", snap.transport.top_ports.len()),
        WidgetKind::DnsLatencySeries => format!("p50 {} · p95 {}", w::format_ms(snap.dns.latency_ms_p50), w::format_ms(snap.dns.latency_ms_p95)),
        WidgetKind::DnsRcodeSeries => format!("{} queries · {:.1}% err", w::compact_count(snap.dns.queries_total), snap.dns.error_rate * 100.0),
        WidgetKind::TopDnsDomains => format!("{} domains · {} NX", snap.dns.top_domains.len(), snap.dns.nxdomain_count),
        WidgetKind::TopDnsClients => format!("{} clients", snap.dns.top_clients.len()),
        WidgetKind::TlsAudit => format!("{} TLS · {} HTTP", snap.tls.flows_tls, snap.tls.flows_cleartext_http),
        WidgetKind::TopSnis => format!("{} SNIs", snap.tls.top_snis.len()),
        WidgetKind::LanMatrixHeatmap => {
            if let Some(ip) = state.dashboard_device_filter {
                format!("{} LAN pairs", snap.lan_matrix.iter().filter(|e| e.src_ip == ip || e.dst_ip == ip).count())
            } else {
                format!("{} LAN pairs", snap.lan_matrix.len())
            }
        }
        WidgetKind::Ipv6Insights => format!("{} hosts · {} pkts", snap.ipv6.active_hosts, w::compact_count(snap.ipv6.packets)),
        WidgetKind::InterfaceTelemetry => format!("{} interfaces", snap.interfaces.len()),
        WidgetKind::ProbeHealthSeries => format!("GW {} · loss {:.1}%", w::format_ms(snap.probes.gateway_rtt_ms), snap.probes.gateway_loss_pct),
        WidgetKind::PriorityFindings => {
            let cnt = snap.findings.iter().filter(|f| !state.finding_muted(&f.id) && state.dashboard_device_filter.map(|ip| f.device_ip == Some(ip)).unwrap_or(true)).count();
            format!("{cnt} active")
        }
        WidgetKind::TopTalkers => {
            if scoped { "1 selected device".to_owned() } else { format!("{} devices", snap.devices.len()) }
        }
        WidgetKind::ServiceHeatmap => {
            let cnt = snap.patterns.iter().filter(|p| state.dashboard_device_filter.map(|ip| p.device_ip == ip).unwrap_or(true)).count();
            format!("{cnt} patterns")
        }
        WidgetKind::AutonomyHealth => snap.autonomous.capture_backend.clone(),
    };
    if scoped && !widget_supports_device_scope(kind) {
        format!("{base} · global")
    } else {
        base
    }
}

fn draw_widget_body(ui: &mut Ui, rect: Rect, kind: WidgetKind, snap: &Snapshot, state: &mut UiState, idx: usize) {
    if rect.width() < 60.0 || rect.height() < 32.0 {
        return;
    }
    let painter = ui.painter().with_clip_rect(rect);
    match kind {
        WidgetKind::KpiStrip => draw_kpi_strip(ui, &painter, rect, snap, state),
        WidgetKind::ThroughputOscilloscope => draw_throughput(ui, &painter, rect, snap, state, idx),
        WidgetKind::ClassStackArea => draw_class_stack(ui, &painter, rect, snap, state),
        WidgetKind::PacketRate => draw_packet_rate(ui, &painter, rect, snap, state, idx),
        WidgetKind::TcpRttSeries => draw_tcp_rtt(ui, &painter, rect, snap, state, idx),
        WidgetKind::TcpAnomaliesBars => draw_tcp_anomalies(ui, &painter, rect, snap, state, idx),
        WidgetKind::L4ProtocolMix => draw_l4_mix(ui, &painter, rect, snap, state, idx),
        WidgetKind::TopPorts => draw_top_ports(ui, &painter, rect, snap, state, idx),
        WidgetKind::DnsLatencySeries => draw_dns_latency(ui, &painter, rect, snap, state, idx),
        WidgetKind::DnsRcodeSeries => draw_dns_rcodes(ui, &painter, rect, snap, state, idx),
        WidgetKind::TopDnsDomains => draw_top_domains(ui, &painter, rect, snap, state, idx),
        WidgetKind::TopDnsClients => draw_top_dns_clients(ui, &painter, rect, snap, state, idx),
        WidgetKind::TlsAudit => draw_tls_audit(ui, &painter, rect, snap, state),
        WidgetKind::TopSnis => draw_top_snis(ui, &painter, rect, snap, state, idx),
        WidgetKind::LanMatrixHeatmap => draw_lan_matrix(ui, &painter, rect, snap, state, idx),
        WidgetKind::Ipv6Insights => draw_ipv6_insights(ui, &painter, rect, snap, state),
        WidgetKind::InterfaceTelemetry => draw_interfaces(ui, &painter, rect, snap, state),
        WidgetKind::ProbeHealthSeries => draw_probe_health(ui, &painter, rect, snap, state, idx),
        WidgetKind::PriorityFindings => draw_priority_findings(ui, &painter, rect, snap, state),
        WidgetKind::TopTalkers => draw_top_talkers(ui, &painter, rect, snap, state, idx),
        WidgetKind::ServiceHeatmap => draw_service_heatmap(ui, &painter, rect, snap, state),
        WidgetKind::AutonomyHealth => draw_autonomy_health(&painter, rect, snap),
    }
}

pub fn kpi_alert_subtitle(active_threats: usize, crit_threats: usize) -> String {
    if crit_threats > 0 {
        format!("{crit_threats} high/crit")
    } else if active_threats > 0 {
        "0 high/crit".to_owned()
    } else {
        "no active alerts".to_owned()
    }
}

fn fmt_ms_bare(ms: Option<f32>) -> String {
    match ms {
        Some(v) if v.is_finite() => if v >= 100.0 { format!("{v:.0}") } else { format!("{v:.1}") },
        _ => "—".to_owned(),
    }
}

fn draw_kpi_strip(ui: &mut Ui, painter: &Painter, rect: Rect, snap: &Snapshot, state: &mut UiState) {
    let tls13_pct = snap.tls.versions.iter().find(|v| v.label.contains("1.3")).map(|v| v.share * 100.0);
    let active_threats = snap.findings.iter().filter(|f| !state.finding_muted(&f.id)).count();
    let crit_threats = snap.findings.iter().filter(|f| !state.finding_muted(&f.id) && matches!(f.severity, Severity::Critical | Severity::High)).count();
    let rtt_sub = match (snap.transport.rtt_ms_p95, snap.transport.jitter_ms) {
        (Some(_), Some(_)) => format!("p95 {} · j {} ms", fmt_ms_bare(snap.transport.rtt_ms_p95), fmt_ms_bare(snap.transport.jitter_ms)),
        _ => format!("p95 {}", w::format_ms(snap.transport.rtt_ms_p95)),
    };
    let cells: [(&str, String, String, Color32, Option<View>); 6] = [
        ("Throughput (Mbps)", format!("↓{} ↑{}", w::mbps(snap.totals.down_mbps), w::mbps(snap.totals.up_mbps)), format!("{} pps · {} fl", w::compact_count(snap.capture.packet_rate.round() as u64), snap.flows.len()), theme::download(), Some(View::Traffic)),
        ("TCP RTT", w::format_ms(snap.transport.rtt_ms_p50), rtt_sub, theme::accent(), Some(View::Traffic)),
        ("DNS", w::format_ms(snap.dns.latency_ms_p50), format!("{} req · {:.1}% err", w::compact_count(snap.dns.queries_total), snap.dns.error_rate * 100.0), if snap.dns.error_rate > 0.12 { theme::warn() } else { theme::info() }, Some(View::Traffic)),
        ("TLS posture", tls13_pct.map(|p| format!("{p:.0}% TLS1.3")).unwrap_or_else(|| format!("{} TLS", snap.tls.flows_tls)), format!("{} HTTP · {} legacy", snap.tls.flows_cleartext_http, snap.tls.legacy_flows), if snap.tls.weak_cipher_flows > 0 || snap.tls.legacy_flows > 0 { theme::warn() } else { theme::ok() }, Some(View::Traffic)),
        ("Gateway probe", w::format_ms(snap.probes.gateway_rtt_ms), format!("loss {:.1}% · {} DNS", snap.probes.gateway_loss_pct, snap.probes.dns_resolvers.len()), if snap.probes.gateway_loss_pct > 2.0 { theme::warn() } else { theme::ok() }, Some(View::Network)),
        ("Active alerts", format!("{active_threats}"), kpi_alert_subtitle(active_threats, crit_threats), if crit_threats > 0 { theme::critical() } else if active_threats > 0 { theme::warn() } else { theme::ok() }, Some(View::Threats)),
    ];
    let cols = if rect.width() < 560.0 { 3 } else { 6 };
    let cw = rect.width() / cols as f32;
    let ch = if cols == 3 { rect.height() * 0.5 } else { rect.height() };
    let val_font = if cw < 140.0 {
        theme::display(14.5)
    } else if cw < 185.0 {
        theme::display(16.5)
    } else {
        theme::display(21.0)
    };
    for (i, (lbl, val, sub, col, dest)) in cells.iter().enumerate() {
        let c = i % cols;
        let r = i / cols;
        let cr = Rect::from_min_size(Pos2::new(rect.left() + c as f32 * cw, rect.top() + r as f32 * ch), Vec2::new(cw, ch));
        if c > 0 {
            painter.line_segment([Pos2::new(cr.left(), cr.top() + 4.0), Pos2::new(cr.left(), cr.bottom() - 4.0)], Stroke::new(1.0, theme::grid()));
        }
        let resp = ui.interact(cr, ui.scope_id().with(("kpi_cell", i)), Sense::click());
        if resp.hovered() {
            painter.rect_filled(cr.shrink(2.0), CornerRadius::same(2), theme::alpha(theme::raised(), 150));
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        let pad = if c == 0 { 2.0 } else { 12.0 };
        let mw = (cr.width() - pad - 8.0).max(20.0);
        painter.text(Pos2::new(cr.left() + pad, cr.top() + 2.0), Align2::LEFT_TOP, w::fit_text(painter, lbl, &theme::sans_md(10.5), mw), theme::sans_md(10.5), theme::faint());
        if i == 0 {
            let dn = format!("↓{}", w::mbps(snap.totals.down_mbps));
            let up = format!(" ↑{}", w::mbps(snap.totals.up_mbps));
            let dn_w = w::measure(painter, &dn, &val_font);
            let up_w = w::measure(painter, &up, &val_font);
            if dn_w + up_w <= mw {
                painter.text(Pos2::new(cr.left() + pad, cr.top() + 18.0), Align2::LEFT_TOP, &dn, val_font.clone(), theme::download());
                painter.text(Pos2::new(cr.left() + pad + dn_w, cr.top() + 18.0), Align2::LEFT_TOP, &up, val_font.clone(), theme::upload());
            } else {
                let half = (mw * 0.5).max(16.0);
                let dn_f = w::fit_text(painter, &dn, &val_font, half);
                let dn_fw = w::measure(painter, &dn_f, &val_font);
                painter.text(Pos2::new(cr.left() + pad, cr.top() + 18.0), Align2::LEFT_TOP, &dn_f, val_font.clone(), theme::download());
                painter.text(Pos2::new(cr.left() + pad + dn_fw, cr.top() + 18.0), Align2::LEFT_TOP, w::fit_text(painter, &up, &val_font, (mw - dn_fw).max(16.0)), val_font.clone(), theme::upload());
            }
        } else {
            painter.text(Pos2::new(cr.left() + pad, cr.top() + 18.0), Align2::LEFT_TOP, w::fit_text(painter, val, &val_font, mw), val_font.clone(), *col);
        }
        if cr.height() >= 52.0 {
            painter.text(Pos2::new(cr.left() + pad, cr.top() + 47.0), Align2::LEFT_TOP, w::fit_text(painter, sub, &theme::sans(10.5), mw), theme::sans(10.5), theme::dim());
        }
        if resp.clicked() {
            if let Some(v) = dest {
                state.view = *v;
            }
        }
    }
}

fn draw_throughput(ui: &mut Ui, painter: &Painter, rect: Rect, snap: &Snapshot, state: &UiState, idx: usize) {
    if let Some(ip) = state.dashboard_device_filter {
        if let Some(dev) = snap.devices.iter().find(|d| d.ip == ip) {
            charts::device_bandwidth_oscilloscope(ui, painter, rect, &dev.bandwidth_down, &dev.bandwidth_up, snap.now, &format!("dash_dev_bw_{idx}"));
            return;
        }
    }
    let win = state.time_window.secs();
    let slice = charts::slice_window(&snap.traffic_history, snap.now, win, |s| s.t);
    let span = history_span_secs(slice, win, |s| s.t);
    charts::throughput_oscilloscope(ui, painter, rect, slice, &snap.events, snap.now, span, &format!("dash_tp_{idx}"));
}

fn draw_class_stack(ui: &mut Ui, painter: &Painter, rect: Rect, snap: &Snapshot, state: &UiState) {
    let slice = charts::slice_window(&snap.class_history, snap.now, state.time_window.secs(), |s| s.t);
    charts::stacked_class_chart(ui, painter, rect, slice, &snap.class_totals);
}

fn draw_packet_rate(ui: &mut Ui, painter: &Painter, rect: Rect, snap: &Snapshot, state: &UiState, idx: usize) {
    let win = state.time_window.secs();
    let slice = charts::slice_window(&snap.traffic_history, snap.now, win, |s| s.t);
    let span = history_span_secs(slice, win, |s| s.t);
    charts::packet_rate_chart(ui, painter, rect, slice, span, &format!("dash_pps_{idx}"));
}

fn draw_tcp_rtt(ui: &mut Ui, painter: &Painter, rect: Rect, snap: &Snapshot, state: &UiState, idx: usize) {
    let win = state.time_window.secs();
    let slice = charts::slice_window(&snap.transport.history, snap.now, win, |s| s.t);
    if slice.len() < 2 {
        w::empty_state(painter, rect, "Waiting for TCP handshake RTT samples", "Observed passively on SYN → SYN-ACK exchanges");
        return;
    }
    let ts: Vec<f64> = slice.iter().map(|s| s.t).collect();
    let p50: Vec<f32> = slice.iter().map(|s| s.rtt_p50_ms).collect();
    let p95: Vec<f32> = slice.iter().map(|s| s.rtt_p95_ms).collect();
    let span = history_span_secs(slice, win, |s| s.t);
    let series = [
        SeriesInput { label: "p95", color: theme::upload(), values: &p95, fill_alpha: 24, stroke_width: 1.4 },
        SeriesInput { label: "p50", color: theme::download(), values: &p50, fill_alpha: 36, stroke_width: 1.8 },
    ];
    charts::multi_series_chart(ui, painter, rect, &ts, &series, "ms", span, None, &format!("dash_rtt_{idx}"));
}

fn draw_tcp_anomalies(ui: &mut Ui, painter: &Painter, rect: Rect, snap: &Snapshot, state: &UiState, idx: usize) {
    let win = state.time_window.secs();
    let slice = charts::slice_window(&snap.transport.history, snap.now, win, |s| s.t);
    if slice.is_empty() {
        w::empty_state(painter, rect, "No TCP transport anomalies recorded", "Tracks SYN, RST, retransmits, and zero-window events");
        return;
    }
    let ts: Vec<f64> = slice.iter().map(|s| s.t).collect();
    let syn: Vec<u32> = slice.iter().map(|s| s.syn).collect();
    let rst: Vec<u32> = slice.iter().map(|s| s.rst).collect();
    let retx: Vec<u32> = slice.iter().map(|s| s.retransmits).collect();
    let zw: Vec<u32> = slice.iter().map(|s| s.zero_window).collect();
    let span = history_span_secs(slice, win, |s| s.t);
    let series = [
        ("SYN", theme::download(), syn),
        ("Retx", theme::warn(), retx),
        ("RST", theme::critical(), rst),
        ("0-Win", theme::info(), zw),
    ];
    charts::stacked_event_bars(ui, painter, rect, &ts, &series, "events", span, &format!("dash_tcpanom_{idx}"));
}

fn draw_l4_mix(ui: &mut Ui, painter: &Painter, rect: Rect, snap: &Snapshot, state: &mut UiState, idx: usize) {
    let dir = snap.transport.direction_bytes;
    let dir_total = dir.inbound + dir.outbound + dir.lan + dir.local;
    let mut top_y = rect.top();
    if dir_total > 0 && rect.height() >= 76.0 {
        let bar_r = Rect::from_min_size(Pos2::new(rect.left() + 4.0, top_y + 2.0), Vec2::new((rect.width() - 8.0).max(20.0), 8.0));
        painter.rect_filled(bar_r, CornerRadius::same(1), theme::grid());
        let segs = [
            ("In", dir.inbound, theme::download()),
            ("Out", dir.outbound, theme::upload()),
            ("LAN", dir.lan, theme::accent()),
            ("Local", dir.local, theme::dim()),
        ];
        let mut sx = bar_r.left();
        for (_, bytes, col) in segs {
            if bytes == 0 { continue; }
            let sw = (bytes as f32 / dir_total as f32) * bar_r.width();
            painter.rect_filled(Rect::from_min_size(Pos2::new(sx, bar_r.top()), Vec2::new(sw.max(1.5), bar_r.height())), CornerRadius::ZERO, col);
            sx += sw;
        }
        let leg = format!("In {} · Out {} · LAN {}", w::human_bytes(dir.inbound), w::human_bytes(dir.outbound), w::human_bytes(dir.lan));
        painter.text(Pos2::new(rect.left() + 4.0, top_y + 15.0), Align2::LEFT_TOP, w::fit_text(painter, &leg, &theme::data(9.5), rect.width() - 8.0), theme::data(9.5), theme::faint());
        top_y += 32.0;
    }
    let list_r = Rect::from_min_max(Pos2::new(rect.left(), top_y), rect.max);
    let rows: Vec<RankBarRow> = snap.transport.l4_protocols.iter().map(|p| {
        let col = match p.label.as_str() {
            "TCP" => theme::download(),
            "UDP" => theme::upload(),
            "ICMP" | "ICMPv6" => theme::warn(),
            _ => theme::info(),
        };
        RankBarRow {
            label: p.label.clone(),
            detail: format!("{} pkts", w::compact_count(p.packets)),
            value_text: format!("{} ({:.0}%)", w::human_bytes(p.bytes), p.share * 100.0),
            value: p.bytes as f32,
            color: col,
        }
    }).collect();
    if let Some(i) = charts::horizontal_bar_list(ui, painter, list_r, &rows, "No L4 protocols observed", &format!("dash_l4_{idx}")) {
        if let Some(p) = snap.transport.l4_protocols.get(i) {
            open_traffic_proto(state, p.label.clone());
        }
    }
}

fn draw_top_ports(ui: &mut Ui, painter: &Painter, rect: Rect, snap: &Snapshot, state: &mut UiState, idx: usize) {
    let rows: Vec<RankBarRow> = snap.transport.top_ports.iter().map(|p| {
        let risky = matches!(p.port, 21 | 23 | 161 | 445 | 3389 | 5900);
        RankBarRow {
            label: format!("{}/{}", p.port, p.proto),
            detail: p.service.clone(),
            value_text: format!("{} · {} flows", w::human_bytes(p.bytes), p.flows),
            value: p.bytes as f32,
            color: if risky { theme::warn() } else { theme::download() },
        }
    }).collect();
    if let Some(i) = charts::horizontal_bar_list(ui, painter, rect, &rows, "No destination ports observed", &format!("dash_ports_{idx}")) {
        if let Some(p) = snap.transport.top_ports.get(i) {
            open_traffic_search(state, format!(":{}", p.port));
        }
    }
}

fn draw_dns_latency(ui: &mut Ui, painter: &Painter, rect: Rect, snap: &Snapshot, state: &UiState, idx: usize) {
    let win = state.time_window.secs();
    let slice = charts::slice_window(&snap.dns.history, snap.now, win, |s| s.t);
    if slice.len() < 2 {
        w::empty_state(painter, rect, "No DNS latency samples yet", "Measures passive UDP/53 query-response pairs");
        return;
    }
    let ts: Vec<f64> = slice.iter().map(|s| s.t).collect();
    let p95: Vec<f32> = slice.iter().map(|s| s.latency_p95_ms).collect();
    let span = history_span_secs(slice, win, |s| s.t);
    let ref_line = snap.dns.latency_ms_p50.map(|v| (v, "p50", theme::accent()));
    let series = [SeriesInput { label: "p95", color: theme::info(), values: &p95, fill_alpha: 38, stroke_width: 1.8 }];
    charts::multi_series_chart(ui, painter, rect, &ts, &series, "ms", span, ref_line, &format!("dash_dnslat_{idx}"));
}

fn draw_dns_rcodes(ui: &mut Ui, painter: &Painter, rect: Rect, snap: &Snapshot, state: &UiState, idx: usize) {
    let footer_h = if rect.height() >= 90.0 { 22.0 } else { 0.0 };
    let chart_r = Rect::from_min_max(rect.min, Pos2::new(rect.right(), rect.bottom() - footer_h));
    let win = state.time_window.secs();
    let slice = charts::slice_window(&snap.dns.history, snap.now, win, |s| s.t);
    if slice.is_empty() {
        w::empty_state(painter, chart_r, "No DNS traffic observed", "Tracks QPS, NXDOMAIN ratio, SERVFAIL, and query types");
    } else {
        let ts: Vec<f64> = slice.iter().map(|s| s.t).collect();
        let ok_q: Vec<u32> = slice.iter().map(|s| (s.qps * (1.0 - s.nxdomain_rate.clamp(0.0, 1.0))).max(0.0).round() as u32).collect();
        let nx_q: Vec<u32> = slice.iter().map(|s| (s.qps * s.nxdomain_rate.clamp(0.0, 1.0)).max(0.0).round() as u32).collect();
        let span = history_span_secs(slice, win, |s| s.t);
        let series = [("OK", theme::ok(), ok_q), ("NXDOMAIN", theme::warn(), nx_q)];
        charts::stacked_event_bars(ui, painter, chart_r, &ts, &series, "qps", span, &format!("dash_dnsrc_{idx}"));
    }
    if footer_h > 0.0 {
        let qtypes: Vec<String> = snap.dns.qtypes.iter().take(4).map(|q| format!("{} {:.0}%", q.label, q.share * 100.0)).collect();
        let line = format!("NOERROR {} · NX {} · SERVFAIL {} · {}", w::compact_count(snap.dns.noerror_count), w::compact_count(snap.dns.nxdomain_count), snap.dns.servfail_count, qtypes.join(" · "));
        painter.text(Pos2::new(rect.left() + 4.0, rect.bottom() - 10.0), Align2::LEFT_CENTER, w::fit_text(painter, &line, &theme::data(9.5), rect.width() - 8.0), theme::data(9.5), theme::dim());
    }
}

fn draw_top_domains(ui: &mut Ui, painter: &Painter, rect: Rect, snap: &Snapshot, state: &mut UiState, idx: usize) {
    let rows: Vec<RankBarRow> = snap.dns.top_domains.iter().map(|d| {
        let col = if d.avg_entropy >= 3.8 {
            theme::critical()
        } else if d.nxdomain > 0 {
            theme::warn()
        } else {
            theme::info()
        };
        let mut det = d.service_owner.clone().unwrap_or_default();
        if d.avg_entropy >= 3.4 {
            if !det.is_empty() { det.push_str(" · "); }
            det.push_str(&format!("H={:.2}", d.avg_entropy));
        }
        RankBarRow {
            label: d.domain.clone(),
            detail: det,
            value_text: if d.nxdomain > 0 { format!("{} req · {} NX", d.queries, d.nxdomain) } else { format!("{} req", d.queries) },
            value: d.queries as f32,
            color: col,
        }
    }).collect();
    if let Some(i) = charts::horizontal_bar_list(ui, painter, rect, &rows, "No DNS domains observed", &format!("dash_dom_{idx}")) {
        if let Some(d) = snap.dns.top_domains.get(i) {
            open_traffic_search(state, d.domain.clone());
        }
    }
}

fn draw_top_dns_clients(ui: &mut Ui, painter: &Painter, rect: Rect, snap: &Snapshot, state: &mut UiState, idx: usize) {
    let filtered: Vec<_> = snap.dns.top_clients.iter()
        .filter(|c| state.dashboard_device_filter.map(|ip| ip == c.ip).unwrap_or(true))
        .collect();
    let rows: Vec<RankBarRow> = filtered.iter().map(|c| {
        let col = if c.txt_queries >= 25 || c.nxdomain >= 20 { theme::warn() } else { theme::info() };
        RankBarRow {
            label: if c.device_name.is_empty() { c.ip.to_string() } else { c.device_name.clone() },
            detail: c.ip.to_string(),
            value_text: format!("{} req · {} NX · {} TXT", c.queries, c.nxdomain, c.txt_queries),
            value: c.queries as f32,
            color: col,
        }
    }).collect();
    if let Some(i) = charts::horizontal_bar_list(ui, painter, rect, &rows, "No DNS clients observed", &format!("dash_dnsc_{idx}")) {
        if let Some(c) = filtered.get(i) {
            state.inspect(c.ip);
        }
    }
}

fn draw_tls_audit(ui: &mut Ui, painter: &Painter, rect: Rect, snap: &Snapshot, state: &mut UiState) {
    let tls = &snap.tls;
    if tls.flows_tls == 0 && tls.flows_cleartext_http == 0 {
        w::empty_state(painter, rect, "No TLS or HTTP handshakes observed", &tls.visibility_note);
        return;
    }
    let mut y = rect.top() + 4.0;
    let w_in = (rect.width() - 8.0).max(40.0);
    let summary = format!("TLS {} · Cleartext HTTP {} ({:.1}% unencrypted) · Legacy {} · Weak cipher {}", tls.flows_tls, tls.flows_cleartext_http, tls.unencrypted_ratio * 100.0, tls.legacy_flows, tls.weak_cipher_flows);
    painter.text(Pos2::new(rect.left() + 4.0, y), Align2::LEFT_TOP, w::fit_text(painter, &summary, &theme::sans(10.5), w_in), theme::sans(10.5), theme::text());
    y += 18.0;

    // Version mix stacked bar
    let bar_r = Rect::from_min_size(Pos2::new(rect.left() + 4.0, y), Vec2::new(w_in, 10.0));
    painter.rect_filled(bar_r, CornerRadius::same(1), theme::grid());
    let total_v: u64 = tls.versions.iter().map(|v| v.count).sum::<u64>() + tls.flows_cleartext_http as u64;
    if total_v > 0 {
        let mut sx = bar_r.left();
        for v in &tls.versions {
            let col = if v.label.contains("1.3") { theme::ok() } else if v.label.contains("1.2") { theme::download() } else { theme::critical() };
            let sw = (v.count as f32 / total_v as f32) * bar_r.width();
            if sw > 0.5 {
                painter.rect_filled(Rect::from_min_size(Pos2::new(sx, bar_r.top()), Vec2::new(sw, bar_r.height())), CornerRadius::ZERO, col);
                sx += sw;
            }
        }
        if tls.flows_cleartext_http > 0 {
            let sw = (tls.flows_cleartext_http as f32 / total_v as f32) * bar_r.width();
            painter.rect_filled(Rect::from_min_size(Pos2::new(sx, bar_r.top()), Vec2::new(sw.max(2.0), bar_r.height())), CornerRadius::ZERO, theme::warn());
        }
    }
    y += 16.0;

    let ver_line: Vec<String> = tls.versions.iter().map(|v| format!("{}: {} ({:.0}%)", v.label, v.count, v.share * 100.0)).collect();
    painter.text(Pos2::new(rect.left() + 4.0, y), Align2::LEFT_TOP, w::fit_text(painter, &ver_line.join(" · "), &theme::sans(10.5), w_in), theme::sans(10.5), theme::dim());
    y += 18.0;

    // Top ciphers
    let max_ciphers = (((rect.bottom() - y - 24.0) / 18.0).floor() as usize).clamp(1, 5);
    for c in tls.ciphers.iter().take(max_ciphers) {
        let col = match c.strength.as_str() {
            "weak" => theme::critical(),
            "legacy" => theme::warn(),
            _ => theme::ok(),
        };
        let right_txt = format!("{} · {} flows", c.strength, c.flows);
        let rw = w::measure(painter, &right_txt, &theme::data(9.5));
        painter.text(Pos2::new(rect.left() + 4.0, y + 7.0), Align2::LEFT_CENTER, w::fit_text(painter, &c.suite, &theme::data(9.5), (w_in - rw - 10.0).max(40.0)), theme::data(9.5), theme::text());
        painter.text(Pos2::new(rect.right() - 4.0, y + 7.0), Align2::RIGHT_CENTER, right_txt, theme::data(9.5), col);
        y += 18.0;
    }

    if !tls.visibility_note.is_empty() && rect.bottom() - y >= 14.0 {
        painter.text(Pos2::new(rect.left() + 4.0, rect.bottom() - 6.0), Align2::LEFT_BOTTOM, w::fit_text(painter, &tls.visibility_note, &theme::sans(9.5), w_in), theme::sans(9.5), theme::faint());
    }
    let resp = ui.interact(rect, ui.scope_id().with("dash_tls_audit_click"), Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    if resp.on_hover_text("Click to inspect TLS flows in Traffic").clicked() {
        state.traffic_search.clear();
        state.traffic_proto = None;
        state.traffic_tls_only = true;
        state.traffic_problems_only = false;
        state.view = View::Traffic;
    }
}

fn draw_top_snis(ui: &mut Ui, painter: &Painter, rect: Rect, snap: &Snapshot, state: &mut UiState, idx: usize) {
    let rows: Vec<RankBarRow> = snap.tls.top_snis.iter().map(|s| {
        let legacy = s.tls_version.as_deref().map(|v| v.contains("1.0") || v.contains("1.1")).unwrap_or(false);
        let det = match (&s.service_owner, &s.tls_version) {
            (Some(o), Some(v)) => format!("{o} · {v}"),
            (Some(o), None) => o.clone(),
            (None, Some(v)) => v.clone(),
            (None, None) => String::new(),
        };
        RankBarRow {
            label: s.sni.clone(),
            detail: det,
            value_text: format!("{} · {} flows", w::human_bytes(s.bytes), s.flows),
            value: s.bytes as f32,
            color: if legacy { theme::warn() } else { theme::accent() },
        }
    }).collect();
    if let Some(i) = charts::horizontal_bar_list(ui, painter, rect, &rows, "No TLS SNI handshakes observed", &format!("dash_sni_{idx}")) {
        if let Some(s) = snap.tls.top_snis.get(i) {
            open_traffic_search(state, s.sni.clone());
        }
    }
}

fn draw_lan_matrix(ui: &mut Ui, painter: &Painter, rect: Rect, snap: &Snapshot, state: &mut UiState, idx: usize) {
    let filtered: Vec<LanMatrixEntry> = snap.lan_matrix.iter()
        .filter(|e| state.dashboard_device_filter.map(|ip| ip == e.src_ip || ip == e.dst_ip).unwrap_or(true))
        .cloned()
        .collect();
    if let Some((src, _dst)) = charts::lan_matrix_heatmap(ui, painter, rect, &filtered, &format!("dash_lan_{idx}")) {
        open_traffic_search(state, src.to_string());
    }
}

fn draw_ipv6_insights(ui: &mut Ui, painter: &Painter, rect: Rect, snap: &Snapshot, state: &mut UiState) {
    let v6 = &snap.ipv6;
    if v6.packets == 0 && v6.top_flows.is_empty() {
        w::empty_state(painter, rect, "No native IPv6 traffic observed", "Monitors IPv6 hosts, ICMPv6/TCP/UDP mix, and top flows");
        return;
    }
    let w_in = (rect.width() - 8.0).max(40.0);
    let mut y = rect.top() + 4.0;
    let proto_str: Vec<String> = v6.l4_protocols.iter().take(4).map(|p| format!("{} {:.0}%", p.label, p.share * 100.0)).collect();
    let head = format!("{} hosts · {} flows · {} ({} pkts) · {}", v6.active_hosts, v6.active_flows, w::human_bytes(v6.bytes), w::compact_count(v6.packets), proto_str.join(" · "));
    painter.text(Pos2::new(rect.left() + 4.0, y), Align2::LEFT_TOP, w::fit_text(painter, &head, &theme::data(10.0), w_in), theme::data(10.0), theme::info());
    y += 20.0;

    let row_h = 22.0;
    let max_rows = (((rect.bottom() - y) / row_h).floor() as usize).max(1);
    for (i, f) in v6.top_flows.iter().take(max_rows).enumerate() {
        let rr = Rect::from_min_size(Pos2::new(rect.left(), y), Vec2::new(rect.width(), row_h - 2.0));
        let resp = ui.interact(rr, ui.scope_id().with(("dash_v6_row", i)), Sense::click());
        if resp.hovered() {
            painter.rect_filled(rr, CornerRadius::same(2), theme::alpha(theme::raised(), 180));
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        let pair = format!("{} → {}:{} ({})", f.src, f.dst, f.dst_port, f.proto);
        let right = format!("{} · {} pkts", w::human_bytes(f.bytes), w::compact_count(f.packets));
        let rw = w::measure(painter, &right, &theme::data(9.5));
        painter.text(Pos2::new(rr.left() + 4.0, rr.center().y), Align2::LEFT_CENTER, w::fit_text(painter, &pair, &theme::data(9.5), (rr.width() - rw - 14.0).max(40.0)), theme::data(9.5), theme::text());
        painter.text(Pos2::new(rr.right() - 4.0, rr.center().y), Align2::RIGHT_CENTER, right, theme::data(9.5), theme::dim());
        if resp.clicked() {
            open_traffic_proto(state, "IPv6");
        }
        y += row_h;
    }
}

fn draw_interfaces(ui: &mut Ui, painter: &Painter, rect: Rect, snap: &Snapshot, state: &mut UiState) {
    if snap.interfaces.is_empty() {
        w::empty_state(painter, rect, "No host interfaces reported", "Read-only sysfs interface counters");
        return;
    }
    let row_h = 44.0;
    let max_rows = (((rect.height()) / row_h).floor() as usize).max(1);
    let mut y = rect.top() + 2.0;
    for (i, iface) in snap.interfaces.iter().take(max_rows).enumerate() {
        let rr = Rect::from_min_size(Pos2::new(rect.left(), y), Vec2::new(rect.width(), row_h - 4.0));
        let resp = ui.interact(rr, ui.scope_id().with(("dash_if", i)), Sense::click());
        if resp.hovered() {
            painter.rect_filled(rr, CornerRadius::same(2), theme::alpha(theme::raised(), 160));
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        let state_col = if !iface.is_up {
            theme::faint()
        } else if iface.drops_delta > 0 || iface.errors_delta > 0 {
            theme::warn()
        } else {
            theme::ok()
        };
        let spark_w = if rr.width() > 360.0 { 88.0 } else { 0.0 };
        let text_w = (rr.width() - spark_w - 14.0).max(80.0);
        let speed = iface.speed_mbps.filter(|&s| s > 0).map(|s| format!("{s} Mbps")).unwrap_or_else(|| iface.link_type.clone());
        let title = format!("{}  {}  {}", iface.name, iface.operstate, speed);
        let rate = format!("↓{} ↑{} · drop +{} err +{}", w::mbps(iface.rx_mbps), w::mbps(iface.tx_mbps), iface.drops_delta, iface.errors_delta);
        let rw = w::measure(painter, &rate, &theme::data(9.5));
        painter.text(Pos2::new(rr.left() + 4.0, rr.top() + 11.0), Align2::LEFT_CENTER, w::fit_text(painter, &title, &theme::sans_sb(11.0), (text_w - rw - 8.0).max(40.0)), theme::sans_sb(11.0), state_col);
        painter.text(Pos2::new(rr.left() + text_w, rr.top() + 11.0), Align2::RIGHT_CENTER, w::fit_text(painter, &rate, &theme::data(9.5), text_w * 0.58), theme::data(9.5), theme::text());

        let mut addrs = Vec::new();
        if let Some(v4) = iface.ipv4.first() { addrs.push(v4.clone()); }
        if let Some(v6) = iface.ipv6.first() { addrs.push(v6.clone()); }
        if let Some(drv) = iface.driver.as_deref() { addrs.push(format!("drv {drv}")); }
        let sub = if addrs.is_empty() { iface.visibility_note.clone() } else { addrs.join(" · ") };
        painter.text(Pos2::new(rr.left() + 4.0, rr.top() + 28.0), Align2::LEFT_CENTER, w::fit_text(painter, &sub, &theme::data(9.5), text_w), theme::data(9.5), theme::faint());

        if spark_w > 0.0 && iface.history.len() >= 2 {
            let sr = Rect::from_min_size(Pos2::new(rr.right() - spark_w - 4.0, rr.top() + 6.0), Vec2::new(spark_w, rr.height() - 12.0));
            let vals: Vec<f32> = iface.history.iter().map(|s| s.rx_mbps + s.tx_mbps).collect();
            w::sparkline(painter, sr, &vals, theme::download());
        }
        if resp.clicked() {
            state.view = View::Network;
        }
        y += row_h;
    }
}

fn draw_probe_health(ui: &mut Ui, painter: &Painter, rect: Rect, snap: &Snapshot, state: &UiState, idx: usize) {
    let footer_h = if rect.height() >= 96.0 { 22.0 } else { 0.0 };
    let chart_r = Rect::from_min_max(rect.min, Pos2::new(rect.right(), rect.bottom() - footer_h));
    let win = state.time_window.secs();
    let slice = charts::slice_window(&snap.probes.history, snap.now, win, |s| s.t);
    if slice.len() < 2 {
        w::empty_state(painter, chart_r, "Awaiting local gateway & DNS probes", "Runs every 15s against gateway and /etc/resolv.conf resolvers");
    } else {
        let ts: Vec<f64> = slice.iter().map(|s| s.t).collect();
        let gw: Vec<f32> = slice.iter().map(|s| s.gateway_rtt_ms).collect();
        let dns: Vec<f32> = slice.iter().map(|s| s.dns_rtt_ms).collect();
        let span = history_span_secs(slice, win, |s| s.t);
        let series = [
            SeriesInput { label: "DNS", color: theme::info(), values: &dns, fill_alpha: 24, stroke_width: 1.5 },
            SeriesInput { label: "Gateway", color: theme::accent(), values: &gw, fill_alpha: 36, stroke_width: 1.8 },
        ];
        charts::multi_series_chart(ui, painter, chart_r, &ts, &series, "ms", span, None, &format!("dash_probe_{idx}"));
    }
    if footer_h > 0.0 {
        let gw_ip = snap.probes.gateway_ip.map(|ip| ip.to_string()).unwrap_or_else(|| "no gateway".to_owned());
        let res: Vec<String> = snap.probes.dns_resolvers.iter().take(2).map(|r| format!("{} {}", r.ip, w::format_ms(r.rtt_ms))).collect();
        let line = format!("GW {gw_ip} {} (jitter {}, loss {:.1}%) · DNS {}", w::format_ms(snap.probes.gateway_rtt_ms), w::format_ms(snap.probes.gateway_jitter_ms), snap.probes.gateway_loss_pct, if res.is_empty() { "none".to_owned() } else { res.join(", ") });
        painter.text(Pos2::new(rect.left() + 4.0, rect.bottom() - 10.0), Align2::LEFT_CENTER, w::fit_text(painter, &line, &theme::sans(10.0), rect.width() - 8.0), theme::sans(10.0), theme::dim());
    }
}

fn draw_priority_findings(ui: &mut Ui, painter: &Painter, rect: Rect, snap: &Snapshot, state: &mut UiState) {
    let mut active: Vec<&Finding> = snap.findings.iter()
        .filter(|f| !state.finding_muted(&f.id))
        .filter(|f| state.dashboard_device_filter.map(|ip| f.device_ip == Some(ip)).unwrap_or(true))
        .collect();
    active.sort_by(|a, b| b.severity.rank().cmp(&a.severity.rank()).then_with(|| b.last_seen.partial_cmp(&a.last_seen).unwrap_or(std::cmp::Ordering::Equal)));
    if active.is_empty() {
        w::empty_state(painter, rect, "No active security findings", "No unmuted findings in scope");
        return;
    }
    let row_h = 34.0;
    let max_rows = ((rect.height() / row_h).floor() as usize).max(1);
    let mut pick: Option<String> = None;
    for (i, f) in active.iter().take(max_rows).enumerate() {
        let rr = Rect::from_min_size(Pos2::new(rect.left(), rect.top() + i as f32 * row_h), Vec2::new(rect.width(), row_h - 3.0));
        let resp = ui.interact(rr, ui.scope_id().with(("dash_find", i)), Sense::click());
        if resp.hovered() {
            painter.rect_filled(rr, CornerRadius::same(2), theme::alpha(theme::raised(), 180));
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        let scol = theme::severity_color(f.severity);
        if i > 0 {
            painter.line_segment(
                [Pos2::new(rr.left() + 4.0, rr.top()), Pos2::new(rr.right() - 4.0, rr.top())],
                Stroke::new(1.0, theme::alpha(theme::border(), 140)),
            );
        }
        painter.text(Pos2::new(rr.left() + 4.0, rr.top() + 10.0), Align2::LEFT_CENTER, w::fit_text(painter, &f.title, &theme::sans_md(11.0), rr.width() - 62.0), theme::sans_md(11.0), theme::text());
        painter.text(Pos2::new(rr.right() - 4.0, rr.top() + 10.0), Align2::RIGHT_CENTER, f.severity.label(), theme::sans_sb(9.5), scol);
        let sub = format!("{} · {}", f.category, f.device_ip.map(|ip| ip.to_string()).unwrap_or_else(|| "network".to_owned()));
        painter.text(Pos2::new(rr.left() + 4.0, rr.top() + 23.0), Align2::LEFT_CENTER, w::fit_text(painter, &sub, &theme::sans(9.5), rr.width() - 12.0), theme::sans(9.5), theme::dim());
        if resp.clicked() {
            pick = Some(f.id.clone());
        }
    }
    if let Some(id) = pick {
        state.open_finding(id, false);
    }
}

fn draw_top_talkers(ui: &mut Ui, painter: &Painter, rect: Rect, snap: &Snapshot, state: &mut UiState, idx: usize) {
    let mut devs: Vec<&Device> = snap.devices.iter()
        .filter(|d| state.dashboard_device_filter.map(|ip| ip == d.ip).unwrap_or(true))
        .collect();
    devs.sort_by(|a, b| (b.down_mbps + b.up_mbps).partial_cmp(&(a.down_mbps + a.up_mbps)).unwrap_or(std::cmp::Ordering::Equal).then_with(|| (b.bytes_down + b.bytes_up).cmp(&(a.bytes_down + a.bytes_up))));
    let rows: Vec<RankBarRow> = devs.iter().map(|d| {
        let total = d.down_mbps + d.up_mbps;
        RankBarRow {
            label: state.device_label(d),
            detail: format!("{} · {}", d.ip, d.device_type),
            value_text: format!("↓{} ↑{}", w::mbps(d.down_mbps), w::mbps(d.up_mbps)),
            value: total.max(0.0),
            color: if d.up_mbps > d.down_mbps * 1.5 && d.up_mbps > 0.5 { theme::upload() } else { theme::download() },
        }
    }).collect();
    if let Some(i) = charts::horizontal_bar_list(ui, painter, rect, &rows, "No devices discovered yet", &format!("dash_talk_{idx}")) {
        if let Some(d) = devs.get(i) {
            state.inspect(d.ip);
        }
    }
}

fn draw_service_heatmap(ui: &mut Ui, painter: &Painter, rect: Rect, snap: &Snapshot, state: &mut UiState) {
    let filtered: Vec<NetworkPattern> = snap.patterns.iter()
        .filter(|p| state.dashboard_device_filter.map(|ip| ip == p.device_ip).unwrap_or(true))
        .cloned()
        .collect();
    if let Some(pid) = charts::device_service_heatmap(ui, painter, rect, &filtered, state.selected_pattern.as_deref()) {
        state.open_pattern(pid);
    }
}

fn draw_autonomy_health(painter: &Painter, rect: Rect, snap: &Snapshot) {
    let a = &snap.autonomous;
    let ml = &snap.ml;
    let next_scan = a.next_scan_in_secs.map(|s| format!("in {s}s")).unwrap_or_else(|| if snap.scan.running { "scanning".to_owned() } else { "ready".to_owned() });
    let rows: [(&str, String, Color32); 7] = [
        ("Capture backend", format!("{} ({})", a.capture_backend, snap.capture.link), if a.capture_fallback_reason.is_some() { theme::warn() } else { theme::ok() }),
        ("Auto-scan cadence", format!("every {}s · next {next_scan}", a.auto_scan_interval_secs), theme::text()),
        ("Local probes", format!("every {}s · GW {}", a.probe_interval_secs, w::format_ms(snap.probes.gateway_rtt_ms)), theme::text()),
        ("Watchers & baseline", format!("{} active · {} samples", a.watchers_active, a.baseline_samples), theme::accent()),
        ("ML inference", format!("{} flows · {} updates · {}", w::compact_count(ml.flow_infers), w::compact_count(ml.online_updates), if ml.simd_enabled { "SIMD" } else { "scalar" }), theme::info()),
        ("Session uptime", w::age(a.uptime_secs.max(snap.now - snap.started)), theme::dim()),
        ("Capture drops", format!("{} pkts · {} total", w::compact_count(snap.capture.dropped), w::compact_count(snap.capture.packets)), if snap.capture.dropped > 0 { theme::warn() } else { theme::dim() }),
    ];
    let footer_h = if a.capture_fallback_reason.is_some() { 18.0 } else { 6.0 };
    let row_h = ((rect.height() - footer_h - 6.0) / rows.len() as f32).clamp(16.0, 24.0);
    let mut y = rect.top() + 3.0;
    for (k, v, col) in rows {
        if y + 12.0 > rect.bottom() { break; }
        painter.text(Pos2::new(rect.left() + 4.0, y + 7.0), Align2::LEFT_CENTER, k, theme::sans(10.5), theme::faint());
        painter.text(Pos2::new(rect.right() - 4.0, y + 7.0), Align2::RIGHT_CENTER, w::fit_text(painter, &v, &theme::data(10.0), (rect.width() * 0.62).max(60.0)), theme::data(10.0), col);
        y += row_h;
    }
    if let Some(reason) = a.capture_fallback_reason.as_deref() {
        if rect.bottom() - y >= 10.0 {
            painter.text(Pos2::new(rect.left() + 4.0, rect.bottom() - 6.0), Align2::LEFT_BOTTOM, w::fit_text(painter, reason, &theme::sans(9.5), rect.width() - 8.0), theme::sans(9.5), theme::warn());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_widget_rows_respects_12_col_grid_and_compact_collapse() {
        let specs = vec![
            WidgetSpec::new(WidgetKind::KpiStrip, 12),
            WidgetSpec::new(WidgetKind::ThroughputOscilloscope, 8),
            WidgetSpec::new(WidgetKind::PriorityFindings, 4),
            WidgetSpec::new(WidgetKind::TcpRttSeries, 6),
            WidgetSpec::new(WidgetKind::ProbeHealthSeries, 6),
        ];
        let wide = pack_widget_rows(&specs, false);
        assert_eq!(wide, vec![vec![0], vec![1, 2], vec![3, 4]]);
        let compact = pack_widget_rows(&specs, true);
        assert_eq!(compact, vec![vec![0], vec![1], vec![2], vec![3], vec![4]]);
    }

    #[test]
    fn mutate_dashboard_auto_clones_builtin_and_persists_edits() {
        let mut profile = Profile::default();
        let builtin = dashboards_model::resolve_dashboard(&profile, "noc-command");
        assert!(builtin.builtin);
        let initial_len = builtin.widgets.len();

        // Adding a widget to a builtin auto-clones into a custom dashboard
        let (custom, cloned) = mutate_dashboard(&mut profile, &builtin, WidgetEditAction::Add(WidgetKind::TlsAudit)).expect("add");
        assert!(cloned);
        assert!(!custom.builtin);
        assert_eq!(custom.widgets.len(), initial_len + 1);
        assert_eq!(custom.widgets.last().unwrap().kind, WidgetKind::TlsAudit);
        assert_eq!(profile.active_dashboard_id(), Some(custom.id.as_str()));

        // Cycle span + move left + rename + remove
        let last = custom.widgets.len() - 1;
        let (resized, cloned2) = mutate_dashboard(&mut profile, &custom, WidgetEditAction::CycleSpan(last)).expect("span");
        assert!(!cloned2);
        assert_eq!(resized.widgets[last].span, 8);

        let (moved, _) = mutate_dashboard(&mut profile, &resized, WidgetEditAction::MoveLeft(last)).expect("move");
        assert_eq!(moved.widgets[last - 1].kind, WidgetKind::TlsAudit);

        let (renamed, _) = mutate_dashboard(&mut profile, &moved, WidgetEditAction::Rename("WAN NOC".to_owned())).expect("rename");
        assert_eq!(renamed.title, "WAN NOC");

        let (removed, _) = mutate_dashboard(&mut profile, &renamed, WidgetEditAction::Remove(last - 1)).expect("remove");
        assert_eq!(removed.widgets.len(), initial_len);

        let fallback = delete_custom_dashboard(&mut profile, &removed.id).expect("delete");
        assert_eq!(fallback, "noc-command");
        assert!(profile.custom_dashboards().is_empty());
    }

    #[test]
    fn widget_search_matches_title_category_id_and_override() {
        let mut spec = WidgetSpec::new(WidgetKind::DnsLatencySeries, 6);
        assert!(widget_matches_search(&spec, ""));
        assert!(widget_matches_search(&spec, "dns"));
        assert!(widget_matches_search(&spec, "latency"));
        assert!(widget_matches_search(&spec, "dns_latency_series"));
        assert!(!widget_matches_search(&spec, "ipv6"));
        spec.title_override = Some("Core IPv6 Resolver".to_owned());
        assert!(widget_matches_search(&spec, "ipv6"));
    }

    #[test]
    fn widget_header_summary_marks_global_scope_when_device_filter_active() {
        use crate::gui::Backend;
        let snap = crate::preview::PreviewBackend::new().snapshot();
        let mut state = UiState {
            dashboard_device_filter: Some(snap.devices[0].ip),
            ..Default::default()
        };
        assert!(widget_header_summary(WidgetKind::TcpRttSeries, &snap, &state).ends_with("· global"));
        assert!(widget_header_summary(WidgetKind::AutonomyHealth, &snap, &state).ends_with("· global"));
        assert!(!widget_header_summary(WidgetKind::PriorityFindings, &snap, &state).contains("global"));
        assert!(!widget_header_summary(WidgetKind::TopTalkers, &snap, &state).contains("global"));
        assert!(!widget_header_summary(WidgetKind::TopDnsClients, &snap, &state).contains("global"));
        assert!(!widget_header_summary(WidgetKind::ThroughputOscilloscope, &snap, &state).contains("global"));
        state.dashboard_device_filter = None;
        assert!(!widget_header_summary(WidgetKind::TcpRttSeries, &snap, &state).contains("global"));
    }

    #[test]
    fn kpi_alert_subtitle_and_mutate_guards_behave_honestly() {
        assert_eq!(kpi_alert_subtitle(0, 0), "no active alerts");
        assert_eq!(kpi_alert_subtitle(3, 0), "0 high/crit");
        assert_eq!(kpi_alert_subtitle(5, 2), "2 high/crit");
        assert_eq!(next_span(12), 4);
        let mut profile = Profile::default();
        let builtin = dashboards_model::builtin_dashboards()[0].clone();
        assert!(mutate_dashboard(&mut profile, &builtin, WidgetEditAction::Rename("   ".to_owned())).is_err());
        assert!(delete_custom_dashboard(&mut profile, "nonexistent-id").is_none());
        let mut full = builtin.clone();
        full.widgets = vec![WidgetSpec::new(WidgetKind::KpiStrip, 12); MAX_WIDGETS_PER_DASHBOARD];
        assert!(mutate_dashboard(&mut profile, &full, WidgetEditAction::Add(WidgetKind::TopPorts)).is_err());
    }
}
