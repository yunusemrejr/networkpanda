use crate::gui::views::search_box;
use crate::gui::{charts, theme, widgets as w, DeviceSort, UiState, View};
use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, CursorIcon, Layout, Pos2, Rect, Sense, Stroke,
    StrokeKind, Ui, UiBuilder, Vec2,
};
use np_core::model::{RiskLevel, Snapshot};

fn primary_button_ink(accent: Color32) -> Color32 {
    if accent == theme::accent() {
        theme::on_accent()
    } else if theme::is_light() {
        Color32::from_rgb(0xFA, 0xF9, 0xF6)
    } else {
        Color32::from_rgb(0x12, 0x10, 0x15)
    }
}

fn device_action_button(
    ui: &mut Ui,
    painter: &egui::Painter,
    rect: Rect,
    label: &str,
    id: &str,
    primary: bool,
    accent: Color32,
) -> bool {
    let resp = ui.interact(rect, ui.scope_id().with(id), Sense::click());
    let hovered = resp.hovered();
    let (fill, border, text) = if primary {
        let ink = primary_button_ink(accent);
        let bg = if hovered {
            if accent == theme::accent() {
                theme::accent_hover()
            } else {
                accent
            }
        } else {
            accent
        };
        (bg, bg, ink)
    } else if hovered {
        (theme::raised(), theme::alpha(accent, 190), theme::text())
    } else {
        (theme::panel2(), theme::border(), theme::text())
    };
    painter.rect_filled(rect, CornerRadius::same(2), fill);
    painter.rect_stroke(
        rect,
        CornerRadius::same(2),
        Stroke::new(1.0, border),
        StrokeKind::Inside,
    );
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        w::fit_text(painter, label, &theme::sans_md(11.0), (rect.width() - 8.0).max(8.0)),
        theme::sans_md(11.0),
        text,
    );
    if hovered {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    resp.clicked()
}

fn risk_filter_labels(counts: [usize; 4], compact: bool) -> [(Option<RiskLevel>, String, &'static str); 5] {
    let [ok, watch, susp, crit] = counts;
    if compact {
        [
            (None, "All".to_owned(), "All devices"),
            (Some(RiskLevel::Ok), format!("Ok {ok}"), "Healthy devices"),
            (Some(RiskLevel::Watch), format!("Watch {watch}"), "Watch devices"),
            (Some(RiskLevel::Suspicious), format!("Susp {susp}"), "Suspicious devices"),
            (Some(RiskLevel::Critical), format!("Crit {crit}"), "Critical devices"),
        ]
    } else {
        [
            (None, "All".to_owned(), "All devices"),
            (Some(RiskLevel::Ok), format!("Ok {ok}"), "Healthy devices"),
            (Some(RiskLevel::Watch), format!("Watch {watch}"), "Watch devices"),
            (Some(RiskLevel::Suspicious), format!("Suspicious {susp}"), "Suspicious devices"),
            (Some(RiskLevel::Critical), format!("Critical {crit}"), "Critical devices"),
        ]
    }
}

/// Distribute single-row filter tab widths across `avail_w` without overflow or wrapping.
fn distribute_tab_widths(text_widths: &[f32], avail_w: f32, pad_x: f32) -> Vec<f32> {
    if text_widths.is_empty() {
        return Vec::new();
    }
    let desired: Vec<f32> = text_widths.iter().map(|w| w + pad_x * 2.0).collect();
    let sum: f32 = desired.iter().sum();
    if sum <= avail_w || avail_w <= 1.0 {
        return desired;
    }
    let raw_sum: f32 = text_widths.iter().sum();
    if raw_sum + 2.0 * text_widths.len() as f32 <= avail_w {
        let extra = ((avail_w - raw_sum) / text_widths.len() as f32).max(2.0);
        return text_widths.iter().map(|w| w + extra).collect();
    }
    let scale = avail_w / sum.max(1.0);
    desired.into_iter().map(|w| (w * scale).max(16.0)).collect()
}

fn draw_risk_filter_bar(
    ui: &mut Ui,
    painter: &egui::Painter,
    rect: Rect,
    snap: &Snapshot,
    state: &mut UiState,
) {
    let counts = [
        snap.devices.iter().filter(|d| d.risk_level == RiskLevel::Ok).count(),
        snap.devices.iter().filter(|d| d.risk_level == RiskLevel::Watch).count(),
        snap.devices.iter().filter(|d| d.risk_level == RiskLevel::Suspicious).count(),
        snap.devices.iter().filter(|d| d.risk_level == RiskLevel::Critical).count(),
    ];
    let full_defs = risk_filter_labels(counts, false);
    let full_font = theme::sans_md(10.5);
    let full_widths: Vec<f32> = full_defs
        .iter()
        .map(|(_, lbl, _)| w::measure(painter, lbl, &full_font))
        .collect();
    let full_needed: f32 = full_widths.iter().map(|w| w + 12.0).sum();
    let use_compact = full_needed > rect.width();

    let defs = if use_compact {
        risk_filter_labels(counts, true)
    } else {
        full_defs
    };
    let font = if use_compact {
        theme::sans_md(9.5)
    } else {
        full_font
    };
    let text_widths: Vec<f32> = defs
        .iter()
        .map(|(_, lbl, _)| w::measure(painter, lbl, &font))
        .collect();
    let pad_x = if use_compact { 4.5 } else { 7.0 };
    let widths = distribute_tab_widths(&text_widths, rect.width(), pad_x);

    let mut x = rect.left();
    let selected = state.device_filter;
    for ((val, label, tip), tab_w) in defs.into_iter().zip(widths) {
        let w_clamped = tab_w.min((rect.right() - x).max(0.0));
        if w_clamped <= 2.0 {
            break;
        }
        let tab_rect = Rect::from_min_size(Pos2::new(x, rect.top()), Vec2::new(w_clamped, rect.height()));
        let col = match val {
            None => theme::accent(),
            Some(lvl) => theme::risk_color(lvl),
        };
        let is_sel = selected == val;
        let resp = ui.interact(
            tab_rect,
            ui.scope_id().with(("dev-risk-tab", &label)),
            Sense::click(),
        );
        let hovered = resp.hovered();
        if hovered && !is_sel {
            painter.rect_filled(tab_rect, CornerRadius::ZERO, theme::alpha(theme::raised(), 150));
        }
        let txt_col = if is_sel || hovered {
            theme::text()
        } else {
            theme::dim()
        };
        let fitted = w::fit_text(painter, &label, &font, (tab_rect.width() - 4.0).max(8.0));
        painter.text(
            Pos2::new(tab_rect.center().x, tab_rect.center().y - 1.0),
            Align2::CENTER_CENTER,
            fitted,
            font.clone(),
            txt_col,
        );
        if is_sel {
            painter.rect_filled(
                Rect::from_min_size(
                    Pos2::new(tab_rect.left() + 2.0, tab_rect.bottom() - 2.0),
                    Vec2::new((tab_rect.width() - 4.0).max(4.0), 2.0),
                ),
                CornerRadius::ZERO,
                col,
            );
        }
        if hovered {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        if resp.on_hover_text(tip).clicked() {
            state.device_filter = val;
        }
        x += w_clamped;
    }
}

pub fn show(ui: &mut Ui, rect: Rect, snap: &Snapshot, state: &mut UiState, _time: f64) {
    let painter = ui.painter().with_clip_rect(rect);
    let area = rect.shrink2(Vec2::new(22.0, 14.0));
    if area.width() < 300.0 || area.height() < 200.0 {
        return;
    }
    let compact = area.width() < 860.0;
    let gap = if compact { 14.0 } else { 24.0 };
    let left_w = if compact {
        (area.width() * 0.40).clamp(210.0, 250.0)
    } else {
        (area.width() * 0.36).clamp(310.0, 420.0)
    };
    let left = Rect::from_min_size(area.min, Vec2::new(left_w, area.height()));
    let detail = Rect::from_min_size(
        Pos2::new(area.left() + left_w + gap, area.top()),
        Vec2::new(area.width() - left_w - gap, area.height()),
    );

    let query = state.device_search.trim().to_ascii_lowercase();
    let mut filtered: Vec<&np_core::model::Device> = snap
        .devices
        .iter()
        .filter(|d| device_matches_filters(d, state, &query))
        .collect();
    filtered.sort_by(|a, b| {
        let primary = match state.device_sort {
            DeviceSort::Risk => b
                .risk
                .partial_cmp(&a.risk)
                .unwrap_or(std::cmp::Ordering::Equal),
            DeviceSort::Traffic => (b.down_mbps + b.up_mbps)
                .partial_cmp(&(a.down_mbps + a.up_mbps))
                .unwrap_or(std::cmp::Ordering::Equal),
            DeviceSort::Name => state
                .device_label(a)
                .to_ascii_lowercase()
                .cmp(&state.device_label(b).to_ascii_lowercase()),
            DeviceSort::Ip => a.ip.cmp(&b.ip),
        };
        primary
            .then_with(|| {
                b.risk
                    .partial_cmp(&a.risk)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.ip.cmp(&b.ip))
    });

    // ---- Device list panel ----
    let header_right = format!("{} of {}", filtered.len(), snap.devices.len());
    let l_content = w::panel_with_header(
        &painter,
        left,
        "Devices",
        Some(&header_right),
        theme::border(),
    );
    if l_content.width() > 120.0 && l_content.height() > 80.0 {
        let search_rect = Rect::from_min_size(l_content.min, Vec2::new(l_content.width(), 27.0));
        let _ = search_box(
            ui,
            search_rect,
            &mut state.device_search,
            "ip, name, vendor, port…",
            &mut state.focus_device_search,
        );
        let chips_h = 25.0;
        let chips_rect = Rect::from_min_size(
            Pos2::new(l_content.left(), l_content.top() + 33.0),
            Vec2::new(l_content.width(), chips_h),
        );
        draw_risk_filter_bar(ui, &painter, chips_rect, snap, state);

        // Online-only + device-type filter + active-only clear button.
        let extra_filter_rect = Rect::from_min_size(
            Pos2::new(l_content.left(), chips_rect.bottom() + 4.0),
            Vec2::new(l_content.width(), 24.0),
        );
        let mut type_options: Vec<String> = Vec::new();
        for d in &snap.devices {
            if !d.device_type.is_empty() && !type_options.iter().any(|t| t.eq_ignore_ascii_case(&d.device_type)) {
                type_options.push(d.device_type.clone());
            }
        }
        type_options.sort_by_key(|t| t.to_ascii_lowercase());
        let has_dev_filters = !state.device_search.is_empty()
            || state.device_filter.is_some()
            || state.device_type_filter.is_some()
            || state.device_online_only;
        let mut fx = extra_filter_rect.left();
        let online_w = 54.0;
        let online_r = Rect::from_min_size(Pos2::new(fx, extra_filter_rect.top()), Vec2::new(online_w, 22.0));
        if w::filter_tab(ui, &painter, online_r, "Online", state.device_online_only, theme::ok(), "dev_online_only") {
            state.device_online_only = !state.device_online_only;
        }
        fx += online_w + 5.0;
        let clear_w = if has_dev_filters { 74.0 } else { 0.0 };
        let combo_w = (extra_filter_rect.right() - fx - if clear_w > 0.0 { clear_w + 5.0 } else { 0.0 }).clamp(70.0, 140.0);
        let combo_r = Rect::from_min_size(Pos2::new(fx, extra_filter_rect.top()), Vec2::new(combo_w, 22.0));
        ui.scope_builder(
            UiBuilder::new()
                .max_rect(combo_r)
                .layout(Layout::left_to_right(Align::Center)),
            |ui| {
                let sel_lbl = state.device_type_filter.as_deref().unwrap_or("All types");
                egui::ComboBox::from_id_salt("dev_type_filter")
                    .width(combo_w)
                    .selected_text(w::truncate_chars(sel_lbl, 14))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut state.device_type_filter, None, "All types");
                        for t in &type_options {
                            ui.selectable_value(&mut state.device_type_filter, Some(t.clone()), t);
                        }
                    });
            },
        );
        if has_dev_filters && combo_r.right() + 5.0 + clear_w <= extra_filter_rect.right() + 2.0 {
            let clr_r = Rect::from_min_size(Pos2::new(extra_filter_rect.right() - clear_w, extra_filter_rect.top()), Vec2::new(clear_w, 22.0));
            if w::clear_filters_button(ui, &painter, clr_r, "dev_clear_filters") {
                state.device_search.clear();
                state.device_filter = None;
                state.device_type_filter = None;
                state.device_online_only = false;
            }
        }

        // Compact sort selector.
        let sort_rect = Rect::from_min_size(
            Pos2::new(l_content.left(), extra_filter_rect.bottom() + 4.0),
            Vec2::new(l_content.width(), 22.0),
        );
        ui.scope_builder(
            UiBuilder::new()
                .max_rect(sort_rect)
                .layout(Layout::left_to_right(Align::Center)),
            |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.label(
                    egui::RichText::new("SORT")
                        .font(theme::sans_md(9.5))
                        .color(theme::faint()),
                );
                for sort in [
                    DeviceSort::Risk,
                    DeviceSort::Traffic,
                    DeviceSort::Name,
                    DeviceSort::Ip,
                ] {
                    let active = state.device_sort == sort;
                    let col = if active { theme::accent() } else { theme::dim() };
                    let btn = ui.add(
                        egui::Button::new(
                            egui::RichText::new(sort.label())
                                .font(if active {
                                    theme::sans_sb(10.5)
                                } else {
                                    theme::sans_md(10.5)
                                })
                                .color(col),
                        )
                        .frame(false),
                    );
                    if btn.clicked() {
                        state.device_sort = sort;
                    }
                }
            },
        );

        let list_top = sort_rect.bottom() + 4.0;
        let list_rect = Rect::from_min_max(Pos2::new(l_content.left(), list_top), l_content.max);
        if list_rect.height() > 20.0 {
            if filtered.is_empty() {
                let msg = if snap.devices.is_empty() {
                    "No devices discovered yet"
                } else {
                    "No devices match this filter"
                };
                let hint = if snap.devices.is_empty() {
                    "Press S to scan the network"
                } else {
                    "Try clearing the search box or widening the filter"
                };
                painter.text(
                    Pos2::new(list_rect.center().x, list_top + 28.0),
                    Align2::CENTER_CENTER,
                    msg,
                    theme::sans_sb(12.0),
                    theme::text(),
                );
                painter.text(
                    Pos2::new(list_rect.center().x, list_top + 48.0),
                    Align2::CENTER_CENTER,
                    w::fit_text(&painter, hint, &theme::sans(11.0), list_rect.width() - 16.0),
                    theme::sans(11.0),
                    theme::dim(),
                );
            } else {
                let list_painter = painter.with_clip_rect(list_rect);
                let row_w = (list_rect.width() - 8.0).max(120.0);
                let row_h = 58.0;
                ui.scope_builder(
                    UiBuilder::new()
                        .max_rect(list_rect)
                        .layout(Layout::top_down(Align::LEFT)),
                    |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("devices-list-scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                ui.spacing_mut().item_spacing.y = 0.0;
                                for d in &filtered {
                                    let (row, resp) = ui.allocate_exact_size(
                                        Vec2::new(row_w, row_h),
                                        Sense::click(),
                                    );
                                    let selected = state.selected_device == Some(d.ip);
                                    if row.bottom() < list_rect.top() - row_h
                                        || row.top() > list_rect.bottom() + row_h
                                    {
                                        continue;
                                    }
                                    if selected {
                                        list_painter.rect_filled(
                                            row,
                                            CornerRadius::ZERO,
                                            theme::alpha(theme::accent(), 22),
                                        );
                                        list_painter.rect_stroke(
                                            row,
                                            CornerRadius::ZERO,
                                            Stroke::new(1.0, theme::alpha(theme::accent(), 140)),
                                            StrokeKind::Inside,
                                        );
                                    } else if resp.hovered() {
                                        list_painter.rect_filled(
                                            row,
                                            CornerRadius::ZERO,
                                            theme::alpha(theme::raised(), 150),
                                        );
                                    }
                                    let rcol = theme::risk_color(d.risk_level);
                                    let chip_label = d.risk_level.label();
                                    let chip_font = theme::sans_md(10.5);
                                    let chip_w = w::measure(&list_painter, chip_label, &chip_font);
                                    let chip_x = row.right() - chip_w - 6.0;
                                    let _ = w::paint_chip(
                                        &list_painter,
                                        Pos2::new(chip_x, row.top() + 8.0),
                                        chip_label,
                                        rcol,
                                        false,
                                        None,
                                    );
                                    let name = state.device_label(d);
                                    let name_max = (chip_x - row.left() - 12.0).max(30.0);
                                    list_painter.text(
                                        Pos2::new(row.left() + 6.0, row.top() + 8.0),
                                        Align2::LEFT_TOP,
                                        w::fit_text(
                                            &list_painter,
                                            &name,
                                            &theme::sans_sb(12.0),
                                            name_max,
                                        ),
                                        theme::sans_sb(12.0),
                                        theme::text(),
                                    );
                                    let ip_str = d.ip.to_string();
                                    let ip_font = theme::data(10.0);
                                    let ip_w = w::measure(&list_painter, &ip_str, &ip_font);
                                    list_painter.text(
                                        Pos2::new(row.left() + 6.0, row.top() + 29.0),
                                        Align2::LEFT_TOP,
                                        &ip_str,
                                        ip_font,
                                        theme::dim(),
                                    );
                                    let dtype = if d.device_type.is_empty() {
                                        "unknown"
                                    } else {
                                        d.device_type.as_str()
                                    };
                                    let dtype_x = row.left() + 6.0 + ip_w + 5.0;
                                    let dtype_max = (row.right() - dtype_x - 6.0).max(16.0);
                                    list_painter.text(
                                        Pos2::new(dtype_x, row.top() + 28.5),
                                        Align2::LEFT_TOP,
                                        w::fit_text(
                                            &list_painter,
                                            &format!("· {dtype}"),
                                            &theme::sans(10.5),
                                            dtype_max,
                                        ),
                                        theme::sans(10.5),
                                        theme::faint(),
                                    );
                                    let line3 = if d.online {
                                        let flows = if d.active_flows == 1 {
                                            "1 flow".to_owned()
                                        } else {
                                            format!("{} flows", d.active_flows)
                                        };
                                        format!("online · {}", flows)
                                    } else {
                                        format!(
                                            "offline · seen {}",
                                            w::age_from(d.last_seen, snap.now)
                                        )
                                    };
                                    list_painter.text(
                                        Pos2::new(row.left() + 6.0, row.top() + 44.0),
                                        Align2::LEFT_TOP,
                                        w::fit_text(
                                            &list_painter,
                                            &line3,
                                            &theme::sans(10.0),
                                            row.width() - 12.0,
                                        ),
                                        theme::sans(10.0),
                                        theme::faint(),
                                    );
                                    if !selected {
                                        list_painter.line_segment(
                                            [
                                                Pos2::new(row.left(), row.bottom() - 0.5),
                                                Pos2::new(row.right(), row.bottom() - 0.5),
                                            ],
                                            Stroke::new(1.0, theme::alpha(theme::border(), 120)),
                                        );
                                    }
                                    if resp.clicked() {
                                        state.selected_device = Some(d.ip);
                                    }
                                    if resp.hovered() {
                                        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                                    }
                                }
                            });
                    },
                );
            }
        }
    }

    // ---- Detail panel ----
    let selected = state
        .selected_device
        .and_then(|ip| snap.devices.iter().find(|d| d.ip == ip));
    let Some(d) = selected else {
        let content = w::panel_with_header(
            &painter,
            detail,
            "Device",
            Some("no selection"),
            theme::border(),
        );
        let c = content.center();
        painter.text(
            Pos2::new(c.x, c.y - 12.0),
            Align2::CENTER_CENTER,
            "Select a device",
            theme::sans_sb(13.0),
            theme::text(),
        );
        painter.text(
            Pos2::new(c.x, c.y + 10.0),
            Align2::CENTER_CENTER,
            w::fit_text(
                &painter,
                "Inspect traffic, services and risk from the list",
                &theme::sans(11.5),
                content.width() - 20.0,
            ),
            theme::sans(11.5),
            theme::faint(),
        );
        return;
    };

    let risk_col = theme::risk_color(d.risk_level);
    let type_label = if d.device_type.is_empty() {
        "unknown".to_owned()
    } else if d.type_confidence > 0.05 {
        format!("{} · {:.0}%", d.device_type, d.type_confidence * 100.0)
    } else {
        d.device_type.clone()
    };
    let d_content =
        w::panel_with_header(&painter, detail, "Device", Some(&type_label), theme::border());
    if d_content.width() < 160.0 || d_content.height() < 120.0 {
        return;
    }
    let top = d_content.top();
    let left = d_content.left();
    let right = d_content.right();

    // Identity block
    let narrow_detail = d_content.width() < 420.0;
    let title = state.device_label(d);
    let risk_block_w = if narrow_detail { 126.0 } else { 156.0 };
    let name_max = (d_content.width() - risk_block_w - 12.0).max(50.0);
    let title_font = if narrow_detail {
        theme::display(18.5)
    } else {
        theme::display(22.0)
    };
    painter.text(
        Pos2::new(left, top),
        Align2::LEFT_TOP,
        w::fit_text(&painter, &title, &title_font, name_max),
        title_font,
        theme::text(),
    );
    let mut id_line = d.ip.to_string();
    if let Some(h) = &d.hostname {
        if !h.is_empty() && h != &d.ip.to_string() {
            id_line.push_str(" · ");
            id_line.push_str(h);
        }
    }
    if d.is_gateway {
        id_line.push_str(" · gateway");
    }
    if d.is_local {
        id_line.push_str(" · this computer");
    }
    painter.text(
        Pos2::new(left, top + 29.0),
        Align2::LEFT_TOP,
        w::fit_text(&painter, &id_line, &theme::data(11.0), name_max),
        theme::data(11.0),
        theme::dim(),
    );
    let mut hw_line = String::new();
    if let Some(v) = &d.vendor {
        if !v.is_empty() {
            hw_line.push_str(v);
        }
    }
    if let Some(m) = &d.mac {
        if !m.is_empty() {
            if !hw_line.is_empty() {
                hw_line.push_str(" · ");
            }
            hw_line.push_str(m);
        }
    }
    if hw_line.is_empty() {
        hw_line = format!(
            "discovered by {}",
            if d.discovered_by.is_empty() {
                "—".to_owned()
            } else {
                d.discovered_by.join(", ")
            }
        );
    }
    painter.text(
        Pos2::new(left, top + 47.0),
        Align2::LEFT_TOP,
        w::fit_text(&painter, &hw_line, &theme::sans(10.5), name_max),
        theme::sans(10.5),
        theme::faint(),
    );

    // Risk block
    let rx = right - risk_block_w;
    w::caption(&painter, Pos2::new(rx, top + 2.0), "Risk score", theme::dim());
    let score_txt = format!("{:.0}", d.risk.clamp(0.0, 100.0));
    let score_font = theme::display(if narrow_detail { 23.0 } else { 27.0 });
    let sw = w::measure(&painter, &score_txt, &score_font);
    painter.text(
        Pos2::new(rx, top + 18.0),
        Align2::LEFT_TOP,
        &score_txt,
        score_font,
        risk_col,
    );
    painter.text(
        Pos2::new(rx + sw + 7.0, top + 21.0),
        Align2::LEFT_TOP,
        d.risk_level.label(),
        theme::sans_md(if narrow_detail { 9.5 } else { 11.0 }),
        risk_col,
    );
    painter.text(
        Pos2::new(rx + sw + 7.0, top + 38.0),
        Align2::LEFT_TOP,
        "out of 100",
        theme::sans(10.0),
        theme::faint(),
    );
    let (delta_txt, delta_col) = if d.risk_delta.abs() < 0.05 {
        ("steady".to_owned(), theme::faint())
    } else if d.risk_delta > 0.0 {
        (format!("+{:.1}", d.risk_delta), theme::warn())
    } else {
        (format!("-{:.1}", d.risk_delta.abs()), theme::ok())
    };
    let delta_font = theme::data(10.0);
    let delta_w = w::measure(&painter, &delta_txt, &delta_font);
    if rx + sw + 7.0 + w::measure(&painter, "out of 100", &theme::sans(10.0)) + 6.0
        < rx + risk_block_w - delta_w
    {
        painter.text(
            Pos2::new(rx + risk_block_w - delta_w, top + 38.0),
            Align2::LEFT_TOP,
            delta_txt,
            delta_font,
            delta_col,
        );
    }
    w::usage_bar(
        &painter,
        Rect::from_min_size(Pos2::new(rx, top + 59.0), Vec2::new(risk_block_w, 3.0)),
        d.risk / 100.0,
        risk_col,
    );

    // Summary telemetry row
    let mut cx = left;
    let chip_y = top + 76.0;
    let chips: [(String, Color32); 4] = [
        (format!("↓ {} Mbps", w::mbps(d.down_mbps)), theme::download()),
        (format!("↑ {} Mbps", w::mbps(d.up_mbps)), theme::upload()),
        (
            if d.open_ports.is_empty() {
                "No open ports".to_owned()
            } else {
                format!("{} open ports", d.open_ports.len())
            },
            if d.open_ports.is_empty() {
                theme::faint()
            } else {
                theme::warn()
            },
        ),
        (
            if d.online {
                "Online".to_owned()
            } else {
                "Offline".to_owned()
            },
            if d.online { theme::ok() } else { theme::faint() },
        ),
    ];
    let chip_font = theme::sans_md(10.5);
    let mut chip_row_y = chip_y;
    let mut chip_rows = 1usize;
    for (label, col) in &chips {
        let cw = w::measure(&painter, label, &chip_font);
        if cx > left && cx + cw > right {
            cx = left;
            chip_row_y += 16.0;
            chip_rows += 1;
        }
        if chip_rows > 2 || cx + cw > right + 1.0 {
            continue;
        }
        w::paint_chip(
            &painter,
            Pos2::new(cx, chip_row_y - 7.0),
            label,
            *col,
            false,
            None,
        );
        cx += cw + 14.0;
    }
    let chips_extra = if chip_rows > 1 { 16.0 } else { 0.0 };

    // Quick actions (adaptively sized so 800x600 never clips).
    let ctx = ui.ctx().clone();
    let action_y = top + 90.0 + chips_extra;
    let btn_gap = 5.0;
    let btn_specs: [(&str, &str, f32); 5] = [
        ("Rename", "dev-rename", 58.0),
        ("Traffic", "dev-open-flows", 58.0),
        ("Timeline", "dev-open-timeline", 62.0),
        ("Dashboard", "dev-open-dash", 74.0),
        ("Copy IP", "dev-copy-ip", 56.0),
    ];
    let desired_total: f32 = btn_specs.iter().map(|s| s.2).sum::<f32>() + btn_gap * 4.0;
    let btn_scale = if desired_total > d_content.width() {
        (d_content.width() - btn_gap * 4.0) / btn_specs.iter().map(|s| s.2).sum::<f32>()
    } else {
        1.0
    };
    let mut bx = left;
    let mut btn_rects = [Rect::NOTHING; 5];
    for (idx, (_, _, base_w)) in btn_specs.iter().enumerate() {
        let bw = (base_w * btn_scale).floor().max(40.0);
        btn_rects[idx] = Rect::from_min_size(Pos2::new(bx, action_y), Vec2::new(bw, 24.0));
        bx += bw + btn_gap;
    }
    if device_action_button(ui, &painter, btn_rects[0], "Rename", "dev-rename", false, theme::accent()) {
        state.start_rename(d.ip, title.clone());
    }
    if device_action_button(ui, &painter, btn_rects[1], "Traffic", "dev-open-flows", false, theme::accent()) {
        state.selected_flow = None;
        state.traffic_class = None;
        state.traffic_proto = None;
        state.traffic_tls_only = false;
        state.traffic_problems_only = false;
        state.traffic_scope = crate::gui::TrafficScope::All;
        state.traffic_search = d.ip.to_string();
        state.view = View::Traffic;
    }
    if device_action_button(ui, &painter, btn_rects[2], "Timeline", "dev-open-timeline", false, theme::accent()) {
        state.open_device_timeline(d.ip);
    }
    if device_action_button(ui, &painter, btn_rects[3], "Dashboard", "dev-open-dash", false, theme::info()) {
        state.dashboard_device_filter = Some(d.ip);
        state.view = View::Dashboards;
    }
    if device_action_button(ui, &painter, btn_rects[4], "Copy IP", "dev-copy-ip", false, theme::accent()) {
        state.copy_text(&ctx, "Device IP", d.ip.to_string());
    }

    // Active finding strip (if any)
    let mut y = action_y + 32.0;
    let has_finding = !d.finding_ids.is_empty()
        || d.top_finding
            .as_deref()
            .map(|s| !s.is_empty())
            .unwrap_or(false);
    if has_finding {
        let strip = Rect::from_min_size(Pos2::new(left, y), Vec2::new(d_content.width(), 24.0));
        let sev_finding = snap
            .findings
            .iter()
            .filter(|f| {
                if d.finding_ids.is_empty() {
                    f.device_ip == Some(d.ip)
                } else {
                    d.finding_ids.contains(&f.id)
                }
            })
            .max_by_key(|f| f.severity.rank());
        let sev_col = sev_finding
            .map(|f| theme::severity_color(f.severity))
            .unwrap_or(risk_col);
        painter.rect_filled(strip, CornerRadius::ZERO, theme::alpha(sev_col, 16));
        painter.rect_stroke(
            strip,
            CornerRadius::ZERO,
            Stroke::new(1.0, theme::alpha(sev_col, 90)),
            StrokeKind::Inside,
        );
        let label = sev_finding
            .map(|f| f.severity.label().to_owned())
            .unwrap_or_else(|| "Finding".to_owned());
        let chip_w = w::paint_chip(
            &painter,
            Pos2::new(strip.left() + 8.0, strip.center().y - 7.5),
            &label,
            sev_col,
            true,
            Some(66.0),
        );
        let msg = d.top_finding.clone().unwrap_or_default();
        let reserve = if sev_finding.is_some() { 92.0 } else { 8.0 };
        let msg_x = strip.left() + 8.0 + chip_w + 10.0;
        let msg_max = (strip.right() - reserve - msg_x).max(20.0);
        painter.text(
            Pos2::new(msg_x, strip.center().y),
            Align2::LEFT_CENTER,
            w::fit_text(&painter, &msg, &theme::sans_md(11.0), msg_max),
            theme::sans_md(11.0),
            theme::text(),
        );
        if let Some(sf) = sev_finding {
            let open_txt = "Open finding →";
            painter.text(
                Pos2::new(strip.right() - 8.0, strip.center().y),
                Align2::RIGHT_CENTER,
                open_txt,
                theme::sans_md(10.5),
                sev_col,
            );
            let sresp = ui.interact(
                strip,
                ui.scope_id().with("dev-open-finding"),
                Sense::click(),
            );
            if sresp.hovered() {
                ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
            }
            if sresp.clicked() {
                let id = sf.id.clone();
                let muted = state.finding_muted(&id);
                state.open_finding(id, muted);
            }
        }
        y += 32.0;
    }

    // Direction split bar (download vs upload byte proportion)
    let split_rect = Rect::from_min_size(Pos2::new(left, y), Vec2::new(d_content.width(), 22.0));
    charts::direction_split_bar(&painter, split_rect, d.bytes_down, d.bytes_up);
    y += 28.0;

    // Bandwidth & Risk trajectory charts
    let side_by_side = d_content.width() >= 480.0;
    let chart_h = if side_by_side {
        (d_content.height() * 0.22).clamp(96.0, 168.0)
    } else {
        (d_content.height() * 0.20).clamp(76.0, 118.0)
    };
    let chart_gap = 16.0;
    let bw_w = if side_by_side {
        ((d_content.width() - chart_gap) * 0.60).floor()
    } else {
        d_content.width()
    };
    let bw_right = left + bw_w;
    let chart_rect = Rect::from_min_size(Pos2::new(left, y + 18.0), Vec2::new(bw_w, chart_h));
    w::caption(&painter, Pos2::new(left, y), "Bandwidth (60s)", theme::dim());
    let rate_summary = format!("↓{} ↑{} Mbps", w::mbps(d.down_mbps), w::mbps(d.up_mbps));
    painter.text(
        Pos2::new(bw_right, y + 1.0),
        Align2::RIGHT_TOP,
        w::fit_text(&painter, &rate_summary, &theme::data(10.0), (bw_w - 118.0).max(40.0)),
        theme::data(10.0),
        theme::dim(),
    );
    charts::device_bandwidth_oscilloscope(
        ui,
        &painter,
        chart_rect,
        &d.bandwidth_down,
        &d.bandwidth_up,
        snap.now,
        "dev-bw-osc",
    );

    let mut charts_bottom = chart_rect.bottom();
    if side_by_side {
        let risk_x = bw_right + chart_gap;
        let risk_w = (right - risk_x).max(90.0);
        w::caption(&painter, Pos2::new(risk_x, y), "Risk trajectory (5m)", theme::dim());
        let risk_rect = Rect::from_min_size(Pos2::new(risk_x, y + 18.0), Vec2::new(risk_w, chart_h));
        charts::risk_trajectory_chart(
            ui,
            &painter,
            risk_rect,
            &d.risk_history,
            risk_col,
            "dev-risk-traj-wide",
        );
    } else if !d.risk_history.is_empty() && d_content.bottom() - chart_rect.bottom() >= 180.0 {
        let rtop = chart_rect.bottom() + 10.0;
        w::caption(&painter, Pos2::new(left, rtop), "Risk trajectory (5m)", theme::dim());
        let risk_rect = Rect::from_min_size(
            Pos2::new(left, rtop + 16.0),
            Vec2::new(d_content.width(), 54.0),
        );
        charts::risk_trajectory_chart(
            ui,
            &painter,
            risk_rect,
            &d.risk_history,
            risk_col,
            "dev-risk-traj-compact",
        );
        charts_bottom = risk_rect.bottom();
    }

    // Flows list
    let flows_top = charts_bottom + 12.0;
    if flows_top + 30.0 < d_content.bottom() {
        let mut flows: Vec<&np_core::model::FlowView> = snap
            .flows
            .iter()
            .filter(|f| f.src_ip == d.ip || f.dst_ip == d.ip)
            .collect();
        flows.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.id.cmp(&b.id)));
        w::caption(
            &painter,
            Pos2::new(left, flows_top),
            "Top flows",
            theme::dim(),
        );
        let count_txt = format!("{} flows", flows.len());
        let cw = w::measure(&painter, &count_txt, &theme::sans(10.5));
        painter.text(
            Pos2::new(right - cw, flows_top),
            Align2::LEFT_TOP,
            count_txt,
            theme::sans(10.5),
            theme::faint(),
        );

        let cols_y = flows_top + 20.0;
        let narrow_flows = d_content.width() < 380.0;
        let bytes_col_w = if narrow_flows { 62.0 } else { 80.0 };
        let class_col_w = if narrow_flows { 72.0 } else { 110.0 };
        w::table_header(&painter, Pos2::new(left, cols_y), "Peer", theme::faint());
        painter.text(
            Pos2::new(right - bytes_col_w - class_col_w - 16.0, cols_y),
            Align2::LEFT_TOP,
            w::fit_text(&painter, "Class", &theme::sans_md(10.5), class_col_w),
            theme::sans_md(10.5),
            theme::faint(),
        );
        let bw_txt = "Traffic";
        let btw = w::measure(&painter, bw_txt, &theme::sans_md(10.5));
        painter.text(
            Pos2::new(right - btw, cols_y),
            Align2::LEFT_TOP,
            bw_txt,
            theme::sans_md(10.5),
            theme::faint(),
        );
        let rows_top = cols_y + 19.0;
        let row_h = 26.0;
        let reserve = if d_content.height() >= 480.0 {
            112.0
        } else {
            0.0
        };
        let rows_bottom = d_content.bottom() - reserve;
        let raw_rows = ((rows_bottom - rows_top) / row_h).floor().max(0.0) as usize;
        let max_rows = if flows.len() > raw_rows {
            ((rows_bottom - 16.0 - rows_top) / row_h).floor().max(0.0) as usize
        } else {
            raw_rows
        };
        if flows.is_empty() {
            painter.text(
                Pos2::new(left, rows_top + 4.0),
                Align2::LEFT_TOP,
                "No active flows for this device",
                theme::sans(10.0),
                theme::faint(),
            );
        } else {
            for (idx, f) in flows.iter().take(max_rows).enumerate() {
                let row = Rect::from_min_size(
                    Pos2::new(left, rows_top + idx as f32 * row_h),
                    Vec2::new(d_content.width(), row_h),
                );
                let fresp =
                    ui.interact(row, ui.scope_id().with(("dev-flow", f.id)), Sense::click());
                if fresp.hovered() {
                    painter.rect_filled(
                        row,
                        CornerRadius::ZERO,
                        theme::alpha(theme::raised(), 150),
                    );
                    ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                }
                painter.line_segment(
                    [
                        Pos2::new(row.left(), row.bottom() - 0.5),
                        Pos2::new(row.right(), row.bottom() - 0.5),
                    ],
                    Stroke::new(1.0, theme::alpha(theme::border(), 140)),
                );
                let ccol = theme::class_color(&f.class_label);
                let peer = if !f.peer_label.is_empty() {
                    format!("{} · {}", f.peer_label, f.peer_ip)
                } else {
                    format!("{}:{} · {}", f.peer_ip, f.peer_port, f.proto)
                };
                let peer_max = (row.width() - class_col_w - bytes_col_w - 28.0).max(40.0);
                painter.text(
                    Pos2::new(row.left() + 2.0, row.center().y),
                    Align2::LEFT_CENTER,
                    w::fit_text(&painter, &peer, &theme::sans(11.5), peer_max),
                    theme::sans(11.5),
                    theme::text(),
                );
                painter.text(
                    Pos2::new(right - bytes_col_w - class_col_w - 16.0, row.center().y),
                    Align2::LEFT_CENTER,
                    w::fit_text(&painter, &f.class_label, &theme::sans(11.0), class_col_w),
                    theme::sans(11.0),
                    ccol,
                );
                painter.text(
                    Pos2::new(right, row.center().y),
                    Align2::RIGHT_CENTER,
                    w::human_bytes(f.bytes),
                    theme::data(10.5),
                    theme::dim(),
                );
                if fresp.clicked() {
                    state.inspect_flow(f.id);
                }
            }
            if flows.len() > max_rows && max_rows > 0 {
                let more = format!("+{} more in Traffic", flows.len() - max_rows);
                painter.text(
                    Pos2::new(right, rows_bottom - 3.0),
                    Align2::RIGHT_BOTTOM,
                    w::fit_text(&painter, &more, &theme::sans(10.0), d_content.width()),
                    theme::sans(10.0),
                    theme::faint(),
                );
            }
        }

        // Extra identity detail when the panel is tall enough.
        let used_rows = if flows.is_empty() {
            0
        } else {
            flows.len().min(max_rows)
        };
        let used_bottom = if flows.is_empty() {
            rows_top + 14.0
        } else {
            rows_top + used_rows as f32 * row_h
        };
        let spare = d_content.bottom() - used_bottom;
        if spare > 78.0 && max_rows > 0 {
            let sec_top = (d_content.bottom() - 96.0).max(used_bottom + 14.0);
            painter.line_segment(
                [
                    Pos2::new(left, sec_top - 6.0),
                    Pos2::new(right, sec_top - 6.0),
                ],
                Stroke::new(1.0, theme::alpha(theme::border(), 150)),
            );
            let one_col = d_content.width() < 380.0;
            let col_gap = 28.0;
            let col_w = if one_col {
                d_content.width()
            } else {
                ((d_content.width() - col_gap) * 0.5).max(120.0)
            };
            let col_l = left;
            let col_r = left + col_w + col_gap;

            w::caption(
                &painter,
                Pos2::new(col_l, sec_top),
                "Ports & services",
                theme::dim(),
            );
            let ports = if d.open_ports.is_empty() {
                "none".to_owned()
            } else {
                d.open_ports
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(" · ")
            };
            let services = if d.services.is_empty() {
                "none".to_owned()
            } else {
                d.services.join(" · ")
            };
            let discovery = if d.discovered_by.is_empty() {
                "passive traffic".to_owned()
            } else {
                d.discovered_by.join(" · ")
            };
            let telem = device_telemetry_summary(snap, d.ip);
            let telem_line = format!(
                "L4/L7 · RTT {} · retx {} · {} TLS · {} DNS ({} NX) · {} LAN",
                w::format_ms(telem.median_rtt_ms),
                telem.retransmits,
                telem.tls_flows,
                telem.dns_queries,
                telem.dns_nxdomain,
                telem.lan_peers
            );
            let left_lines = [
                format!("Ports · {ports}"),
                format!("Services · {services}"),
                format!("Discovery · {discovery}"),
                telem_line,
            ];
            for (idx, line) in left_lines.iter().enumerate() {
                let ly = sec_top + 22.0 + idx as f32 * 20.0;
                if ly + 14.0 > d_content.bottom() {
                    break;
                }
                painter.text(
                    Pos2::new(col_l, ly),
                    Align2::LEFT_TOP,
                    w::fit_text(&painter, line, &theme::sans(11.0), col_w),
                    theme::sans(11.0),
                    if idx == 0 { theme::text() } else { theme::dim() },
                );
            }

            if one_col {
                return;
            }
            w::caption(
                &painter,
                Pos2::new(col_r, sec_top),
                "Identity evidence",
                theme::dim(),
            );
            if d.evidence.is_empty() {
                let fallback = format!(
                    "{} ({:.0}% confidence)",
                    d.device_type,
                    (d.type_confidence * 100.0).clamp(0.0, 100.0)
                );
                painter.text(
                    Pos2::new(col_r, sec_top + 22.0),
                    Align2::LEFT_TOP,
                    w::fit_text(&painter, &fallback, &theme::sans(11.0), col_w),
                    theme::sans(11.0),
                    theme::dim(),
                );
            } else {
                for (idx, ev) in d.evidence.iter().take(4).enumerate() {
                    let ly = sec_top + 22.0 + idx as f32 * 20.0;
                    if ly + 14.0 > d_content.bottom() {
                        break;
                    }
                    painter.text(
                        Pos2::new(col_r, ly),
                        Align2::LEFT_TOP,
                        w::fit_text(&painter, ev, &theme::sans(11.0), col_w),
                        theme::sans(11.0),
                        theme::dim(),
                    );
                }
            }
        }
    }
}

struct DeviceTelemetrySummary {
    median_rtt_ms: Option<f32>,
    retransmits: u64,
    tls_flows: u32,
    dns_queries: u64,
    dns_nxdomain: u64,
    lan_peers: usize,
}

fn device_telemetry_summary(snap: &Snapshot, ip: std::net::Ipv4Addr) -> DeviceTelemetrySummary {
    let mut rtts: Vec<f32> = Vec::new();
    let mut retransmits = 0u64;
    let mut tls_flows = 0u32;
    for f in &snap.flows {
        if f.device_ip != ip && f.src_ip != ip && f.dst_ip != ip {
            continue;
        }
        if let Some(r) = f.rtt_ms.filter(|v| v.is_finite() && *v >= 0.0) {
            rtts.push(r);
        }
        retransmits = retransmits.saturating_add(f.retransmits as u64);
        if f.tls_version.is_some() || f.sni_host.is_some() {
            tls_flows = tls_flows.saturating_add(1);
        }
    }
    rtts.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let median_rtt_ms = if rtts.is_empty() { None } else { Some(rtts[rtts.len() / 2]) };
    let (dns_queries, dns_nxdomain) = snap
        .dns
        .top_clients
        .iter()
        .find(|c| c.ip == ip)
        .map(|c| (c.queries, c.nxdomain))
        .unwrap_or((0, 0));
    let lan_peers = snap
        .lan_matrix
        .iter()
        .filter(|e| e.src_ip == ip || e.dst_ip == ip)
        .count();
    DeviceTelemetrySummary {
        median_rtt_ms,
        retransmits,
        tls_flows,
        dns_queries,
        dns_nxdomain,
        lan_peers,
    }
}

fn device_matches_filters(d: &np_core::model::Device, state: &UiState, query: &str) -> bool {
    if let Some(f) = state.device_filter {
        if d.risk_level != f {
            return false;
        }
    }
    if state.device_online_only && !d.online {
        return false;
    }
    if let Some(ref want_type) = state.device_type_filter {
        if !d.device_type.eq_ignore_ascii_case(want_type) {
            return false;
        }
    }
    if query.is_empty() {
        return true;
    }
    let mut hay = String::new();
    hay.push_str(&d.ip.to_string());
    hay.push(' ');
    hay.push_str(&d.display_name);
    hay.push(' ');
    hay.push_str(state.profile.custom_name(d.ip).unwrap_or(""));
    hay.push(' ');
    if let Some(h) = &d.hostname {
        hay.push_str(h);
        hay.push(' ');
    }
    if let Some(v) = &d.vendor {
        hay.push_str(v);
        hay.push(' ');
    }
    if let Some(m) = &d.mac {
        hay.push_str(m);
        hay.push(' ');
    }
    hay.push_str(&d.device_type);
    hay.push(' ');
    for s in &d.services {
        hay.push_str(s);
        hay.push(' ');
    }
    for p in &d.open_ports {
        hay.push_str(&p.to_string());
        hay.push(' ');
    }
    hay.to_ascii_lowercase().contains(query)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risk_filter_labels_compact_and_full_keep_counts() {
        let full = risk_filter_labels([6, 2, 1, 3], false);
        assert_eq!(full[0].1, "All");
        assert_eq!(full[3].1, "Suspicious 1");
        assert_eq!(full[4].1, "Critical 3");

        let compact = risk_filter_labels([6, 2, 1, 3], true);
        assert_eq!(compact[3].1, "Susp 1");
        assert_eq!(compact[4].1, "Crit 3");
    }

    #[test]
    fn distribute_tab_widths_fits_narrow_and_wide_without_overflow() {
        // Simulated 800x600 list width (~196px)
        let narrow = distribute_tab_widths(&[14.0, 24.0, 38.0, 34.0, 28.0], 196.0, 4.5);
        assert_eq!(narrow.len(), 5);
        let sum_narrow: f32 = narrow.iter().sum();
        assert!(sum_narrow <= 196.1, "narrow sum {sum_narrow} overflowed 196px");

        // Extremely tight fallback
        let tight = distribute_tab_widths(&[20.0, 40.0, 50.0, 60.0, 55.0], 160.0, 6.0);
        let sum_tight: f32 = tight.iter().sum();
        assert!(sum_tight <= 160.5, "tight sum {sum_tight} overflowed 160px");

        // Wide 1440x900 list width (~392px)
        let wide = distribute_tab_widths(&[16.0, 28.0, 48.0, 72.0, 56.0], 392.0, 7.0);
        let sum_wide: f32 = wide.iter().sum();
        assert!(sum_wide <= 392.0);
    }

    #[test]
    fn primary_button_ink_adapts_to_theme() {
        theme::set_mode(theme::ThemeMode::Obsidian);
        assert_eq!(primary_button_ink(theme::accent()), theme::on_accent());
        assert_eq!(primary_button_ink(theme::critical()), Color32::from_rgb(0x12, 0x10, 0x15));

        theme::set_mode(theme::ThemeMode::Alabaster);
        assert_eq!(primary_button_ink(theme::accent()), theme::on_accent());
        assert_eq!(primary_button_ink(theme::critical()), Color32::from_rgb(0xFA, 0xF9, 0xF6));

        theme::set_mode(theme::ThemeMode::Obsidian);
    }

    #[test]
    fn device_filters_cover_online_type_and_open_ports() {
        let cam = np_core::model::Device {
            ip: std::net::Ipv4Addr::new(192, 168, 140, 201),
            display_name: "IPC-001".to_owned(),
            device_type: "camera".to_owned(),
            online: true,
            open_ports: vec![23, 554],
            ..np_core::model::Device::default()
        };
        let offline_tv = np_core::model::Device {
            ip: std::net::Ipv4Addr::new(192, 168, 140, 23),
            display_name: "LivingRoomTV".to_owned(),
            device_type: "tv".to_owned(),
            online: false,
            ..np_core::model::Device::default()
        };
        let mut st = UiState {
            device_online_only: true,
            ..Default::default()
        };
        assert!(device_matches_filters(&cam, &st, ""));
        assert!(!device_matches_filters(&offline_tv, &st, ""));
        st.device_online_only = false;
        st.device_type_filter = Some("camera".to_owned());
        assert!(device_matches_filters(&cam, &st, "554"));
        assert!(!device_matches_filters(&offline_tv, &st, ""));
    }

    #[test]
    fn device_telemetry_summary_aggregates_flows_dns_and_lan() {
        use crate::gui::Backend;
        let snap = crate::preview::PreviewBackend::new().snapshot();
        let cam_ip = std::net::Ipv4Addr::new(192, 168, 140, 201);
        let sum = device_telemetry_summary(&snap, cam_ip);
        assert!(sum.dns_queries > 0 || sum.retransmits > 0 || sum.lan_peers > 0);
    }
}
