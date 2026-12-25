//! Self-contained incident report export (HTML + Markdown) from a snapshot.
//! Everything is generated locally; the HTML has no scripts, fonts or network
//! requests, so it can be attached to a ticket or opened offline.

use crate::profile::Profile;
use np_core::model::{Finding, RiskLevel, Severity, Snapshot, Totals};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn human_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let units = ["KB", "MB", "GB", "TB", "PB"];
    let mut value = b / KIB;
    let mut idx = 0usize;
    while value >= 1024.0 && idx + 1 < units.len() {
        value /= KIB;
        idx += 1;
    }
    let precision = if value < 10.0 {
        2
    } else if value < 100.0 {
        1
    } else {
        0
    };
    format!("{value:.precision$} {}", units[idx])
}

fn mbps(v: f32) -> String {
    let v = if v.is_finite() && v > 0.0 { v } else { 0.0 };
    if v >= 100.0 {
        format!("{v:.0}")
    } else if v >= 10.0 {
        format!("{v:.1}")
    } else {
        format!("{v:.2}")
    }
}

fn utc_datetime(unix: f64) -> String {
    if !unix.is_finite() || unix <= 0.0 {
        return "unknown".to_owned();
    }
    let total = unix as u64;
    let days = total / 86_400;
    let day = total % 86_400;
    let z = days as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mon = MONTHS
        .get((m as usize).saturating_sub(1))
        .copied()
        .unwrap_or("?");
    format!(
        "{:02}:{:02}:{:02} UTC {d:02} {mon} {y}",
        day / 3600,
        (day % 3600) / 60,
        day % 60
    )
}

fn file_stamp(unix: f64) -> String {
    let total = if unix.is_finite() && unix > 0.0 {
        unix as u64
    } else {
        0
    };
    let days = total / 86_400;
    let day = total % 86_400;
    let z = days as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}{m:02}{d:02}-{:02}{:02}{:02}",
        day / 3600,
        (day % 3600) / 60,
        day % 60
    )
}

fn finding_device(f: &Finding, profile: &Profile) -> String {
    if let Some(ip) = f.device_ip {
        if let Some(alias) = profile.custom_name(ip) {
            return format!("{alias} ({ip})");
        }
    }
    f.device_name.clone()
}

pub(crate) fn verdict_label(
    t: &Totals,
    crit_active: usize,
    high_active: usize,
    active_count: usize,
) -> (&'static str, &'static str, String) {
    let flagged = t.risk_critical + t.risk_suspicious;
    if crit_active > 0 || high_active > 0 {
        ("Act now", "critical", "critical findings active".to_owned())
    } else if t.risk_critical > 0 {
        ("Act now", "critical", "critical device risk".to_owned())
    } else if flagged > 0 || active_count > 0 {
        ("Check", "warn", "flagged devices or findings".to_owned())
    } else if t.risk_watch > 0 {
        ("Watch", "watch", "watch devices".to_owned())
    } else {
        ("All clear", "ok", "no findings".to_owned())
    }
}

fn verdict(snap: &Snapshot, profile: &Profile) -> (String, &'static str, String) {
    let muted: usize = snap
        .findings
        .iter()
        .filter(|f| profile.is_finding_muted(&f.id))
        .count();
    let active: Vec<&Finding> = snap
        .findings
        .iter()
        .filter(|f| !profile.is_finding_muted(&f.id))
        .collect();
    let high = active
        .iter()
        .filter(|f| f.severity == Severity::High)
        .count();
    let crit = active
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let detail = if !active.is_empty() {
        format!(
            "{} active finding{} ({} critical, {} high){}",
            active.len(),
            if active.len() == 1 { "" } else { "s" },
            crit,
            high,
            if muted > 0 {
                format!(" · {muted} muted")
            } else {
                String::new()
            }
        )
    } else {
        "No active findings".to_owned()
    };
    let (label, class, reason) = verdict_label(&snap.totals, crit, high, active.len());
    let final_detail = match reason.as_str() {
        "critical device risk" => {
            if muted > 0 {
                format!("critical device risk · {muted} muted")
            } else {
                "critical device risk".to_owned()
            }
        }
        "flagged devices or findings" if active.is_empty() => {
            if muted > 0 {
                format!("suspicious device risk · {muted} muted")
            } else {
                "suspicious device risk".to_owned()
            }
        }
        "watch devices" => {
            let w = snap.totals.risk_watch;
            let s = if w == 1 { "" } else { "s" };
            let mut d = format!("{w} watch device{s}");
            if muted > 0 {
                d.push_str(&format!(" · {muted} muted"));
            }
            d
        }
        _ => detail.clone(),
    };
    (label.to_owned(), class, final_detail)
}

fn severity_class(sev: Severity) -> &'static str {
    match sev {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "med",
        Severity::High => "high",
        Severity::Critical => "crit",
    }
}

fn risk_class(level: RiskLevel) -> &'static str {
    match level {
        RiskLevel::Ok => "ok",
        RiskLevel::Watch => "watch",
        RiskLevel::Suspicious => "warn",
        RiskLevel::Critical => "crit",
    }
}

fn nice_ceil(v: f32) -> f32 {
    let v = if v.is_finite() && v > 0.1 { v } else { 0.1 };
    let mag = 10_f32.powf(v.log10().floor());
    let norm = v / mag;
    let step = if norm <= 1.0 {
        1.0
    } else if norm <= 1.5 {
        1.5
    } else if norm <= 2.0 {
        2.0
    } else if norm <= 3.0 {
        3.0
    } else if norm <= 5.0 {
        5.0
    } else if norm <= 8.0 {
        8.0
    } else {
        10.0
    };
    step * mag
}

fn percentile(vals: &[f32], q: f32) -> f32 {
    let mut clean: Vec<f32> = vals
        .iter()
        .copied()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .collect();
    if clean.is_empty() {
        return 0.0;
    }
    clean.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = ((clean.len() - 1) as f32 * q.clamp(0.0, 1.0)).round() as usize;
    clean[idx.min(clean.len() - 1)]
}

fn format_axis_mbps(v: f32) -> String {
    let v = if v.is_finite() && v > 0.0 { v } else { 0.0 };
    if v == 0.0 {
        "0".to_owned()
    } else if (v - v.round()).abs() < 0.05 && v >= 1.0 {
        format!("{:.0}", v.round())
    } else if v >= 10.0 {
        format!("{v:.1}")
    } else {
        format!("{v:.2}")
    }
}

fn class_css_var(label: &str) -> &'static str {
    match label.to_ascii_lowercase().as_str() {
        "web" | "http" => "var(--info)",
        "dns" | "p2p" => "var(--dns)",
        "ssh" => "var(--ok)",
        "remote" | "scanning" => "var(--high)",
        "file-transfer" | "file_transfer" | "filetransfer" | "voip" | "chat" => "var(--file)",
        "streaming" => "var(--upload)",
        "iot" | "email" => "var(--warn)",
        "gaming" => "var(--red)",
        _ => "var(--dim)",
    }
}

fn rhythm_css_var(rhythm: &str) -> &'static str {
    match rhythm.to_ascii_lowercase().as_str() {
        "streaming" => "var(--upload)",
        "periodic" => "var(--info)",
        "beacon" => "var(--warn)",
        "bursty" => "var(--accent)",
        "interactive" => "var(--file)",
        "probe" => "var(--red)",
        _ => "var(--faint)",
    }
}

fn render_throughput_svg(snap: &Snapshot) -> String {
    let mut out = String::with_capacity(4096);
    let hist = &snap.traffic_history;
    let sanitize = |v: f32| if v.is_finite() && v > 0.0 { v } else { 0.0 };
    let down: Vec<f32> = hist.iter().map(|s| sanitize(s.down_mbps)).collect();
    let up: Vec<f32> = hist.iter().map(|s| sanitize(s.up_mbps)).collect();

    let peak_down = down.iter().copied().fold(0.0_f32, f32::max);
    let peak_up = up.iter().copied().fold(0.0_f32, f32::max);
    let p95_down = percentile(&down, 0.95);
    let p95_up = percentile(&up, 0.95);

    let raw_span = if hist.len() >= 2 {
        let dt = hist.last().unwrap().t - hist.first().unwrap().t;
        if dt.is_finite() && dt > 0.5 {
            dt.round() as i64
        } else {
            (hist.len() - 1) as i64
        }
    } else {
        120
    };
    let span_s = if hist.len() == 600 && (595..=605).contains(&raw_span) {
        600
    } else if hist.len() == 300 && (295..=305).contains(&raw_span) {
        300
    } else if hist.len() == 120 && (115..=125).contains(&raw_span) {
        120
    } else if hist.len() == 60 && (57..=63).contains(&raw_span) {
        60
    } else {
        raw_span.max(1)
    };

    out.push_str("<div class=\"chart-panel\">");
    out.push_str("<div class=\"chart-head\"><div><div class=\"chart-title\">Throughput trend</div>");
    out.push_str(&format!(
        "<div class=\"chart-sub\">Mbps · last {span_s}s window ({} samples)</div></div>",
        hist.len()
    ));
    out.push_str(
        "<div class=\"chart-legend\">
         <span class=\"leg-item\"><svg width=\"14\" height=\"8\" viewBox=\"0 0 14 8\" aria-hidden=\"true\"><line x1=\"0\" y1=\"4\" x2=\"14\" y2=\"4\" stroke=\"var(--download)\" stroke-width=\"2\"/></svg>Down</span>
         <span class=\"leg-item\"><svg width=\"14\" height=\"8\" viewBox=\"0 0 14 8\" aria-hidden=\"true\"><line x1=\"0\" y1=\"4\" x2=\"14\" y2=\"4\" stroke=\"var(--upload)\" stroke-width=\"2\"/></svg>Up</span>
         </div></div>",
    );

    let w = 560.0_f32;
    let h = 216.0_f32;
    let x0 = 52.0_f32;
    let x1 = 548.0_f32;
    let y0 = 22.0_f32;
    let y1 = 186.0_f32;
    let pw = x1 - x0;
    let ph = y1 - y0;

    out.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {w:.0} {h:.0}\" width=\"100%\" role=\"img\" aria-label=\"Throughput trend in Mbps over the last {span_s} seconds\">"
    ));
    out.push_str(&format!(
        "<title>Throughput trend (Mbps, −{span_s}s to now): download peak {} Mbps, upload peak {} Mbps</title>",
        mbps(peak_down),
        mbps(peak_up)
    ));
    out.push_str(&format!(
        "<rect x=\"{x0:.1}\" y=\"{y0:.1}\" width=\"{pw:.1}\" height=\"{ph:.1}\" rx=\"3\" fill=\"var(--deep)\" stroke=\"var(--border)\" stroke-opacity=\"0.7\" stroke-width=\"1\"/>"
    ));
    out.push_str(&format!(
        "<text x=\"{:.1}\" y=\"13\" text-anchor=\"end\" fill=\"var(--faint)\" font-size=\"10\">Mbps</text>",
        x0 - 6.0
    ));

    if hist.len() < 2 {
        out.push_str(&format!(
            "<text x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"middle\" fill=\"var(--faint)\" font-size=\"11.5\">No throughput history recorded in this snapshot</text>",
            x0 + pw * 0.5,
            y0 + ph * 0.52
        ));
    } else {
        let y_max = nice_ceil(peak_down.max(peak_up).max(0.1) * 1.12);
        let y_at = |v: f32| -> f32 {
            let frac = (v / y_max).clamp(0.0, 1.0);
            y1 - frac * ph
        };
        let x_at = |i: usize| -> f32 {
            x0 + (i as f32 / (hist.len() - 1) as f32) * pw
        };

        // Horizontal gridlines from 0 baseline to y_max.
        for step in 0..=4 {
            let frac = step as f32 / 4.0;
            let val = y_max * frac;
            let y = y1 - frac * ph;
            if step > 0 && step < 4 {
                out.push_str(&format!(
                    "<line x1=\"{x0:.1}\" y1=\"{y:.1}\" x2=\"{x1:.1}\" y2=\"{y:.1}\" stroke=\"var(--grid)\" stroke-width=\"1\"/>"
                ));
            }
            out.push_str(&format!(
                "<text class=\"svg-num\" x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"end\" fill=\"var(--faint)\" font-size=\"10.5\">{}</text>",
                x0 - 7.0,
                y + 3.5,
                format_axis_mbps(val)
            ));
        }

        // Subtle vertical quarter-window guides + X-axis time labels.
        for q in 0..=4 {
            let frac = q as f32 / 4.0;
            let x = x0 + frac * pw;
            if q > 0 && q < 4 {
                out.push_str(&format!(
                    "<line x1=\"{x:.1}\" y1=\"{y0:.1}\" x2=\"{x:.1}\" y2=\"{y1:.1}\" stroke=\"var(--grid)\" stroke-opacity=\"0.65\" stroke-width=\"1\"/>"
                ));
            }
            let label = if q == 4 {
                "now".to_owned()
            } else {
                let rem = ((span_s as f32) * (1.0 - frac)).round() as i64;
                format!("−{rem}s")
            };
            let anchor = if q == 0 {
                "start"
            } else if q == 4 {
                "end"
            } else {
                "middle"
            };
            out.push_str(&format!(
                "<text class=\"svg-num\" x=\"{x:.1}\" y=\"{:.1}\" text-anchor=\"{anchor}\" fill=\"var(--faint)\" font-size=\"10.5\">{label}</text>",
                y1 + 16.0
            ));
        }

        // Build shaded area polygons (zero baseline) and stroke polylines.
        let mut down_pts = String::with_capacity(hist.len() * 12);
        let mut up_pts = String::with_capacity(hist.len() * 12);
        for i in 0..hist.len() {
            let x = x_at(i);
            if i > 0 {
                down_pts.push(' ');
                up_pts.push(' ');
            }
            down_pts.push_str(&format!("{x:.1},{:.1}", y_at(down[i])));
            up_pts.push_str(&format!("{x:.1},{:.1}", y_at(up[i])));
        }

        out.push_str(&format!(
            "<polygon points=\"{x0:.1},{y1:.1} {down_pts} {x1:.1},{y1:.1}\" fill=\"var(--download)\" fill-opacity=\"0.16\"/>"
        ));
        out.push_str(&format!(
            "<polygon points=\"{x0:.1},{y1:.1} {up_pts} {x1:.1},{y1:.1}\" fill=\"var(--upload)\" fill-opacity=\"0.13\"/>"
        ));

        if p95_down > 0.05 && p95_down < y_max * 0.94 {
            let py = y_at(p95_down);
            out.push_str(&format!(
                "<line x1=\"{x0:.1}\" y1=\"{py:.1}\" x2=\"{x1:.1}\" y2=\"{py:.1}\" stroke=\"var(--download)\" stroke-opacity=\"0.65\" stroke-width=\"1\" stroke-dasharray=\"4 3\"/>"
            ));
            out.push_str(&format!(
                "<text class=\"svg-num\" x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"end\" fill=\"var(--download)\" font-size=\"9.5\">P95 {}</text>",
                x1 - 5.0,
                (py - 4.0).max(y0 + 10.0),
                mbps(p95_down)
            ));
        }

        out.push_str(&format!(
            "<polyline points=\"{down_pts}\" fill=\"none\" stroke=\"var(--download)\" stroke-width=\"1.8\" stroke-linejoin=\"round\" stroke-linecap=\"round\"/>"
        ));
        out.push_str(&format!(
            "<polyline points=\"{up_pts}\" fill=\"none\" stroke=\"var(--upload)\" stroke-width=\"1.6\" stroke-linejoin=\"round\" stroke-linecap=\"round\"/>"
        ));
    }

    out.push_str("</svg>");
    out.push_str(&format!(
        "<div class=\"chart-caption\"><span>Download <strong class=\"chart-stat\" style=\"color:var(--download)\">P95 {} · peak {} Mbps</strong></span><span>Upload <strong class=\"chart-stat\" style=\"color:var(--upload)\">P95 {} · peak {} Mbps</strong></span></div></div>",
        mbps(p95_down),
        mbps(peak_down),
        mbps(p95_up),
        mbps(peak_up)
    ));
    out
}

fn render_distribution_svg(snap: &Snapshot) -> String {
    let mut out = String::with_capacity(4096);

    // Prepare sorted traffic classes (top 6 + Other when needed so shares stay faithful).
    let mut classes: Vec<&np_core::model::ClassTotal> = snap
        .class_totals
        .iter()
        .filter(|c| c.bytes > 0 || (c.rate_mbps.is_finite() && c.rate_mbps > 0.0) || c.flows > 0)
        .collect();
    classes.sort_by(|a, b| {
        b.rate_mbps
            .partial_cmp(&a.rate_mbps)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.bytes.cmp(&a.bytes))
            .then_with(|| a.label.cmp(&b.label))
    });

    let total_rate: f32 = classes
        .iter()
        .map(|c| if c.rate_mbps.is_finite() && c.rate_mbps > 0.0 { c.rate_mbps } else { 0.0 })
        .sum();
    let total_bytes: u64 = classes.iter().map(|c| c.bytes).sum();
    let use_rate = total_rate > 0.01;

    struct BarRow {
        label: String,
        color: &'static str,
        share: f32,
        value_text: String,
    }

    let mut class_rows: Vec<BarRow> = Vec::new();
    let max_classes = 6usize;
    for c in classes.iter().take(max_classes) {
        let rate = if c.rate_mbps.is_finite() && c.rate_mbps > 0.0 { c.rate_mbps } else { 0.0 };
        let share = if use_rate {
            (rate / total_rate).clamp(0.0, 1.0)
        } else if total_bytes > 0 {
            (c.bytes as f32 / total_bytes as f32).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let pct = (share * 100.0).round() as u32;
        let value_text = if use_rate {
            format!("{} Mbps · {pct}%", mbps(rate))
        } else {
            format!("{} · {pct}%", human_bytes(c.bytes))
        };
        class_rows.push(BarRow {
            label: c.label.clone(),
            color: class_css_var(&c.label),
            share,
            value_text,
        });
    }
    if classes.len() > max_classes {
        let rest = &classes[max_classes..];
        let rest_rate: f32 = rest
            .iter()
            .map(|c| if c.rate_mbps.is_finite() && c.rate_mbps > 0.0 { c.rate_mbps } else { 0.0 })
            .sum();
        let rest_bytes: u64 = rest.iter().map(|c| c.bytes).sum();
        let share = if use_rate {
            (rest_rate / total_rate).clamp(0.0, 1.0)
        } else if total_bytes > 0 {
            (rest_bytes as f32 / total_bytes as f32).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let pct = (share * 100.0).round() as u32;
        let value_text = if use_rate {
            format!("{} Mbps · {pct}%", mbps(rest_rate))
        } else {
            format!("{} · {pct}%", human_bytes(rest_bytes))
        };
        class_rows.push(BarRow {
            label: "other".to_owned(),
            color: "var(--faint)",
            share,
            value_text,
        });
    }

    // Prepare rhythm buckets when non-empty.
    let mut rhythms: Vec<&np_core::model::FrequencyBucket> = snap
        .frequency_buckets
        .iter()
        .filter(|b| b.flows > 0 || b.bytes > 0)
        .collect();
    rhythms.sort_by(|a, b| {
        b.flows
            .cmp(&a.flows)
            .then_with(|| b.bytes.cmp(&a.bytes))
            .then_with(|| a.label.cmp(&b.label))
    });
    let total_rhythm_flows: u32 = rhythms.iter().map(|b| b.flows).sum();
    let mut rhythm_rows: Vec<BarRow> = Vec::new();
    for b in rhythms.iter().take(5) {
        let share = if b.share.is_finite() && b.share > 0.0 {
            b.share.clamp(0.0, 1.0)
        } else if total_rhythm_flows > 0 {
            (b.flows as f32 / total_rhythm_flows as f32).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let pct = (share * 100.0).round() as u32;
        rhythm_rows.push(BarRow {
            label: b.label.clone(),
            color: rhythm_css_var(&b.label),
            share,
            value_text: format!("{} flows · {pct}%", b.flows),
        });
    }

    let has_classes = !class_rows.is_empty();
    let has_rhythms = !rhythm_rows.is_empty();

    let w = 460.0_f32;
    let label_x = 0.0_f32;
    let bar_x = 118.0_f32;
    let bar_w = 202.0_f32;
    let val_x = 458.0_f32;
    let row_h = 22.0_f32;
    let bar_h = 10.0_f32;

    let mut svg_h = 14.0_f32;
    if has_classes {
        svg_h += 18.0 + class_rows.len() as f32 * row_h + 14.0;
    }
    if has_rhythms {
        if has_classes {
            svg_h += 10.0;
        }
        svg_h += 18.0 + rhythm_rows.len() as f32 * row_h + 14.0;
    }
    if !has_classes && !has_rhythms {
        svg_h = 120.0;
    }

    let subtitle = match (has_classes, has_rhythms) {
        (true, true) => "Zero-baseline share by class (Mbps) and flow rhythm",
        (true, false) => "Zero-baseline share by traffic class (Mbps)",
        (false, true) => "Zero-baseline share by observed flow rhythm",
        (false, false) => "No classified flows in this snapshot",
    };

    out.push_str("<div class=\"chart-panel\">");
    out.push_str(&format!(
        "<div class=\"chart-head\"><div><div class=\"chart-title\">Traffic class &amp; rhythm distribution</div><div class=\"chart-sub\">{subtitle}</div></div></div>"
    ));
    out.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {w:.0} {svg_h:.0}\" width=\"100%\" role=\"img\" aria-label=\"Traffic class and rhythm distribution horizontal bar chart\">"
    ));
    out.push_str("<title>Traffic class and rhythm distribution (zero-baseline share)</title>");

    let draw_group = |out: &mut String, heading: &str, rows: &[BarRow], top_y: f32| -> f32 {
        out.push_str(&format!(
            "<text x=\"{label_x:.1}\" y=\"{:.1}\" fill=\"var(--faint)\" font-size=\"10\" font-weight=\"700\" letter-spacing=\"0.08em\">{}</text>",
            top_y + 10.0,
            escape_html(heading)
        ));
        let rows_top = top_y + 18.0;
        let rows_bot = rows_top + rows.len() as f32 * row_h;

        // Zero baseline and 50% / 100% reference grid ticks.
        out.push_str(&format!(
            "<line x1=\"{bar_x:.1}\" y1=\"{rows_top:.1}\" x2=\"{bar_x:.1}\" y2=\"{rows_bot:.1}\" stroke=\"var(--border)\" stroke-width=\"1\"/>"
        ));
        for (tick_frac, tick_lbl) in [(0.5_f32, "50%"), (1.0_f32, "100%")] {
            let tx = bar_x + bar_w * tick_frac;
            out.push_str(&format!(
                "<line x1=\"{tx:.1}\" y1=\"{rows_top:.1}\" x2=\"{tx:.1}\" y2=\"{rows_bot:.1}\" stroke=\"var(--grid)\" stroke-width=\"1\"/>"
            ));
            out.push_str(&format!(
                "<text class=\"svg-num\" x=\"{tx:.1}\" y=\"{:.1}\" text-anchor=\"middle\" fill=\"var(--faint)\" font-size=\"9.5\">{tick_lbl}</text>",
                top_y + 10.0
            ));
        }
        out.push_str(&format!(
            "<text class=\"svg-num\" x=\"{bar_x:.1}\" y=\"{:.1}\" text-anchor=\"start\" fill=\"var(--faint)\" font-size=\"9.5\">0%</text>",
            top_y + 10.0
        ));

        for (i, row) in rows.iter().enumerate() {
            let cy = rows_top + i as f32 * row_h + row_h * 0.5;
            let by = cy - bar_h * 0.5;
            let fill_w = if row.share > 0.0 {
                (bar_w * row.share).max(2.5)
            } else {
                0.0
            };
            out.push_str(&format!(
                "<text x=\"{label_x:.1}\" y=\"{:.1}\" fill=\"var(--dim)\" font-size=\"11\" font-weight=\"600\">{}</text>",
                cy + 3.5,
                escape_html(&row.label)
            ));
            out.push_str(&format!(
                "<rect x=\"{bar_x:.1}\" y=\"{by:.1}\" width=\"{bar_w:.1}\" height=\"{bar_h:.1}\" rx=\"2\" fill=\"var(--panel2)\"/>"
            ));
            if fill_w > 0.0 {
                out.push_str(&format!(
                    "<rect x=\"{bar_x:.1}\" y=\"{by:.1}\" width=\"{fill_w:.1}\" height=\"{bar_h:.1}\" rx=\"2\" fill=\"{}\" fill-opacity=\"0.9\"/>",
                    row.color
                ));
            }
            out.push_str(&format!(
                "<text class=\"svg-num\" x=\"{val_x:.1}\" y=\"{:.1}\" text-anchor=\"end\" fill=\"var(--text)\" font-size=\"10.5\">{}</text>",
                cy + 3.5,
                escape_html(&row.value_text)
            ));
        }
        rows_bot + 10.0
    };

    if !has_classes && !has_rhythms {
        out.push_str("<text x=\"230\" y=\"64\" text-anchor=\"middle\" fill=\"var(--faint)\" font-size=\"11.5\">No traffic class or rhythm samples recorded</text>");
    } else {
        let mut cursor_y = 6.0_f32;
        if has_classes {
            cursor_y = draw_group(&mut out, "TRAFFIC CLASSES", &class_rows, cursor_y);
        }
        if has_rhythms {
            if has_classes {
                out.push_str(&format!(
                    "<line x1=\"0\" y1=\"{:.1}\" x2=\"{w:.1}\" y2=\"{:.1}\" stroke=\"var(--grid)\" stroke-width=\"1\"/>",
                    cursor_y,
                    cursor_y
                ));
                cursor_y += 10.0;
            }
            let _ = draw_group(&mut out, "FLOW RHYTHM", &rhythm_rows, cursor_y);
        }
    }

    out.push_str("</svg></div>");
    out
}

/// Build a complete, offline HTML incident report.
pub fn report_html(snap: &Snapshot, profile: &Profile) -> String {
    let (verdict_txt, verdict_cls, verdict_detail) = verdict(snap, profile);
    let mut out = String::with_capacity(48_000);
    out.push_str(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>networkpanda incident report</title>
<style>
:root{--bg:#131015;--deep:#0d0b0e;--panel:#1b171e;--panel2:#241f28;--border:#433a4b;--grid:#2b2531;--text:#f3efe9;--dim:#cec5d1;--faint:#a99db0;--accent:#d8f25a;--download:#67b8f7;--upload:#f57b62;--ok:#5fd395;--warn:#f5b742;--high:#f69454;--red:#fa6682;--dns:#b99eff;--info:#78c2fa;--file:#5ad4c8}
@media (prefers-color-scheme: light){:root{--bg:#eceae4;--deep:#e2e0d9;--panel:#f6f5f0;--panel2:#e9e7e0;--border:#b5b2a8;--grid:#d7d5cc;--text:#18161a;--dim:#3f3b42;--faint:#55505a;--accent:#2b5b0e;--download:#155796;--upload:#a83218;--ok:#1a683e;--warn:#865200;--high:#a6440a;--red:#b21f3b;--dns:#5e38a6;--info:#1a5d9e;--file:#0f6a65}}
@media print{:root{--bg:#eceae4;--deep:#e2e0d9;--panel:#f6f5f0;--panel2:#e9e7e0;--border:#b5b2a8;--grid:#d7d5cc;--text:#18161a;--dim:#3f3b42;--faint:#55505a;--accent:#2b5b0e;--download:#155796;--upload:#a83218;--ok:#1a683e;--warn:#865200;--high:#a6440a;--red:#b21f3b;--dns:#5e38a6;--info:#1a5d9e;--file:#0f6a65}body{-webkit-print-color-adjust:exact;print-color-adjust:exact}.wrap{padding:16px 0}.card,.chart-panel,.finding,tr{break-inside:avoid}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 "Host Grotesk","Nunito Sans",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif /* offline report: fonts are not bundled, system fallback */}
.wrap{max-width:1100px;margin:0 auto;padding:36px 28px 64px}
header{display:flex;align-items:flex-end;justify-content:space-between;gap:24px;border-bottom:1px solid var(--border);padding-bottom:20px;margin-bottom:24px}
.brand{display:flex;align-items:center;gap:10px;margin-bottom:16px}.brand svg{display:block;flex:none}.brand-name{font-family:"Host Grotesk","Nunito Sans",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;font-weight:700;font-size:18px;letter-spacing:-.02em;line-height:1.1}.brand .report-meta{margin:3px 0 0}
h1{font-family:"Host Grotesk","Nunito Sans",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;font-size:30px;letter-spacing:-.025em;margin:0 0 6px}h2{font-family:"Host Grotesk","Nunito Sans",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;font-size:15.5px;margin:30px 0 12px;letter-spacing:-.01em}
h3{font-size:14px;margin:0 0 6px}.muted{color:var(--dim)}.faint{color:var(--faint)}
.mono,.num,.svg-num{font-family:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-variant-numeric:tabular-nums}
.report-meta{color:var(--faint);font-size:10.5px;text-transform:uppercase;letter-spacing:.12em;margin-bottom:6px}
.verdict{font-family:"Host Grotesk","Nunito Sans",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;font-size:26px;font-weight:700;letter-spacing:-.02em}.verdict.critical{color:var(--red)}.verdict.warn{color:var(--warn)}.verdict.watch{color:var(--info)}.verdict.ok{color:var(--ok)}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:18px 0 14px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:4px;padding:14px 16px}.card .k{color:var(--faint);font-size:11px;text-transform:uppercase;letter-spacing:.08em}.card .v{font-family:"Host Grotesk","Nunito Sans",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;font-size:24px;font-weight:700;font-variant-numeric:tabular-nums;margin-top:4px}.card .s{font-size:12px;color:var(--dim);margin-top:4px}
.charts-grid{display:grid;grid-template-columns:1.22fr 1fr;gap:14px;margin:14px 0 6px}
.chart-panel{background:var(--panel);border:1px solid var(--border);border-radius:4px;padding:14px 16px;display:flex;flex-direction:column;gap:10px}
.chart-head{display:flex;align-items:flex-start;justify-content:space-between;gap:12px}
.chart-title{font-family:"Host Grotesk","Nunito Sans",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;font-size:13.5px;font-weight:700;letter-spacing:-.01em}
.chart-sub{font-size:11.5px;color:var(--faint);margin-top:2px}
.chart-legend{display:flex;align-items:center;gap:12px;font-size:11.5px;color:var(--dim);flex-shrink:0}
.leg-item{display:inline-flex;align-items:center;gap:5px}
.chart-caption{display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px;padding-top:8px;border-top:1px solid var(--grid);font-size:11.5px;color:var(--dim)}
.chart-stat{font-variant-numeric:tabular-nums}
.finding{background:var(--panel);border:1px solid var(--border);border-radius:4px;padding:14px 16px;margin:0 0 10px}
.sev{display:inline-block;font-size:10.5px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;margin-right:8px;color:var(--faint)}
.sev.crit{color:var(--red)}.sev.high{color:var(--high)}.sev.med{color:var(--warn)}.sev.low{color:var(--file)}.sev.info{color:var(--info)}
.label{font-size:10.5px;color:var(--faint);text-transform:uppercase;letter-spacing:.08em;margin-top:10px}.advice{background:var(--panel2);border:1px solid var(--border);border-radius:3px;padding:9px 12px;margin-top:4px}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--border);font-size:12.5px}
th{text-align:left;color:var(--faint);font-weight:600;font-size:10.5px;text-transform:uppercase;letter-spacing:.07em;padding:9px 10px;border-bottom:1px solid var(--border);background:var(--panel2)}
td{padding:8px 10px;border-bottom:1px solid var(--border);vertical-align:top}tr:last-child td{border-bottom:none}
.num{text-align:right;white-space:nowrap}.ok{color:var(--ok)}.watch{color:var(--info)}.warn{color:var(--warn)}.crit{color:var(--red)}.high{color:var(--high)}
.two{display:grid;grid-template-columns:1fr 1fr;gap:16px}ol{padding-left:18px;margin:0}li{margin:5px 0}
footer{margin-top:36px;padding-top:16px;border-top:1px solid var(--border);color:var(--faint);font-size:11.5px}
@media (max-width:860px){.charts-grid{grid-template-columns:1fr}}
@media (max-width:760px){.grid{grid-template-columns:1fr 1fr}.two{grid-template-columns:1fr}header{flex-direction:column;align-items:flex-start}}
</style></head><body><div class="wrap">
"#,
    );
    out.push_str(concat!(
        "<header><div>",
        "<div class=\"brand\">",
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 32 32\" width=\"32\" height=\"32\" role=\"img\" aria-label=\"networkpanda\">",
        "<circle cx=\"7.5\" cy=\"8.2\" r=\"4.35\" fill=\"#F3EFE9\"/><circle cx=\"24.5\" cy=\"8.2\" r=\"4.35\" fill=\"#F3EFE9\"/>",
        "<circle cx=\"7.5\" cy=\"8.2\" r=\"2.85\" fill=\"#131015\"/><circle cx=\"24.5\" cy=\"8.2\" r=\"2.85\" fill=\"#131015\"/>",
        "<path d=\"M5.65 7.1a2.35 2.35 0 0 1 3.3-1.0\" fill=\"none\" stroke=\"#433A4B\" stroke-width=\"0.65\" stroke-linecap=\"round\"/>",
        "<path d=\"M23.05 6.1a2.35 2.35 0 0 1 3.3 1.0\" fill=\"none\" stroke=\"#433A4B\" stroke-width=\"0.65\" stroke-linecap=\"round\"/>",
        "<path fill=\"#F3EFE9\" d=\"M16 5.2c5.4 0 9.6 2.5 10.9 7.3l.7 3.8c.45 2.7-.25 5.4-2.1 7.2-2.0 1.95-5.3 3.1-9.5 3.1s-7.5-1.15-9.5-3.1c-1.85-1.8-2.55-4.5-2.1-7.2l.7-3.8C6.4 7.7 10.6 5.2 16 5.2Z\"/>",
        "<path fill=\"#E3DDD4\" d=\"M6.0 21.8c1.9 2.9 5.5 4.8 10.0 4.8s8.1-1.9 10.0-4.8c-2.1 1.6-5.7 2.5-10.0 2.5s-7.9-.9-10.0-2.5Z\"/>",
        "<path fill=\"#FBF9F6\" opacity=\"0.85\" d=\"M16 5.6c4.2 0 7.7 1.4 9.5 4.1-2.2-1.9-5.6-2.9-9.5-2.9s-7.3 1.0-9.5 2.9c1.8-2.7 5.3-4.1 9.5-4.1Z\"/>",
        "<rect x=\"7.2\" y=\"11.1\" width=\"6.5\" height=\"7.7\" rx=\"2.9\" transform=\"rotate(-15 10.45 14.95)\" fill=\"#131015\"/>",
        "<rect x=\"18.3\" y=\"11.1\" width=\"6.5\" height=\"7.7\" rx=\"2.9\" transform=\"rotate(15 21.55 14.95)\" fill=\"#131015\"/>",
        "<polygon points=\"11.35,12.9 13.55,15.1 11.35,17.3 9.15,15.1\" fill=\"#D8F25A\"/>",
        "<polygon points=\"20.65,12.9 22.85,15.1 20.65,17.3 18.45,15.1\" fill=\"#D8F25A\"/>",
        "<circle cx=\"11.35\" cy=\"15.1\" r=\"0.88\" fill=\"#131015\"/><circle cx=\"20.65\" cy=\"15.1\" r=\"0.88\" fill=\"#131015\"/>",
        "<circle cx=\"10.85\" cy=\"14.45\" r=\"0.42\" fill=\"#F3EFE9\"/><circle cx=\"20.15\" cy=\"14.45\" r=\"0.42\" fill=\"#F3EFE9\"/>",
        "<ellipse cx=\"16\" cy=\"21.5\" rx=\"5.1\" ry=\"3.1\" fill=\"#FAF7F2\"/>",
        "<path fill=\"#131015\" d=\"M13.8 19.65c0-.48.42-.8.95-.8h2.5c.53 0 .95.32.95.8 0 .38-.2.74-.5 1.0l-1.3 1.05c-.23.18-.57.18-.8 0l-1.3-1.05c-.3-.26-.5-.62-.5-1.0Z\"/>",
        "<path d=\"M14.75 19.55h2.5\" stroke=\"#433A4B\" stroke-width=\"0.55\" stroke-linecap=\"round\"/>",
        "<path d=\"M16 21.8v1.15M16 22.95c-.62.72-1.6.9-2.4.48M16 22.95c.62.72 1.6.9 2.4.48\" fill=\"none\" stroke=\"#131015\" stroke-width=\"0.95\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/>",
        "</svg>",
        "<div><div class=\"brand-name\">networkpanda</div>",
        "<div class=\"report-meta\">Local network intelligence</div></div>",
        "</div>",
    ));
    out.push_str("<h1>Incident report</h1>");
    let mode = if snap.simulated || snap.capture.mode == "demo" {
        "Demo network (simulated)".to_owned()
    } else if snap.capture.mode == "replay" {
        format!(
            "Replay · {}",
            snap.capture
                .iface
                .clone()
                .unwrap_or_else(|| "capture file".to_owned())
        )
    } else {
        format!(
            "Live capture · {}",
            snap.capture.iface.as_deref().unwrap_or("unknown interface")
        )
    };
    out.push_str(&format!(
        "<div class=\"muted\">{} · generated {}</div>",
        escape_html(&mode),
        escape_html(&utc_datetime(snap.now))
    ));
    out.push_str("</div><div style=\"text-align:right\">");
    out.push_str("<div class=\"report-meta\">Verdict</div>");
    out.push_str(&format!(
        "<div class=\"verdict {}\">{}</div><div class=\"faint\">{}</div></div></header>",
        verdict_cls,
        escape_html(&verdict_txt),
        escape_html(&verdict_detail)
    ));

    let active: Vec<&Finding> = snap
        .findings
        .iter()
        .filter(|f| !profile.is_finding_muted(&f.id))
        .collect();
    let muted: Vec<&Finding> = snap
        .findings
        .iter()
        .filter(|f| profile.is_finding_muted(&f.id))
        .collect();
    let session_down: u64 = snap.devices.iter().map(|d| d.bytes_down).sum();
    let session_up: u64 = snap.devices.iter().map(|d| d.bytes_up).sum();
    out.push_str(&format!(
        "<div class=\"grid\"><div class=\"card\"><div class=\"k\">Devices</div><div class=\"v\">{}</div><div class=\"s\">{} online · {} flagged</div></div>\
         <div class=\"card\"><div class=\"k\">Current traffic</div><div class=\"v\"><span style=\"color:var(--download)\">↓ {}</span> <span style=\"color:var(--upload)\">↑ {}</span></div><div class=\"s\">Mbps now</div></div>\
         <div class=\"card\"><div class=\"k\">Session volume</div><div class=\"v\">{}</div><div class=\"s\">{} packets · ↓ {} / ↑ {}</div></div>\
         <div class=\"card\"><div class=\"k\">Findings</div><div class=\"v\">{}</div><div class=\"s\">{} active · {} resolved · {} muted</div></div></div>",
        snap.totals.devices,
        snap.totals.online,
        snap.totals.risk_critical + snap.totals.risk_suspicious,
        mbps(snap.totals.down_mbps),
        mbps(snap.totals.up_mbps),
        human_bytes(snap.totals.bytes_total),
        snap.totals.packets,
        human_bytes(session_down),
        human_bytes(session_up),
        active.len(),
        active.len(),
        snap.resolved_findings.len(),
        muted.len()
    ));

    out.push_str("<div class=\"charts-grid\">");
    out.push_str(&render_throughput_svg(snap));
    out.push_str(&render_distribution_svg(snap));
    out.push_str("</div>");

    out.push_str("<h2>What needs attention</h2>");
    if active.is_empty() {
        out.push_str("<p class=\"muted\">No active findings in this snapshot.</p>");
    }
    for f in &active {
        let cls = severity_class(f.severity);
        out.push_str(&format!("<div class=\"finding\"><div><span class=\"sev {cls}\">{}</span><strong>{}</strong> <span class=\"faint\">· {}</span></div>",
            f.severity.label(), escape_html(&f.title), escape_html(&finding_device(f, profile))));
        out.push_str(&format!(
            "<div class=\"label\">What we observed</div><div>{}</div>",
            escape_html(&f.detail)
        ));
        if !f.meaning.trim().is_empty() {
            out.push_str(&format!(
                "<div class=\"label\">Why it matters</div><div class=\"muted\">{}</div>",
                escape_html(&f.meaning)
            ));
        }
        if !f.advice.trim().is_empty() {
            out.push_str(&format!(
                "<div class=\"label\">What to do</div><div class=\"advice\">{}</div>",
                escape_html(&f.advice)
            ));
        }
        out.push_str("</div>");
    }
    if !muted.is_empty() {
        out.push_str(&format!("<h2>Muted findings ({})</h2>", muted.len()));
        for f in &muted {
            out.push_str(&format!(
                "<div class=\"finding\"><div><span class=\"sev\">{}</span>{}</div><div class=\"faint\">{} · muted locally</div></div>",
                f.severity.label(),
                escape_html(&f.title),
                escape_html(&finding_device(f, profile))
            ));
        }
    }

    if !snap.recommendations.is_empty() {
        out.push_str("<h2>Next steps</h2><ol>");
        for rec in &snap.recommendations {
            out.push_str(&format!(
                "<li><strong>{}</strong> — <span class=\"muted\">{}</span></li>",
                escape_html(&rec.title),
                escape_html(&rec.body)
            ));
        }
        out.push_str("</ol>");
    }

    if !snap.patterns.is_empty() {
        out.push_str(&format!(
            "<h2>Autonomous patterns ({})</h2><table><thead><tr><th>Severity</th><th>Device &amp; service</th><th>Rhythm</th><th class=\"num\">Activity</th><th>Owner hint</th><th>Summary &amp; admin action</th></tr></thead><tbody>",
            snap.patterns.len()
        ));
        for pat in snap.patterns.iter().take(12) {
            let cls = severity_class(pat.severity);
            let owner = pat.owner_hint.as_deref().unwrap_or("owner unknown");
            out.push_str(&format!(
                "<tr><td><span class=\"sev {cls}\">{}</span></td><td><strong>{}</strong><div class=\"faint\">→ {}</div></td><td>{}</td><td class=\"num\">{} Mbps<div class=\"faint\">{}</div></td><td class=\"faint\">{}</td><td><div>{}</div><div class=\"muted\" style=\"margin-top:4px\"><strong>Action:</strong> {}</div><div class=\"faint\" style=\"margin-top:3px\">{}</div></td></tr>",
                pat.severity.label(),
                escape_html(&pat.device_name),
                escape_html(&pat.service_owner),
                escape_html(&pat.rhythm),
                mbps(pat.rate_mbps),
                human_bytes(pat.bytes),
                escape_html(owner),
                escape_html(&pat.summary),
                escape_html(&pat.admin_action),
                escape_html(&pat.contact_note)
            ));
        }
        out.push_str("</tbody></table>");
    }

    if !snap.frequency_buckets.is_empty() {
        out.push_str("<h2>Traffic rhythm &amp; frequency</h2><table><thead><tr><th>Rhythm</th><th class=\"num\">Flows</th><th class=\"num\">Share</th><th class=\"num\">Bytes</th></tr></thead><tbody>");
        for b in &snap.frequency_buckets {
            out.push_str(&format!(
                "<tr><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}%</td><td class=\"num\">{}</td></tr>",
                escape_html(&b.label),
                b.flows,
                (b.share * 100.0).round() as u32,
                human_bytes(b.bytes)
            ));
        }
        out.push_str("</tbody></table>");
    }
    if !snap.interfaces.is_empty() {
        out.push_str("<h2>Host interfaces</h2><table><thead><tr><th>Interface</th><th>State</th><th>Speed</th><th>Rate (Mbps)</th><th>Driver</th><th class=\"num\">Drops (Δ)</th><th class=\"num\">Errors (Δ)</th><th>Visibility</th></tr></thead><tbody>");
        for iface in &snap.interfaces {
            let spd = iface.speed_mbps.map(|s| format!("{s} Mbps")).unwrap_or_else(|| "—".to_owned());
            out.push_str(&format!(
                "<tr><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td class=\"mono\">↓{} ↑{}</td><td>{}</td><td class=\"num\">{} (+{})</td><td class=\"num\">{} (+{})</td><td class=\"faint\">{}</td></tr>",
                escape_html(&iface.name),
                escape_html(&iface.operstate),
                escape_html(&spd),
                mbps(iface.rx_mbps),
                mbps(iface.tx_mbps),
                escape_html(iface.driver.as_deref().unwrap_or("—")),
                iface.rx_dropped + iface.tx_dropped,
                iface.drops_delta,
                iface.rx_errors + iface.tx_errors,
                iface.errors_delta,
                escape_html(&iface.visibility_note)
            ));
        }
        out.push_str("</tbody></table>");
    }

    // Device table
    out.push_str("<h2>Devices</h2><table><thead><tr><th>Device</th><th>Address</th><th>Type</th><th>Risk</th><th class=\"num\">Down Mbps</th><th class=\"num\">Up Mbps</th><th class=\"num\">Session</th><th>Open ports</th></tr></thead><tbody>");
    let mut devices: Vec<&np_core::model::Device> = snap.devices.iter().collect();
    devices.sort_by(|a, b| {
        b.risk
            .partial_cmp(&a.risk)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.ip.cmp(&b.ip))
    });
    for d in devices {
        let name = profile.device_name(d);
        let ports = if d.open_ports.is_empty() {
            "—".to_owned()
        } else {
            d.open_ports
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        out.push_str(&format!(
            "<tr><td><strong>{}</strong>{}</td><td class=\"mono\">{}</td><td>{}</td><td class=\"{}\">{} · {:.0}</td><td class=\"num\" style=\"color:var(--download)\">{}</td><td class=\"num\" style=\"color:var(--upload)\">{}</td><td class=\"num\">{}</td><td class=\"mono\">{}</td></tr>",
            escape_html(&name),
            if d.online { "" } else { " <span class=\"faint\">offline</span>" },
            d.ip,
            escape_html(&d.device_type),
            risk_class(d.risk_level),
            d.risk_level.label(),
            d.risk,
            mbps(d.down_mbps),
            mbps(d.up_mbps),
            human_bytes(d.bytes_down + d.bytes_up),
            escape_html(&ports)
        ));
    }
    out.push_str("</tbody></table>");

    // Top destinations from flows.
    let mut by_peer: BTreeMap<(Ipv4Addr, String), (u64, u64, u32, String)> = BTreeMap::new();
    for f in &snap.flows {
        let label = if f.peer_label.is_empty() {
            f.peer_ip.to_string()
        } else {
            format!("{} · {}", f.peer_label, f.peer_ip)
        };
        let e = by_peer
            .entry((f.peer_ip, label))
            .or_insert((0, 0, 0, f.class_label.clone()));
        e.0 += f.bytes;
        e.1 += f.packets;
        e.2 += 1;
    }
    let mut peers: Vec<_> = by_peer.into_iter().collect();
    peers.sort_by_key(|b| std::cmp::Reverse(b.1 .0));
    if !peers.is_empty() {
        out.push_str("<h2>Top destinations</h2><table><thead><tr><th>Destination</th><th>Class</th><th class=\"num\">Traffic</th><th class=\"num\">Packets</th><th class=\"num\">Flows</th></tr></thead><tbody>");
        for ((_, label), (bytes, packets, flows, class)) in peers.into_iter().take(10) {
            out.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td></tr>",
                escape_html(&label),
                escape_html(&class),
                human_bytes(bytes),
                packets,
                flows
            ));
        }
        out.push_str("</tbody></table>");
    }

    if !snap.events.is_empty() {
        out.push_str("<h2>Recent activity</h2><table><thead><tr><th>Time</th><th>Kind</th><th>Event</th></tr></thead><tbody>");
        for ev in snap.events.iter().take(20) {
            out.push_str(&format!(
                "<tr><td class=\"num faint\">{}</td><td>{}</td><td>{}</td></tr>",
                escape_html(&utc_datetime(ev.t).replace(" UTC ", " ")),
                escape_html(&ev.kind),
                escape_html(&ev.text)
            ));
        }
        out.push_str("</tbody></table>");
    }

    // L2-L7 Transport, DNS, TLS, LAN Matrix, IPv6, Probes & Interfaces telemetry
    out.push_str(&render_deep_telemetry_html(snap));

    out.push_str(&format!(
        "<footer>Generated locally by networkpanda {} · mode {} ({}) · {} packets / {} analysed. No data left this machine. Custom names and mutes are stored locally.</footer></div></body></html>",
        escape_html(&snap.version),
        escape_html(&snap.capture.mode),
        escape_html(&snap.autonomous.capture_backend),
        snap.capture.packets,
        human_bytes(snap.capture.bytes)
    ));
    out
}

fn fmt_opt_ms(v: Option<f32>) -> String {
    match v {
        Some(ms) if ms.is_finite() && ms >= 0.0 => {
            if ms >= 100.0 { format!("{ms:.0} ms") }
            else if ms >= 10.0 { format!("{ms:.1} ms") }
            else { format!("{ms:.2} ms") }
        }
        _ => "—".to_owned(),
    }
}

fn render_tcp_rtt_svg(snap: &Snapshot) -> String {
    let hist = &snap.transport.history;
    if hist.len() < 2 {
        return String::new();
    }
    let w = 680.0_f32;
    let h = 150.0_f32;
    let pad_l = 46.0_f32;
    let pad_r = 16.0_f32;
    let pad_t = 18.0_f32;
    let pad_b = 24.0_f32;
    let plot_w = w - pad_l - pad_r;
    let plot_h = h - pad_t - pad_b;
    let max_ms = hist
        .iter()
        .map(|s| s.rtt_p95_ms.max(s.rtt_p50_ms))
        .filter(|v| v.is_finite() && *v > 0.0)
        .fold(1.0_f32, f32::max);
    let ymax = nice_ceil(max_ms * 1.1);
    let n = hist.len().max(2);
    let mut pts_p50 = String::new();
    let mut pts_p95 = String::new();
    for (i, s) in hist.iter().enumerate() {
        let x = pad_l + (i as f32 / (n - 1) as f32) * plot_w;
        let v50 = if s.rtt_p50_ms.is_finite() { s.rtt_p50_ms.clamp(0.0, ymax) } else { 0.0 };
        let v95 = if s.rtt_p95_ms.is_finite() { s.rtt_p95_ms.clamp(0.0, ymax) } else { 0.0 };
        let y50 = pad_t + plot_h * (1.0 - v50 / ymax);
        let y95 = pad_t + plot_h * (1.0 - v95 / ymax);
        if !pts_p50.is_empty() {
            pts_p50.push(' ');
            pts_p95.push(' ');
        }
        pts_p50.push_str(&format!("{x:.1},{y50:.1}"));
        pts_p95.push_str(&format!("{x:.1},{y95:.1}"));
    }
    format!(
        "<div class=\"chart-panel\"><div class=\"muted\" style=\"font-size:12px;margin-bottom:6px\">TCP RTT trend (ms · p50 blue · p95 coral)</div><svg role=\"img\" aria-label=\"TCP RTT trend chart showing p50 and p95 latency in milliseconds\" viewBox=\"0 0 {w:.0} {h:.0}\" width=\"100%\" xmlns=\"http://www.w3.org/2000/svg\"><title>TCP RTT trend (p50 / p95 ms)</title><line x1=\"{pad_l}\" y1=\"{pad_t}\" x2=\"{r}\" y2=\"{pad_t}\" stroke=\"var(--grid)\"/><line x1=\"{pad_l}\" y1=\"{b}\" x2=\"{r}\" y2=\"{b}\" stroke=\"var(--border)\"/><text x=\"4\" y=\"{t_lbl}\" fill=\"var(--faint)\" font-size=\"10\" class=\"svg-num\">{ymax:.0} ms</text><text x=\"4\" y=\"{b}\" fill=\"var(--faint)\" font-size=\"10\" class=\"svg-num\">0 ms</text><polyline fill=\"none\" stroke=\"var(--upload)\" stroke-width=\"1.4\" points=\"{pts_p95}\"/><polyline fill=\"none\" stroke=\"var(--download)\" stroke-width=\"1.8\" points=\"{pts_p50}\"/></svg></div>",
        r = w - pad_r,
        b = pad_t + plot_h,
        t_lbl = pad_t + 9.0,
    )
}

fn render_deep_telemetry_html(snap: &Snapshot) -> String {
    let mut out = String::with_capacity(4096);
    // Transport / L4 Health
    let tr = &snap.transport;
    out.push_str(&format!(
        "<h2>L4 transport &amp; TCP health</h2><p class=\"muted\">TCP RTT p50 <span class=\"mono\">{}</span> · p95 <span class=\"mono\">{}</span> · jitter <span class=\"mono\">{}</span> · SYN <span class=\"mono\">{}</span> · RST <span class=\"mono\">{}</span> · retransmits <span class=\"mono\">{}</span> · zero-window <span class=\"mono\">{}</span></p>",
        fmt_opt_ms(tr.rtt_ms_p50),
        fmt_opt_ms(tr.rtt_ms_p95),
        fmt_opt_ms(tr.jitter_ms),
        tr.syn_count,
        tr.rst_count,
        tr.retransmits_total,
        tr.zero_window_events,
    ));
    out.push_str(&render_tcp_rtt_svg(snap));
    if !tr.top_ports.is_empty() {
        out.push_str("<table><thead><tr><th>Port</th><th>Service</th><th class=\"num\">Flows</th><th class=\"num\">Bytes</th></tr></thead><tbody>");
        for p in tr.top_ports.iter().take(8) {
            out.push_str(&format!(
                "<tr><td class=\"mono\">{}/{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td></tr>",
                p.port,
                escape_html(&p.proto),
                escape_html(&p.service),
                p.flows,
                human_bytes(p.bytes),
            ));
        }
        out.push_str("</tbody></table>");
    }
    // DNS Intelligence
    let dns = &snap.dns;
    out.push_str(&format!(
        "<h2>DNS intelligence</h2><p class=\"muted\">Queries <span class=\"mono\">{}</span> · responses <span class=\"mono\">{}</span> · latency p50 <span class=\"mono\">{}</span> · p95 <span class=\"mono\">{}</span> · NOERROR <span class=\"mono\">{}</span> · NXDOMAIN <span class=\"mono\">{}</span> · SERVFAIL <span class=\"mono\">{}</span> · error rate <span class=\"mono\">{:.1}%</span></p>",
        dns.queries_total,
        dns.responses_total,
        fmt_opt_ms(dns.latency_ms_p50),
        fmt_opt_ms(dns.latency_ms_p95),
        dns.noerror_count,
        dns.nxdomain_count,
        dns.servfail_count,
        dns.error_rate * 100.0,
    ));
    if !dns.qtypes.is_empty() {
        let qt: Vec<String> = dns.qtypes.iter().take(6).map(|q| format!("{} {:.0}%", escape_html(&q.label), q.share * 100.0)).collect();
        out.push_str(&format!("<p class=\"faint\">Query types: <span class=\"mono\">{}</span></p>", qt.join(" · ")));
    }
    if !dns.top_domains.is_empty() {
        out.push_str("<table><thead><tr><th>Domain</th><th>Owner</th><th class=\"num\">Queries</th><th class=\"num\">NXDOMAIN</th><th class=\"num\">Entropy</th></tr></thead><tbody>");
        for d in dns.top_domains.iter().take(8) {
            out.push_str(&format!(
                "<tr><td class=\"mono\">{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{:.2}</td></tr>",
                escape_html(&d.domain),
                escape_html(d.service_owner.as_deref().unwrap_or("—")),
                d.queries,
                d.nxdomain,
                d.avg_entropy,
            ));
        }
        out.push_str("</tbody></table>");
    }
    // TLS & Encryption Audit
    let tls = &snap.tls;
    out.push_str(&format!(
        "<h2>TLS &amp; encryption audit</h2><p class=\"muted\">TLS flows <span class=\"mono\">{}</span> · cleartext HTTP <span class=\"mono\">{}</span> · legacy TLS <span class=\"mono\">{}</span> · weak ciphers <span class=\"mono\">{}</span> · {}</p>",
        tls.flows_tls,
        tls.flows_cleartext_http,
        tls.legacy_flows,
        tls.weak_cipher_flows,
        escape_html(&tls.visibility_note),
    ));
    if !tls.ciphers.is_empty() {
        let cs: Vec<String> = tls.ciphers.iter().take(4).map(|c| format!("{} ({}, {})", escape_html(&c.suite), escape_html(&c.strength), c.flows)).collect();
        out.push_str(&format!("<p class=\"faint\">Top ciphers: <span class=\"mono\">{}</span></p>", cs.join(" · ")));
    }
    if !tls.top_snis.is_empty() {
        out.push_str("<table><thead><tr><th>SNI</th><th>Version</th><th>Owner</th><th class=\"num\">Flows</th><th class=\"num\">Bytes</th></tr></thead><tbody>");
        for s in tls.top_snis.iter().take(8) {
            out.push_str(&format!(
                "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td></tr>",
                escape_html(&s.sni),
                escape_html(s.tls_version.as_deref().unwrap_or("—")),
                escape_html(s.service_owner.as_deref().unwrap_or("—")),
                s.flows,
                human_bytes(s.bytes),
            ));
        }
        out.push_str("</tbody></table>");
    }
    // East-West LAN Matrix
    if !snap.lan_matrix.is_empty() {
        out.push_str("<h2>East-west LAN matrix</h2><table><thead><tr><th>Source</th><th>Destination</th><th>Protocol</th><th class=\"num\">Flows</th><th class=\"num\">Bytes</th></tr></thead><tbody>");
        for e in snap.lan_matrix.iter().take(10) {
            out.push_str(&format!(
                "<tr><td>{} <span class=\"mono faint\">{}</span></td><td>{} <span class=\"mono faint\">{}</span></td><td class=\"mono\">{}/{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td></tr>",
                escape_html(&e.src_name),
                e.src_ip,
                escape_html(&e.dst_name),
                e.dst_ip,
                escape_html(&e.top_proto),
                e.top_port,
                e.flows,
                human_bytes(e.bytes),
            ));
        }
        out.push_str("</tbody></table>");
    }
    // IPv6 & Local Reachability Probes
    let v6 = &snap.ipv6;
    let pr = &snap.probes;
    let gw = pr.gateway_ip.map(|ip| ip.to_string()).unwrap_or_else(|| "—".to_owned());
    let res_list: Vec<String> = pr.dns_resolvers.iter().take(4).map(|r| format!("{} ({})", r.ip, fmt_opt_ms(r.rtt_ms))).collect();
    let res_summary = if res_list.is_empty() { "none".to_owned() } else { res_list.join(", ") };
    let ml = &snap.ml;
    out.push_str(&format!(
        "<h2>IPv6 &amp; local reachability probes</h2><p class=\"muted\">IPv6: <span class=\"mono\">{}</span> hosts · <span class=\"mono\">{}</span> flows · <span class=\"mono\">{}</span> ({} pkts) | Gateway <span class=\"mono\">{}</span> RTT <span class=\"mono\">{}</span> (jitter {}, loss {:.1}%) · DNS resolvers: <span class=\"mono\">{}</span> | ML: <span class=\"mono\">{}</span> flows, <span class=\"mono\">{}</span> updates ({}) | Backend <span class=\"mono\">{}</span>{}</p>",
        v6.active_hosts,
        v6.active_flows,
        human_bytes(v6.bytes),
        v6.packets,
        escape_html(&gw),
        fmt_opt_ms(pr.gateway_rtt_ms),
        fmt_opt_ms(pr.gateway_jitter_ms),
        pr.gateway_loss_pct,
        escape_html(&res_summary),
        ml.flow_infers,
        ml.online_updates,
        if ml.simd_enabled { "SIMD" } else { "scalar" },
        escape_html(&snap.autonomous.capture_backend),
        snap.autonomous
            .capture_fallback_reason
            .as_deref()
            .map(|r| format!(" · fallback: {}", escape_html(r)))
            .unwrap_or_default(),
    ));
    if !snap.resolved_findings.is_empty() {
        out.push_str("<h3>Recently resolved findings</h3><ul>");
        for rf in snap.resolved_findings.iter().take(8) {
            out.push_str(&format!("<li><strong>{}</strong> <span class=\"faint\">({})</span></li>", escape_html(&rf.title), escape_html(&rf.device_name)));
        }
        out.push_str("</ul>");
    }
    out
}

fn render_deep_telemetry_markdown(snap: &Snapshot) -> String {
    let mut out = String::new();
    let tr = &snap.transport;
    out.push_str(&format!(
        "## L4 transport & TCP health\n\n- TCP RTT: p50 {} · p95 {} · jitter {}\n- Events: SYN {} · RST {} · retransmits {} · zero-window {}\n\n",
        fmt_opt_ms(tr.rtt_ms_p50),
        fmt_opt_ms(tr.rtt_ms_p95),
        fmt_opt_ms(tr.jitter_ms),
        tr.syn_count,
        tr.rst_count,
        tr.retransmits_total,
        tr.zero_window_events,
    ));
    let dns = &snap.dns;
    out.push_str(&format!(
        "## DNS intelligence\n\n- Queries: {} (responses {}) · latency p50 {} · p95 {}\n- Codes: NOERROR {} · NXDOMAIN {} · SERVFAIL {} ({:.1}% error rate)\n",
        dns.queries_total,
        dns.responses_total,
        fmt_opt_ms(dns.latency_ms_p50),
        fmt_opt_ms(dns.latency_ms_p95),
        dns.noerror_count,
        dns.nxdomain_count,
        dns.servfail_count,
        dns.error_rate * 100.0,
    ));
    for d in dns.top_domains.iter().take(5) {
        out.push_str(&format!("- `{}` — {} queries, {} NXDOMAIN (H={:.2})\n", d.domain, d.queries, d.nxdomain, d.avg_entropy));
    }
    out.push('\n');
    let tls = &snap.tls;
    out.push_str(&format!(
        "## TLS & encryption audit\n\n- TLS flows: {} · Cleartext HTTP: {} · Legacy TLS: {} · Weak ciphers: {}\n- Note: {}\n\n",
        tls.flows_tls,
        tls.flows_cleartext_http,
        tls.legacy_flows,
        tls.weak_cipher_flows,
        tls.visibility_note,
    ));
    if !snap.lan_matrix.is_empty() {
        out.push_str("## East-west LAN matrix\n\n");
        for e in snap.lan_matrix.iter().take(6) {
            out.push_str(&format!(
                "- {} ({}) -> {} ({}) · {}/{} · {} ({} flows)\n",
                e.src_name, e.src_ip, e.dst_name, e.dst_ip, e.top_proto, e.top_port, human_bytes(e.bytes), e.flows
            ));
        }
        out.push('\n');
    }
    let v6 = &snap.ipv6;
    let pr = &snap.probes;
    let res_md: Vec<String> = pr.dns_resolvers.iter().take(4).map(|r| format!("{} ({})", r.ip, fmt_opt_ms(r.rtt_ms))).collect();
    let ml = &snap.ml;
    out.push_str(&format!(
        "## IPv6 & local reachability probes\n\n- IPv6: {} hosts · {} flows · {} ({} pkts)\n- Gateway probe: {} · RTT {} (jitter {}, loss {:.1}%) · Resolvers: {}\n- ML engine: {} flows · {} updates ({})\n\n",
        v6.active_hosts,
        v6.active_flows,
        human_bytes(v6.bytes),
        v6.packets,
        pr.gateway_ip.map(|ip| ip.to_string()).unwrap_or_else(|| "—".to_owned()),
        fmt_opt_ms(pr.gateway_rtt_ms),
        fmt_opt_ms(pr.gateway_jitter_ms),
        pr.gateway_loss_pct,
        if res_md.is_empty() { "none".to_owned() } else { res_md.join(", ") },
        ml.flow_infers,
        ml.online_updates,
        if ml.simd_enabled { "SIMD" } else { "scalar" },
    ));
    out
}

/// Plain-text Markdown brief suitable for a chat, ticket or clipboard.
pub fn report_markdown(snap: &Snapshot, profile: &Profile) -> String {
    let (verdict_txt, _, verdict_detail) = verdict(snap, profile);
    let mut out = String::new();
    out.push_str("# networkpanda incident report\n\n");
    out.push_str(&format!(
        "**Verdict:** {verdict_txt} — {verdict_detail}\n\n"
    ));
    out.push_str(&format!(
        "- Mode: {} ({}) · Capture backend: {}{}\n- Generated: {}\n- Devices: {} ({} online) · Auto-scan: every {}s\n- Traffic: ↓ {} Mbps · ↑ {} Mbps · {} session / {} packets\n\n",
        snap.capture.mode,
        snap.capture.iface.as_deref().unwrap_or("—"),
        snap.autonomous.capture_backend,
        snap.autonomous
            .capture_fallback_reason
            .as_deref()
            .map(|r| format!(" (fallback: {r})"))
            .unwrap_or_default(),
        utc_datetime(snap.now),
        snap.totals.devices,
        snap.totals.online,
        snap.autonomous.auto_scan_interval_secs,
        mbps(snap.totals.down_mbps),
        mbps(snap.totals.up_mbps),
        human_bytes(snap.totals.bytes_total),
        snap.totals.packets
    ));
    let active: Vec<&Finding> = snap
        .findings
        .iter()
        .filter(|f| !profile.is_finding_muted(&f.id))
        .collect();
    out.push_str("## Active findings\n\n");
    if active.is_empty() {
        out.push_str("No active findings.\n\n");
    }
    for f in &active {
        out.push_str(&format!(
            "### [{}] {}\n\n- Device: {}\n- Observed: {}\n- Why: {}\n- Action: {}\n\n",
            f.severity.label(),
            f.title,
            finding_device(f, profile),
            f.detail,
            f.meaning,
            f.advice
        ));
    }
    if !snap.recommendations.is_empty() {
        out.push_str("## Next steps\n\n");
        for (i, rec) in snap.recommendations.iter().enumerate() {
            out.push_str(&format!("{}. **{}** — {}\n", i + 1, rec.title, rec.body));
        }
        out.push('\n');
    }
    if !snap.patterns.is_empty() {
        out.push_str("## Autonomous patterns\n\n");
        for pat in snap.patterns.iter().take(12) {
            out.push_str(&format!(
                "- **[{}] {} → {}** ({}, {}): {} Action: {} Note: \"{}\"\n",
                pat.severity.label(),
                pat.device_name,
                pat.service_owner,
                pat.rhythm,
                pat.owner_hint.as_deref().unwrap_or("owner unknown"),
                pat.summary,
                pat.admin_action,
                pat.contact_note
            ));
        }
        out.push('\n');
    }
    let mut devices: Vec<&np_core::model::Device> = snap.devices.iter().collect();
    devices.sort_by(|a, b| {
        b.risk
            .partial_cmp(&a.risk)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    if !snap.frequency_buckets.is_empty() {
        out.push_str("## Traffic rhythm & frequency\n\n");
        for b in &snap.frequency_buckets {
            out.push_str(&format!(
                "- **{}**: {} flows ({}%) · {}\n",
                b.label,
                b.flows,
                (b.share * 100.0).round() as u32,
                human_bytes(b.bytes)
            ));
        }
        out.push('\n');
    }
    out.push_str(&render_deep_telemetry_markdown(snap));
    if !snap.interfaces.is_empty() {
        out.push_str("## Host interfaces\n\n");
        for iface in &snap.interfaces {
            let spd = iface.speed_mbps.map(|s| format!("{s} Mbps")).unwrap_or_else(|| "unknown".to_owned());
            out.push_str(&format!(
                "- `{}` ({}, {}, ↓{} ↑{} Mbps, drops {} [+{}], errors {} [+{}], IPv4: {}, IPv6: {}) — {}\n",
                iface.name,
                iface.operstate,
                spd,
                mbps(iface.rx_mbps),
                mbps(iface.tx_mbps),
                iface.rx_dropped + iface.tx_dropped,
                iface.drops_delta,
                iface.rx_errors + iface.tx_errors,
                iface.errors_delta,
                iface.ipv4.len(),
                iface.ipv6.len(),
                iface.visibility_note
            ));
        }
        out.push('\n');
    }
    out.push_str("## Devices by risk\n\n");
    for d in devices.into_iter().take(12) {
        out.push_str(&format!(
            "- **{}** ({}) · {} · risk {:.0} {}\n",
            profile.device_name(d),
            d.ip,
            d.device_type,
            d.risk,
            d.risk_level.label()
        ));
    }
    out
}

/// Default report location: `NP_REPORT_DIR`, then `~/Downloads` when it
/// exists, otherwise the current working directory.
pub fn default_report_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("NP_REPORT_DIR") {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let downloads = PathBuf::from(home).join("Downloads");
        if downloads.is_dir() {
            return downloads;
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

pub fn write_html_to(snap: &Snapshot, profile: &Profile, dir: &Path) -> Result<PathBuf, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("could not create {}: {e}", dir.display()))?;
    let base = dir.join(format!("networkpanda-report-{}.html", file_stamp(snap.now)));
    let mut path = base.clone();
    let mut n = 1;
    while path.exists() {
        let stem = format!(
            "networkpanda-report-{}-{}",
            file_stamp(snap.now),
            n
        );
        path = dir.join(format!("{stem}.html"));
        n += 1;
        if n > 999 {
            return Err("too many same-second reports; aborting write".to_owned());
        }
    }
    std::fs::write(&path, report_html(snap, profile))
        .map_err(|e| format!("could not write {}: {e}", path.display()))?;
    Ok(path)
}

pub fn export_html(snap: &Snapshot, profile: &Profile) -> Result<PathBuf, String> {
    write_html_to(snap, profile, &default_report_dir())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::Backend;
    use crate::preview::PreviewBackend;

    #[test]
    fn critical_device_risk_without_findings_is_act_now_not_all_clear() {
        let mut snap = Snapshot::default();
        snap.totals.risk_critical = 1;
        snap.findings.clear();
        let profile = Profile::default();
        let (label, class, _) = verdict(&snap, &profile);
        assert_eq!(label, "Act now");
        assert_eq!(class, "critical");
    }

    #[test]
    fn low_severity_finding_with_critical_device_risk_is_act_now_on_both_surfaces() {
        let t = Totals {
            risk_critical: 1,
            ..Totals::default()
        };
        let (label, class, reason) = verdict_label(&t, 0, 0, 1);
        assert_eq!(label, "Act now");
        assert_eq!(class, "critical");
        assert_eq!(reason, "critical device risk");
        let ov = crate::gui::views::overview::verdict_for(&t, 0, 0, 1, "");
        assert_eq!(ov.0, "Act now");
    }

    #[test]
    fn html_escapes_untrusted_text() {
        assert_eq!(
            escape_html("<script>alert('x')</script> & \"q\""),
            "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt; &amp; &quot;q&quot;"
        );
    }

    #[test]
    fn demo_report_contains_core_sections_and_no_script() {
        let backend = PreviewBackend::new();
        let snap = backend.snapshot();
        let profile = Profile::default();
        let html = report_html(&snap, &profile);
        assert!(html.contains("<!doctype html>"));
        assert!(html.contains("Incident report"));
        assert!(html.contains("What needs attention"));
        assert!(html.contains("Devices"));
        assert!(html.contains("Next steps"));
        assert!(html.contains("IPC-001"));
        assert!(!html.contains("<script>"));
        assert!(html.contains("Demo network"));
        assert!(html.contains("aria-label=\"networkpanda\""));
        assert!(html.contains("--bg:#131015"));
        assert!(html.contains("--accent:#d8f25a"));
        assert!(html.contains("--download:#67b8f7"));
        assert!(html.contains("--upload:#f57b62"));
        assert!(!html.contains("border-left:"));
    }

    #[test]
    fn report_includes_light_and_print_alabaster_tokens_and_font_stacks() {
        let backend = PreviewBackend::new();
        let snap = backend.snapshot();
        let html = report_html(&snap, &Profile::default());
        assert!(html.contains("@media (prefers-color-scheme: light)"));
        assert!(html.contains("@media print"));
        assert!(html.contains("--bg:#eceae4"));
        assert!(html.contains("--panel:#f6f5f0"));
        assert!(html.contains("--accent:#2b5b0e"));
        assert!(html.contains("--download:#155796"));
        assert!(html.contains("--upload:#a83218"));
        assert!(html.contains("--dns:#5e38a6"));
        assert!(html.contains("\"Host Grotesk\",\"Nunito Sans\""));
        assert!(html.contains("\"JetBrains Mono\",ui-monospace"));
        assert!(html.contains("font-variant-numeric:tabular-nums"));
    }

    #[test]
    fn report_logo_mark_matches_assets_logo_mark_svg() {
        let backend = PreviewBackend::new();
        let snap = backend.snapshot();
        let html = report_html(&snap, &Profile::default());
        assert!(html.contains("width=\"32\" height=\"32\" role=\"img\" aria-label=\"networkpanda\""));
        assert!(html.contains("fill=\"#F3EFE9\""));
        assert!(html.contains("fill=\"#131015\""));
        assert!(html.contains("fill=\"#D8F25A\""));
        assert!(html.contains("fill=\"#E3DDD4\""));
        assert!(html.contains("fill=\"#FBF9F6\""));
        assert!(html.contains("fill=\"#FAF7F2\""));
        assert!(html.contains("stroke=\"#433A4B\""));
        assert!(!html.contains("#C8FF4D"));
        assert!(!html.contains("#090D0C"));
    }

    #[test]
    fn report_embeds_offline_svg_throughput_and_distribution_charts() {
        let backend = PreviewBackend::new();
        let snap = backend.snapshot();
        let html = report_html(&snap, &Profile::default());
        // Throughput trend SVG
        assert!(html.contains("Throughput trend"));
        assert!(html.contains("−600s"));
        assert!(html.contains(">now</text>"));
        assert!(html.contains(">Mbps</text>"));
        assert!(html.contains("stroke=\"var(--download)\""));
        assert!(html.contains("stroke=\"var(--upload)\""));
        assert!(html.contains("P95"));
        assert!(html.contains("<polyline"));
        assert!(html.contains("<polygon"));
        // Traffic class & rhythm distribution SVG
        assert!(html.contains("Traffic class &amp; rhythm distribution"));
        assert!(html.contains("TRAFFIC CLASSES"));
        assert!(html.contains("FLOW RHYTHM"));
        assert!(html.contains("flows ·"));
        assert!(html.contains("Mbps ·"));
        // Strictly offline, zero scripts or external URLs (only standard W3C SVG xmlns allowed)
        assert!(!html.contains("<script"));
        let without_svg_ns = html.replace("xmlns=\"http://www.w3.org/2000/svg\"", "");
        assert!(!without_svg_ns.contains("http://"));
        assert!(!without_svg_ns.contains("https://"));
    }

    #[test]
    fn report_charts_handle_empty_and_untrusted_inputs_safely() {
        let mut snap = Snapshot::default();
        snap.class_totals.push(np_core::model::ClassTotal {
            class_id: 0,
            label: "<img src=x onerror=alert(1)>".to_owned(),
            bytes: 1024,
            flows: 2,
            rate_mbps: 1.5,
        });
        snap.frequency_buckets.push(np_core::model::FrequencyBucket {
            label: "<b>beacon</b>".to_owned(),
            flows: 3,
            bytes: 512,
            share: 1.0,
        });
        let html = report_html(&snap, &Profile::default());
        assert!(html.contains("No throughput history recorded in this snapshot"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("&lt;b&gt;beacon&lt;/b&gt;"));
        assert!(!html.contains("<img src=x"));
        assert!(!html.contains("<b>beacon</b>"));
        assert!(!html.contains("NaN"));
    }

    #[test]
    fn muted_findings_move_to_muted_section() {
        let backend = PreviewBackend::new();
        let snap = backend.snapshot();
        let first = snap.findings.first().expect("finding");
        let mut profile = Profile::default();
        profile.set_finding_muted(&first.id, true);
        let html = report_html(&snap, &profile);
        assert!(html.contains("Muted findings (1)"));
        let md = report_markdown(&snap, &profile);
        assert!(!md.contains(&format!("### [{}] {}", first.severity.label(), first.title)));
    }

    #[test]
    fn custom_device_names_appear_in_report() {
        let backend = PreviewBackend::new();
        let snap = backend.snapshot();
        let dev = snap.devices.first().expect("device");
        let mut profile = Profile::default();
        profile.set_device_name(dev.ip, "My <Alias>");
        let html = report_html(&snap, &profile);
        assert!(html.contains("My &lt;Alias&gt;"));
        let md = report_markdown(&snap, &profile);
        assert!(md.contains("My <Alias>"));
    }

    #[test]
    fn write_html_creates_file_with_expected_prefix() {
        let backend = PreviewBackend::new();
        let snap = backend.snapshot();
        let profile = Profile::default();
        let dir = std::env::temp_dir().join(format!("np-report-test-{}", std::process::id()));
        let path = write_html_to(&snap, &profile, &dir).expect("write");
        assert!(path.exists());
        let name = path.file_name().unwrap().to_string_lossy();
        assert!(name.starts_with("networkpanda-report-"));
        assert!(name.ends_with(".html"));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("networkpanda incident report"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn file_stamp_is_stable_and_sortable() {
        assert_eq!(file_stamp(0.0), "19700101-000000");
        assert_eq!(file_stamp(1_700_000_000.0), "20231114-221320");
    }

    #[test]
    fn deep_telemetry_sections_render_and_escape_untrusted_dns_and_sni() {
        let mut snap = PreviewBackend::new().snapshot();
        snap.dns.top_domains.insert(
            0,
            np_core::model::DomainStat {
                domain: "<script>alert(1)</script>.example".to_owned(),
                queries: 42,
                nxdomain: 3,
                avg_entropy: 3.1,
                service_owner: None,
                last_seen: snap.now,
            },
        );
        snap.tls.top_snis.insert(
            0,
            np_core::model::SniStat {
                sni: "<img src=x>.bad".to_owned(),
                flows: 5,
                bytes: 2048,
                tls_version: Some("TLS 1.3".to_owned()),
                service_owner: None,
            },
        );
        let html = report_html(&snap, &Profile::default());
        assert!(html.contains("L4 transport &amp; TCP health"));
        assert!(html.contains("DNS intelligence"));
        assert!(html.contains("TLS &amp; encryption audit"));
        assert!(html.contains("East-west LAN matrix"));
        assert!(html.contains("IPv6 &amp; local reachability probes"));
        assert!(html.contains("TCP RTT trend"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;.example"));
        assert!(html.contains("&lt;img src=x&gt;.bad"));
        assert!(!html.contains("<script>alert(1)</script>"));
        let without_ns = html.replace("xmlns=\"http://www.w3.org/2000/svg\"", "");
        assert!(!without_ns.contains("http://"));
        assert!(!without_ns.contains("https://"));
        let md = report_markdown(&snap, &Profile::default());
        assert!(md.contains("## L4 transport & TCP health"));
        assert!(md.contains("## DNS intelligence"));
        assert!(md.contains("## TLS & encryption audit"));
        assert!(md.contains("## East-west LAN matrix"));
        assert!(md.contains("## IPv6 & local reachability probes"));
    }
}
