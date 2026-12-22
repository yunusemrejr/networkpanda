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

/// Build a complete, offline HTML incident report.
pub fn report_html(snap: &Snapshot, profile: &Profile) -> String {
    let (verdict_txt, verdict_cls, verdict_detail) = verdict(snap, profile);
    let mut out = String::with_capacity(32_000);
    out.push_str(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>networkpanda incident report</title>
<style>
:root{--bg:#120d14;--panel:#19121c;--panel2:#1e1521;--border:#3a2a3e;--text:#f2ebe6;--dim:#c4b3bd;--faint:#9a8492;--lime:#d3f36a;--copper:#ff8e63;--ok:#a6dc7a;--watch:#8cb8e8;--amber:#f2c14e;--high:#ff7a5c;--red:#ff5c7a;--violet:#b49bf2}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 "Archivo",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif /* offline report: Archivo not bundled, system fallback */}
.wrap{max-width:1100px;margin:0 auto;padding:36px 28px 64px}
header{display:flex;align-items:flex-end;justify-content:space-between;gap:24px;border-bottom:1px solid var(--border);padding-bottom:20px;margin-bottom:24px}
h1{font-size:28px;letter-spacing:-.02em;margin:0 0 4px}h2{font-size:16px;margin:32px 0 12px;letter-spacing:.01em}
h3{font-size:14px;margin:0 0 6px}.muted{color:var(--dim)}.faint{color:var(--faint)}.mono{font-variant-numeric:tabular-nums}
.report-meta{color:var(--faint);font-size:11px;text-transform:uppercase;letter-spacing:.12em;margin-bottom:6px}
.verdict{font-size:26px;font-weight:700;letter-spacing:-.02em}.verdict.critical{color:var(--red)}.verdict.warn{color:var(--amber)}.verdict.watch{color:var(--lime)}.verdict.ok{color:var(--ok)}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:18px 0 8px}
.card{background:var(--panel);border:1px solid var(--border);padding:14px 16px}.card .k{color:var(--faint);font-size:11px;text-transform:uppercase;letter-spacing:.08em}.card .v{font-size:24px;font-weight:700;margin-top:4px}.card .s{font-size:12px;color:var(--dim);margin-top:4px}
.finding{background:var(--panel);border:1px solid var(--border);padding:14px 16px;margin:0 0 10px}.finding.crit{border-color:var(--red)}.finding.high{border-color:var(--high)}.finding.med{border-color:var(--amber)}.finding.low{border-color:#6fc7b8}.finding.info{border-color:var(--watch)}
.badge{display:inline-block;font-size:10px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;padding:2px 7px;border:1px solid var(--border);margin-right:8px}
.badge.crit{color:var(--red);border-color:rgba(255,92,122,.5)}.badge.high{color:var(--high);border-color:rgba(255,122,92,.5)}.badge.med{color:var(--amber);border-color:rgba(242,193,78,.5)}.badge.low{color:#6fc7b8;border-color:rgba(111,199,184,.5)}.badge.info{color:var(--watch);border-color:rgba(140,184,232,.5)}
.label{font-size:11px;color:var(--faint);text-transform:uppercase;letter-spacing:.08em;margin-top:10px}.advice{background:var(--panel2);padding:8px 12px;margin-top:4px}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--border);font-size:12.5px}
th{text-align:left;color:var(--faint);font-weight:600;font-size:10.5px;text-transform:uppercase;letter-spacing:.07em;padding:9px 10px;border-bottom:1px solid var(--border);background:var(--panel2)}
td{padding:8px 10px;border-bottom:1px solid rgba(58,42,62,.65);vertical-align:top}tr:last-child td{border-bottom:none}
.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}.ok{color:var(--ok)}.watch{color:var(--watch)}.warn{color:var(--amber)}.crit{color:var(--red)}.high{color:var(--high)}
.two{display:grid;grid-template-columns:1fr 1fr;gap:16px}ol{padding-left:18px;margin:0}li{margin:5px 0}
footer{margin-top:36px;padding-top:16px;border-top:1px solid var(--border);color:var(--faint);font-size:11.5px}
@media (max-width:760px){.grid{grid-template-columns:1fr 1fr}.two{grid-template-columns:1fr}header{flex-direction:column;align-items:flex-start}}
</style></head><body><div class="wrap">
"#,
    );
    out.push_str(
        "<header><div><div class=\"report-meta\">networkpanda · local network intelligence</div>",
    );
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
         <div class=\"card\"><div class=\"k\">Current traffic</div><div class=\"v\"><span style=\"color:var(--lime)\">↓ {}</span> <span style=\"color:var(--copper)\">↑ {}</span></div><div class=\"s\">Mbps now</div></div>\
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

    out.push_str("<h2>What needs attention</h2>");
    if active.is_empty() {
        out.push_str("<p class=\"muted\">No active findings in this snapshot.</p>");
    }
    for f in &active {
        let cls = severity_class(f.severity);
        out.push_str(&format!("<div class=\"finding {cls}\"><div><span class=\"badge {cls}\">{}</span><strong>{}</strong> <span class=\"faint\">· {}</span></div>",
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
                "<div class=\"finding\"><div><span class=\"badge\">{}</span>{}</div><div class=\"faint\">{} · muted locally</div></div>",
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
            "<tr><td><strong>{}</strong>{}</td><td class=\"mono\">{}</td><td>{}</td><td class=\"{}\">{} · {:.0}</td><td class=\"num\" style=\"color:var(--lime)\">{}</td><td class=\"num\" style=\"color:var(--copper)\">{}</td><td class=\"num\">{}</td><td>{}</td></tr>",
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

    out.push_str(&format!(
        "<footer>Generated locally by networkpanda {} · mode {} · {} packets / {} analysed. No data left this machine. Custom names and mutes are stored locally.</footer></div></body></html>",
        escape_html(&snap.version),
        escape_html(&snap.capture.mode),
        snap.capture.packets,
        human_bytes(snap.capture.bytes)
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
        "- Mode: {} ({})\n- Generated: {}\n- Devices: {} ({} online)\n- Traffic: ↓ {} Mbps · ↑ {} Mbps · {} session / {} packets\n\n",
        snap.capture.mode,
        snap.capture.iface.as_deref().unwrap_or("—"),
        utc_datetime(snap.now),
        snap.totals.devices,
        snap.totals.online,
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
    let mut devices: Vec<&np_core::model::Device> = snap.devices.iter().collect();
    devices.sort_by(|a, b| {
        b.risk
            .partial_cmp(&a.risk)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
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
        let mut t = Totals::default();
        t.risk_critical = 1;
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
}
