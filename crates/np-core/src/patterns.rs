//! Autonomous service attribution, traffic rhythm classification, and
//! bounded pattern tracking for IT-admin diagnostics.
//!
//! Honesty rules:
//! - Hostnames and vendors *suggest* identity; never claim verified human ownership.
//! - Observed destinations come strictly from passive metadata (TLS SNI, HTTP Host,
//!   DNS queries); never invent encrypted HTTPS URL paths.
//! - Destination servers do not establish device type on their own.

use crate::model::{
    Finding, FlowView, FrequencyBucket, InterfaceStat, NetworkPattern, Severity,
};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::Ipv4Addr;

const MAX_SERIES_KEYS: usize = 512;
const MAX_HOSTS_PER_KEY: usize = 8;
const MAX_WINDOW_EVENTS: usize = 64;
const PATTERN_WINDOW_SECS: f64 = 180.0;
const STALE_KEY_SECS: f64 = 300.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceInfo {
    pub owner: &'static str,
    pub category: &'static str,
    pub role: &'static str,
    pub update_like: bool,
    pub iot_like: bool,
}

/// Map an observed hostname (SNI / HTTP Host / DNS) to a service owner & role.
pub fn identify_service(host: &str) -> Option<ServiceInfo> {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return None;
    }
    const RULES: &[(&str, ServiceInfo)] = &[
        ("swscan.apple.com", ServiceInfo { owner: "Apple", category: "update", role: "macOS/app software update server", update_like: true, iot_like: false }),
        ("mesu.apple.com", ServiceInfo { owner: "Apple", category: "update", role: "Apple OS & firmware update catalog", update_like: true, iot_like: false }),
        ("updates.cdn-apple.com", ServiceInfo { owner: "Apple", category: "update", role: "Apple software update CDN", update_like: true, iot_like: false }),
        ("osxapps.itunes.apple.com", ServiceInfo { owner: "Apple", category: "update", role: "App Store download server", update_like: true, iot_like: false }),
        ("icloud.com", ServiceInfo { owner: "Apple", category: "cloud", role: "iCloud sync & backup", update_like: false, iot_like: false }),
        ("apple.com", ServiceInfo { owner: "Apple", category: "platform", role: "Apple cloud / update service", update_like: true, iot_like: false }),
        ("cdn-apple.com", ServiceInfo { owner: "Apple", category: "update", role: "Apple CDN & update delivery", update_like: true, iot_like: false }),
        ("windowsupdate.com", ServiceInfo { owner: "Microsoft", category: "update", role: "Windows Update service", update_like: true, iot_like: false }),
        ("update.microsoft.com", ServiceInfo { owner: "Microsoft", category: "update", role: "Microsoft Update server", update_like: true, iot_like: false }),
        ("teams.microsoft.com", ServiceInfo { owner: "Microsoft", category: "collab", role: "Teams collaboration", update_like: false, iot_like: false }),
        ("microsoft.com", ServiceInfo { owner: "Microsoft", category: "platform", role: "Microsoft cloud service", update_like: false, iot_like: false }),
        ("android.clients.google.com", ServiceInfo { owner: "Google", category: "update", role: "Android & Play update check-in", update_like: true, iot_like: false }),
        ("googlevideo.com", ServiceInfo { owner: "Google", category: "streaming", role: "YouTube video CDN", update_like: false, iot_like: false }),
        ("youtube.com", ServiceInfo { owner: "Google", category: "streaming", role: "YouTube streaming", update_like: false, iot_like: false }),
        ("google.com", ServiceInfo { owner: "Google", category: "platform", role: "Google platform services", update_like: false, iot_like: false }),
        ("nflxvideo.net", ServiceInfo { owner: "Netflix", category: "streaming", role: "Netflix video CDN", update_like: false, iot_like: false }),
        ("netflix.com", ServiceInfo { owner: "Netflix", category: "streaming", role: "Netflix streaming", update_like: false, iot_like: false }),
        ("spotify.com", ServiceInfo { owner: "Spotify", category: "streaming", role: "Spotify audio streaming", update_like: false, iot_like: false }),
        ("github.com", ServiceInfo { owner: "GitHub", category: "dev", role: "GitHub code & releases", update_like: false, iot_like: false }),
        ("slack.com", ServiceInfo { owner: "Slack", category: "collab", role: "Slack messaging", update_like: false, iot_like: false }),
        ("discord.com", ServiceInfo { owner: "Discord", category: "collab", role: "Discord chat & voice", update_like: false, iot_like: false }),
        ("dropbox.com", ServiceInfo { owner: "Dropbox", category: "cloud", role: "Dropbox file sync", update_like: false, iot_like: false }),
        ("whatsapp.net", ServiceInfo { owner: "Meta", category: "collab", role: "WhatsApp messaging", update_like: false, iot_like: false }),
        ("instagram.com", ServiceInfo { owner: "Meta", category: "social", role: "Instagram social media", update_like: false, iot_like: false }),
        ("tiktok.com", ServiceInfo { owner: "TikTok", category: "social", role: "TikTok video feed", update_like: false, iot_like: false }),
        ("playstation.net", ServiceInfo { owner: "Sony", category: "gaming", role: "PlayStation Network", update_like: false, iot_like: false }),
        ("psn-voice.sony.com", ServiceInfo { owner: "Sony", category: "gaming", role: "PlayStation voice chat", update_like: false, iot_like: false }),
        ("update.synology.com", ServiceInfo { owner: "Synology", category: "update", role: "NAS firmware update", update_like: true, iot_like: false }),
        ("cloudflare.net", ServiceInfo { owner: "Cloudflare", category: "cdn", role: "Cloudflare CDN / edge", update_like: false, iot_like: false }),
        ("iot-cloud.example", ServiceInfo { owner: "IoT Cloud", category: "iot", role: "IoT MQTT telemetry", update_like: false, iot_like: true }),
        ("cam-cloud.example", ServiceInfo { owner: "Camera Cloud", category: "iot", role: "Camera cloud relay", update_like: false, iot_like: true }),
        ("dropzone.example", ServiceInfo { owner: "Unverified external", category: "external", role: "High-volume external endpoint", update_like: false, iot_like: false }),
        ("tunnel.example", ServiceInfo { owner: "Unverified external", category: "external", role: "Suspicious DNS tunnel domain", update_like: false, iot_like: false }),
        ("p2p.example", ServiceInfo { owner: "P2P tracker", category: "p2p", role: "Peer-to-peer swarm tracker", update_like: false, iot_like: false }),
    ];
    let mut best: Option<(usize, ServiceInfo)> = None;
    for (suffix, info) in RULES {
        let matched = h == *suffix
            || h.strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.'));
        if matched && best.is_none_or(|(len, _)| suffix.len() > len) {
            best = Some((suffix.len(), *info));
        }
    }
    if let Some((_, info)) = best {
        return Some(info);
    }
    if h.contains("update") || h.contains("swscan") || h.contains("patch") {
        return Some(ServiceInfo { owner: "Software update", category: "update", role: "Likely software update server", update_like: true, iot_like: false });
    }
    if h.contains("mqtt") || h.contains("telemetry") {
        return Some(ServiceInfo { owner: "Telemetry", category: "iot", role: "Device telemetry / MQTT broker", update_like: false, iot_like: true });
    }
    None
}

/// Extract an honest registrable domain label for external hosts not in the curated rule table.
pub fn fallback_domain_owner(host: &str) -> Option<(String, &'static str)> {
    let raw = host.trim();
    if raw.is_empty() || raw.parse::<std::net::SocketAddr>().is_ok() {
        return None;
    }
    let stripped = if let Some(inner) = raw.strip_prefix('[') {
        inner.split(']').next().unwrap_or(raw)
    } else if raw.matches(':').count() == 1 {
        raw.split(':').next().unwrap_or(raw)
    } else {
        raw
    };
    let h = stripped.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty()
        || h.contains(':')
        || h.parse::<std::net::IpAddr>().is_ok()
    {
        return None;
    }
    let parts: Vec<&str> = h.split('.').filter(|s| !s.is_empty()).collect();
    if parts.len() < 2 {
        return None;
    }
    let last = *parts.last()?;
    if last == "local"
        || last == "lan"
        || last == "home"
        || last == "arpa"
        || !last.chars().any(|c| c.is_ascii_alphabetic())
    {
        return None;
    }
    let reg = if parts.len() >= 3 && parts[parts.len() - 1].len() == 2 && parts[parts.len() - 2].len() <= 3 {
        format!("{}.{}.{}", parts[parts.len() - 3], parts[parts.len() - 2], last)
    } else {
        format!("{}.{}", parts[parts.len() - 2], last)
    };
    Some((reg, "External domain (passive metadata)"))
}

/// Honest owner hint extracted from a device hostname (never verified identity).
pub fn owner_hint_from_hostname(hostname: Option<&str>) -> Option<String> {
    let raw = hostname?.trim();
    if raw.is_empty() {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    let short = lower.split('.').next().unwrap_or(&lower);
    let first = short
        .split(['-', '_', ' '])
        .find(|tok| !tok.is_empty())?;
    let skip = [
        "mac", "macbook", "mbp", "imac", "iphone", "ipad", "pixel", "android", "galaxy",
        "desktop", "laptop", "pc", "workstation", "panda", "linux", "ubuntu", "win",
        "windows", "asus", "dell", "hp", "lenovo", "acer", "thinkpad", "surface", "tv",
        "livingroom", "livingroomtv", "front", "cam", "ipc", "esp", "iot", "plug",
        "printer", "laserjet", "nas", "diskstation", "synology", "router", "gw", "rtk",
        "ps5", "xbox", "switch", "node", "host", "server", "device", "unknown", "wlan",
        "eth", "en0", "localhost", "apple", "samsung", "roku", "chromecast", "alexa",
        "echo", "nest", "ring", "sonos",
    ];
    if skip.contains(&first) || first.len() < 3 || !first.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    let stem = if first.ends_with('s') && first.len() >= 4 {
        let s = &first[..first.len() - 1];
        if ["joe", "sam", "tim", "ben", "bob", "tom", "max", "leo", "zoe", "amy", "dan", "jon", "ken", "kim", "pat", "ray", "roy", "sue", "alice", "sarah", "david", "chris", "emily", "mark", "paul", "mike", "anna", "emma", "john", "alex", "lisa", "mary", "kate", "ryan", "adam", "nick", "eric", "matt", "jake", "luke", "noah", "liam", "maya", "clara", "elena", "peter", "james"].contains(&s) {
            s
        } else {
            first
        }
    } else {
        first
    };
    let mut chars = stem.chars();
    let cap = chars.next()?.to_ascii_uppercase().to_string() + chars.as_str();
    Some(format!("{cap} (from hostname)"))
}

/// Classify a flow's traffic rhythm from inter-arrival statistics and throughput.
#[allow(clippy::too_many_arguments)]
pub fn classify_rhythm(
    packets: u64,
    bytes: u64,
    duration_secs: f64,
    ia_count: u32,
    ia_mean: f64,
    ia_m2: f64,
    rate_mbps: f32,
    scan_like: bool,
) -> (&'static str, Option<f32>) {
    if packets <= 2 && duration_secs < 2.0 {
        return (if scan_like { "probe" } else { "bursty" }, None);
    }
    let cv = if ia_count >= 4 && ia_mean > 0.001 {
        let var = (ia_m2 / (ia_count.saturating_sub(1) as f64)).max(0.0);
        Some((var.sqrt() / ia_mean) as f32)
    } else {
        None
    };
    let bps = if duration_secs > 0.25 {
        bytes as f64 / duration_secs
    } else {
        0.0
    };
    let avg_pkt = bytes.checked_div(packets).unwrap_or(0);
    if let Some(c) = cv {
        if c <= 0.22 && ia_mean >= 0.8 && avg_pkt <= 420 {
            return ("beacon", Some(c));
        }
        if c <= 0.30 && ia_mean >= 0.4 {
            return ("periodic", Some(c));
        }
        if rate_mbps >= 1.5 || (bps >= 180_000.0 && avg_pkt >= 700) {
            return ("streaming", Some(c));
        }
        if c >= 1.15 {
            return ("bursty", Some(c));
        }
    } else if rate_mbps >= 1.5 || (bps >= 180_000.0 && avg_pkt >= 700) {
        return ("streaming", None);
    }
    if scan_like {
        return ("probe", cv);
    }
    if packets >= 6 && duration_secs >= 2.0 {
        return ("interactive", cv);
    }
    ("bursty", cv)
}

/// Build frequency/rhythm distribution buckets from current flow views.
pub fn build_frequency_buckets(flows: &[FlowView]) -> Vec<FrequencyBucket> {
    const ORDER: &[&str] = &["streaming", "periodic", "beacon", "bursty", "interactive", "probe"];
    let mut counts: HashMap<&'static str, (u32, u64)> = HashMap::new();
    for k in ORDER {
        counts.insert(k, (0, 0));
    }
    let total = flows.len().max(1) as f32;
    for f in flows {
        let key = match f.rhythm.as_str() {
            "streaming" => "streaming",
            "periodic" => "periodic",
            "beacon" => "beacon",
            "interactive" => "interactive",
            "probe" => "probe",
            _ => "bursty",
        };
        let entry = counts.entry(key).or_insert((0, 0));
        entry.0 += 1;
        entry.1 += f.bytes;
    }
    ORDER
        .iter()
        .map(|label| {
            let (flows, bytes) = counts.get(label).copied().unwrap_or((0, 0));
            FrequencyBucket {
                label: (*label).to_owned(),
                flows,
                bytes,
                share: flows as f32 / total,
            }
        })
        .collect()
}

/// Minimal per-device context passed into autonomous pattern analysis.
#[derive(Clone, Debug)]
pub struct DeviceContext {
    pub ip: Ipv4Addr,
    pub name: String,
    pub device_type: String,
    pub owner_hint: Option<String>,
    pub is_local: bool,
}

struct SeriesState {
    first_seen: f64,
    last_seen: f64,
    hosts: BTreeSet<String>,
    seen_flows: HashMap<u64, f64>,
    arrivals: VecDeque<f64>,
    rate_hist: VecDeque<(i64, f32)>,
}

/// Bounded tracker for rolling per-(device, service-owner) traffic patterns.
pub struct PatternTracker {
    series: HashMap<(Ipv4Addr, String), SeriesState>,
    last_iface_counters: HashMap<String, (f64, u64, u64)>,
}

impl Default for PatternTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl PatternTracker {
    pub fn new() -> Self {
        Self {
            series: HashMap::new(),
            last_iface_counters: HashMap::new(),
        }
    }

    /// Record a flow for bounded per-(device, service) tracking.
    /// `flow_id` deduplicates refreshes so one persistent connection
    /// is never counted as repeated arrivals.
    pub fn observe_flow(
        &mut self,
        flow_id: u64,
        device_ip: Ipv4Addr,
        host: &str,
        first_seen: f64,
        now: f64,
        rate_mbps: f32,
    ) {
        let info = match identify_service(host) {
            Some(s) => s,
            None => return,
        };
        self.observe_flow_owner(flow_id, device_ip, info.owner, host, first_seen, now);
        let _ = rate_mbps;
    }

    pub fn observe_flow_owner(
        &mut self,
        flow_id: u64,
        device_ip: Ipv4Addr,
        owner: &str,
        host: &str,
        first_seen: f64,
        now: f64,
    ) {
        let key = (device_ip, owner.to_owned());
        if !self.series.contains_key(&key) && self.series.len() >= MAX_SERIES_KEYS {
            self.prune(now);
            if self.series.len() >= MAX_SERIES_KEYS {
                return;
            }
        }
        let st = self.series.entry(key).or_insert_with(|| SeriesState {
            first_seen,
            last_seen: now,
            hosts: BTreeSet::new(),
            seen_flows: HashMap::new(),
            arrivals: VecDeque::new(),
            rate_hist: VecDeque::new(),
        });
        st.first_seen = st.first_seen.min(first_seen);
        st.last_seen = st.last_seen.max(now);
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if !h.is_empty() && (st.hosts.contains(&h) || st.hosts.len() < MAX_HOSTS_PER_KEY) {
            st.hosts.insert(h);
        }
        if !st.seen_flows.contains_key(&flow_id) {
            if st.seen_flows.len() >= MAX_WINDOW_EVENTS * 4 {
                st.seen_flows.retain(|_, &mut t| now - t <= STALE_KEY_SECS);
            }
            if st.seen_flows.len() < MAX_WINDOW_EVENTS * 4 {
                st.seen_flows.insert(flow_id, first_seen);
                st.arrivals.push_back(first_seen);
                while st.arrivals.len() > MAX_WINDOW_EVENTS {
                    st.arrivals.pop_front();
                }
            }
        }
        let _ = now;
    }

    fn record_group_rate(&mut self, device_ip: Ipv4Addr, owner: &str, now: f64, total_rate_mbps: f32) {
        let key = (device_ip, owner.to_owned());
        if let Some(st) = self.series.get_mut(&key) {
            let sec = now.floor() as i64;
            if let Some((last_sec, val)) = st.rate_hist.back_mut() {
                if *last_sec == sec {
                    *val = total_rate_mbps;
                } else {
                    st.rate_hist.push_back((sec, total_rate_mbps));
                }
            } else {
                st.rate_hist.push_back((sec, total_rate_mbps));
            }
            while st.rate_hist.len() > 24 {
                st.rate_hist.pop_front();
            }
        }
    }

    pub fn prune(&mut self, now: f64) {
        self.series.retain(|_, st| {
            st.seen_flows.retain(|_, &mut t| now - t <= STALE_KEY_SECS * 4.0);
            now - st.last_seen <= STALE_KEY_SECS
        });
    }

    /// Produce prioritized, plain-English IT-admin patterns linked to Findings.
    #[allow(clippy::too_many_arguments)]
    pub fn build_patterns(
        &mut self,
        now: f64,
        devices: &[DeviceContext],
        flows: &[FlowView],
        findings: &[Finding],
        interfaces: &[InterfaceStat],
        capture_mode: &str,
        capture_iface: Option<&str>,
    ) -> Vec<NetworkPattern> {
        self.prune(now);
        let dev_map: HashMap<Ipv4Addr, &DeviceContext> = devices.iter().map(|d| (d.ip, d)).collect();
        let mut groups: HashMap<(Ipv4Addr, String), Vec<&FlowView>> = HashMap::new();
        for f in flows {
            if f.own_scan {
                continue;
            }
            let host = f.sni_host.as_deref().or(f.http_host.as_deref()).or(f.dns_name.as_deref()).unwrap_or(&f.peer_label);
            if host.is_empty() {
                continue;
            }
            if let Some(info) = identify_service(host) {
                self.observe_flow(f.id, f.device_ip, host, f.first_seen, now, f.rate_mbps);
                groups.entry((f.device_ip, info.owner.to_owned())).or_default().push(f);
            } else if let Some((dom_owner, _)) = fallback_domain_owner(host) {
                self.observe_flow_owner(f.id, f.device_ip, &dom_owner, host, f.first_seen, now);
                groups.entry((f.device_ip, dom_owner)).or_default().push(f);
            }
        }
        let visibility_note = if capture_mode == "demo" {
            "Simulated demo capture. In live mode, hostnames come from passive TLS SNI, HTTP Host, and DNS only (no encrypted HTTPS paths)."
        } else {
            "Observed passively from TLS SNI, HTTP Host, and DNS metadata only (encrypted HTTPS URL paths are never visible)."
        };
        let mut out: Vec<NetworkPattern> = Vec::new();
        for ((ip, owner), gflows) in groups {
            let dev = match dev_map.get(&ip) {
                Some(d) => *d,
                None => continue,
            };
            let _st = self.series.get(&(ip, owner.clone()));
            let mut host_set: BTreeSet<String> = BTreeSet::new();
            let mut bytes = 0u64;
            let mut rate = 0.0f32;
            let mut first = now;
            let mut last = 0.0f64;
            let mut sample_info: Option<ServiceInfo> = None;
            let mut rhythms: HashMap<&str, u32> = HashMap::new();
            for f in &gflows {
                let h = f.sni_host.as_deref().or(f.http_host.as_deref()).or(f.dns_name.as_deref()).unwrap_or(&f.peer_label);
                if !h.is_empty() && host_set.len() < MAX_HOSTS_PER_KEY {
                    host_set.insert(h.trim_end_matches('.').to_ascii_lowercase());
                }
                if sample_info.is_none() {
                    sample_info = identify_service(h);
                }
                bytes += f.bytes;
                if f.last_seen >= now - 60.0 {
                    rate += f.rate_mbps;
                }
                first = first.min(f.first_seen);
                last = last.max(f.last_seen);
                *rhythms.entry(f.rhythm.as_str()).or_insert(0) += 1;
            }
            let info = sample_info.unwrap_or(ServiceInfo {
                owner: "External domain",
                category: "external",
                role: "External domain (passive metadata)",
                update_like: false,
                iot_like: false,
            });
            self.record_group_rate(ip, &owner, now, rate);
            let st = self.series.get(&(ip, owner.clone()));
            let (arrivals_in_win, interval_cv) = match st {
                Some(s) => {
                    let mut win: Vec<f64> = s.arrivals.iter().copied().filter(|&t| now - t <= PATTERN_WINDOW_SECS).collect();
                    win.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                    let cv = if win.len() >= 4 {
                        let mut gaps = Vec::with_capacity(win.len() - 1);
                        for w in win.windows(2) {
                            let dt = (w[1] - w[0]).max(0.0);
                            if dt > 0.001 { gaps.push(dt); }
                        }
                        if gaps.len() >= 3 {
                            let mean = gaps.iter().sum::<f64>() / gaps.len() as f64;
                            let var = gaps.iter().map(|g| (g - mean).powi(2)).sum::<f64>() / (gaps.len() - 1) as f64;
                            Some((var.sqrt() / mean.max(0.001)) as f32)
                        } else { None }
                    } else { None };
                    (win.len() as u32, cv)
                }
                None => (gflows.len() as u32, None),
            };
            // Emit only meaningful patterns: repeated arrivals, high rate, update bursts, beacons, or linked findings.
            let linked = findings.iter().find(|fi| fi.device_ip == Some(ip) && fi.resolved_at.is_none() && (info.category == "external" || (info.iot_like && fi.category == "beacon")));
            let win_mins = (PATTERN_WINDOW_SECS / 60.0) as f32;
            let flows_per_min = arrivals_in_win as f32 / win_mins;
            let interesting = arrivals_in_win >= 4 || rate >= 1.5 || bytes >= 5_000_000 || (info.update_like && arrivals_in_win >= 3) || linked.is_some();
            if !interesting {
                continue;
            }
            let dominant_rhythm = rhythms
                .into_iter()
                .filter(|(k, _)| !k.is_empty())
                .max_by_key(|(_, c)| *c)
                .map(|(k, _)| k.to_owned())
                .unwrap_or_else(|| {
                    if let Some(c) = interval_cv {
                        if c <= 0.25 { "periodic" } else { "bursty" }
                    } else if rate >= 1.5 { "streaming" } else { "bursty" }
                    .to_owned()
                });
            let hosts: Vec<String> = host_set.into_iter().collect();
            let host_preview = hosts.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
            let who = match &dev.owner_hint {
                Some(h) => format!("{} (possible owner: {h})", dev.name),
                None => dev.name.clone(),
            };
            let (kind, sev, why, action, note) = if linked.is_some_and(|fi| fi.category == "exfil" || fi.category == "dns" || fi.category == "beacon") {
                let fi = linked.unwrap();
                (
                    "risk".to_owned(),
                    fi.severity,
                    fi.meaning.clone(),
                    fi.advice.clone(),
                    if arrivals_in_win > 0 {
                        format!("Hi — we noticed unusual traffic from {} ({}) toward {} ({:.1} Mbps, {} flows in 3 min). Is this expected?", dev.name, ip, host_preview, rate, arrivals_in_win)
                    } else {
                        format!("Hi — we noticed sustained unusual traffic from {} ({}) toward {} ({:.1} Mbps). Is this expected?", dev.name, ip, host_preview, rate)
                    },
                )
            } else if info.update_like && arrivals_in_win >= 3 {
                (
                    "update-burst".to_owned(),
                    if rate >= 5.0 || arrivals_in_win >= 8 { Severity::Medium } else { Severity::Low },
                    format!("{owner} update/CDN hosts often open repeated TLS connections during OS, firmware, or app updates — or when a stuck updater retries."),
                    format!("Check with the user of {} whether an update is running or stuck; schedule large updates off-peak if this slows the link.", dev.name),
                    format!("Hi — {} ({}) opened {} recent connections to {} ({}) at {:.1} Mbps. Are you running an update, or did an app get stuck retrying?", dev.name, ip, arrivals_in_win, host_preview, info.role, rate),
                )
            } else if dominant_rhythm == "beacon" || interval_cv.is_some_and(|c| c <= 0.25 && arrivals_in_win >= 5) {
                (
                    "periodic".to_owned(),
                    if info.iot_like { Severity::Info } else { Severity::Low },
                    "Very steady arrival intervals indicate automated polling, telemetry keepalives, or a scheduled sync rather than interactive browsing.".to_owned(),
                    format!("Confirm that {} should be checking in with {} on a fixed schedule.", dev.name, info.owner),
                    format!("Hi — {} ({}) is checking in periodically with {} ({} flows / 3 min). Can you confirm which app or service owns this?", dev.name, ip, host_preview, arrivals_in_win),
                )
            } else if rate >= 3.0 {
                (
                    "heavy-use".to_owned(),
                    if rate >= 15.0 { Severity::Medium } else { Severity::Info },
                    format!("Sustained {} bandwidth can crowd shared Wi-Fi or WAN uplinks if other users report lag.", info.category),
                    format!("Check whether {} is driving a shared link bottleneck before throttling or asking the user to pause.", dev.name),
                    format!("Hi — {} ({}) is currently using {:.1} Mbps to {}. Let us know if it's a large transfer so we can avoid slowing everyone else.", dev.name, ip, rate, host_preview),
                )
            } else {
                (
                    "repeat-service".to_owned(),
                    Severity::Info,
                    format!("Repeated connections to {} ({}) stand out compared to normal background chatter.", info.owner, info.role),
                    format!("Verify this traffic on {} if users notice slowdowns or unexpected activity.", dev.name),
                    format!("Hi — {} ({}) opened {} recent flows to {}. Does everything look normal on your device?", dev.name, ip, arrivals_in_win, host_preview),
                )
            };
            let summary = if arrivals_in_win > 0 {
                format!(
                    "{who} opened {arrivals_in_win} distinct flow(s) in 3 min ({flows_per_min:.1}/min) to {host_preview} — {} ({:.1} Mbps, {}).",
                    info.role, rate, dominant_rhythm
                )
            } else {
                let active_n = gflows.len();
                format!(
                    "{who} holds {active_n} active long-lived flow(s) to {host_preview} — {} ({:.1} Mbps, {}).",
                    info.role, rate, dominant_rhythm
                )
            };
            let trend = st
                .map(|s| s.rate_hist.iter().map(|(_, v)| *v).collect())
                .unwrap_or_default();
            let confidence = (0.55 + (arrivals_in_win.min(10) as f32 * 0.035) + if interval_cv.is_some() { 0.08 } else { 0.0 }).min(0.96);
            out.push(NetworkPattern {
                id: format!("pat:{ip}:{}", owner.to_ascii_lowercase().replace(' ', "-")),
                severity: sev,
                kind,
                device_ip: ip,
                device_name: dev.name.clone(),
                device_type: dev.device_type.clone(),
                owner_hint: dev.owner_hint.clone(),
                service_owner: owner,
                service_role: info.role.to_owned(),
                observed_hosts: hosts,
                flow_count: arrivals_in_win,
                requests_per_min: flows_per_min,
                bytes,
                rate_mbps: rate,
                rhythm: dominant_rhythm,
                interval_cv,
                confidence,
                summary,
                why_it_matters: why,
                admin_action: action,
                contact_note: note,
                visibility_note: visibility_note.to_owned(),
                finding_id: linked.map(|fi| fi.id.clone()),
                trend,
                first_seen: first,
                last_seen: last,
            });
        }
        // Correlate ONLY interval deltas on interface counters; only blame a
        // monitored device when the bottleneck is on the matching capture iface.
        let total_rate: f32 = flows.iter().filter(|f| f.last_seen >= now - 60.0).map(|f| f.rate_mbps).sum();
        let top_talker = flows
            .iter()
            .filter(|f| !f.own_scan && f.last_seen >= now - 60.0)
            .fold(HashMap::<Ipv4Addr, f32>::new(), |mut acc, f| {
                *acc.entry(f.device_ip).or_insert(0.0) += f.rate_mbps;
                acc
            })
            .into_iter()
            .max_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
        for iface in interfaces {
            if !iface.is_up || iface.is_loopback {
                continue;
            }
            let drops_total = iface.rx_dropped + iface.tx_dropped;
            let errs_total = iface.rx_errors + iface.tx_errors;
            let Some((prev_t, prev_drops, prev_errs)) = self.last_iface_counters.insert(iface.name.clone(), (now, drops_total, errs_total)) else {
                // First sample establishes baseline only; never treat lifetime counters as current congestion.
                continue;
            };
            let dt = (now - prev_t).max(0.001);
            let delta_drops = drops_total.saturating_sub(prev_drops);
            let delta_errs = errs_total.saturating_sub(prev_errs);
            let is_capture_iface = capture_iface.is_some_and(|c| c == iface.name);
            let link_cap = iface.speed_mbps.filter(|&s| s > 0).map(|s| s as f32);
            let saturated = is_capture_iface && link_cap.is_some_and(|cap| total_rate / cap >= 0.70);
            if delta_drops >= 10 || delta_errs >= 5 || saturated {
                let (tip, tname, ttype, thint, share) = if is_capture_iface {
                    match top_talker.and_then(|(ip, r)| dev_map.get(&ip).copied().map(|d| (d, r))) {
                        Some((d, r)) => (d.ip, d.name.clone(), d.device_type.clone(), d.owner_hint.clone(), r),
                        None => (Ipv4Addr::UNSPECIFIED, iface.name.clone(), "interface".to_owned(), None, 0.0),
                    }
                } else {
                    (Ipv4Addr::UNSPECIFIED, iface.name.clone(), "interface".to_owned(), None, 0.0)
                };
                let summary = if is_capture_iface {
                    format!(
                        "Interface {} saw +{} drops, +{} errors over {:.0}s with {:.1} Mbps active traffic{}; top talker: {} ({:.1} Mbps).",
                        iface.name, delta_drops, delta_errs, dt, total_rate,
                        link_cap.map(|c| format!(" / {c:.0} Mbps link")).unwrap_or_default(),
                        tname, share
                    )
                } else {
                    format!(
                        "Unrelated interface {} saw +{} drops, +{} errors over {:.0}s (not correlated with capture-interface devices).",
                        iface.name, delta_drops, delta_errs, dt
                    )
                };
                out.push(NetworkPattern {
                    id: format!("bottleneck:{}", iface.name),
                    severity: if delta_errs >= 5 || saturated { Severity::High } else { Severity::Medium },
                    kind: "bottleneck".to_owned(),
                    device_ip: tip,
                    device_name: tname.clone(),
                    device_type: ttype,
                    owner_hint: thint,
                    service_owner: format!("Interface {}", iface.name),
                    service_role: "Link health & congestion".to_owned(),
                    observed_hosts: vec![iface.name.clone()],
                    flow_count: 1,
                    requests_per_min: 0.0,
                    bytes: iface.rx_bytes + iface.tx_bytes,
                    rate_mbps: if is_capture_iface { share.max(total_rate) } else { 0.0 },
                    rhythm: "streaming".to_owned(),
                    interval_cv: None,
                    confidence: if is_capture_iface { 0.85 } else { 0.65 },
                    summary,
                    why_it_matters: "Rising packet drops, interface errors, or high link saturation over the active interval cause lag and retransmissions.".to_owned(),
                    admin_action: if is_capture_iface {
                        format!("Inspect cabling, Wi-Fi signal, or duplex on {}, and confirm whether {} is saturating the link.", iface.name, tname)
                    } else {
                        format!("Inspect {} directly; its traffic is not monitored by the current capture interface.", iface.name)
                    },
                    contact_note: if is_capture_iface {
                        format!("Hi — we're seeing rising drops/congestion on {} (+{} drops in {:.0}s) while {} is pushing {:.1} Mbps. Are you running a heavy transfer?", iface.name, delta_drops, dt, tname, share)
                    } else {
                        format!("Heads up: interface {} logged +{} drops / +{} errors in {:.0}s.", iface.name, delta_drops, delta_errs, dt)
                    },
                    visibility_note: iface.visibility_note.clone(),
                    finding_id: None,
                    trend: Vec::new(),
                    first_seen: now,
                    last_seen: now,
                });
            }
        }
        out.sort_by(|a, b| {
            b.severity.rank().cmp(&a.severity.rank())
                .then_with(|| b.rate_mbps.partial_cmp(&a.rate_mbps).unwrap_or(std::cmp::Ordering::Equal))
                .then_with(|| b.flow_count.cmp(&a.flow_count))
        });
        out.truncate(32);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_suffix_wins_for_service_rules() {
        let sw = identify_service("swscan.apple.com").unwrap();
        assert_eq!(sw.owner, "Apple");
        assert_eq!(sw.category, "update");
        assert!(sw.update_like);
        let sub = identify_service("foo.swscan.apple.com").unwrap();
        assert_eq!(sub.role, sw.role);
        assert!(identify_service("notapple.com").is_none());
    }

    #[test]
    fn persistent_flow_refresh_does_not_inflate_arrivals() {
        let mut tracker = PatternTracker::new();
        let ip = Ipv4Addr::new(192, 168, 1, 50);
        let dev = vec![DeviceContext {
            ip,
            name: "joes-asus-laptop".to_owned(),
            device_type: "laptop/pc".to_owned(),
            owner_hint: owner_hint_from_hostname(Some("joes-asus-laptop")),
            is_local: false,
        }];
        let mut flow = FlowView {
            id: 42,
            device_ip: ip,
            sni_host: Some("swscan.apple.com".to_owned()),
            first_seen: 100.0,
            last_seen: 100.0,
            rate_mbps: 0.4,
            bytes: 20_000,
            rhythm: "interactive".to_owned(),
            ..Default::default()
        };
        let mut last = Vec::new();
        for i in 0..60 {
            flow.last_seen = 100.0 + i as f64;
            last = tracker.build_patterns(flow.last_seen, &dev, &[flow.clone()], &[], &[], "live", Some("eth0"));
        }
        assert!(last.is_empty(), "one refreshed flow must not emit arrival pattern: {last:?}");

        let distinct: Vec<FlowView> = (0..12)
            .map(|i| FlowView {
                id: 100 + i,
                device_ip: ip,
                sni_host: Some("swscan.apple.com".to_owned()),
                first_seen: 100.0 + i as f64 * 10.0,
                last_seen: 215.0,
                rate_mbps: 0.8,
                bytes: 500_000,
                rhythm: "periodic".to_owned(),
                ..Default::default()
            })
            .collect();
        let out = tracker.build_patterns(215.0, &dev, &distinct, &[], &[], "live", Some("eth0"));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, "update-burst");
        // 1 persistent flow (60 refreshes counted once) + 12 distinct flows = 13.
        assert_eq!(out[0].flow_count, 13);
        assert!(out[0].owner_hint.as_deref().unwrap().contains("Joe"));
    }

    #[test]
    fn bottleneck_uses_deltas_and_capture_iface_only() {
        let mut tracker = PatternTracker::new();
        let ip = Ipv4Addr::new(192, 168, 1, 20);
        let dev = vec![DeviceContext {
            ip,
            name: "backup-host".to_owned(),
            device_type: "nas/server".to_owned(),
            owner_hint: None,
            is_local: false,
        }];
        let flows = vec![FlowView {
            id: 7,
            device_ip: ip,
            rate_mbps: 80.0,
            last_seen: 100.0,
            first_seen: 50.0,
            ..Default::default()
        }];
        let mut ifaces = vec![
            InterfaceStat {
                name: "eth0".to_owned(),
                is_up: true,
                speed_mbps: Some(100),
                rx_dropped: 5000,
                ..Default::default()
            },
            InterfaceStat {
                name: "docker0".to_owned(),
                is_up: true,
                speed_mbps: Some(1000),
                rx_errors: 2,
                ..Default::default()
            },
        ];
        // Baseline establishes counters; lifetime drops must not alert.
        let base = tracker.build_patterns(100.0, &dev, &flows, &[], &ifaces, "live", Some("eth0"));
        assert!(base.is_empty());
        // Unrelated interface gains errors; must NOT blame backup-host.
        ifaces[1].rx_errors += 15;
        let p1 = tracker.build_patterns(110.0, &dev, &flows, &[], &ifaces, "live", Some("eth0"));
        let d0 = p1.iter().find(|p| p.id == "bottleneck:docker0").expect("docker0 alert");
        assert_eq!(d0.device_ip, Ipv4Addr::UNSPECIFIED);
        assert!(d0.summary.contains("+15 errors"));
        assert!(d0.summary.contains("10s"));
        // Capture interface has unchanged historical drops (0 delta) + high utilization.
        ifaces[0].rx_dropped += 25;
        let p2 = tracker.build_patterns(120.0, &dev, &flows, &[], &ifaces, "live", Some("eth0"));
        let e0 = p2.iter().find(|p| p.id == "bottleneck:eth0").expect("eth0 alert");
        assert_eq!(e0.device_ip, ip);
        assert!(e0.summary.contains("+25 drops"));
        assert!(e0.summary.contains("10s"));
    }

    #[test]
    fn unsorted_arrivals_and_concurrent_rates_compute_accurately() {
        let mut tracker = PatternTracker::new();
        let ip = Ipv4Addr::new(192, 168, 1, 55);
        let dev = vec![DeviceContext {
            ip,
            name: "sensor-01".to_owned(),
            device_type: "iot".to_owned(),
            owner_hint: None,
            is_local: false,
        }];
        // Deliberately pass flows out of chronological order; sorted gaps are all 20s -> CV ~ 0.
        let flows = vec![
            FlowView {
                id: 3,
                device_ip: ip,
                sni_host: Some("mqtt.example.org".to_owned()),
                first_seen: 140.0,
                last_seen: 180.0,
                rate_mbps: 1.5,
                bytes: 2_000_000,
                rhythm: "periodic".to_owned(),
                ..Default::default()
            },
            FlowView {
                id: 1,
                device_ip: ip,
                sni_host: Some("mqtt.example.org".to_owned()),
                first_seen: 100.0,
                last_seen: 180.0,
                rate_mbps: 1.0,
                bytes: 2_000_000,
                rhythm: "periodic".to_owned(),
                ..Default::default()
            },
            FlowView {
                id: 4,
                device_ip: ip,
                sni_host: Some("mqtt.example.org".to_owned()),
                first_seen: 160.0,
                last_seen: 180.0,
                rate_mbps: 0.5,
                bytes: 2_000_000,
                rhythm: "periodic".to_owned(),
                ..Default::default()
            },
            FlowView {
                id: 2,
                device_ip: ip,
                sni_host: Some("mqtt.example.org".to_owned()),
                first_seen: 120.0,
                last_seen: 180.0,
                rate_mbps: 0.8,
                bytes: 2_000_000,
                rhythm: "periodic".to_owned(),
                ..Default::default()
            },
        ];
        let out = tracker.build_patterns(180.0, &dev, &flows, &[], &[], "live", Some("eth0"));
        assert_eq!(out.len(), 1);
        let p = &out[0];
        assert!(p.interval_cv.expect("cv") < 0.01, "expected ~0 CV, got {:?}", p.interval_cv);
        // Trend records summed concurrent rate (1.5 + 1.0 + 0.5 + 0.8 = 3.8), not single-flow max.
        assert!((p.trend[0] - 3.8).abs() < 0.01, "trend={:?}", p.trend);
    }

    #[test]
    fn fallback_domain_owner_rejects_ip_and_port_literals() {
        assert!(fallback_domain_owner("45.33.12.88:4444").is_none());
        assert!(fallback_domain_owner("192.168.140.201").is_none());
        assert!(fallback_domain_owner("[2001:db8::1]:443").is_none());
        assert!(fallback_domain_owner("2001:db8::1").is_none());
        assert_eq!(
            fallback_domain_owner("cdn.dropzone.example:443").map(|(d, _)| d),
            Some("dropzone.example".to_owned())
        );
    }
}
