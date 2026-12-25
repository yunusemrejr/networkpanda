//! Stateful analysis engine: turns decoded packets and scan reports into the
//! `Snapshot` consumed by the GUI and JSON output.

use crate::ffi::{self, AnomalyDetector, DeviceObs, FlowFeatures, MlEngine, Packet};
use crate::model::*;
use crate::patterns::{self, DeviceContext, PatternTracker};
use crate::telemetry::{self, TelemetryTracker};
use crate::scanner::{self, InterfaceInfo, ScanReport};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::Ipv4Addr;
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Network context
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct NetworkContext {
    pub interfaces: Vec<InterfaceInfo>,
    pub local_ips: Vec<Ipv4Addr>,
    /// (network, prefix_len) for every up, non-loopback IPv4 subnet.
    pub subnets: Vec<(Ipv4Addr, u8)>,
    pub gateway: Option<Ipv4Addr>,
    pub hostname: String,
    pub local_mac: Option<[u8; 6]>,
}

fn prefix_len(mask: Ipv4Addr) -> u8 {
    u32::from(mask).count_ones().min(32) as u8
}

fn network_of(ip: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix.min(32))
    };
    Ipv4Addr::from(u32::from(ip) & mask)
}

impl NetworkContext {
    pub fn from_system(extra_cidrs: &[String]) -> Self {
        let interfaces = scanner::list_interfaces();
        let gateway = scanner::default_gateway();
        let mut local_ips = Vec::new();
        let mut subnets = Vec::new();
        let mut local_mac = None;
        for iface in &interfaces {
            for (idx, ip) in iface.ipv4.iter().enumerate() {
                local_ips.push(*ip);
                if iface.is_up && !iface.is_loopback {
                    let mask = iface
                        .netmask
                        .get(idx)
                        .copied()
                        .unwrap_or(Ipv4Addr::new(255, 255, 255, 255));
                    let prefix = prefix_len(mask);
                    if prefix < 31 {
                        let net = network_of(*ip, prefix);
                        if !subnets.contains(&(net, prefix)) {
                            subnets.push((net, prefix));
                        }
                    }
                    if local_mac.is_none() {
                        local_mac = iface.mac;
                    }
                }
            }
        }
        for cidr in extra_cidrs {
            if let Some((net, prefix)) = scanner::parse_cidr(cidr) {
                if !subnets.contains(&(net, prefix)) {
                    subnets.push((net, prefix));
                }
            }
        }
        let hostname = std::fs::read_to_string("/etc/hostname")
            .ok()
            .map(|s| s.trim().lines().next().unwrap_or("").to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "this-pc".to_owned());
        Self {
            interfaces,
            local_ips,
            subnets,
            gateway,
            hostname,
            local_mac,
        }
    }

    pub fn is_local_ip(&self, ip: Ipv4Addr) -> bool {
        self.local_ips.contains(&ip)
    }

    /// True when `ip` belongs to any monitored local subnet.
    pub fn is_lan_ip(&self, ip: Ipv4Addr) -> bool {
        if self.is_local_ip(ip) {
            return true;
        }
        let raw = u32::from(ip);
        self.subnets.iter().any(|(net, prefix)| {
            let mask = if *prefix == 0 {
                0u32
            } else {
                !0u32 << (32 - (*prefix).min(32))
            };
            (raw & mask) == u32::from(*net)
        })
    }

    pub fn is_local_or_lan(&self, ip: Ipv4Addr) -> bool {
        self.is_lan_ip(ip)
    }

    pub fn primary_local_ip(&self) -> Option<Ipv4Addr> {
        if let Some(gw) = self.gateway {
            let gw_raw = u32::from(gw);
            for iface in &self.interfaces {
                if !iface.is_up || iface.is_loopback {
                    continue;
                }
                for (idx, ip) in iface.ipv4.iter().enumerate() {
                    if *ip == Ipv4Addr::UNSPECIFIED || ip.is_link_local() {
                        continue;
                    }
                    let mask = iface
                        .netmask
                        .get(idx)
                        .copied()
                        .unwrap_or(Ipv4Addr::new(255, 255, 255, 255));
                    let m = u32::from(mask);
                    if (u32::from(*ip) & m) == (gw_raw & m) {
                        return Some(*ip);
                    }
                }
            }
        }
        let mut fallback = None;
        for iface in &self.interfaces {
            if !iface.is_up || iface.is_loopback {
                continue;
            }
            let virtual_iface = [
                "docker",
                "veth",
                "br-",
                "virbr",
                "lxc",
                "cni",
                "tailscale",
                "wg",
                "tun",
                "tap",
            ]
            .iter()
            .any(|p| iface.name.starts_with(p));
            for ip in &iface.ipv4 {
                if *ip == Ipv4Addr::UNSPECIFIED || ip.is_link_local() {
                    continue;
                }
                if !virtual_iface {
                    return Some(*ip);
                }
                if fallback.is_none() {
                    fallback = Some(*ip);
                }
            }
        }
        fallback.or_else(|| {
            self.local_ips
                .iter()
                .copied()
                .find(|ip| !ip.is_loopback() && !ip.is_link_local())
                .or_else(|| self.local_ips.first().copied())
        })
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn wall_unix() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn mac_to_string(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn parse_mac_string(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

fn mac_is_zero(mac: &[u8; 6]) -> bool {
    mac.iter().all(|b| *b == 0)
}

fn mac_is_multicast(mac: &[u8; 6]) -> bool {
    mac[0] & 0x01 != 0
}

fn dns_entropy(name: &str) -> f32 {
    if name.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    let mut total = 0u32;
    for b in name.bytes() {
        counts[b as usize] += 1;
        total += 1;
    }
    let inv = 1.0 / total as f32;
    let mut h = 0.0f32;
    for &c in counts.iter() {
        if c > 0 {
            let p = c as f32 * inv;
            h -= p * p.log2();
        }
    }
    h.clamp(0.0, 8.0)
}

fn tls_version_label(v: u16) -> Option<String> {
    if v == 0 {
        return None;
    }
    Some(
        match v {
            0x0304 => "TLS 1.3",
            0x0303 => "TLS 1.2",
            0x0302 => "TLS 1.1",
            0x0301 => "TLS 1.0",
            0x0300 => "SSL 3.0",
            _ => return None,
        }
        .to_owned(),
    )
}

fn tls_version_float(v: u16) -> f32 {
    if v == 0 {
        return 0.0;
    }
    let major = ((v >> 8) & 0xff) as f32;
    let minor = (v & 0xff) as f32 / 10.0;
    major + minor
}

fn is_server_port(p: u16) -> bool {
    p < 1024
        || matches!(
            p,
            1433 | 1521
                | 1883
                | 2049
                | 3074
                | 3306
                | 3389
                | 5000
                | 5001
                | 5353
                | 5432
                | 554
                | 5900
                | 6379
                | 8008
                | 8009
                | 8080
                | 8443
                | 8883
                | 9000
                | 9090
                | 9100
                | 9303
        )
}

fn short_flow_label(class_id: usize) -> &'static str {
    const LABELS: [&str; ffi::NP_FLOW_CLASS_COUNT] = [
        "unknown",
        "web",
        "http",
        "dns",
        "ssh",
        "remote",
        "file-transfer",
        "streaming",
        "voip",
        "gaming",
        "chat",
        "p2p",
        "scanning",
        "iot",
        "email",
    ];
    LABELS.get(class_id).copied().unwrap_or("unknown")
}

fn fmt_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let units = ["KB", "MB", "GB", "TB"];
    let mut value = bytes as f64 / KIB;
    let mut idx = 0;
    while value >= 1024.0 && idx + 1 < units.len() {
        value /= 1024.0;
        idx += 1;
    }
    format!("{value:.1} {}", units[idx])
}

// ---------------------------------------------------------------------------
// Flows and devices
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FlowKey {
    proto: u8,
    a_ip: Ipv4Addr,
    a_port: u16,
    b_ip: Ipv4Addr,
    b_port: u16,
}

impl FlowKey {
    fn new(proto: u8, src_ip: Ipv4Addr, src_port: u16, dst_ip: Ipv4Addr, dst_port: u16) -> Self {
        let a = (u32::from(src_ip), src_port);
        let b = (u32::from(dst_ip), dst_port);
        if a <= b {
            Self {
                proto,
                a_ip: src_ip,
                a_port: src_port,
                b_ip: dst_ip,
                b_port: dst_port,
            }
        } else {
            Self {
                proto,
                a_ip: dst_ip,
                a_port: dst_port,
                b_ip: src_ip,
                b_port: src_port,
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct FlowKey6 {
    proto: u8,
    a: u128,
    a_port: u16,
    b: u128,
    b_port: u16,
}

impl FlowKey6 {
    fn new(proto: u8, src: [u8; 16], src_port: u16, dst: [u8; 16], dst_port: u16) -> Self {
        let sa = u128::from_be_bytes(src);
        let da = u128::from_be_bytes(dst);
        if (sa, src_port) <= (da, dst_port) {
            Self { proto, a: sa, a_port: src_port, b: da, b_port: dst_port }
        } else {
            Self { proto, a: da, a_port: dst_port, b: sa, b_port: src_port }
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Ipv6FlowCount {
    packets: u64,
    bytes: u64,
    first_ts: f64,
    last_ts: f64,
}

#[derive(Clone, Copy)]
struct AgeKey {
    ts: f64,
    bytes: u64,
    key: FlowKey6,
}

impl Ord for AgeKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.ts
            .total_cmp(&other.ts)
            .then_with(|| self.bytes.cmp(&other.bytes))
            .then_with(|| self.key.cmp(&other.key))
    }
}

impl PartialOrd for AgeKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for AgeKey {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == std::cmp::Ordering::Equal
    }
}

impl Eq for AgeKey {}

const MAX_FLOWS: usize = 8000;
const FLOW_PRUNE_TARGET: usize = 6000;
const MAX_DEVICES: usize = 1024;
const MAX_MAC_ENTRIES: usize = 2048;
const MAX_STR_LEN: usize = 120;
const MAX_SERVICES_PER_DEVICE: usize = 32;
const DNS_EVENTS_CAP: usize = 512;
const OWN_SCAN_GRACE_SECS: f64 = 8.0;
const DNS_WINDOW_SECS: f64 = 120.0;
const FINDING_GRACE_SECS: f64 = 45.0;
const RESOLVED_CAP: usize = 60;
const RESOLVED_KEEP_SECS: f64 = 3600.0;
const RISK_HISTORY_CAP: usize = 60;
const RISK_SAMPLE_SECS: f64 = 5.0;

fn trim_str(s: &str) -> String {
    if s.chars().count() <= MAX_STR_LEN {
        s.to_owned()
    } else {
        s.chars().take(MAX_STR_LEN).collect()
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct DevBucket {
    down: u64,
    up: u64,
    packets: u64,
}

struct FlowState {
    id: u64,
    key: FlowKey,
    init_src_ip: Ipv4Addr,
    init_src_port: u16,
    init_dst_ip: Ipv4Addr,
    init_dst_port: u16,
    device_ip: Ipv4Addr,
    peer_ip: Ipv4Addr,
    peer_port: u16,
    direction: String,
    first_ts: f64,
    last_ts: f64,
    last_pkt_ts: f64,
    packets: u64,
    bytes: u64,
    payload_bytes: u64,
    fwd_packets: u64,
    rev_packets: u64,
    bytes_fwd: u64,
    bytes_rev: u64,
    tcp_flags_seen: u8,
    syn_seen: bool,
    synack_seen: bool,
    handshake_complete: bool,
    rst_seen: bool,
    sec_bytes: VecDeque<(i64, u64)>,
    ia_count: u32,
    ia_mean: f64,
    ia_m2: f64,
    sni_host: Option<String>,
    http_host: Option<String>,
    dns_name: Option<String>,
    ssh_banner: Option<String>,
    tls_version: u16,
    tls_cipher: u16,
    rtt_ms: Option<f32>,
    retransmits: u32,
    zero_window: u32,
    dns_qtype: u16,
    dns_queries: u32,
    dns_first_len: u16,
    dns_first_entropy: f32,
    dns_max_len: u16,
    dns_max_entropy: f32,
    dns_txt_queries: u32,
    class_id: usize,
    class_label: String,
    confidence: f32,
    last_class_ts: f64,
    last_class_packets: u64,
    last_class_sig: String,
    scan_like: bool,
    own_scan: bool,
}

impl FlowState {
    fn app_name(&self) -> Option<&str> {
        self.sni_host
            .as_deref()
            .or(self.http_host.as_deref())
            .or(self.dns_name.as_deref())
            .filter(|s| !s.is_empty())
    }

    fn app_sig(&self) -> String {
        let name = self.app_name().unwrap_or("");
        let extra = match self.dns_max_len {
            0 => "",
            _ => "dns",
        };
        format!("{}|{}|{}", name, extra, self.tls_version)
    }

    fn is_syn_only(&self) -> bool {
        self.syn_seen && !self.handshake_complete && self.rev_packets == 0
    }

    fn update_scan_like(&mut self) {
        self.scan_like =
            self.is_syn_only() || (self.class_id == 12 && self.packets <= 6 && self.bytes <= 600);
    }

    fn server_and_client_port(&self) -> (u16, u16) {
        let (sp, dp) = (self.init_src_port, self.init_dst_port);
        if is_server_port(dp) && !is_server_port(sp) {
            (dp, sp)
        } else if is_server_port(sp) && !is_server_port(dp) {
            (sp, dp)
        } else if sp > dp {
            (dp, sp)
        } else {
            (sp, dp)
        }
    }

    fn features(&self) -> FlowFeatures {
        let mut f = FlowFeatures::zeroed();
        let (server_port, client_port) = self.server_and_client_port();
        let duration = (self.last_ts - self.first_ts).max(0.0);
        let denom_dur = duration.max(0.001);
        let pkt_count = self.packets.min(u16::MAX as u64) as u16;
        let avg_pkt = if self.packets > 0 {
            self.bytes as f32 / self.packets as f32
        } else {
            0.0
        };
        let ia_cv = if self.ia_count >= 2 && self.ia_mean > 0.0 {
            let var = self.ia_m2 / self.ia_count as f64;
            (var.max(0.0).sqrt() / self.ia_mean) as f32
        } else {
            0.0
        };
        let name = self.app_name().unwrap_or("");
        let lower = name.to_ascii_lowercase();
        let known_iot = [
            "mqtt",
            "coap",
            "tasmota",
            "tuya",
            "smartthings",
            "philips",
            "hue",
            "esp",
            "broker",
            "_ipp",
            "_printer",
            "_googlecast",
            "_airplay",
            "_raop",
            "shelly",
        ];
        let known_streaming = [
            "netflix",
            "nflx",
            "youtube",
            "googlevideo",
            "spotify",
            "twitch",
            "hulu",
            "disney",
            "primevideo",
            "hbomax",
            "vimeo",
            "akamai",
        ];
        let known_chat = [
            "whatsapp",
            "telegram",
            "slack",
            "discord",
            "messenger",
            "signal",
            "push.apple",
            "fcm.googleapis",
            "teams",
        ];
        f.l4_proto = match self.key.proto {
            6 => 6,
            17 => 17,
            1 => 1,
            other => other,
        };
        f.has_tls_sni = self.sni_host.is_some() as u8;
        f.has_http_host = self.http_host.is_some() as u8;
        f.has_dns = (self.dns_queries > 0) as u8;
        f.server_port = server_port;
        f.client_port = client_port;
        f.tcp_flags_seen = self.tcp_flags_seen;
        f.handshake_complete = self.handshake_complete as u8;
        f.rst_seen = self.rst_seen as u8;
        f.has_syn_only = self.is_syn_only() as u8;
        f.pkt_count = pkt_count;
        f.ssh_banner = self.ssh_banner.is_some() as u8;
        f.has_app_name = !name.is_empty() as u8;
        f.bytes_total = self.bytes.min(u32::MAX as u64) as u32;
        f.pkts_fwd = self.fwd_packets.min(u32::MAX as u64) as u32;
        f.pkts_rev = self.rev_packets.min(u32::MAX as u64) as u32;
        f.bytes_fwd = self.bytes_fwd.min(u32::MAX as u64) as u32;
        f.bytes_rev = self.bytes_rev.min(u32::MAX as u64) as u32;
        f.payload_bytes = self.payload_bytes.min(u32::MAX as u64) as u32;
        f.duration_s = duration as f32;
        f.pkts_per_s = (self.packets as f32 / denom_dur as f32).min(1.0e9);
        f.bytes_per_s = (self.bytes as f32 / denom_dur as f32).min(1.0e12);
        f.avg_pkt_size = avg_pkt;
        f.fwd_rev_ratio = self.bytes_fwd as f32 / self.bytes_rev.max(1) as f32;
        f.payload_ratio = self.payload_bytes as f32 / self.bytes.max(1) as f32;
        f.ia_cv = if ia_cv.is_finite() { ia_cv } else { 0.0 };
        f.tls_version = tls_version_float(self.tls_version);
        f.dns_qtype = self.dns_qtype;
        f.dns_query_count = self.dns_queries.min(255) as u8;
        f.dns_name_entropy = (self.dns_max_entropy * 10.0).clamp(0.0, 80.0) as u8;
        f.dns_name_len = self.dns_max_len.min(255) as u8;
        f.app_known_iot = known_iot.iter().any(|k| lower.contains(k)) as u8;
        f.app_known_streaming = known_streaming.iter().any(|k| lower.contains(k)) as u8;
        f.app_known_chat = known_chat.iter().any(|k| lower.contains(k)) as u8;
        f
    }

    fn rate_mbps(&self, now: f64) -> f32 {
        if self.bytes == 0 {
            return 0.0;
        }
        let age = (now - self.first_ts).max(0.0);
        let cur = now.floor() as i64;
        let (bytes_in_window, span) = if age < 1.5 {
            (self.bytes as f64, age.max(0.5))
        } else {
            let sum: u64 = self
                .sec_bytes
                .iter()
                .filter(|(sec, _)| *sec >= cur - 1 && *sec <= cur)
                .map(|(_, b)| *b)
                .sum();
            (sum as f64, 2.0)
        };
        let mbps = bytes_in_window * 8.0 / span / 1_000_000.0;
        if mbps.is_finite() {
            mbps.clamp(0.0, 100_000.0) as f32
        } else {
            0.0
        }
    }
}

struct DeviceState {
    ip: Ipv4Addr,
    mac: Option<String>,
    vendor: Option<String>,
    hostname: Option<String>,
    is_gateway: bool,
    is_local: bool,
    random_mac: bool,
    discovered_by: BTreeSet<String>,
    open_ports: BTreeSet<u16>,
    services: BTreeSet<String>,
    first_seen: f64,
    last_seen: f64,
    bytes_down: u64,
    bytes_up: u64,
    packets: u64,
    buckets: BTreeMap<i64, DevBucket>,
    ttl: u8,
    device_type: String,
    type_confidence: f32,
    type_probs: Vec<(String, f32)>,
    classified_at: f64,
    class_dirty: bool,
    anomaly: Option<AnomalyDetector>,
    anomaly_score: f32,
    anomaly_peak: f32,
    dns_events: VecDeque<DnsEvent>,
    risk: f32,
    risk_delta: f32,
    risk_history: VecDeque<f32>,
    last_risk_sample: f64,
    finding_ids: Vec<String>,
    top_finding: Option<String>,
    recommendation: Option<String>,
    mac_conflict: Option<MacConflict>,
    own_scan_flows: u64,
    own_scan_last_ts: f64,
}

#[derive(Clone, Debug)]
struct MacConflict {
    old_mac: String,
    new_mac: String,
    ts: f64,
    random: bool,
}

#[derive(Clone, Copy, Debug)]
struct DnsEvent {
    t: f64,
    len: u16,
    entropy: f32,
    txt: bool,
}

impl DeviceState {
    fn new(ip: Ipv4Addr, ts: f64, seed: u32) -> Self {
        Self {
            ip,
            mac: None,
            vendor: None,
            hostname: None,
            is_gateway: false,
            is_local: false,
            random_mac: false,
            discovered_by: BTreeSet::new(),
            open_ports: BTreeSet::new(),
            services: BTreeSet::new(),
            first_seen: ts,
            last_seen: ts,
            bytes_down: 0,
            bytes_up: 0,
            packets: 0,
            buckets: BTreeMap::new(),
            ttl: 0,
            device_type: "unknown".to_owned(),
            type_confidence: 0.0,
            type_probs: Vec::new(),
            classified_at: 0.0,
            class_dirty: true,
            anomaly: AnomalyDetector::new(8, seed ^ u32::from(ip)),
            anomaly_score: 0.0,
            anomaly_peak: 0.0,
            dns_events: VecDeque::new(),
            risk: 0.0,
            risk_delta: 0.0,
            risk_history: VecDeque::new(),
            last_risk_sample: 0.0,
            finding_ids: Vec::new(),
            top_finding: None,
            recommendation: None,
            mac_conflict: None,
            own_scan_flows: 0,
            own_scan_last_ts: 0.0,
        }
    }

    fn touch(&mut self, ts: f64) {
        if ts > self.last_seen {
            self.last_seen = ts;
        }
    }

    fn add_service(&mut self, svc: &str) {
        let trimmed = trim_str(svc.trim().trim_end_matches('.'));
        if trimmed.is_empty() {
            return;
        }
        if self.services.len() >= MAX_SERVICES_PER_DEVICE && !self.services.contains(&trimmed) {
            return;
        }
        self.services.insert(trimmed);
    }

    fn set_hostname(&mut self, name: &str) {
        let trimmed = trim_str(name.trim());
        if !trimmed.is_empty() {
            self.hostname = Some(trimmed);
        }
    }

    fn prune_buckets(&mut self, now: f64) {
        let cutoff = now.floor() as i64 - 70;
        while let Some((&sec, _)) = self.buckets.iter().next() {
            if sec < cutoff {
                self.buckets.remove(&sec);
            } else {
                break;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Analyzer
// ---------------------------------------------------------------------------

pub struct Analyzer {
    ctx: NetworkContext,
    replay: bool,
    started: f64,
    wall_now: f64,
    last_pkt_ts: f64,
    seed: u32,
    ml: MlEngine,
    weak_labels: u64,
    devices: HashMap<Ipv4Addr, DeviceState>,
    mac_to_ip: HashMap<[u8; 6], Ipv4Addr>,
    flows: HashMap<FlowKey, FlowState>,
    ipv6_flows: HashMap<FlowKey6, Ipv6FlowCount>,
    ipv6_age: BTreeMap<AgeKey, ()>,
    ipv6_age_of: HashMap<FlowKey6, AgeKey>,
    next_flow_id: u64,
    global_buckets: BTreeMap<i64, DevBucket>,
    packets_seen: u64,
    bytes_seen: u64,
    packets_v6: u64,
    bytes_v6: u64,
    dropped: u64,
    findings: HashMap<String, Finding>,
    resolved_findings: VecDeque<Finding>,
    events: VecDeque<EventItem>,
    scan: ScanSummary,
    capture: CaptureInfo,
    last_tick: f64,
    last_finding_update: f64,
    last_prune: f64,
    capture_started_wall: f64,
    own_scan_active: bool,
    own_scan_started: f64,
    own_scan_until: f64,
    pattern_tracker: PatternTracker,
    class_history: VecDeque<ClassHistorySample>,
    last_class_sample: f64,
    cached_interfaces: Vec<InterfaceStat>,
    last_iface_poll: f64,
    telemetry: TelemetryTracker,
}

impl Analyzer {
    pub fn ml_is_null(&self) -> bool {
        self.ml.is_null()
    }

    /// Record one local-only gateway & system DNS resolver probe round.
    pub fn record_probe_round(
        &mut self,
        gateway_ip: Option<Ipv4Addr>,
        gateway_rtt_ms: Option<f32>,
        resolvers: &[(Ipv4Addr, Option<f32>)],
    ) {
        let now = self.clock_now();
        self.telemetry
            .record_probe_round(now, gateway_ip, gateway_rtt_ms, resolvers);
    }

    /// Update autonomous runtime metadata (capture backend, fallback reason, rescan countdown).
    pub fn update_autonomous_status(
        &mut self,
        capture_backend: &str,
        fallback_reason: Option<String>,
        auto_scan_interval_secs: u64,
        next_scan_in_secs: Option<u64>,
    ) {
        self.telemetry.autonomous.enabled = true;
        self.telemetry.autonomous.capture_backend = capture_backend.to_owned();
        self.telemetry.autonomous.capture_fallback_reason = fallback_reason;
        self.telemetry.autonomous.auto_scan_interval_secs = auto_scan_interval_secs;
        self.telemetry.autonomous.next_scan_in_secs = next_scan_in_secs;
    }

    pub fn new(ctx: NetworkContext, replay: bool, seed: u32) -> Self {
        let now = wall_unix();
        let ml = MlEngine::new(seed)
            .or_else(|| MlEngine::new(1))
            .unwrap_or_else(MlEngine::null);
        let mut a = Self {
            ctx,
            replay,
            started: now,
            wall_now: now,
            last_pkt_ts: 0.0,
            seed,
            ml,
            weak_labels: 0,
            devices: HashMap::new(),
            mac_to_ip: HashMap::new(),
            flows: HashMap::new(),
            ipv6_flows: HashMap::new(),
            ipv6_age: BTreeMap::new(),
            ipv6_age_of: HashMap::new(),
            next_flow_id: 1,
            global_buckets: BTreeMap::new(),
            packets_seen: 0,
            bytes_seen: 0,
            packets_v6: 0,
            bytes_v6: 0,
            dropped: 0,
            findings: HashMap::new(),
            resolved_findings: VecDeque::new(),
            events: VecDeque::new(),
            scan: ScanSummary {
                state: "idle".to_owned(),
                ..Default::default()
            },
            capture: CaptureInfo {
                mode: if replay { "replay" } else { "live" }.to_owned(),
                link: if replay {
                    "pcap".to_owned()
                } else {
                    String::new()
                },
                running: true,
                ..Default::default()
            },
            last_tick: 0.0,
            last_finding_update: 0.0,
            last_prune: 0.0,
            capture_started_wall: now,
            own_scan_active: false,
            own_scan_started: 0.0,
            own_scan_until: 0.0,
            pattern_tracker: PatternTracker::new(),
            class_history: VecDeque::new(),
            last_class_sample: 0.0,
            cached_interfaces: Vec::new(),
            last_iface_poll: 0.0,
            telemetry: TelemetryTracker::new(),
        };
        a.telemetry.autonomous.capture_backend = if replay { "replay" } else { "live" }.to_owned();
        a.seed_initial_devices(now);
        a
    }

    fn seed_initial_devices(&mut self, now: f64) {
        let hostname = self.ctx.hostname.clone();
        let local_mac = self.ctx.local_mac;
        if let Some(ip) = self.ctx.primary_local_ip() {
            let mac_str = local_mac.as_ref().map(mac_to_string);
            let random_mac = local_mac
                .as_ref()
                .map(scanner::is_randomized_mac)
                .unwrap_or(false);
            let vendor = local_mac.as_ref().and_then(scanner::oui_vendor);
            let dev = self.ensure_device(ip, now, "this-pc");
            dev.is_local = true;
            dev.hostname = Some(hostname);
            if let Some(m) = mac_str {
                dev.mac = Some(m);
                dev.random_mac = random_mac;
                dev.vendor = vendor;
            }
            if let Some(mac) = local_mac {
                self.mac_to_ip.insert(mac, ip);
            }
        }
        if let Some(gw) = self.ctx.gateway {
            let dev = self.ensure_device(gw, now, "gateway");
            dev.is_gateway = true;
        }
    }

    pub fn context(&self) -> &NetworkContext {
        &self.ctx
    }

    pub fn set_capture_link(&mut self, link: &str, iface: Option<&str>) {
        self.capture.link = link.to_owned();
        if let Some(i) = iface {
            self.capture.iface = Some(i.to_owned());
        }
        self.capture.running = true;
        self.capture.error = None;
    }

    /// Configure capture metadata before a live or replay worker starts.
    pub fn setup_capture(&mut self, mode: &str, link: &str, iface: Option<String>, running: bool) {
        self.capture.mode = mode.to_owned();
        self.capture.link = link.to_owned();
        self.capture.iface = iface;
        self.capture.running = running;
        self.capture.error = None;
    }

    pub fn capture_running(&self) -> bool {
        self.capture.running
    }

    pub fn capture_error(&self) -> Option<&str> {
        self.capture.error.as_deref()
    }

    pub fn set_capture_error(&mut self, err: &str) {
        self.capture.running = false;
        self.capture.error = Some(err.to_owned());
    }

    pub fn mark_capture_stopped(&mut self) {
        self.capture.running = false;
        if self.replay {
            let now = self.clock_now();
            self.tick_at(now);
            self.recompute_findings(now);
        }
    }

    fn ensure_device(&mut self, ip: Ipv4Addr, ts: f64, source: &str) -> &mut DeviceState {
        if !self.devices.contains_key(&ip) && self.devices.len() >= MAX_DEVICES * 2 {
            let target = MAX_DEVICES - MAX_DEVICES / 4;
            self.evict_extra_devices(target);
        }
        let seed = self.seed;
        let dev = self
            .devices
            .entry(ip)
            .or_insert_with(|| DeviceState::new(ip, ts, seed));
        if !source.is_empty() {
            dev.discovered_by.insert(source.to_owned());
        }
        dev.touch(ts);
        dev
    }

    pub fn clock_now(&self) -> f64 {
        if self.replay && self.last_pkt_ts > 0.0 {
            self.last_pkt_ts
        } else if !self.replay {
            wall_unix().max(self.wall_now)
        } else {
            self.started
        }
    }

    fn packet_ts(&self, pkt: &Packet) -> f64 {
        if pkt.ts_ns > 0 {
            pkt.ts_ns as f64 / 1e9
        } else {
            wall_unix()
        }
    }

    fn note_l2(&mut self, ip: Ipv4Addr, mac: &[u8; 6], source: &str, ts: f64) {
        if ip.is_unspecified() || mac_is_zero(mac) || mac_is_multicast(mac) {
            return;
        }
        let mac_str = mac_to_string(mac);
        let vendor = scanner::oui_vendor(mac);
        let randomized = scanner::is_randomized_mac(mac);
        self.mac_to_ip.insert(*mac, ip);
        while self.mac_to_ip.len() > MAX_MAC_ENTRIES {
            let Some(key) = self.mac_to_ip.keys().next().copied() else {
                break;
            };
            self.mac_to_ip.remove(&key);
        }
        let dev = self.ensure_device(ip, ts, source);
        if dev.mac.is_none() {
            dev.mac = Some(mac_str);
            dev.random_mac = randomized;
        } else if dev.mac.as_deref() != Some(mac_str.as_str()) {
            let old_mac = dev.mac.clone().unwrap_or_default();
            let random = randomized || dev.random_mac;
            dev.mac_conflict = Some(MacConflict {
                old_mac,
                new_mac: mac_str.clone(),
                ts,
                random,
            });
            dev.mac = Some(mac_str);
            dev.random_mac = randomized;
        }
        if dev.vendor.is_none() {
            dev.vendor = vendor;
        }
        dev.class_dirty = true;
    }

    fn note_app_side_effects(&mut self, pkt: &Packet, src: Ipv4Addr, dst: Ipv4Addr, ts: f64) {
        match pkt.app_kind {
            ffi::NP_APP_DHCP => {
                if !pkt.app_data.is_empty() {
                    let ip = if self.ctx.is_lan_ip(src) {
                        Some(src)
                    } else {
                        self.mac_to_ip.get(&pkt.src_mac).copied()
                    };
                    if let Some(ip) = ip {
                        let dev = self.ensure_device(ip, ts, "dhcp");
                        dev.set_hostname(&pkt.app_data);
                        dev.add_service("dhcp");
                        dev.class_dirty = true;
                    }
                }
            }
            ffi::NP_APP_MDNS => {
                let ip = if self.ctx.is_lan_ip(src) {
                    src
                } else if self.ctx.is_lan_ip(dst) {
                    dst
                } else {
                    Ipv4Addr::UNSPECIFIED
                };
                if !ip.is_unspecified() {
                    let dev = self.ensure_device(ip, ts, "mdns");
                    if !pkt.app_data.is_empty() {
                        dev.add_service(&pkt.app_data);
                    }
                    if !pkt.app_extra.is_empty() && dev.hostname.is_none() {
                        let target = pkt.app_extra.trim_end_matches('.');
                        if let Some(stripped) = target.strip_suffix(".local") {
                            dev.set_hostname(stripped);
                        }
                    }
                    dev.class_dirty = true;
                }
            }
            ffi::NP_APP_SSDP => {
                if self.ctx.is_lan_ip(src) {
                    let dev = self.ensure_device(src, ts, "ssdp");
                    dev.add_service("ssdp");
                    if !pkt.app_data.is_empty() {
                        dev.add_service(&format!(
                            "ssdp:{}",
                            pkt.app_data.chars().take(24).collect::<String>()
                        ));
                    }
                    dev.class_dirty = true;
                }
            }
            ffi::NP_APP_SSH_BANNER => {
                if self.ctx.is_lan_ip(dst) && !pkt.app_data.is_empty() {
                    let dev = self.ensure_device(dst, ts, "traffic");
                    dev.add_service("ssh");
                }
            }
            ffi::NP_APP_RTSP_SERVER => {
                if self.ctx.is_lan_ip(src) {
                    let dev = self.ensure_device(src, ts, "traffic");
                    dev.add_service("rtsp");
                }
            }
            ffi::NP_APP_HTTP_SERVER
                if self.ctx.is_lan_ip(src) => {
                    let dev = self.ensure_device(src, ts, "traffic");
                    dev.add_service("http");
                }
            _ => {}
        }
    }

    fn own_scan_window(&self, ts: f64) -> bool {
        if ts < self.own_scan_started - 2.0 {
            return false;
        }
        self.own_scan_active || (self.own_scan_until > 0.0 && ts <= self.own_scan_until)
    }

    fn is_own_scan_traffic(&self, src: Ipv4Addr, dst: Ipv4Addr, ts: f64) -> bool {
        self.own_scan_window(ts)
            && self.ctx.is_local_ip(src)
            && self.ctx.is_lan_ip(dst)
            && src != dst
    }

    fn finish_own_scan(&mut self, now: f64) {
        self.own_scan_active = false;
        self.own_scan_until = now + OWN_SCAN_GRACE_SECS;
    }

    fn select_device(&self, src: Ipv4Addr, dst: Ipv4Addr) -> (Ipv4Addr, Ipv4Addr, &'static str) {
        let src_local = self.ctx.is_local_ip(src);
        let dst_local = self.ctx.is_local_ip(dst);
        let src_lan = self.ctx.is_lan_ip(src);
        let dst_lan = self.ctx.is_lan_ip(dst);
        if src_local && dst_local {
            return (src, dst, "local");
        }
        if src_local {
            return (src, dst, if dst_lan { "lan" } else { "local" });
        }
        if dst_local {
            return (dst, src, if src_lan { "lan" } else { "inbound" });
        }
        if src_lan && dst_lan {
            if Some(src) == self.ctx.gateway {
                return (dst, src, "lan");
            }
            return (src, dst, "lan");
        }
        if src_lan {
            return (src, dst, "outbound");
        }
        if dst_lan {
            return (dst, src, "inbound");
        }
        (src, dst, "outbound")
    }

    pub fn on_packet(&mut self, pkt: &Packet) {
        let ts = self.packet_ts(pkt);
        self.wall_now = wall_unix();
        if ts > self.last_pkt_ts {
            self.last_pkt_ts = ts;
        }
        let wire = pkt.wire_bytes();
        self.packets_seen = self.packets_seen.saturating_add(1);
        self.bytes_seen = self.bytes_seen.saturating_add(wire);

        if pkt.eth_type == 0x0806 && pkt.arp_op != 0 {
            if let Some(sip) = pkt.arp_src_v4() {
                if self.ctx.is_lan_ip(sip) {
                    self.note_l2(sip, &pkt.src_mac, "arp", ts);
                }
            }
        }

        if pkt.l4_proto != 0 {
            self.telemetry.observe_l4(pkt.l4_proto, wire);
        }
        if pkt.ip_version == 6 {
            // IPv6 is parsed and surfaced in dedicated IPv6 telemetry without IPv4 mapping.
            self.packets_v6 = self.packets_v6.saturating_add(1);
            self.bytes_v6 = self.bytes_v6.saturating_add(wire);
            self.track_ipv6_flow(pkt, ts, wire);
        }

        let Some(src) = pkt.src_v4() else {
            self.maybe_tick(ts);
            return;
        };
        let Some(dst) = pkt.dst_v4() else {
            self.maybe_tick(ts);
            return;
        };

        if self.ctx.is_lan_ip(src)
            && !pkt.is_broadcast
            && !pkt.is_multicast
            && !mac_is_zero(&pkt.src_mac)
            && !mac_is_multicast(&pkt.src_mac)
        {
            self.note_l2(src, &pkt.src_mac, "passive", ts);
        }

        self.note_app_side_effects(pkt, src, dst, ts);

        let is_ipv4_flow = pkt.ip_version == 4
            && !pkt.is_broadcast
            && !pkt.is_multicast
            && !dst.is_multicast()
            && !dst.is_broadcast()
            && src != Ipv4Addr::UNSPECIFIED
            && dst != Ipv4Addr::UNSPECIFIED;
        if !is_ipv4_flow {
            self.maybe_tick(ts);
            return;
        }

        let proto = pkt.l4_proto;
        let key = FlowKey::new(proto, src, pkt.src_port, dst, pkt.dst_port);
        let existed = self.flows.contains_key(&key);
        if !existed {
            if self.flows.len() >= MAX_FLOWS {
                self.evict_oldest_flows();
            }
            let (device_ip, peer_ip, direction) = self.select_device(src, dst);
            let peer_port = if peer_ip == src {
                pkt.src_port
            } else {
                pkt.dst_port
            };
            let id = self.next_flow_id;
            self.next_flow_id = self.next_flow_id.saturating_add(1);
            let own_scan = self.is_own_scan_traffic(src, dst, ts);
            let flow = FlowState {
                id,
                key,
                init_src_ip: src,
                init_src_port: pkt.src_port,
                init_dst_ip: dst,
                init_dst_port: pkt.dst_port,
                device_ip,
                peer_ip,
                peer_port,
                direction: direction.to_owned(),
                first_ts: ts,
                last_ts: ts,
                last_pkt_ts: 0.0,
                packets: 0,
                bytes: 0,
                payload_bytes: 0,
                fwd_packets: 0,
                rev_packets: 0,
                bytes_fwd: 0,
                bytes_rev: 0,
                tcp_flags_seen: 0,
                syn_seen: false,
                synack_seen: false,
                handshake_complete: false,
                rst_seen: false,
                sec_bytes: VecDeque::new(),
                ia_count: 0,
                ia_mean: 0.0,
                ia_m2: 0.0,
                sni_host: None,
                http_host: None,
                dns_name: None,
                ssh_banner: None,
                tls_version: 0,
                tls_cipher: 0,
                rtt_ms: None,
                retransmits: 0,
                zero_window: 0,
                dns_qtype: 0,
                dns_queries: 0,
                dns_first_len: 0,
                dns_first_entropy: 0.0,
                dns_max_len: 0,
                dns_max_entropy: 0.0,
                dns_txt_queries: 0,
                class_id: 0,
                class_label: "unknown".to_owned(),
                confidence: 0.0,
                last_class_ts: 0.0,
                last_class_packets: 0,
                last_class_sig: String::new(),
                scan_like: false,
                own_scan,
            };
            self.flows.insert(key, flow);
            let dev = self.ensure_device(device_ip, ts, "traffic");
            if own_scan {
                dev.own_scan_flows = dev.own_scan_flows.saturating_add(1);
                dev.own_scan_last_ts = ts;
            }
            dev.class_dirty = true;
        }

        let device_ip = self.flows.get(&key).map(|f| f.device_ip).unwrap_or(src);
        let flow_is_own_scan = self.flows.get(&key).map(|f| f.own_scan).unwrap_or(false);
        let thit = self.telemetry.observe_ipv4_packet(pkt, src, dst, ts, flow_is_own_scan);

        let classify_now = {
            let Some(flow) = self.flows.get_mut(&key) else {
                self.maybe_tick(ts);
                return;
            };
            let from_initiator = src == flow.init_src_ip
                && pkt.src_port == flow.init_src_port
                && dst == flow.init_dst_ip
                && pkt.dst_port == flow.init_dst_port;
            // Inter-arrival statistics (ignore duplicate timestamps).
            if flow.last_pkt_ts > 0.0 && ts >= flow.last_pkt_ts {
                let delta = ts - flow.last_pkt_ts;
                if delta > 0.0 {
                    flow.ia_count = flow.ia_count.saturating_add(1);
                    let n = flow.ia_count as f64;
                    let diff = delta - flow.ia_mean;
                    flow.ia_mean += diff / n;
                    flow.ia_m2 += diff * (delta - flow.ia_mean);
                }
            }
            if ts > flow.last_pkt_ts {
                flow.last_pkt_ts = ts;
            }
            if ts < flow.first_ts {
                flow.first_ts = ts;
            }
            if ts > flow.last_ts {
                flow.last_ts = ts;
            }
            flow.packets += 1;
            flow.bytes += wire;
            flow.payload_bytes += pkt.payload_len as u64;
            if from_initiator {
                flow.fwd_packets += 1;
                flow.bytes_fwd += wire;
            } else {
                flow.rev_packets += 1;
                flow.bytes_rev += wire;
            }
            flow.tcp_flags_seen |= pkt.tcp_flags;
            if proto == 6 {
                let syn = pkt.tcp_flags & ffi::TCP_SYN != 0;
                let ack = pkt.tcp_flags & ffi::TCP_ACK != 0;
                if syn && !ack {
                    flow.syn_seen = true;
                }
                if syn && ack {
                    flow.synack_seen = true;
                }
                if flow.syn_seen && flow.synack_seen {
                    flow.handshake_complete = true;
                }
                if pkt.tcp_flags & ffi::TCP_RST != 0 {
                    flow.rst_seen = true;
                }
            }
            // Per-second byte bucket for rate calculation.
            let sec = ts.floor() as i64;
            if let Some(last) = flow.sec_bytes.back_mut() {
                if last.0 == sec {
                    last.1 = last.1.saturating_add(wire);
                } else if sec > last.0 {
                    flow.sec_bytes.push_back((sec, wire));
                } else {
                    last.1 = last.1.saturating_add(wire);
                }
            } else {
                flow.sec_bytes.push_back((sec, wire));
            }
            while let Some(&(s, _)) = flow.sec_bytes.front() {
                if s < sec - 8 {
                    flow.sec_bytes.pop_front();
                } else {
                    break;
                }
            }
            if let Some(rtt) = thit.rtt_ms {
                if flow.rtt_ms.is_none() {
                    flow.rtt_ms = Some(rtt);
                }
            }
            if thit.retransmitted {
                flow.retransmits = flow.retransmits.saturating_add(1);
            }
            if thit.zero_window {
                flow.zero_window = flow.zero_window.saturating_add(1);
            }
            if pkt.tls_version != 0
                && (pkt.tls_handshake_type == 2
                    || (flow.tls_cipher == 0
                        && (flow.tls_version == 0 || pkt.tls_version > flow.tls_version)))
            {
                flow.tls_version = pkt.tls_version;
            }
            if pkt.tls_cipher != 0 {
                flow.tls_cipher = pkt.tls_cipher;
            }
            // Application-layer metadata.
            match pkt.app_kind {
                ffi::NP_APP_TLS_SNI => {
                    if !pkt.app_data.is_empty() {
                        flow.sni_host = Some(trim_str(&pkt.app_data));
                    }
                }
                ffi::NP_APP_HTTP_HOST => {
                    if !pkt.app_data.is_empty() {
                        flow.http_host = Some(trim_str(&pkt.app_data));
                    }
                }
                ffi::NP_APP_DNS_QUERY => {
                    if !pkt.app_data.is_empty() {
                        if flow.dns_name.is_none() {
                            flow.dns_name = Some(trim_str(&pkt.app_data));
                            flow.dns_qtype = pkt.dns_qtype;
                        }
                        if !pkt.dns_is_response {
                            let len = pkt.app_data.len().min(u16::MAX as usize) as u16;
                            let ent = dns_entropy(&pkt.app_data);
                            if flow.dns_queries == 0 {
                                flow.dns_first_len = len;
                                flow.dns_first_entropy = ent;
                            }
                            flow.dns_queries = flow.dns_queries.saturating_add(1);
                            if len > flow.dns_max_len {
                                flow.dns_max_len = len;
                            }
                            if ent > flow.dns_max_entropy {
                                flow.dns_max_entropy = ent;
                            }
                            if pkt.dns_qtype == 16 {
                                flow.dns_txt_queries = flow.dns_txt_queries.saturating_add(1);
                            }
                        }
                    }
                }
                ffi::NP_APP_SSH_BANNER
                    if !pkt.app_data.is_empty() && flow.ssh_banner.is_none() => {
                        flow.ssh_banner = Some(trim_str(&pkt.app_data));
                    }
                _ => {}
            }
            let sig = flow.app_sig();
            let changed = sig != flow.last_class_sig;
            let due = ts - flow.last_class_ts >= 0.6
                || flow.packets.saturating_sub(flow.last_class_packets) >= 8;
            let feats = flow.features();
            // Very short captures carry too little signal to classify reliably
            // (a lone ACK or ICMP echo would otherwise look like a probe).
            let informative = feats.has_app_name != 0
                || feats.ssh_banner != 0
                || feats.handshake_complete != 0
                || feats.has_syn_only != 0
                || flow.packets >= 4;
            if informative && (flow.last_class_ts == 0.0 || changed || due) {
                Some(feats)
            } else {
                None
            }
        };

        if let Some(feats) = classify_now {
            let (cls, probs) = self.ml.classify_flow(&feats);
            let conf = probs.get(cls).copied().unwrap_or(0.0).clamp(0.0, 1.0);
            let label = short_flow_label(cls).to_owned();
            let (weak, wconf) = ffi::weak_flow_label(&feats);
            let flow_packets = self.flows.get(&key).map(|f| f.packets).unwrap_or(0);
            if let Some(weak) = weak {
                if wconf >= 0.55 && flow_packets >= 2 && feats.has_syn_only == 0 {
                    // Deterministic sub-sampling keeps online updates cheap.
                    if let Some(flow) = self.flows.get(&key) {
                        if flow.id % 3 == 0 {
                            self.ml.observe_flow(&feats, weak, (wconf * 0.25).min(0.5));
                            self.weak_labels += 1;
                        }
                    }
                }
            }
            if let Some(flow) = self.flows.get_mut(&key) {
                flow.class_id = cls;
                flow.class_label = label;
                flow.confidence = conf;
                flow.last_class_ts = ts;
                flow.last_class_packets = flow.packets;
                flow.last_class_sig = flow.app_sig();
                flow.update_scan_like();
            }
        }

        // Per-device and global traffic accounting.
        let sec = ts.floor() as i64;
        let flow_own_scan = self.flows.get(&key).map(|f| f.own_scan).unwrap_or(false);
        let dev = self.ensure_device(device_ip, ts, "traffic");
        if dev.ttl == 0 && pkt.ttl != 0 {
            dev.ttl = pkt.ttl;
        }
        let (is_up_for_device, is_down_for_device) = if src == device_ip {
            (true, false)
        } else if dst == device_ip {
            (false, true)
        } else {
            (false, false)
        };
        if (is_up_for_device || is_down_for_device) && !flow_own_scan {
            let b = dev.buckets.entry(sec).or_default();
            if is_up_for_device {
                dev.bytes_up = dev.bytes_up.saturating_add(wire);
                b.up = b.up.saturating_add(wire);
            } else {
                dev.bytes_down = dev.bytes_down.saturating_add(wire);
                b.down = b.down.saturating_add(wire);
            }
            b.packets = b.packets.saturating_add(1);
            dev.packets = dev.packets.saturating_add(1);
            dev.touch(ts);
        }
        // DNS stats for tunneling detection (queries only, windowed).
        if !flow_own_scan
            && pkt.app_kind == ffi::NP_APP_DNS_QUERY
            && !pkt.dns_is_response
            && !pkt.app_data.is_empty()
        {
            let len = pkt.app_data.len().min(u16::MAX as usize) as u16;
            let ent = dns_entropy(&pkt.app_data);
            let dev = self.ensure_device(device_ip, ts, "traffic");
            dev.dns_events.push_back(DnsEvent {
                t: ts,
                len,
                entropy: ent,
                txt: pkt.dns_qtype == 16,
            });
            while let Some(ev) = dev.dns_events.front() {
                if ev.t < ts - DNS_WINDOW_SECS {
                    dev.dns_events.pop_front();
                } else {
                    break;
                }
            }
            while dev.dns_events.len() > DNS_EVENTS_CAP {
                dev.dns_events.pop_front();
            }
        }

        // Global direction counters for the area chart.
        let src_lan = self.ctx.is_local_or_lan(src);
        let dst_lan = self.ctx.is_local_or_lan(dst);
        let gb = self.global_buckets.entry(sec).or_default();
        gb.packets = gb.packets.saturating_add(1);
        if !src_lan && dst_lan {
            gb.down = gb.down.saturating_add(wire);
        } else if src_lan && !dst_lan {
            gb.up = gb.up.saturating_add(wire);
        } else {
            gb.down = gb.down.saturating_add(wire / 2);
            gb.up = gb.up.saturating_add(wire - wire / 2);
        }

        self.maybe_tick(ts);
    }

    fn evict_oldest_ipv6_flow(&mut self) {
        let Some((&age, _)) = self.ipv6_age.iter().next() else {
            return;
        };
        self.ipv6_age.remove(&age);
        self.ipv6_flows.remove(&age.key);
        self.ipv6_age_of.remove(&age.key);
    }

    fn track_ipv6_flow(&mut self, pkt: &ffi::Packet, ts: f64, wire: u64) {
        let src = pkt.src_ip;
        let dst = pkt.dst_ip;
        let skip = src[0] == 0xff
            || dst[0] == 0xff
            || src.iter().all(|&b| b == 0)
            || dst.iter().all(|&b| b == 0)
            || (src[..15].iter().all(|&b| b == 0) && src[15] == 1)
            || (dst[..15].iter().all(|&b| b == 0) && dst[15] == 1);
        if skip {
            return;
        }
        let key = FlowKey6::new(pkt.l4_proto, src, pkt.src_port, dst, pkt.dst_port);
        let now = self.clock_now().max(ts);
        if !self.ipv6_flows.contains_key(&key) && self.ipv6_flows.len() >= MAX_FLOWS {
            self.evict_oldest_ipv6_flow();
        }
        let entry = self.ipv6_flows.entry(key).or_insert(Ipv6FlowCount {
            packets: 0,
            bytes: 0,
            first_ts: now,
            last_ts: now,
        });
        entry.packets = entry.packets.saturating_add(1);
        entry.bytes = entry.bytes.saturating_add(wire);
        entry.first_ts = entry.first_ts.min(now);
        entry.last_ts = entry.last_ts.max(now);
        if let Some(old_age) = self.ipv6_age_of.remove(&key) {
            self.ipv6_age.remove(&old_age);
        }
        let age = AgeKey {
            ts: entry.last_ts,
            bytes: entry.bytes,
            key,
        };
        self.ipv6_age.insert(age, ());
        self.ipv6_age_of.insert(key, age);
    }

    fn maybe_tick(&mut self, ts: f64) {
        let now = self.clock_now().max(ts);
        if now - self.last_tick >= 0.9 || self.last_tick == 0.0 {
            self.last_tick = now;
            self.update_anomalies(now);
            self.classify_devices(now);
        }
        if self.last_finding_update == 0.0 || now - self.last_finding_update >= 0.45 {
            self.last_finding_update = now;
            self.recompute_findings(now);
        }
        if now - self.last_prune >= 5.0 {
            self.last_prune = now;
            self.prune(now);
        }
    }

    /// Periodic tick driven by the engine clock thread.
    pub fn on_tick(&mut self) {
        let now = self.clock_now();
        self.wall_now = wall_unix();
        if now - self.last_tick >= 0.9 {
            self.last_tick = now;
            self.update_anomalies(now);
            self.classify_devices(now);
        }
        if self.last_finding_update == 0.0 || now - self.last_finding_update >= 0.45 {
            self.last_finding_update = now;
            self.recompute_findings(now);
        }
        if now - self.last_prune >= 5.0 {
            self.last_prune = now;
            self.prune(now);
        }
    }

    fn evict_oldest_flows(&mut self) {
        let mut oldest: Vec<(f64, u64, FlowKey)> = self
            .flows
            .iter()
            .map(|(k, f)| (f.last_ts, f.bytes, *k))
            .collect();
        oldest.sort_by(|a, b| {
            a.0.partial_cmp(&b.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.1.cmp(&b.1))
        });
        let remove = self.flows.len().saturating_sub(FLOW_PRUNE_TARGET);
        for (_, _, key) in oldest.into_iter().take(remove) {
            self.flows.remove(&key);
        }
    }

    fn evict_extra_devices(&mut self, target: usize) {
        let mut evictable: Vec<(f64, Ipv4Addr)> = self
            .devices
            .values()
            .filter(|d| !d.is_local && !d.is_gateway && d.finding_ids.is_empty())
            .map(|d| (d.last_seen, d.ip))
            .collect();
        evictable.sort_by(|a, b| {
            a.0.partial_cmp(&b.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.1.cmp(&b.1))
        });
        for (_, ip) in evictable {
            if self.devices.len() <= target {
                break;
            }
            self.devices.remove(&ip);
            self.findings.retain(|_, f| f.device_ip != Some(ip));
        }
        if self.devices.len() > target {
            let mut rest: Vec<(f64, Ipv4Addr)> = self
                .devices
                .values()
                .filter(|d| !d.is_local && !d.is_gateway)
                .map(|d| (d.last_seen, d.ip))
                .collect();
            rest.sort_by(|a, b| {
                a.0.partial_cmp(&b.0)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.1.cmp(&b.1))
            });
            for (_, ip) in rest {
                if self.devices.len() <= target {
                    break;
                }
                self.devices.remove(&ip);
                self.findings.retain(|_, f| f.device_ip != Some(ip));
            }
        }
    }

    fn prune(&mut self, now: f64) {
        let flow_cutoff = now - 300.0;
        self.flows.retain(|_, f| f.last_ts >= flow_cutoff);
        if self.flows.len() > MAX_FLOWS {
            self.evict_oldest_flows();
        }
        let v6_cutoff = now - 300.0;
        self.ipv6_flows.retain(|_, c| c.last_ts >= v6_cutoff);
        while let Some((&age, _)) = self.ipv6_age.iter().next() {
            if age.ts >= v6_cutoff {
                break;
            }
            self.ipv6_age.remove(&age);
            self.ipv6_age_of.remove(&age.key);
        }
        self.telemetry.prune(now);
        let bucket_cutoff = now.floor() as i64 - 615;
        while let Some((&sec, _)) = self.global_buckets.iter().next() {
            if sec < bucket_cutoff {
                self.global_buckets.remove(&sec);
            } else {
                break;
            }
        }
        for dev in self.devices.values_mut() {
            dev.prune_buckets(now);
            while let Some(ev) = dev.dns_events.front() {
                if ev.t < now - DNS_WINDOW_SECS {
                    dev.dns_events.pop_front();
                } else {
                    break;
                }
            }
        }
        if self.devices.len() > MAX_DEVICES {
            let target = MAX_DEVICES - MAX_DEVICES / 4;
            self.evict_extra_devices(target);
        }
        self.mac_to_ip.retain(|_, ip| self.devices.contains_key(ip));
        while self.mac_to_ip.len() > MAX_MAC_ENTRIES {
            let Some(key) = self.mac_to_ip.keys().next().copied() else {
                break;
            };
            self.mac_to_ip.remove(&key);
        }
    }

    fn update_anomalies(&mut self, now: f64) {
        let window_start = now - 10.0;
        let ips: Vec<Ipv4Addr> = self.devices.keys().copied().collect();
        let mut by_device: HashMap<Ipv4Addr, Vec<&FlowState>> = HashMap::new();
        for flow in self.flows.values() {
            by_device.entry(flow.device_ip).or_default().push(flow);
        }
        for ip in ips {
            let mut dst_ips: HashSet<Ipv4Addr> = HashSet::new();
            let mut dst_ports: HashSet<u16> = HashSet::new();
            let mut new_flows = 0u32;
            let mut syn_only = 0u32;
            let mut flows_in_window = 0u32;
            if let Some(flows) = by_device.get(&ip) {
                for flow in flows {
                    if flow.own_scan || flow.last_ts < window_start {
                        continue;
                    }
                    flows_in_window += 1;
                    dst_ips.insert(flow.peer_ip);
                    dst_ports.insert(flow.peer_port);
                    if flow.first_ts >= window_start {
                        new_flows += 1;
                    }
                    if flow.is_syn_only() {
                        syn_only += 1;
                    }
                }
            }
            let dev = match self.devices.get(&ip) {
                Some(d) => d,
                None => continue,
            };
            let mut down_bytes = 0u64;
            let mut up_bytes = 0u64;
            let mut packets = 0u64;
            for (&sec, b) in dev.buckets.range((window_start.floor() as i64)..) {
                if (sec as f64) <= now.floor() + 1.0 {
                    down_bytes = down_bytes.saturating_add(b.down);
                    up_bytes = up_bytes.saturating_add(b.up);
                    packets = packets.saturating_add(b.packets);
                }
            }
            let total_bytes = down_bytes.saturating_add(up_bytes);
            let upload_ratio = if total_bytes > 0 {
                up_bytes as f32 / total_bytes as f32
            } else {
                0.0
            };
            let dns_recent = dev
                .dns_events
                .iter()
                .filter(|e| e.t >= window_start)
                .count() as f32;
            let syn_ratio = if flows_in_window > 0 {
                syn_only as f32 / flows_in_window as f32
            } else {
                0.0
            };
            let x = [
                (total_bytes as f32 / 10.0 / 1_000_000.0).clamp(0.0, 100.0),
                (packets as f32 / 10.0 / 1000.0).clamp(0.0, 100.0),
                (dst_ips.len() as f32 / 10.0).clamp(0.0, 100.0),
                (dst_ports.len() as f32 / 10.0).clamp(0.0, 100.0),
                syn_ratio.clamp(0.0, 1.0),
                (dns_recent / 50.0).clamp(0.0, 100.0),
                upload_ratio.clamp(0.0, 1.0),
                (new_flows as f32 / 50.0).clamp(0.0, 100.0),
            ];
            let Some(dev) = self.devices.get_mut(&ip) else { continue; };
            if let Some(det) = dev.anomaly.as_mut() {
                let score = det.update(&x);
                dev.anomaly_score = score;
                if score > dev.anomaly_peak {
                    dev.anomaly_peak = score;
                }
            }
        }
    }

    fn classify_devices(&mut self, now: f64) {
        let ips: Vec<Ipv4Addr> = self.devices.keys().copied().collect();
        let mut by_device: HashMap<Ipv4Addr, Vec<&FlowState>> = HashMap::new();
        for flow in self.flows.values() {
            by_device.entry(flow.device_ip).or_default().push(flow);
        }
        for ip in ips {
            let (dirty, due, is_gateway, is_local) = match self.devices.get(&ip) {
                Some(d) => (
                    d.class_dirty,
                    d.classified_at == 0.0 || now - d.classified_at >= 8.0,
                    d.is_gateway,
                    d.is_local,
                ),
                None => continue,
            };
            if !dirty && !due {
                continue;
            }
            let mut obs = DeviceObs::zeroed();
            let mut n_flows = 0u32;
            let mut dns_flows = 0u32;
            let mut streaming_flows = 0u32;
            let mut iot_flows = 0u32;
            let total_bytes: u64;
            let up_bytes: u64;
            let packets: u64;
            let mut peers: HashSet<Ipv4Addr> = HashSet::new();
            let mut new_flows = 0u32;
            if let Some(flows) = by_device.get(&ip) {
                for flow in flows {
                    n_flows += 1;
                    peers.insert(flow.peer_ip);
                    if flow.last_ts >= now - 10.0 && flow.first_ts >= now - 10.0 {
                        new_flows += 1;
                    }
                    if flow.dns_queries > 0 {
                        dns_flows += 1;
                    }
                    if flow.class_label == "streaming" {
                        streaming_flows += 1;
                    }
                    if matches!(flow.peer_port, 1883 | 8883 | 5683 | 5353 | 1900) {
                        iot_flows += 1;
                    }
                }
            }
            if let Some(dev) = self.devices.get(&ip) {
                total_bytes = dev.bytes_down.saturating_add(dev.bytes_up);
                up_bytes = dev.bytes_up;
                packets = dev.packets;
                obs.set_vendor(dev.vendor.as_deref().unwrap_or(""));
                obs.set_hostname(dev.hostname.as_deref().unwrap_or(""));
                let services = dev.services.iter().cloned().collect::<Vec<_>>().join(";");
                obs.set_services(&services);
                obs.n_open_ports = 0;
                for &port in dev.open_ports.iter().take(32) {
                    let idx = obs.n_open_ports as usize;
                    obs.open_ports[idx] = port;
                    obs.n_open_ports += 1;
                }
                obs.ttl = dev.ttl;
                obs.is_random_mac = dev.random_mac as u8;
                let age = (now - dev.first_seen).max(1.0);
                obs.have_traffic = (n_flows > 0 || total_bytes > 0) as u8;
                obs.traffic_profile = [
                    if total_bytes > 0 {
                        (up_bytes as f32 / total_bytes as f32).clamp(0.0, 1.0)
                    } else {
                        0.0
                    },
                    if packets > 0 {
                        ((total_bytes as f32 / packets as f32) / 1500.0).clamp(0.0, 1.0)
                    } else {
                        0.0
                    },
                    if n_flows > 0 {
                        dns_flows as f32 / n_flows as f32
                    } else {
                        0.0
                    },
                    if n_flows > 0 {
                        streaming_flows as f32 / n_flows as f32
                    } else {
                        0.0
                    },
                    if n_flows > 0 {
                        iot_flows as f32 / n_flows as f32
                    } else {
                        0.0
                    },
                    ((total_bytes as f32 / age as f32) / 1_000_000.0).clamp(0.0, 100.0),
                    (peers.len() as f32 / 50.0).clamp(0.0, 1.0),
                    (new_flows as f32 / age as f32 / 10.0).clamp(0.0, 1.0),
                ];
            }
            let (cls, probs) = self.ml.classify_device(&obs);
            let mut label = ffi::device_class_name(cls).to_owned();
            let mut conf = probs.get(cls).copied().unwrap_or(0.0).clamp(0.0, 1.0);
            if is_gateway {
                label = "router".to_owned();
                conf = conf.max(0.95);
            } else if is_local && (label == "unknown" || conf < 0.5) {
                label = "laptop/pc".to_owned();
                conf = conf.max(0.8);
            }
            let mut type_probs: Vec<(String, f32)> = probs
                .iter()
                .enumerate()
                .map(|(i, p)| (ffi::device_class_name(i).to_owned(), *p))
                .filter(|(_, p)| p.is_finite())
                .collect();
            type_probs.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
            type_probs.truncate(4);
            type_probs.retain(|(_, p)| *p > 0.01);
            if let Some(dev) = self.devices.get_mut(&ip) {
                dev.device_type = label;
                dev.type_confidence = conf;
                dev.type_probs = type_probs;
                dev.classified_at = now;
                dev.class_dirty = false;
            }
        }
    }

    // -----------------------------------------------------------------------
    // Findings, events, recommendations
    // -----------------------------------------------------------------------

    fn push_event(&mut self, t: f64, kind: &str, text: &str, severity: Severity) {
        self.push_event_linked(t, kind, text, severity, None, None);
    }

    fn push_event_linked(
        &mut self,
        t: f64,
        kind: &str,
        text: &str,
        severity: Severity,
        device_ip: Option<Ipv4Addr>,
        finding_id: Option<&str>,
    ) {
        if let Some(last) = self.events.back() {
            if last.text == text && last.kind == kind && (t - last.t).abs() < 10.0 {
                return;
            }
        }
        self.events.push_back(EventItem {
            t,
            kind: kind.to_owned(),
            text: text.to_owned(),
            severity,
            device_ip,
            finding_id: finding_id.map(str::to_owned),
        });
        while self.events.len() > 160 {
            self.events.pop_front();
        }
    }

    fn recompute_findings(&mut self, now: f64) {
        let mut cand: Vec<Finding> = Vec::new();
        while let Some(front) = self.resolved_findings.front() {
            let resolved_at = front.resolved_at.unwrap_or(front.last_seen);
            if now - resolved_at > RESOLVED_KEEP_SECS {
                self.resolved_findings.pop_front();
            } else {
                break;
            }
        }

        // Per-device derived values.
        struct DevView {
            ip: Ipv4Addr,
            name: String,
            device_type: String,
            bytes_up: u64,
            bytes_down: u64,
            anomaly: f32,
            anomaly_peak: f32,
            dns_queries: u64,
            dns_max_entropy: f32,
            dns_max_len: u16,
            dns_txt: u64,
            dns_long: u64,
            open_ports: Vec<u16>,
            is_gateway: bool,
            mac_conflict: Option<MacConflict>,
        }
        let mut dev_views: Vec<DevView> = Vec::new();
        let dns_window_start = now - DNS_WINDOW_SECS;
        for dev in self.devices.values() {
            let name = dev
                .hostname
                .clone()
                .or_else(|| dev.vendor.clone())
                .unwrap_or_else(|| format!("{}", dev.ip));
            let mut dns_queries = 0u64;
            let mut dns_max_len = 0u16;
            let mut dns_max_entropy = 0.0f32;
            let mut dns_txt = 0u64;
            let mut dns_long = 0u64;
            for ev in &dev.dns_events {
                if ev.t < dns_window_start {
                    continue;
                }
                dns_queries += 1;
                dns_max_len = dns_max_len.max(ev.len);
                dns_max_entropy = dns_max_entropy.max(ev.entropy);
                if ev.txt {
                    dns_txt += 1;
                }
                if ev.len >= 30 {
                    dns_long += 1;
                }
            }
            dev_views.push(DevView {
                ip: dev.ip,
                name,
                device_type: dev.device_type.clone(),
                bytes_up: dev.bytes_up,
                bytes_down: dev.bytes_down,
                anomaly: dev.anomaly_score,
                anomaly_peak: dev.anomaly_peak,
                dns_queries,
                dns_max_entropy,
                dns_max_len,
                dns_txt,
                dns_long,
                open_ports: dev.open_ports.iter().copied().collect(),
                is_gateway: dev.is_gateway,
                mac_conflict: dev.mac_conflict.clone(),
            });
        }

        let mut by_device: HashMap<Ipv4Addr, Vec<&FlowState>> = HashMap::new();
        for flow in self.flows.values() {
            by_device.entry(flow.device_ip).or_default().push(flow);
        }
        for dv in &dev_views {
            let device_flows: &[&FlowState] =
                by_device.get(&dv.ip).map(|v| v.as_slice()).unwrap_or(&[]);
            // Exposure findings from discovered open ports.
            for &port in &dv.open_ports {
                let (label, severity, meaning, advice) = match port {
                    23 => (
                        "Telnet",
                        Severity::Medium,
                        "Telnet sends logins in clear text and devices often ship with default passwords.",
                        "Disable Telnet in the device settings or replace the device if it cannot be disabled.",
                    ),
                    21 => (
                        "FTP",
                        Severity::Medium,
                        "FTP is unencrypted and often allows anonymous or weak logins.",
                        "Turn off FTP or replace it with SFTP/FTPS.",
                    ),
                    445 => (
                        "SMB file sharing",
                        Severity::Medium,
                        "File sharing on the LAN can be abused if passwords are weak or guest access is on.",
                        "Disable SMB if unused and require strong credentials.",
                    ),
                    139 => (
                        "NetBIOS",
                        Severity::Low,
                        "Legacy NetBIOS exposes host and share names to the local network.",
                        "Disable NetBIOS over TCP/IP on this device.",
                    ),
                    3389 => (
                        "Remote Desktop",
                        Severity::Medium,
                        "RDP exposed on the LAN is a common ransomware entry point.",
                        "Disable RDP or restrict it to a VPN with strong authentication.",
                    ),
                    5900 => (
                        "VNC",
                        Severity::Medium,
                        "VNC often has weak or missing authentication.",
                        "Disable VNC or protect it behind a VPN and strong password.",
                    ),
                    161 => (
                        "SNMP",
                        Severity::Low,
                        "SNMP can reveal device details and sometimes allows configuration changes.",
                        "Disable SNMP or set a strong community string.",
                    ),
                    554 => (
                        "RTSP",
                        Severity::Medium,
                        "An RTSP camera or stream server is reachable on the LAN with no transport encryption.",
                        "Set a strong camera password, disable remote access, and put cameras on a guest VLAN.",
                    ),
                    1883 => (
                        "MQTT",
                        Severity::Low,
                        "An MQTT broker is exposed on the LAN without an obvious access restriction.",
                        "Require authentication on the broker and restrict it to trusted devices.",
                    ),
                    3306 => (
                        "MySQL",
                        Severity::Medium,
                        "A database server is reachable from the LAN and may allow weak or default credentials.",
                        "Bind the database to localhost or a private management network and require strong credentials.",
                    ),
                    5432 => (
                        "PostgreSQL",
                        Severity::Medium,
                        "A database server is reachable from the LAN and may allow weak or default credentials.",
                        "Restrict database access with firewall rules and strong authentication.",
                    ),
                    6379 => (
                        "Redis",
                        Severity::Medium,
                        "Redis is reachable on the LAN and is often left without authentication.",
                        "Enable Redis authentication and bind it to localhost or a trusted interface.",
                    ),
                    _ => continue,
                };
                cand.push(Finding {
                    id: format!("exposure:{}:{}", dv.ip, port),
                    severity,
                    category: "exposure".to_owned(),
                    title: format!("{label} open on {}", dv.name),
                    device_ip: Some(dv.ip),
                    device_name: dv.name.clone(),
                    detail: format!("{label} is reachable on TCP port {port} at {}.", dv.ip),
                    meaning: meaning.to_owned(),
                    advice: advice.to_owned(),
                    first_seen: now,
                    last_seen: now,
                    hits: 1,
                    resolved_at: None,
                });
            }

            // MAC changes (ARP spoofing / gateway impersonation or replacement).
            if let Some(c) = &dv.mac_conflict {
                if now - c.ts <= 3600.0 {
                    let gateway = dv.is_gateway;
                    let severity = if gateway {
                        Severity::High
                    } else if c.random {
                        Severity::Low
                    } else {
                        Severity::Medium
                    };
                    let title = if gateway {
                        "Gateway MAC address changed".to_owned()
                    } else {
                        format!("MAC address changed for {}", dv.name)
                    };
                    cand.push(Finding {
                        id: format!("arp:{}", dv.ip),
                        severity,
                        category: "arp".to_owned(),
                        title,
                        device_ip: Some(dv.ip),
                        device_name: dv.name.clone(),
                        detail: format!(
                            "{} changed MAC address from {} to {}.",
                            dv.name, c.old_mac, c.new_mac
                        ),
                        meaning: "A changed MAC can mean a new network card or MAC randomization, but a changed gateway MAC can be ARP spoofing or a replaced router.".to_owned(),
                        advice: if gateway {
                            "Confirm your router was not replaced — if it was not, treat this as possible ARP spoofing and reconnect to a trusted router.".to_owned()
                        } else {
                            "Verify the device is yours and expected this change; if not, block it and inspect it.".to_owned()
                        },
                        first_seen: now,
                        last_seen: now,
                        hits: 1,
                        resolved_at: None,
                    });
                }
            }

            // Scanning: count unanswered probes and scanning-class flows.
            // Flows generated by networkpanda's own scan are excluded above.
            let mut probe_keys: HashSet<(Ipv4Addr, u16)> = HashSet::new();
            let mut probe_hosts: HashSet<Ipv4Addr> = HashSet::new();
            let mut scanning_class = 0u32;
            let mut top_upload_peer: Option<(u64, Ipv4Addr, Option<String>)> = None;
            // (cv, ia_count, ia_mean, avg_bytes, peer_ip, host_label)
            let mut strongest_beacon: Option<(f64, u32, f64, u64, Ipv4Addr, Option<String>)> = None;
            let mut weak_tls: Option<(u16, Ipv4Addr, Option<String>)> = None;
            for &flow in device_flows {
                if flow.own_scan || flow.last_ts < now - 180.0 {
                    continue;
                }
                if flow.tls_version != 0 && flow.tls_version < 0x0303 {
                    let replace = weak_tls
                        .as_ref()
                        .map(|(v, _, _)| flow.tls_version < *v)
                        .unwrap_or(true);
                    if replace {
                        weak_tls = Some((
                            flow.tls_version,
                            flow.peer_ip,
                            flow.app_name().map(|s| s.to_owned()),
                        ));
                    }
                }
                if flow.direction == "outbound"
                    && flow.packets >= 8
                    && flow.packets <= 500
                    && flow.ia_count >= 8
                    && flow.ia_mean >= 1.5
                    && flow.ia_mean <= 900.0
                    && !matches!(flow.peer_port, 53 | 123 | 1900 | 5353)
                    && !matches!(flow.class_label.as_str(), "dns" | "streaming")
                {
                    let duration = flow.last_ts - flow.first_ts;
                    let avg_bytes = flow.bytes / flow.packets.max(1);
                    if duration >= 20.0 && avg_bytes <= 650 {
                        let var = flow.ia_m2 / flow.ia_count as f64;
                        let cv = var.max(0.0).sqrt() / flow.ia_mean;
                        if cv.is_finite() && cv <= 0.20 {
                            let better = match &strongest_beacon {
                                Some((bcv, bcount, mean, bavg, bpeer, _)) => {
                                    cv < *bcv - 0.005
                                        || ((cv - *bcv).abs() <= 0.005
                                            && (flow.ia_count > *bcount
                                                || (flow.ia_count == *bcount
                                                    && flow.ia_mean < *mean
                                                    && avg_bytes < *bavg)))
                                        || (cv < *bcv && flow.peer_ip != *bpeer)
                                }
                                None => true,
                            };
                            if better {
                                strongest_beacon = Some((
                                    cv,
                                    flow.ia_count,
                                    flow.ia_mean,
                                    avg_bytes,
                                    flow.peer_ip,
                                    flow.app_name().map(|s| s.to_owned()),
                                ));
                            }
                        }
                    }
                }
                if flow.is_syn_only() && flow.key.proto == 6 {
                    probe_keys.insert((flow.peer_ip, flow.peer_port));
                    probe_hosts.insert(flow.peer_ip);
                }
                if flow.class_id == 12 && flow.packets <= 8 {
                    scanning_class += 1;
                }
                // Upload accounting from device perspective.
                let up = if flow.init_src_ip == dv.ip {
                    flow.bytes_fwd
                } else {
                    flow.bytes_rev
                };
                if up > 0 {
                    let better = match &top_upload_peer {
                        Some((b, _, _)) => up > *b,
                        None => true,
                    };
                    if better {
                        let label = flow.app_name().map(|s| s.to_owned());
                        top_upload_peer = Some((up, flow.peer_ip, label));
                    }
                }
            }
            if let Some((version, peer, host)) = &weak_tls {
                let label = tls_version_label(*version).unwrap_or_else(|| "SSL".to_owned());
                let target = host.as_deref().unwrap_or("an unnamed host");
                cand.push(Finding {
                    id: format!("tls:{}", dv.ip),
                    severity: if *version == 0x0300 {
                        Severity::Medium
                    } else {
                        Severity::Low
                    },
                    category: "tls".to_owned(),
                    title: format!("Legacy TLS from {}", dv.name),
                    device_ip: Some(dv.ip),
                    device_name: dv.name.clone(),
                    detail: format!("{} negotiated {} with {} ({}).", dv.name, label, target, peer),
                    meaning: "TLS 1.0/1.1 and SSL 3.0 have known weaknesses and are no longer considered secure.".to_owned(),
                    advice: format!("Update the software on {} or disable legacy TLS so it uses TLS 1.2 or newer.", dv.name),
                    first_seen: now,
                    last_seen: now,
                    hits: 1,
                    resolved_at: None,
                });
            }

            if let Some((cv, count, mean, avg_bytes, peer, host)) = &strongest_beacon {
                let periodic = *cv <= 0.12 && *count >= 12 && *avg_bytes <= 350;
                let target = match host {
                    Some(h) => format!("{h} ({peer})"),
                    None => peer.to_string(),
                };
                cand.push(Finding {
                    id: format!("beacon:{}", dv.ip),
                    severity: if periodic { Severity::Medium } else { Severity::Low },
                    category: "beacon".to_owned(),
                    title: format!("Periodic connection from {}", dv.name),
                    device_ip: Some(dv.ip),
                    device_name: dv.name.clone(),
                    detail: format!(
                        "{} contacted {} {count} times, about every {:.1}s with {:.0}% jitter.",
                        dv.name,
                        target,
                        *mean,
                        *cv * 100.0
                    ),
                    meaning: "Small, regular outbound connections can be malware checking in with a command-and-control server, though some apps poll on a schedule.".to_owned(),
                    advice: format!("Confirm {} is expected to poll that destination; if not, block it and inspect the device.", dv.name),
                    first_seen: now,
                    last_seen: now,
                    hits: *count,
                    resolved_at: None,
                });
            }

            let probes = probe_keys.len();
            if probes >= 6 || (scanning_class >= 2 && probes >= 2) {
                let detail = format!(
                    "{} probed {} ports across {} host{} in the last 3 minutes (mostly unanswered).",
                    dv.name,
                    probes,
                    probe_hosts.len(),
                    if probe_hosts.len() == 1 { "" } else { "s" }
                );
                cand.push(Finding {
                    id: format!("scan:{}", dv.ip),
                    severity: Severity::High,
                    category: "scan".to_owned(),
                    title: format!("Port scan from {}", dv.name),
                    device_ip: Some(dv.ip),
                    device_name: dv.name.clone(),
                    detail,
                    meaning: "This device is probing other machines for open services — compromised devices often do this to spread."
                        .to_owned(),
                    advice: format!(
                        "Review {}: check its firmware and admin password, and isolate it from the network if it cannot be trusted.",
                        dv.name
                    ),
                    first_seen: now,
                    last_seen: now,
                    hits: probes as u32,
                    resolved_at: None,
                });
            }

            // Large upload / exfiltration.
            let total = dv.bytes_up.saturating_add(dv.bytes_down);
            let upload_ratio = if total > 0 {
                dv.bytes_up as f32 / total as f32
            } else {
                0.0
            };
            let sensitive_class = matches!(
                dv.device_type.as_str(),
                "camera" | "iot" | "printer" | "router"
            );
            let is_local_pc = self.ctx.is_local_ip(dv.ip);
            if total >= 1_000_000 && upload_ratio >= 0.6 {
                let critical = sensitive_class && dv.bytes_up >= 8_000_000;
                let high = (sensitive_class && dv.bytes_up >= 4_000_000)
                    || (dv.bytes_up >= 20_000_000 && !is_local_pc)
                    || dv.bytes_up >= 100_000_000;
                if critical || high {
                    let severity = if critical {
                        Severity::Critical
                    } else {
                        Severity::High
                    };
                    let dst = match &top_upload_peer {
                        Some((_, ip, Some(label))) => format!("{label} ({ip})"),
                        Some((_, ip, None)) => format!("{ip}"),
                        None => "an external host".to_owned(),
                    };
                    let rate = self
                        .devices
                        .get(&dv.ip)
                        .map(|d| rate_from_dev_buckets(d, now))
                        .unwrap_or((0.0, 0.0));
                    let up_rate = rate.1;
                    cand.push(Finding {
                        id: format!("exfil:{}", dv.ip),
                        severity,
                        category: "exfil".to_owned(),
                        title: format!("Large upload from {}", dv.name),
                        device_ip: Some(dv.ip),
                        device_name: dv.name.clone(),
                        detail: format!(
                            "{} uploaded {} this session ({:.1} Mbps now), mostly to {}.",
                            dv.name,
                            fmt_bytes(dv.bytes_up),
                            up_rate,
                            dst
                        ),
                        meaning: "This device sent far more data out than it received — that can be data leaving your network."
                            .to_owned(),
                        advice: format!(
                            "Check whether {} should be uploading this much; block its outbound traffic if not.",
                            dv.name
                        ),
                        first_seen: now,
                        last_seen: now,
                        hits: 1,
                        resolved_at: None,
                    });
                }
            }

            // DNS tunneling heuristic.
            if dv.dns_queries >= 12
                && dv.dns_max_len >= 30
                && (dv.dns_max_entropy >= 3.4 || dv.dns_txt >= 8)
                && dv.dns_long >= 8
            {
                cand.push(Finding {
                    id: format!("dns:{}", dv.ip),
                    severity: Severity::High,
                    category: "dns".to_owned(),
                    title: format!("Suspicious DNS pattern on {}", dv.name),
                    device_ip: Some(dv.ip),
                    device_name: dv.name.clone(),
                    detail: format!(
                        "{} DNS queries in the last 2 minutes; longest name {} chars (entropy {:.1}), {} TXT lookups.",
                        dv.dns_queries, dv.dns_max_len, dv.dns_max_entropy, dv.dns_txt
                    ),
                    meaning: "Long random-looking subdomains in DNS can hide a command-and-control tunnel."
                        .to_owned(),
                    advice: format!(
                        "Review outbound DNS from {}: allow only your router or resolver, then inspect the device.",
                        dv.name
                    ),
                    first_seen: now,
                    last_seen: now,
                    hits: dv.dns_queries.min(u32::MAX as u64) as u32,
                    resolved_at: None,
                });
            }

            // Anomaly finding when no stronger explanation exists for the device.
            let has_strong = cand.iter().any(|f| {
                f.device_ip == Some(dv.ip) && matches!(f.category.as_str(), "exfil" | "scan")
            });
            if !has_strong && dv.anomaly >= 0.72 && dv.anomaly_peak >= 0.78 {
                cand.push(Finding {
                    id: format!("anomaly:{}", dv.ip),
                    severity: if dv.anomaly >= 0.88 {
                        Severity::High
                    } else {
                        Severity::Medium
                    },
                    category: "anomaly".to_owned(),
                    title: format!("Unusual traffic pattern on {}", dv.name),
                    device_ip: Some(dv.ip),
                    device_name: dv.name.clone(),
                    detail: format!(
                        "Traffic anomaly score {:.2} — destinations, ports or upload ratio shifted sharply.",
                        dv.anomaly
                    ),
                    meaning: "A sudden change in traffic shape can indicate malware or a misbehaving app."
                        .to_owned(),
                    advice: format!("Watch {} and review what it connected to.", dv.name),
                    first_seen: now,
                    last_seen: now,
                    hits: 1,
                    resolved_at: None,
                });
            }
        }

        drop(by_device);
        let dev_names_for_drift: HashMap<Ipv4Addr, String> = self
            .devices
            .iter()
            .map(|(&ip, d)| {
                (
                    ip,
                    d.hostname
                        .clone()
                        .or_else(|| d.vendor.clone())
                        .unwrap_or_else(|| ip.to_string()),
                )
            })
            .collect();
        cand.extend(self.telemetry.autonomous_findings(now, &dev_names_for_drift));
        // Merge with existing findings, keeping a short grace period for resolved ones.
        let mut merged: HashMap<String, Finding> = HashMap::new();
        type FindingEvent = (
            f64,
            String,
            String,
            Severity,
            Option<Ipv4Addr>,
            Option<String>,
        );
        let mut events_to_push: Vec<FindingEvent> = Vec::new();
        for mut f in cand {
            let (first_seen, hits, existed, prev_severity) = match self.findings.get(&f.id) {
                Some(old) => (
                    old.first_seen,
                    old.hits.max(f.hits),
                    true,
                    Some(old.severity),
                ),
                None => (now, f.hits, false, None),
            };
            f.first_seen = first_seen;
            f.last_seen = now;
            f.hits = hits;
            f.resolved_at = None;
            let severity_up = prev_severity
                .map(|prev| f.severity.rank() > prev.rank())
                .unwrap_or(false);
            if !existed {
                events_to_push.push((
                    now,
                    f.category.clone(),
                    f.title.clone(),
                    f.severity,
                    f.device_ip,
                    Some(f.id.clone()),
                ));
            } else if severity_up {
                events_to_push.push((
                    now,
                    f.category.clone(),
                    format!("{} escalated to {}", f.title, f.severity.label()),
                    f.severity,
                    f.device_ip,
                    Some(f.id.clone()),
                ));
            }
            merged.insert(f.id.clone(), f);
        }
        let mut resolved_now: Vec<Finding> = Vec::new();
        for (id, old) in &self.findings {
            if !merged.contains_key(id) {
                if now - old.last_seen <= FINDING_GRACE_SECS {
                    merged.insert(id.clone(), old.clone());
                } else {
                    let mut resolved = old.clone();
                    resolved.resolved_at = Some(now);
                    resolved_now.push(resolved);
                }
            }
        }
        for (t, kind, text, sev, ip, id) in events_to_push {
            self.push_event_linked(t, &kind, &text, sev, ip, id.as_deref());
        }
        for resolved in resolved_now {
            let id = resolved.id.clone();
            let title = resolved.title.clone();
            let ip = resolved.device_ip;
            self.push_event_linked(
                now,
                "resolved",
                &format!("Resolved: {title}"),
                Severity::Low,
                ip,
                Some(&id),
            );
            self.resolved_findings.retain(|f| f.id != id);
            self.resolved_findings.push_back(resolved);
            while self.resolved_findings.len() > RESOLVED_CAP {
                self.resolved_findings.pop_front();
            }
        }
        self.findings = merged;

        // Update per-device risk, finding ids and best suggestion.
        let mut by_device: HashMap<Ipv4Addr, Vec<&Finding>> = HashMap::new();
        for f in self.findings.values() {
            if let Some(ip) = f.device_ip {
                by_device.entry(ip).or_default().push(f);
            }
        }
        for dev in self.devices.values_mut() {
            let mut list = by_device.remove(&dev.ip).unwrap_or_default();
            list.sort_by(|a, b| {
                b.severity.rank().cmp(&a.severity.rank()).then_with(|| {
                    b.last_seen
                        .partial_cmp(&a.last_seen)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
            });
            dev.finding_ids = list.iter().map(|f| f.id.clone()).collect();
            dev.top_finding = list.first().map(|f| f.title.clone());
            dev.recommendation = list.first().map(|f| f.advice.clone());
            let mut risk: f32 = list
                .iter()
                .map(|f| f.severity.risk_points() * 0.8)
                .sum::<f32>()
                + dev.anomaly_score * 22.0;
            if !list.is_empty() {
                risk += 4.0;
            }
            let new_risk = risk.clamp(0.0, 100.0);
            dev.risk_delta = new_risk - dev.risk;
            dev.risk = new_risk;
            if dev.last_risk_sample == 0.0 || now - dev.last_risk_sample >= RISK_SAMPLE_SECS {
                dev.last_risk_sample = now;
                dev.risk_history.push_back(new_risk);
                while dev.risk_history.len() > RISK_HISTORY_CAP {
                    dev.risk_history.pop_front();
                }
            }
        }
    }

    fn build_recommendations(&self) -> Vec<Recommendation> {
        let mut findings: Vec<&Finding> = self.findings.values().collect();
        findings.sort_by(|a, b| {
            b.severity
                .rank()
                .cmp(&a.severity.rank())
                .then_with(|| {
                    b.last_seen
                        .partial_cmp(&a.last_seen)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| a.id.cmp(&b.id))
        });
        let mut recs = Vec::new();
        for f in findings.into_iter().take(5) {
            let name = f.device_name.clone();
            let (kind, title) = match f.category.as_str() {
                "exfil" => {
                    if f.severity.rank() >= Severity::Critical.rank() {
                        ("review", format!("Review upload from {name}"))
                    } else {
                        ("review", format!("Check upload from {name}"))
                    }
                }
                "scan" => ("review", format!("Review port scan from {name}")),
                "dns" => ("advise", format!("Review DNS on {name}")),
                "exposure" => ("advise", f.title.clone()),
                "anomaly" => ("watch", format!("Watch {name}")),
                "arp" => ("review", format!("Check MAC change on {name}")),
                "beacon" => ("review", format!("Check periodic contact from {name}")),
                "tls" => ("advise", f.title.clone()),
                _ => ("watch", f.title.clone()),
            };
            recs.push(Recommendation {
                priority: recs.len() as u8,
                kind: kind.to_owned(),
                severity: f.severity,
                title,
                body: f.advice.clone(),
                device_ip: f.device_ip,
                device_name: Some(name),
            });
        }
        if recs.is_empty() {
            recs.push(Recommendation {
                priority: 0,
                kind: "all-clear".to_owned(),
                severity: Severity::Info,
                title: "All clear".to_owned(),
                body: "No suspicious activity detected on this network.".to_owned(),
                device_ip: None,
                device_name: None,
            });
        }
        recs
    }

    // -----------------------------------------------------------------------
    // Scan integration
    // -----------------------------------------------------------------------

    pub fn set_scan_running(&mut self, subnet_hint: &str) {
        let now = self.clock_now().max(wall_unix());
        self.own_scan_active = true;
        self.own_scan_started = now;
        self.own_scan_until = 0.0;
        self.scan.running = true;
        self.scan.state = "scanning".to_owned();
        self.scan.started_unix = now;
        self.scan.finished_unix = None;
        self.scan.last_error = None;
        if !subnet_hint.is_empty() && self.scan.subnets.is_empty() {
            self.scan.subnets = vec![subnet_hint.to_owned()];
        }
    }

    pub fn set_scan_error(&mut self, err: &str) {
        let now = self.clock_now();
        self.scan.running = false;
        self.scan.state = "failed".to_owned();
        self.scan.finished_unix = Some(now);
        self.scan.last_error = Some(err.to_owned());
        self.finish_own_scan(now);
        self.push_event(
            now,
            "scan",
            &format!("Network scan failed: {err}"),
            Severity::Low,
        );
    }

    pub fn apply_scan_report(&mut self, report: &ScanReport) {
        let now = self.clock_now().max(wall_unix());
        let started = report.started_unix as f64;
        for host in &report.hosts {
            let parsed_mac = host.mac.as_deref().and_then(parse_mac_string);
            let mac_random = parsed_mac
                .as_ref()
                .map(scanner::is_randomized_mac)
                .unwrap_or(false);
            let mac_vendor = parsed_mac.as_ref().and_then(scanner::oui_vendor);
            if let Some(bytes) = parsed_mac {
                self.mac_to_ip.insert(bytes, host.ip);
            }
            let dev = self.ensure_device(host.ip, now, "scan");
            if host.is_gateway {
                dev.is_gateway = true;
            }
            if let Some(mac) = &host.mac {
                if dev.mac.is_none() {
                    dev.mac = Some(mac.clone());
                    dev.random_mac = mac_random;
                    if dev.vendor.is_none() {
                        dev.vendor = mac_vendor;
                    }
                } else if dev.mac.as_deref() != Some(mac.as_str()) {
                    let old_mac = dev.mac.clone().unwrap_or_default();
                    let random = mac_random || dev.random_mac;
                    dev.mac_conflict = Some(MacConflict {
                        old_mac,
                        new_mac: mac.clone(),
                        ts: now,
                        random,
                    });
                    dev.mac = Some(mac.clone());
                    dev.random_mac = mac_random;
                }
            }
            if let Some(vendor) = &host.vendor {
                if dev.vendor.is_none() {
                    dev.vendor = Some(vendor.clone());
                }
            }
            if let Some(h) = &host.hostname {
                dev.set_hostname(h);
            }
            for p in &host.open_ports {
                dev.open_ports.insert(*p);
            }
            for s in &host.services {
                dev.add_service(s);
            }
            for d in &host.discovered_by {
                if !d.is_empty() {
                    dev.discovered_by.insert(d.clone());
                }
            }
            dev.touch(now);
            dev.class_dirty = true;
            let name = dev
                .hostname
                .clone()
                .or_else(|| dev.vendor.clone())
                .unwrap_or_else(|| host.ip.to_string());
            self.push_event_linked(
                now,
                "device",
                &format!("Discovered {name} ({})", host.ip),
                Severity::Info,
                Some(host.ip),
                None,
            );
        }
        let mut notes = report.notes.clone();
        if notes.len() > 3 {
            notes.truncate(3);
        }
        self.scan = ScanSummary {
            running: false,
            started_unix: started,
            finished_unix: Some(now),
            duration_ms: report.duration_ms,
            subnets: report.subnets.iter().map(|s| s.cidr.clone()).collect(),
            hosts_found: report.hosts.len() as u32,
            notes,
            last_error: None,
            state: "done".to_owned(),
        };
        let baseline_hosts: Vec<(Ipv4Addr, Vec<u16>)> = report
            .hosts
            .iter()
            .map(|h| (h.ip, h.open_ports.clone()))
            .collect();
        self.telemetry.observe_scan_baseline(now, &baseline_hosts);
        self.telemetry.autonomous.last_scan_unix = now;
        let n = report.hosts.len();
        self.finish_own_scan(now);
        self.push_event(
            now,
            "scan",
            &format!("Scan complete — {n} hosts found"),
            Severity::Info,
        );
        self.recompute_findings(now);
    }

    // -----------------------------------------------------------------------
    // Snapshot construction
    // -----------------------------------------------------------------------

    fn build_ipv6_telemetry(&self) -> Ipv6Telemetry {
        let mut hosts: HashSet<[u8; 16]> = HashSet::new();
        let mut proto_map: HashMap<u8, (u64, u64)> = HashMap::new();
        let mut flows: Vec<Ipv6FlowView> = Vec::with_capacity(self.ipv6_flows.len());
        for (k, c) in &self.ipv6_flows {
            hosts.insert(k.a.to_be_bytes());
            hosts.insert(k.b.to_be_bytes());
            let p = proto_map.entry(k.proto).or_insert((0, 0));
            p.0 = p.0.saturating_add(c.packets);
            p.1 = p.1.saturating_add(c.bytes);
            flows.push(Ipv6FlowView {
                src: std::net::Ipv6Addr::from(k.a.to_be_bytes()).to_string(),
                dst: std::net::Ipv6Addr::from(k.b.to_be_bytes()).to_string(),
                src_port: k.a_port,
                dst_port: k.b_port,
                proto: match k.proto {
                    6 => "TCP",
                    17 => "UDP",
                    58 => "ICMPv6",
                    132 => "SCTP",
                    _ => "Other",
                }
                .to_owned(),
                packets: c.packets,
                bytes: c.bytes,
                last_seen: c.last_ts,
            });
        }
        flows.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.src.cmp(&b.src)));
        flows.truncate(24);
        let total_b = proto_map.values().map(|(_, b)| *b).sum::<u64>().max(1);
        let mut l4_protocols: Vec<ProtoShare> = proto_map
            .into_iter()
            .map(|(proto, (packets, bytes))| ProtoShare {
                label: match proto {
                    6 => "TCP",
                    17 => "UDP",
                    58 => "ICMPv6",
                    132 => "SCTP",
                    _ => "Other",
                }
                .to_owned(),
                packets,
                bytes,
                share: (bytes as f64 / total_b as f64) as f32,
            })
            .collect();
        l4_protocols.sort_by_key(|b| std::cmp::Reverse(b.bytes));
        Ipv6Telemetry {
            packets: self.packets_v6,
            bytes: self.bytes_v6,
            active_hosts: hosts.len() as u32,
            active_flows: self.ipv6_flows.len() as u32,
            l4_protocols,
            top_flows: flows,
        }
    }

    pub fn snapshot(&mut self) -> Snapshot {
        let now = self.clock_now();
        if self.last_finding_update == 0.0 || now - self.last_finding_update >= 0.5 {
            self.last_finding_update = now;
            self.recompute_findings(now);
        }

        // Global rate and history (10-minute / 600s rolling window).
        let mut traffic_history = Vec::with_capacity(telemetry::MAX_HISTORY_SECS);
        let cur = now.floor() as i64;
        for i in 0..telemetry::MAX_HISTORY_SECS {
            let sec = cur - (telemetry::MAX_HISTORY_SECS as i64 - 1 - i as i64);
            let b = self.global_buckets.get(&sec);
            traffic_history.push(TrafficSample {
                t: sec as f64,
                down_mbps: b.map(|x| x.down as f32 * 8.0 / 1_000_000.0).unwrap_or(0.0),
                up_mbps: b.map(|x| x.up as f32 * 8.0 / 1_000_000.0).unwrap_or(0.0),
                pps: b.map(|x| x.packets as f32).unwrap_or(0.0),
            });
        }
        // Build flows.
        struct FlowRow {
            view: FlowView,
            rate: f32,
            device_ip: Ipv4Addr,
        }
        let mut flow_rows: Vec<FlowRow> = Vec::with_capacity(self.flows.len());
        let mut device_active_flows: HashMap<Ipv4Addr, u32> = HashMap::new();
        let mut device_peers: HashMap<Ipv4Addr, HashSet<Ipv4Addr>> = HashMap::new();
        let mut class_bytes: HashMap<usize, u64> = HashMap::new();
        let mut class_flows: HashMap<usize, u64> = HashMap::new();
        let mut class_rate: HashMap<usize, f32> = HashMap::new();
        for f in self.flows.values() {
            let rate = f.rate_mbps(now);
            let active = f.last_ts >= now - 60.0;
            if active {
                *device_active_flows.entry(f.device_ip).or_insert(0) += 1;
                if f.direction != "lan" || f.device_ip != f.peer_ip {
                    device_peers
                        .entry(f.device_ip)
                        .or_default()
                        .insert(f.peer_ip);
                }
            }
            *class_bytes.entry(f.class_id).or_insert(0) += f.bytes;
            *class_flows.entry(f.class_id).or_insert(0) += 1;
            if active {
                *class_rate.entry(f.class_id).or_insert(0.0) += rate;
            }
            let peer_label = f.app_name().unwrap_or("").to_owned();
            let svc = if peer_label.is_empty() {
                None
            } else {
                patterns::identify_service(&peer_label)
            };
            let (rhythm, _) = patterns::classify_rhythm(
                f.packets,
                f.bytes,
                (f.last_ts - f.first_ts).max(0.0),
                f.ia_count,
                f.ia_mean,
                f.ia_m2,
                rate,
                !f.own_scan && (f.scan_like || f.is_syn_only()),
            );
            let view = FlowView {
                id: f.id,
                src_ip: f.init_src_ip,
                dst_ip: f.init_dst_ip,
                src_port: f.init_src_port,
                dst_port: f.init_dst_port,
                proto: match f.key.proto {
                    6 => "TCP",
                    17 => "UDP",
                    1 => "ICMP",
                    58 => "ICMPv6",
                    _ => "IP",
                }
                .to_owned(),
                device_ip: f.device_ip,
                device_name: String::new(),
                peer_ip: f.peer_ip,
                peer_port: f.peer_port,
                peer_label,
                class_id: f.class_id,
                class_label: f.class_label.clone(),
                confidence: f.confidence,
                packets: f.packets,
                bytes: f.bytes,
                fwd_packets: f.fwd_packets,
                rev_packets: f.rev_packets,
                rate_mbps: rate,
                first_seen: f.first_ts,
                last_seen: f.last_ts,
                direction: f.direction.clone(),
                sni_host: f.sni_host.clone(),
                http_host: f.http_host.clone(),
                dns_name: f.dns_name.clone(),
                tls_version: tls_version_label(f.tls_version),
                tcp_flags: f.tcp_flags_seen,
                scan_like: !f.own_scan && (f.scan_like || f.is_syn_only()),
                own_scan: f.own_scan,
                service_owner: svc.map(|s| s.owner.to_owned()),
                service_role: svc.map(|s| s.role.to_owned()),
                rhythm: rhythm.to_owned(),
                tls_cipher: if f.tls_cipher != 0 {
                    Some(telemetry::cipher_name_and_strength(f.tls_cipher).0.to_owned())
                } else {
                    None
                },
                rtt_ms: f.rtt_ms,
                retransmits: f.retransmits,
                zero_window: f.zero_window,
            };
            flow_rows.push(FlowRow {
                view,
                rate,
                device_ip: f.device_ip,
            });
        }

        // Devices.
        let mut devices: Vec<Device> = Vec::with_capacity(self.devices.len());
        let mut dev_names: HashMap<Ipv4Addr, String> = HashMap::new();
        for dev in self.devices.values() {
            let display_name = dev
                .hostname
                .clone()
                .or_else(|| dev.vendor.as_ref().map(|v| format!("{} ({})", v, dev.ip)))
                .unwrap_or_else(|| "Unknown device".to_owned());
            dev_names.insert(dev.ip, display_name.clone());
            let (down_rate, up_rate) = rate_from_dev_buckets(dev, now);
            let mut bw_down = Vec::with_capacity(60);
            let mut bw_up = Vec::with_capacity(60);
            let cur_sec = now.floor() as i64;
            for i in 0..60 {
                let sec = cur_sec - (59 - i) as i64;
                if let Some(b) = dev.buckets.get(&sec) {
                    bw_down.push(b.down as f32 * 8.0 / 1_000_000.0);
                    bw_up.push(b.up as f32 * 8.0 / 1_000_000.0);
                } else {
                    bw_down.push(0.0);
                    bw_up.push(0.0);
                }
            }
            let mut evidence = Vec::new();
            if dev.is_local {
                evidence.push("This computer — local capture source".to_owned());
            }
            if dev.is_gateway {
                evidence.push("Gateway / default route".to_owned());
            }
            if let Some(v) = &dev.vendor {
                evidence.push(format!("Vendor: {v}"));
            }
            if let Some(h) = &dev.hostname {
                evidence.push(format!("Hostname: {h}"));
            }
            if let Some(m) = &dev.mac {
                let rnd = if dev.random_mac { " (randomized)" } else { "" };
                evidence.push(format!("MAC: {m}{rnd}"));
            }
            if !dev.open_ports.is_empty() {
                let ports = dev
                    .open_ports
                    .iter()
                    .take(10)
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                evidence.push(format!("Open ports: {ports}"));
            }
            if !dev.services.is_empty() {
                let svcs = dev
                    .services
                    .iter()
                    .take(5)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                evidence.push(format!("Services: {svcs}"));
            }
            if !dev.discovered_by.is_empty() {
                let by = dev
                    .discovered_by
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                evidence.push(format!("Discovered via: {by}"));
            }
            if dev.packets > 0 {
                evidence.push(format!(
                    "Traffic: {} packets, {} up / {} down",
                    dev.packets,
                    fmt_bytes(dev.bytes_up),
                    fmt_bytes(dev.bytes_down)
                ));
            }
            if dev.own_scan_flows > 0 {
                evidence.push(format!(
                    "networkpanda discovery traffic: {} probes (excluded from risk)",
                    dev.own_scan_flows
                ));
            }
            evidence.truncate(10);
            let online = dev.is_local || (now - dev.last_seen) < 180.0;
            let risk_level = RiskLevel::from_score(dev.risk);
            devices.push(Device {
                ip: dev.ip,
                mac: dev.mac.clone(),
                vendor: dev.vendor.clone(),
                hostname: dev.hostname.clone(),
                display_name,
                is_gateway: dev.is_gateway,
                is_local: dev.is_local,
                online,
                device_type: dev.device_type.clone(),
                type_confidence: dev.type_confidence,
                type_probs: dev.type_probs.clone(),
                evidence,
                open_ports: dev.open_ports.iter().copied().collect(),
                services: dev.services.iter().cloned().collect(),
                discovered_by: dev.discovered_by.iter().cloned().collect(),
                first_seen: dev.first_seen,
                last_seen: dev.last_seen,
                bytes_down: dev.bytes_down,
                bytes_up: dev.bytes_up,
                down_mbps: down_rate,
                up_mbps: up_rate,
                bandwidth_down: bw_down,
                bandwidth_up: bw_up,
                active_flows: device_active_flows.get(&dev.ip).copied().unwrap_or(0),
                unique_peers: device_peers
                    .get(&dev.ip)
                    .map(|s| s.len() as u32)
                    .unwrap_or(0),
                risk: dev.risk,
                risk_level,
                risk_delta: dev.risk_delta,
                risk_history: dev.risk_history.iter().copied().collect(),
                anomaly: dev.anomaly_score,
                anomaly_peak: dev.anomaly_peak,
                finding_ids: dev.finding_ids.clone(),
                top_finding: dev.top_finding.clone(),
                recommendation: dev.recommendation.clone(),
                owner_hint: patterns::owner_hint_from_hostname(dev.hostname.as_deref()),
                dominant_rhythm: None,
            });
        }
        devices.sort_by(|a, b| {
            b.risk
                .partial_cmp(&a.risk)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| {
                    (b.down_mbps + b.up_mbps)
                        .partial_cmp(&(a.down_mbps + a.up_mbps))
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| a.ip.cmp(&b.ip))
        });

        flow_rows.sort_by(|a, b| {
            b.rate
                .partial_cmp(&a.rate)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.view.bytes.cmp(&a.view.bytes))
                .then_with(|| a.view.id.cmp(&b.view.id))
        });
        let max_flows = 400;
        let flows: Vec<FlowView> = flow_rows
            .iter()
            .take(max_flows)
            .map(|r| {
                let mut v = r.view.clone();
                v.device_name = dev_names
                    .get(&r.device_ip)
                    .cloned()
                    .unwrap_or_else(|| r.device_ip.to_string());
                v
            })
            .collect();

        let class_totals: Vec<ClassTotal> = {
            let mut ids: BTreeSet<usize> = BTreeSet::new();
            ids.extend(class_bytes.keys().copied());
            ids.extend(class_flows.keys().copied());
            let mut out: Vec<ClassTotal> = ids
                .into_iter()
                .map(|id| ClassTotal {
                    class_id: id,
                    label: short_flow_label(id).to_owned(),
                    bytes: class_bytes.get(&id).copied().unwrap_or(0),
                    flows: class_flows.get(&id).copied().unwrap_or(0),
                    rate_mbps: class_rate.get(&id).copied().unwrap_or(0.0),
                })
                .filter(|c| c.flows > 0)
                .collect();
            out.sort_by(|a, b| {
                b.rate_mbps
                    .partial_cmp(&a.rate_mbps)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| b.bytes.cmp(&a.bytes))
                    .then_with(|| a.label.cmp(&b.label))
            });
            out
        };

        let findings: Vec<Finding> = self.findings.values().cloned().collect();
        let recommendations = self.build_recommendations();
        let mut findings_sorted = findings;
        let mut resolved_sorted: Vec<Finding> = self.resolved_findings.iter().cloned().collect();
        resolved_sorted.sort_by(|a, b| {
            b.resolved_at
                .unwrap_or(b.last_seen)
                .partial_cmp(&a.resolved_at.unwrap_or(a.last_seen))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        findings_sorted.sort_by(|a, b| {
            b.severity
                .rank()
                .cmp(&a.severity.rank())
                .then_with(|| {
                    b.last_seen
                        .partial_cmp(&a.last_seen)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| a.id.cmp(&b.id))
        });

        let online = devices.iter().filter(|d| d.online).count();
        let risk_critical = devices
            .iter()
            .filter(|d| d.risk_level == RiskLevel::Critical)
            .count();
        let risk_suspicious = devices
            .iter()
            .filter(|d| d.risk_level == RiskLevel::Suspicious)
            .count();
        let risk_watch = devices
            .iter()
            .filter(|d| d.risk_level == RiskLevel::Watch)
            .count();
        let risk_ok = devices
            .iter()
            .filter(|d| d.risk_level == RiskLevel::Ok)
            .count();
        let findings_high = findings_sorted
            .iter()
            .filter(|f| f.severity.rank() >= 3)
            .count();
        let findings_total = findings_sorted.len();
        let bytes_total: u64 = self.bytes_seen;
        let stats = self.ml.stats();
        let ml = MlInfo {
            version: MlEngine::version().to_owned(),
            flow_trees: stats.flow_trees,
            device_trees: stats.device_trees,
            flow_train_acc: stats.flow_train_acc,
            device_train_acc: stats.device_train_acc,
            simd_enabled: stats.simd_enabled != 0,
            flow_infers: stats.flow_infer_count,
            flow_infer_ns: stats.flow_infer_ns,
            device_infers: stats.device_infer_count,
            online_updates: stats.flow_online_updates,
            anomaly_updates: stats.anomaly_updates,
            weak_labels: self.weak_labels,
        };

        let mut events: Vec<EventItem> = self.events.iter().cloned().collect();
        events.sort_by(|a, b| b.t.partial_cmp(&a.t).unwrap_or(std::cmp::Ordering::Equal));
        events.truncate(120);

        let age = (now - self.capture_started_wall).max(0.5);
        let capture_packets = self.packets_seen;
        let (global_down, global_up) =
            global_rates(&self.global_buckets, now, self.capture_started_wall);
        let gpackets: u64 = self
            .global_buckets
            .iter()
            .filter(|(&sec, _)| sec >= cur - 1)
            .map(|(_, b)| b.packets)
            .sum();
        let packet_rate = if now - self.capture_started_wall < 2.0 {
            self.packets_seen as f32 / age as f32
        } else {
            gpackets as f32 / 2.0
        };
        let _ = self.dropped;
        let (down_now, up_now) = global_rates(&self.global_buckets, now, self.capture_started_wall);
        let capture = CaptureInfo {
            mode: self.capture.mode.clone(),
            iface: self.capture.iface.clone(),
            link: self.capture.link.clone(),
            running: self.capture.running,
            error: self.capture.error.clone(),
            packets: capture_packets,
            bytes: self.bytes_seen,
            dropped: self.dropped,
            packet_rate,
            mbps: global_down + global_up,
        };

        let mut status_line = if self.scan.running {
            format!("Scanning {}…", self.scan.subnets.join(", "))
        } else if self.replay {
            format!(
                "Replay — {} flows, {} devices",
                self.flows.len(),
                devices.len()
            )
        } else if let Some(err) = &self.capture.error {
            err.clone()
        } else {
            format!(
                "Live capture on {}",
                self.capture.iface.as_deref().unwrap_or("—")
            )
        };
        if self.packets_v6 > 0 {
            status_line.push_str(&format!(
                " · {} IPv6 pkts unanalysed · {} IPv6 flows unclassified",
                self.packets_v6,
                self.ipv6_flows.len()
            ));
            if let Some((key, count)) = self.ipv6_flows.iter().max_by_key(|(_, c)| c.bytes) {
                let proto = match key.proto {
                    6 => "TCP".to_owned(),
                    17 => "UDP".to_owned(),
                    58 => "ICMPv6".to_owned(),
                    132 => "SCTP".to_owned(),
                    n => format!("proto {n}"),
                };
                let a = std::net::Ipv6Addr::from(key.a.to_be_bytes());
                let b = std::net::Ipv6Addr::from(key.b.to_be_bytes());
                status_line.push_str(&format!(
                    " · IPv6 flow [{a}]:{} {proto} [{b}]:{} ({})",
                    key.a_port,
                    key.b_port,
                    fmt_bytes(count.bytes)
                ));
            }
        }

        if self.last_iface_poll == 0.0 || now - self.last_iface_poll >= 2.0 {
            let mut fresh_ifaces = scanner::list_interface_stats();
            self.telemetry.enrich_interfaces(now, &mut fresh_ifaces);
            self.cached_interfaces = fresh_ifaces;
            self.last_iface_poll = now;
        }
        // Fill per-device dominant rhythm from active flows.
        let mut dev_rhythms: HashMap<Ipv4Addr, HashMap<String, u32>> = HashMap::new();
        for f in &flows {
            if !f.rhythm.is_empty() {
                *dev_rhythms.entry(f.device_ip).or_default().entry(f.rhythm.clone()).or_insert(0) += 1;
            }
        }
        for d in &mut devices {
            if let Some(m) = dev_rhythms.get(&d.ip) {
                d.dominant_rhythm = m.iter().max_by_key(|(_, c)| *c).map(|(k, _)| k.clone());
            }
        }
        let frequency_buckets = patterns::build_frequency_buckets(&flows);
        if self.last_class_sample == 0.0 || now - self.last_class_sample >= 1.0 {
            self.last_class_sample = now;
            let classes: Vec<(String, f32)> = class_totals
                .iter()
                .take(8)
                .map(|c| (c.label.clone(), c.rate_mbps))
                .collect();
            self.class_history.push_back(ClassHistorySample { t: now, classes });
            while self.class_history.len() > telemetry::MAX_HISTORY_SECS {
                self.class_history.pop_front();
            }
        }
        let dev_ctxs: Vec<DeviceContext> = devices
            .iter()
            .map(|d| DeviceContext {
                ip: d.ip,
                name: d.display_name.clone(),
                device_type: d.device_type.clone(),
                owner_hint: d.owner_hint.clone(),
                is_local: d.is_local,
            })
            .collect();
        let detected_patterns = self.pattern_tracker.build_patterns(
            now,
            &dev_ctxs,
            &flows,
            &findings_sorted,
            &self.cached_interfaces,
            &capture.mode,
            capture.iface.as_deref(),
        );

        let device_count = devices.len();
        let _ = (flow_rows.len(), max_flows, self.seed);
        let transport = self.telemetry.build_transport(now, &flows);
        let dns = self.telemetry.build_dns(now, &dev_names);
        let tls = self.telemetry.build_tls(&flows, false);
        let lan_matrix = self.telemetry.build_lan_matrix(&flows, &dev_names);
        let ipv6 = self.build_ipv6_telemetry();
        let probes = self.telemetry.probes.clone();
        let mut autonomous = self.telemetry.autonomous.clone();
        autonomous.uptime_secs = (now - self.started).max(0.0);

        Snapshot {
            now,
            started: self.started,
            version: crate::VERSION.to_owned(),
            capture,
            scan: self.scan.clone(),
            devices,
            flows,
            findings: findings_sorted,
            resolved_findings: resolved_sorted,
            recommendations,
            traffic_history,
            class_totals,
            totals: Totals {
                devices: device_count,
                online,
                flows_active: self
                    .flows
                    .values()
                    .filter(|f| f.last_ts >= now - 60.0)
                    .count() as u32,
                flows_total: self.next_flow_id.saturating_sub(1),
                bytes_total,
                down_mbps: down_now,
                up_mbps: up_now,
                packets: self.packets_seen,
                risk_critical,
                risk_suspicious,
                risk_watch,
                risk_ok,
                findings_high,
                findings_total,
                ipv6_packets: self.packets_v6,
                ipv6_bytes: self.bytes_v6,
            },
            ml,
            events,
            simulated: false,
            status_line,
            patterns: detected_patterns,
            class_history: self.class_history.iter().cloned().collect(),
            frequency_buckets,
            interfaces: self.cached_interfaces.clone(),
            transport,
            dns,
            tls,
            lan_matrix,
            ipv6,
            probes,
            autonomous,
        }
    }
}

fn rate_from_dev_buckets(dev: &DeviceState, now: f64) -> (f32, f32) {
    let cur = now.floor() as i64;
    let age = (now - dev.first_seen).max(0.0);
    let span = if age < 1.5 { age.max(0.5) } else { 2.0 };
    let mut down = 0u64;
    let mut up = 0u64;
    if age < 1.5 {
        for b in dev.buckets.values() {
            down = down.saturating_add(b.down);
            up = up.saturating_add(b.up);
        }
    } else {
        for sec in [cur - 1, cur] {
            if let Some(b) = dev.buckets.get(&sec) {
                down = down.saturating_add(b.down);
                up = up.saturating_add(b.up);
            }
        }
    }
    let d = (down as f64 * 8.0 / span / 1_000_000.0) as f32;
    let u = (up as f64 * 8.0 / span / 1_000_000.0) as f32;
    (d.max(0.0), u.max(0.0))
}

fn global_rates(buckets: &BTreeMap<i64, DevBucket>, now: f64, capture_started: f64) -> (f32, f32) {
    let cur = now.floor() as i64;
    let age = (now - capture_started).max(0.0);
    let span = if age < 1.5 { age.max(0.5) } else { 2.0 };
    let mut down = 0u64;
    let mut up = 0u64;
    if age < 1.5 {
        for b in buckets.values() {
            down = down.saturating_add(b.down);
            up = up.saturating_add(b.up);
        }
    } else {
        for sec in [cur - 1, cur] {
            if let Some(b) = buckets.get(&sec) {
                down = down.saturating_add(b.down);
                up = up.saturating_add(b.up);
            }
        }
    }
    let d = (down as f64 * 8.0 / span / 1_000_000.0) as f32;
    let u = (up as f64 * 8.0 / span / 1_000_000.0) as f32;
    (d.max(0.0), u.max(0.0))
}

/// Convenience wrapper for tests/offline analysis.
pub fn analyze_pcap(
    path: &std::path::Path,
    extra_cidrs: &[String],
    seed: u32,
) -> Result<Analyzer, String> {
    let ctx = NetworkContext::from_system(extra_cidrs);
    let mut a = Analyzer::new(ctx, true, seed);
    a.capture_started_wall = wall_unix();
    let mut error: Option<String> = None;
    let result = ffi::capture_file(path, |pkt| {
        a.on_packet(&pkt);
        false
    });
    match result {
        Ok(_) => {
            a.capture.running = false;
            a.on_packet_finish();
        }
        Err(code) => {
            error = Some(ffi::capture_error_text(code).to_owned());
            a.capture.running = false;
            a.capture.error = error.clone();
        }
    }
    match error {
        Some(e) => Err(e),
        None => Ok(a),
    }
}

impl Analyzer {
    fn on_packet_finish(&mut self) {
        let now = self.clock_now();
        self.tick_at(now);
        self.mark_capture_stopped();
    }

    fn tick_at(&mut self, now: f64) {
        self.last_tick = now;
        self.update_anomalies(now);
        self.classify_devices(now);
        self.last_finding_update = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> NetworkContext {
        NetworkContext {
            interfaces: Vec::new(),
            local_ips: vec![Ipv4Addr::new(192, 168, 1, 10)],
            subnets: vec![(Ipv4Addr::new(192, 168, 1, 0), 24)],
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            hostname: "panda-test".to_owned(),
            local_mac: Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x10]),
        }
    }

    fn syn(ts: f64, src: Ipv4Addr, dst: Ipv4Addr, dport: u16) -> Packet {
        let mut p = Packet {
            ts_ns: (ts * 1e9) as u64,
            caplen: 74,
            wirelen: 74,
            payload_len: 0,
            src_port: 40000 + dport,
            dst_port: dport,
            eth_type: 0x0800,
            ip_version: 4,
            l4_proto: 6,
            tcp_flags: ffi::TCP_SYN,
            ttl: 64,
            src_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x10],
            dst_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x50],
            ..Default::default()
        };
        p.src_ip[..4].copy_from_slice(&src.octets());
        p.dst_ip[..4].copy_from_slice(&dst.octets());
        p
    }

    fn dns_query(ts: f64, src: Ipv4Addr, dst: Ipv4Addr, name: &str, qtype: u16) -> Packet {
        let mut p = Packet {
            ts_ns: (ts * 1e9) as u64,
            caplen: 110,
            wirelen: 110,
            payload_len: name.len() as u32,
            src_port: 53000,
            dst_port: 53,
            eth_type: 0x0800,
            ip_version: 4,
            l4_proto: 17,
            ttl: 64,
            src_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x10],
            dst_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            app_kind: ffi::NP_APP_DNS_QUERY,
            dns_qtype: qtype,
            app_data: name.to_owned(),
            ..Default::default()
        };
        p.src_ip[..4].copy_from_slice(&src.octets());
        p.dst_ip[..4].copy_from_slice(&dst.octets());
        p
    }

    #[test]
    fn own_scan_flows_are_tagged_and_not_flagged_as_port_scan() {
        let mut a = Analyzer::new(ctx(), true, 1);
        let now = wall_unix();
        a.set_scan_running("192.168.1.0/24");
        let local = Ipv4Addr::new(192, 168, 1, 10);
        let target = Ipv4Addr::new(192, 168, 1, 50);
        for port in 1..=24 {
            a.on_packet(&syn(now + port as f64 * 0.01, local, target, port));
        }
        let snap = a.snapshot();
        let own: Vec<_> = snap.flows.iter().filter(|f| f.own_scan).collect();
        assert_eq!(own.len(), 24, "all probe flows must be marked own_scan");
        assert!(
            !snap.findings.iter().any(|f| f.category == "scan"),
            "own probes must not raise a port-scan finding"
        );
        let dev = snap
            .devices
            .iter()
            .find(|d| d.ip == local)
            .expect("local device exists");
        assert_eq!(
            dev.bytes_up, 0,
            "own scan traffic is excluded from device totals"
        );
    }

    #[test]
    fn flow_table_stays_bounded_under_unique_flow_burst() {
        let mut a = Analyzer::new(ctx(), true, 1);
        let now = wall_unix();
        let local = Ipv4Addr::new(192, 168, 1, 10);
        for i in 0..(MAX_FLOWS as u32 + 400) {
            let peer = Ipv4Addr::new(198, 51, 100 + ((i / 60000) % 200) as u8, (i % 250) as u8);
            let mut p = syn(
                now + i as f64 * 0.00001,
                local,
                peer,
                1024 + (i % 60000) as u16,
            );
            p.src_port = 1024 + (i % 60000) as u16;
            p.dst_port = 443;
            p.ts_ns = ((now + i as f64 * 0.00001) * 1e9) as u64;
            // Vary the peer address so each packet opens a distinct flow.
            a.on_packet(&p);
        }
        let snap = a.snapshot();
        assert!(
            snap.totals.flows_active <= MAX_FLOWS as u32,
            "active flow table grew past cap: {}",
            snap.totals.flows_active
        );
    }

    #[test]
    fn totals_stay_monotonic_across_flow_eviction() {
        let mut a = Analyzer::new(ctx(), true, 1);
        let now = wall_unix();
        let local = Ipv4Addr::new(192, 168, 1, 10);
        let mut early_packets = 0u64;
        let mut early_bytes = 0u64;
        for i in 0..(MAX_FLOWS as u32 + 500) {
            let peer = Ipv4Addr::new(198, 51, 100, (i % 250) as u8);
            let mut p = syn(now + i as f64 * 0.00001, local, peer, 443);
            p.src_port = 1024 + (i % 60000) as u16;
            a.on_packet(&p);
            if i == 1200 {
                let snap = a.snapshot();
                early_packets = snap.totals.packets;
                early_bytes = snap.totals.bytes_total;
            }
        }
        let snap = a.snapshot();
        assert!(
            snap.totals.packets >= early_packets,
            "packet total must not drop when flows evict"
        );
        assert!(
            snap.totals.bytes_total >= early_bytes,
            "byte total must not drop when flows evict"
        );
        assert_eq!(snap.totals.packets, snap.capture.packets);
        assert_eq!(snap.totals.bytes_total, snap.capture.bytes);
    }

    #[test]
    fn dns_finding_expires_with_window_and_archives_resolution() {
        let mut a = Analyzer::new(ctx(), true, 1);
        let now = wall_unix();
        let local = Ipv4Addr::new(192, 168, 1, 10);
        let resolver = Ipv4Addr::new(192, 168, 1, 1);
        let name = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9.tunnel.example";
        for i in 0..12 {
            let qtype = if i < 8 { 16 } else { 1 };
            a.on_packet(&dns_query(
                now + i as f64 * 0.1,
                local,
                resolver,
                name,
                qtype,
            ));
        }
        // A later packet drives the next evaluation tick with all 12 queries present.
        a.on_packet(&syn(now + 1.6, local, Ipv4Addr::new(198, 51, 100, 9), 4444));
        let active = a.snapshot();
        let dns = active
            .findings
            .iter()
            .find(|f| f.id == format!("dns:{local}"))
            .expect("windowed DNS pattern must raise a finding");
        let first_seen = dns.first_seen;
        assert!(active.resolved_findings.is_empty());
        assert!(
            active
                .events
                .iter()
                .any(|e| e.kind == "dns" && e.finding_id.as_deref() == Some(dns.id.as_str())),
            "new finding must emit a linked timeline event"
        );
        let dev = active
            .devices
            .iter()
            .find(|d| d.ip == local)
            .expect("local device");
        assert!(dev.risk > 0.0);
        assert!(dev.risk_delta > 0.0, "risk delta should show the new bump");
        assert!(!dev.risk_history.is_empty());

        // Let the 2-minute DNS window and the 45-second finding grace expire.
        let later = now + 200.0;
        let mut keepalive = syn(later, local, Ipv4Addr::new(198, 51, 100, 7), 4444);
        keepalive.ts_ns = (later * 1e9) as u64;
        a.on_packet(&keepalive);
        let after = a.snapshot();
        assert!(
            !after
                .findings
                .iter()
                .any(|f| f.id == format!("dns:{local}")),
            "stale DNS evidence must not keep the finding active"
        );
        let resolved = after
            .resolved_findings
            .iter()
            .find(|f| f.id == format!("dns:{local}"))
            .expect("resolved finding must be archived");
        assert_eq!(resolved.first_seen, first_seen);
        assert!(resolved.resolved_at.is_some());
        assert!(
            (resolved.duration(after.now) - (after.now - first_seen)).abs() < 1e-6,
            "archived duration must span first observation to resolution"
        );
        assert!(after.events.iter().any(|e| {
            e.kind == "resolved" && e.finding_id.as_deref() == Some(resolved.id.as_str())
        }));
        let dev_after = after
            .devices
            .iter()
            .find(|d| d.ip == local)
            .expect("local device");
        assert!(
            dev_after.risk_delta < 0.0,
            "risk delta should show the drop"
        );
        assert!(!dev_after.risk_history.is_empty());
        assert!(dev_after.risk_history.len() <= 60);
        assert!(
            (dev_after.risk_history.last().copied().unwrap_or(-1.0) - dev_after.risk).abs() < 1e-4,
            "latest risk history sample must match current risk"
        );
        assert!(dev_after
            .risk_history
            .iter()
            .all(|r| r.is_finite() && (0.0..=100.0).contains(r)));

        // Further ticks after resolution must not duplicate the archive entry or event.
        for step in 1..=3 {
            let extra = later + step as f64 * 10.0;
            let mut keepalive = syn(extra, local, Ipv4Addr::new(198, 51, 100, 7), 4444);
            keepalive.ts_ns = (extra * 1e9) as u64;
            a.on_packet(&keepalive);
        }
        let repeated = a.snapshot();
        let id = format!("dns:{local}");
        assert_eq!(
            repeated
                .resolved_findings
                .iter()
                .filter(|f| f.id == id)
                .count(),
            1,
            "resolved finding must be archived exactly once"
        );
        assert_eq!(
            repeated
                .events
                .iter()
                .filter(|e| e.kind == "resolved" && e.finding_id.as_deref() == Some(id.as_str()))
                .count(),
            1,
            "resolution event must be emitted exactly once"
        );
    }

    #[test]
    fn dns_window_boundary_keeps_120s_but_expires_at_121s() {
        let base = wall_unix();
        let local = Ipv4Addr::new(192, 168, 1, 10);
        let resolver = Ipv4Addr::new(192, 168, 1, 1);
        let name = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9.tunnel.example";
        let active_at = |delta: f64| {
            let mut a = Analyzer::new(ctx(), true, 7);
            for i in 0..12 {
                let qtype = if i < 8 { 16 } else { 1 };
                a.on_packet(&dns_query(base, local, resolver, name, qtype));
            }
            a.on_packet(&syn(
                base + delta,
                local,
                Ipv4Addr::new(198, 51, 100, 9),
                4444,
            ));
            let snap = a.snapshot();
            let id = format!("dns:{local}");
            assert_eq!(
                snap.resolved_findings.iter().filter(|f| f.id == id).count(),
                0,
                "fresh analyzer should have no archive at delta={delta}"
            );
            snap.findings.iter().any(|f| f.id == id)
        };
        assert!(active_at(119.0), "119s old DNS queries remain in window");
        assert!(active_at(120.0), "120s boundary remains in window");
        assert!(!active_at(121.0), "121s old DNS queries expire from window");
    }

    #[test]
    fn non_own_scan_syn_sweep_still_flags_port_scan() {
        let mut a = Analyzer::new(ctx(), true, 1);
        let now = wall_unix();
        let local = Ipv4Addr::new(192, 168, 1, 10);
        let target = Ipv4Addr::new(192, 168, 1, 50);
        for port in 1..=40 {
            a.on_packet(&syn(now + port as f64 * 0.01, local, target, port));
        }
        // Advance past the finding-refresh interval so the sweep is re-scored.
        a.on_packet(&syn(now + 1.0, local, target, 41));
        let snap = a.snapshot();
        assert!(snap.flows.iter().all(|f| !f.own_scan));
        assert!(
            snap.findings.iter().any(|f| f.category == "scan"),
            "unexplained SYN sweep must still be detected"
        );
    }
    #[test]
    fn arp_traffic_discovers_sender_device_passively() {
        let now = wall_unix();
        let sender = Ipv4Addr::new(192, 168, 1, 77);
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
        let mac_str = mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":");
        for op in [1u8, 2] {
            let mut a = Analyzer::new(ctx(), true, 1);
            let mut p = Packet {
                ts_ns: (now * 1e9) as u64,
                caplen: 60,
                wirelen: 60,
                eth_type: 0x0806,
                ip_version: 0,
                l4_proto: 0,
                arp_op: op,
                src_mac: mac,
                ..Default::default()
            };
            p.src_ip[..4].copy_from_slice(&sender.octets());
            a.on_packet(&p);
            let snap = a.snapshot();
            let dev = snap
                .devices
                .iter()
                .find(|d| d.ip == sender)
                .unwrap_or_else(|| panic!("ARP op={op} must register the sender device"));
            assert_eq!(dev.mac.as_deref(), Some(mac_str.as_str()));
            assert!(
                !snap.flows.iter().any(|f| f.src_ip == sender),
                "ARP op={op} must not produce a flow"
            );
        }
        // Non-ARP or zero op stays ignored.
        {
            let mut a = Analyzer::new(ctx(), true, 1);
            let mut p = Packet {
                ts_ns: (now * 1e9) as u64,
                caplen: 60,
                wirelen: 60,
                eth_type: 0x0806,
                ip_version: 0,
                l4_proto: 0,
                arp_op: 0,
                src_mac: mac,
                ..Default::default()
            };
            p.src_ip[..4].copy_from_slice(&sender.octets());
            a.on_packet(&p);
            let snap = a.snapshot();
            assert!(!snap.devices.iter().any(|d| d.ip == sender));
        }
        // ARP for a non-LAN sender stays ignored (no WAN-side device injection).
        {
            let mut a = Analyzer::new(ctx(), true, 1);
            let wan = Ipv4Addr::new(203, 0, 113, 5);
            let mut p = Packet {
                ts_ns: (now * 1e9) as u64,
                caplen: 60,
                wirelen: 60,
                eth_type: 0x0806,
                ip_version: 0,
                l4_proto: 0,
                arp_op: 2,
                src_mac: mac,
                ..Default::default()
            };
            p.src_ip[..4].copy_from_slice(&wan.octets());
            a.on_packet(&p);
            let snap = a.snapshot();
            assert!(!snap.devices.iter().any(|d| d.ip == wan));
        }
    }

    #[test]
    fn out_of_order_packets_keep_flow_timestamps_monotonic() {
        let mut a = Analyzer::new(ctx(), true, 1);
        let base = 1_800_000_000.0;
        let local = Ipv4Addr::new(192, 168, 1, 10);
        let peer = Ipv4Addr::new(192, 168, 1, 50);
        a.on_packet(&syn(base + 1000.0, local, peer, 443));
        a.on_packet(&syn(base + 600.0, local, peer, 443));
        let snap = a.snapshot();
        let flow = snap.flows.first().expect("flow present");
        assert_eq!(flow.first_seen, base + 600.0);
        assert_eq!(flow.last_seen, base + 1000.0);
    }

    #[test]
    fn dns_event_window_is_bounded() {
        let mut a = Analyzer::new(ctx(), true, 1);
        let base = 1_800_000_000.0;
        let local = Ipv4Addr::new(192, 168, 1, 10);
        let resolver = Ipv4Addr::new(192, 168, 1, 1);
        for i in 0..(DNS_EVENTS_CAP * 2) {
            let mut q = dns_query(
                base + i as f64 * 0.001,
                local,
                resolver,
                "bounded.example",
                1,
            );
            q.src_port = 53000 + (i % 100) as u16;
            a.on_packet(&q);
        }
        let dev = a.devices.get(&local).expect("local device");
        assert!(
            dev.dns_events.len() <= DNS_EVENTS_CAP,
            "dns event buffer grew to {}",
            dev.dns_events.len()
        );
    }

    #[test]
    fn mdns_services_and_dhcp_hostnames_are_trimmed_and_capped() {
        let mut a = Analyzer::new(ctx(), true, 9);
        let ip = Ipv4Addr::new(192, 168, 1, 50);
        let dst = Ipv4Addr::new(192, 168, 1, 255);
        let mut p = Packet { app_kind: ffi::NP_APP_MDNS, src_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x50], ..Default::default() };
        for i in 0..100 {
            p.app_data = format!("_svc{}.{}", i, "a".repeat(200));
            p.app_extra = format!("{}.local", "h".repeat(200));
            a.note_app_side_effects(&p, ip, dst, 1000.0 + i as f64);
        }
        let dev = a.devices.get(&ip).expect("mdns device");
        assert!(dev.services.len() <= MAX_SERVICES_PER_DEVICE);
        assert!(dev
            .services
            .iter()
            .all(|s| s.chars().count() <= MAX_STR_LEN));
        assert!(dev
            .hostname
            .as_ref()
            .is_some_and(|h| h.chars().count() <= MAX_STR_LEN));

        let d = Packet { app_kind: ffi::NP_APP_DHCP, app_data: "d".repeat(300), ..Default::default() };
        a.note_app_side_effects(&d, ip, dst, 1100.0);
        let dev = a.devices.get(&ip).expect("dhcp device");
        assert_eq!(
            dev.hostname.as_deref().map(|h| h.chars().count()),
            Some(MAX_STR_LEN)
        );
    }

    #[test]
    fn device_table_is_bounded_under_spoofed_source_burst() {
        let mut c = ctx();
        c.subnets = vec![(Ipv4Addr::new(10, 0, 0, 0), 8)];
        let mut a = Analyzer::new(c, true, 3);
        let base = 1_800_000_000.0;
        let local = Ipv4Addr::new(192, 168, 1, 10);
        for i in 0..(MAX_DEVICES * 2 + 200) {
            let src = Ipv4Addr::new(
                10,
                1 + (i / 60000) as u8,
                ((i / 250) % 250) as u8,
                (i % 250 + 1) as u8,
            );
            a.on_packet(&syn(base + i as f64 * 0.00001, src, local, 443));
        }
        assert!(
            a.devices.len() <= MAX_DEVICES * 2,
            "device table grew to {}",
            a.devices.len()
        );
    }

    #[test]
    fn mixed_ipv4_ipv6_replay_tracks_ipv6_flow_without_ipv4_flow() {
        let mut a = Analyzer::new(ctx(), true, 1);
        let now = wall_unix();
        let local = Ipv4Addr::new(192, 168, 1, 10);
        let peer = Ipv4Addr::new(198, 51, 100, 7);
        let mut v4 = syn(now, local, peer, 443);
        v4.caplen = 100;
        v4.wirelen = 100;
        a.on_packet(&v4);

        let mut v6 = syn(now + 0.001, local, peer, 443);
        v6.ip_version = 6;
        v6.eth_type = 0x86dd;
        v6.src_ip = [0u8; 16];
        v6.src_ip[0] = 0xfe;
        v6.src_ip[1] = 0x80;
        v6.dst_ip = [0u8; 16];
        v6.dst_ip[0..4].copy_from_slice(&[0x20, 0x01, 0xdb, 0x08]);
        v6.caplen = 60;
        v6.wirelen = 60;
        a.on_packet(&v6);

        let snap = a.snapshot();
        assert_eq!(snap.totals.packets, 2, "wire packet count keeps every frame");
        assert_eq!(snap.totals.bytes_total, 160);
        assert_eq!(snap.totals.ipv6_packets, 1);
        assert_eq!(snap.totals.ipv6_bytes, 60);
        assert_eq!(snap.flows.len(), 1, "IPv6 must not open an IPv4 flow");
        assert!(snap.status_line.contains("IPv6"));
        assert!(
            snap.status_line.contains("2001:db08::"),
            "identifiable IPv6 flow endpoint missing"
        );
        assert!(snap.status_line.contains("fe80::"), "IPv6 link-local flow endpoint missing");
        assert!(snap.status_line.contains("1 IPv6 flows unclassified"));
        assert_eq!(snap.flows.len(), 1, "IPv6 must not open an IPv4 flow");
        assert_eq!(snap.flows[0].packets, 1, "IPv4 results preserved");
        let v6_dev = snap
            .devices
            .iter()
            .any(|d| d.ip == Ipv4Addr::new(254, 128, 0, 0));
        assert!(!v6_dev, "IPv6 source must not create a device");
    }

    fn v6(ts: f64, src: [u8; 16], dst: [u8; 16], sport: u16, dport: u16, proto: u8) -> Packet {
        Packet {
            ts_ns: (ts * 1e9) as u64,
            caplen: 60,
            wirelen: 60,
            payload_len: 0,
            src_port: sport,
            dst_port: dport,
            eth_type: 0x86dd,
            ip_version: 6,
            l4_proto: proto,
            src_ip: src,
            dst_ip: dst,
            ..Default::default()
        }
    }

    #[test]
    fn ipv6_flow_reverse_direction_aggregates_into_one_flow() {
        let mut a = Analyzer::new(ctx(), true, 1);
        let now = wall_unix();
        let s = [0u8; 16];
        let d = [0u8; 16];
        let mut src = s;
        src[0..4].copy_from_slice(&[0x20, 0x01, 0xdb, 0x08]);
        src[15] = 1;
        let mut dst = d;
        dst[0] = 0xfe;
        dst[1] = 0x80;
        dst[15] = 2;
        a.on_packet(&v6(now, src, dst, 80, 443, 6));
        a.on_packet(&v6(now + 0.001, dst, src, 443, 80, 6));
        assert_eq!(a.ipv6_flows.len(), 1, "reverse direction must reuse flow key");
        let count = a.ipv6_flows.values().next().copied().unwrap_or_default();
        assert_eq!(count.packets, 2);
        assert_eq!(count.bytes, 120);
        let snap = a.snapshot();
        assert!(snap.status_line.contains("[2001:db08::1]:80"));
        assert!(snap.status_line.contains("(120 B)"));
    }

    #[test]
    fn ipv6_flow_distinct_ports_and_protocols_stay_separate() {
        let mut a = Analyzer::new(ctx(), true, 1);
        let now = wall_unix();
        let mut src = [0u8; 16];
        src[0..4].copy_from_slice(&[0x20, 0x01, 0xdb, 0x08]);
        src[15] = 1;
        let mut dst = [0u8; 16];
        dst[0] = 0xfe;
        dst[1] = 0x80;
        dst[15] = 2;
        a.on_packet(&v6(now, src, dst, 80, 443, 6));
        a.on_packet(&v6(now + 0.001, src, dst, 53, 5353, 17));
        a.on_packet(&v6(now + 0.002, src, dst, 0, 0, 58));
        assert_eq!(a.ipv6_flows.len(), 3);
        let snap = a.snapshot();
        assert!(snap.status_line.contains("3 IPv6 flows unclassified"));
    }

    #[test]
    fn ipv6_excluded_endpoints_do_not_open_flows() {
        let mut a = Analyzer::new(ctx(), true, 1);
        let now = wall_unix();
        let mut global = [0u8; 16];
        global[0..4].copy_from_slice(&[0x20, 0x01, 0xdb, 0x08]);
        global[15] = 1;
        let mut multicast = [0u8; 16];
        multicast[0] = 0xff;
        multicast[15] = 2;
        let unspecified = [0u8; 16];
        let mut loopback = [0u8; 16];
        loopback[15] = 1;
        a.on_packet(&v6(now, global, multicast, 80, 443, 6));
        a.on_packet(&v6(now + 0.001, unspecified, global, 80, 443, 6));
        a.on_packet(&v6(now + 0.002, loopback, global, 80, 443, 6));
        assert!(a.ipv6_flows.is_empty(), "excluded endpoints must not open flows");
        assert_eq!(a.packets_v6, 3);
        let snap = a.snapshot();
        assert!(snap.status_line.contains("0 IPv6 flows unclassified"));
        assert!(!snap.status_line.contains("IPv6 flow ["));
    }

    #[test]
    fn ipv6_saturation_keeps_ipv4_flow_and_prunes_stale_flows_for_new_traffic() {
        let mut a = Analyzer::new(ctx(), true, 1);
        let now = wall_unix();
        let local = Ipv4Addr::new(192, 168, 1, 10);
        let peer = Ipv4Addr::new(198, 51, 100, 7);
        let mut v4 = syn(now, local, peer, 443);
        v4.wirelen = 100;
        a.on_packet(&v4);
        let mut src = [0u8; 16];
        src[0..4].copy_from_slice(&[0x20, 0x01, 0xdb, 0x08]);
        src[15] = 1;
        let mut dst = [0u8; 16];
        dst[0] = 0xfe;
        dst[1] = 0x80;
        dst[15] = 2;
        for i in 0..MAX_FLOWS {
            let mut flow_src = src;
            flow_src[14] = (i >> 8) as u8;
            flow_src[15] = (i & 0xff) as u8;
            a.on_packet(&v6(now + i as f64 * 0.001, flow_src, dst, i as u16, 443, 6));
        }
        assert_eq!(a.ipv6_flows.len(), MAX_FLOWS);
        let saturated = a.snapshot();
        assert_eq!(saturated.flows.len(), 1, "IPv4 flow survives saturation");
        assert_eq!(saturated.flows[0].packets, 1);
        let new_src = src;
        let far = now + 400.0;
        a.on_packet(&v6(far, new_src, dst, 9999, 443, 6));
        a.on_packet(&v6(far + 0.002, new_src, dst, 9999, 443, 6));
        a.on_packet(&v6(far + 0.003, new_src, dst, 9999, 443, 6));
        let pruned = a.snapshot();
        assert!(pruned.status_line.contains("[2001:db08::1]:9999"));
        assert!(pruned.status_line.contains("(180 B)"));
        assert!(pruned.status_line.contains("1 IPv6 flows unclassified"), "stale flows must be pruned");
    }

    #[test]
    fn ipv6_capacity_admits_new_flow_before_expiry() {
        let mut a = Analyzer::new(ctx(), true, 1);
        let now = wall_unix();
        let local = Ipv4Addr::new(192, 168, 1, 10);
        let peer = Ipv4Addr::new(198, 51, 100, 7);
        let mut v4 = syn(now, local, peer, 443);
        v4.wirelen = 100;
        a.on_packet(&v4);
        let mut src = [0u8; 16];
        src[0..4].copy_from_slice(&[0x20, 0x01, 0xdb, 0x08]);
        src[15] = 1;
        let mut dst = [0u8; 16];
        dst[0] = 0xfe;
        dst[1] = 0x80;
        dst[15] = 2;
        for i in 0..MAX_FLOWS {
            let mut flow_src = src;
            flow_src[14] = (i >> 8) as u8;
            flow_src[15] = (i & 0xff) as u8;
            a.on_packet(&v6(now + i as f64 * 0.001, flow_src, dst, i as u16, 443, 6));
        }
        assert_eq!(a.ipv6_flows.len(), MAX_FLOWS);
        let before = now + 1.0;
        let new_src = src;
        a.on_packet(&v6(before, new_src, dst, 9998, 443, 6));
        a.on_packet(&v6(before + 0.001, new_src, dst, 9998, 443, 6));
        a.on_packet(&v6(before + 0.002, new_src, dst, 9998, 443, 6));
        assert!(a.ipv6_flows.contains_key(&FlowKey6::new(6, new_src, 9998, dst, 443)), "capacity must admit new flow");
        assert_eq!(a.ipv6_flows.len(), MAX_FLOWS, "table must stay bounded");
        let oldest_src = src;
        let mut oldest_addr = oldest_src;
        oldest_addr[14] = 0;
        oldest_addr[15] = 0;
        assert!(!a.ipv6_flows.contains_key(&FlowKey6::new(6, oldest_addr, 0, dst, 443)), "oldest flow must be evicted");
        let preserved = a.snapshot();
        assert_eq!(preserved.flows.len(), 1, "IPv4 flow survives capacity admission");
        assert_eq!(preserved.flows[0].packets, 1);
        assert!(preserved.status_line.contains("[2001:db08::1]:9998"));
    }

    #[test]
    fn ipv6_equal_timestamp_eviction_keeps_heavier_flow() {
        let mut a = Analyzer::new(ctx(), true, 1);
        let now = wall_unix();
        let mut src = [0u8; 16];
        src[0..4].copy_from_slice(&[0x20, 0x01, 0xdb, 0x08]);
        src[15] = 1;
        let mut dst = [0u8; 16];
        dst[0] = 0xfe;
        dst[1] = 0x80;
        dst[15] = 2;
        let tie = now + 10.0;
        let mut light = v6(tie, src, dst, 9000, 443, 6);
        light.wirelen = 60;
        a.on_packet(&light);
        let mut heavy = v6(tie, src, dst, 9001, 443, 6);
        heavy.wirelen = 600;
        a.on_packet(&heavy);
        for i in 0..MAX_FLOWS - 2 {
            let mut flow_src = src;
            flow_src[14] = (i >> 8) as u8;
            flow_src[15] = (i & 0xff) as u8;
            a.on_packet(&v6(tie + 100.0 + i as f64 * 0.001, flow_src, dst, i as u16, 443, 6));
        }
        assert_eq!(a.ipv6_flows.len(), MAX_FLOWS);
        let newcomer = v6(tie + 200.0, src, dst, 9002, 443, 6);
        a.on_packet(&newcomer);
        assert!(a.ipv6_flows.contains_key(&FlowKey6::new(6, src, 9002, dst, 443)), "capacity must admit the new flow");
        assert_eq!(a.ipv6_flows.len(), MAX_FLOWS, "table must stay bounded");
        assert!(a.ipv6_flows.contains_key(&FlowKey6::new(6, src, 9001, dst, 443)), "heavier equal-timestamp flow must survive");
        assert!(!a.ipv6_flows.contains_key(&FlowKey6::new(6, src, 9000, dst, 443)), "lighter equal-timestamp flow must be evicted first");
        assert_eq!(a.ipv6_age.len(), a.ipv6_flows.len(), "age index must track the flow table");
        assert_eq!(a.ipv6_age_of.len(), a.ipv6_flows.len(), "age reverse index must track the flow table");
    }

    #[test]
    fn ipv6_out_of_order_packet_does_not_age_out_flow_early() {
        let mut a = Analyzer::new(ctx(), true, 1);
        let now = wall_unix();
        let mut src = [0u8; 16];
        src[0..4].copy_from_slice(&[0x20, 0x01, 0xdb, 0x08]);
        src[15] = 1;
        let mut dst = [0u8; 16];
        dst[0] = 0xfe;
        dst[1] = 0x80;
        dst[15] = 2;
        let base = now + 10.0;
        let mut a_flow = v6(base, src, dst, 7000, 443, 6);
        a_flow.wirelen = 60;
        a.on_packet(&a_flow);
        for i in 0..MAX_FLOWS - 2 {
            let mut flow_src = src;
            flow_src[14] = (i >> 8) as u8;
            flow_src[15] = (i & 0xff) as u8;
            a.on_packet(&v6(base + 100.0 + i as f64 * 0.001, flow_src, dst, i as u16, 443, 6));
        }
        assert_eq!(a.ipv6_flows.len(), MAX_FLOWS - 1);
        let mut reordered = v6(base + 5.0, src, dst, 7001, 443, 6);
        reordered.wirelen = 600;
        a.on_packet(&reordered);
        assert_eq!(a.ipv6_flows.len(), MAX_FLOWS);
        let newcomer = v6(base + 200.0, src, dst, 7002, 443, 6);
        a.on_packet(&newcomer);
        assert_eq!(a.ipv6_flows.len(), MAX_FLOWS, "table must stay bounded");
        assert!(a.ipv6_flows.contains_key(&FlowKey6::new(6, src, 7001, dst, 443)), "reordered flow must not age out early");
        assert!(!a.ipv6_flows.contains_key(&FlowKey6::new(6, src, 7000, dst, 443)), "older in-order flow must be evicted first");
    }

    #[test]
    fn ipv6_distinct_ports_same_protocol_stay_separate() {
        let mut a = Analyzer::new(ctx(), true, 1);
        let now = wall_unix();
        let mut src = [0u8; 16];
        src[0..4].copy_from_slice(&[0x20, 0x01, 0xdb, 0x08]);
        src[15] = 1;
        let mut dst = [0u8; 16];
        dst[0] = 0xfe;
        dst[1] = 0x80;
        dst[15] = 2;
        a.on_packet(&v6(now, src, dst, 80, 443, 6));
        a.on_packet(&v6(now + 0.001, src, dst, 80, 8080, 6));
        assert_eq!(a.ipv6_flows.len(), 2);
    }

    #[test]
    fn ipv6_distinct_protocol_same_ports_stay_separate() {
        let mut a = Analyzer::new(ctx(), true, 1);
        let now = wall_unix();
        let mut src = [0u8; 16];
        src[0..4].copy_from_slice(&[0x20, 0x01, 0xdb, 0x08]);
        src[15] = 1;
        let mut dst = [0u8; 16];
        dst[0] = 0xfe;
        dst[1] = 0x80;
        dst[15] = 2;
        a.on_packet(&v6(now, src, dst, 80, 443, 6));
        a.on_packet(&v6(now + 0.001, src, dst, 80, 443, 17));
        assert_eq!(a.ipv6_flows.len(), 2);
    }
}
