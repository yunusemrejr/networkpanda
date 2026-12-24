//! Shared data model between the analysis engine (np-core) and the GUI/JSON report (np-app).
//! Everything here is plain serde-friendly data: the GUI renders a `Snapshot` without
//! touching engine state.

use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[default]
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn rank(self) -> u8 {
        match self {
            Severity::Info => 0,
            Severity::Low => 1,
            Severity::Medium => 2,
            Severity::High => 3,
            Severity::Critical => 4,
        }
    }
    /// Points contributed to a device's risk score.
    pub fn risk_points(self) -> f32 {
        match self {
            Severity::Info => 4.0,
            Severity::Low => 18.0,
            Severity::Medium => 42.0,
            Severity::High => 68.0,
            Severity::Critical => 92.0,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    #[default]
    Ok,
    Watch,
    Suspicious,
    Critical,
}

impl RiskLevel {
    pub fn from_score(score: f32) -> Self {
        if score >= 70.0 {
            RiskLevel::Critical
        } else if score >= 45.0 {
            RiskLevel::Suspicious
        } else if score >= 20.0 {
            RiskLevel::Watch
        } else {
            RiskLevel::Ok
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            RiskLevel::Ok => "OK",
            RiskLevel::Watch => "WATCH",
            RiskLevel::Suspicious => "SUSPICIOUS",
            RiskLevel::Critical => "CRITICAL",
        }
    }
    /// One-line plain-language explanation of what the level means.
    pub fn plain(self) -> &'static str {
        match self {
            RiskLevel::Ok => "Looks normal",
            RiskLevel::Watch => "Worth a glance",
            RiskLevel::Suspicious => "Unusual — check this",
            RiskLevel::Critical => "Act now",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Device {
    pub ip: Ipv4Addr,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub hostname: Option<String>,
    /// Friendly name for the UI: hostname, else vendor + address, else "Unknown device".
    pub display_name: String,
    pub is_gateway: bool,
    /// True for this computer.
    pub is_local: bool,
    pub online: bool,
    /// ML device class label: "router", "phone", "laptop/pc", "tv/media", "iot",
    /// "camera", "printer", "nas/server", "game console", "wearable", "unknown".
    pub device_type: String,
    pub type_confidence: f32,
    pub type_probs: Vec<(String, f32)>,
    /// Human-readable fingerprint facts (vendor, hostname, open ports, services, MAC).
    pub evidence: Vec<String>,
    pub open_ports: Vec<u16>,
    pub services: Vec<String>,
    pub discovered_by: Vec<String>,
    pub first_seen: f64,
    pub last_seen: f64,
    /// Session totals.
    pub bytes_down: u64,
    pub bytes_up: u64,
    /// Smoothed current rates in Mbps.
    pub down_mbps: f32,
    pub up_mbps: f32,
    /// Per-second history, oldest -> newest (max 60 samples, Mbps).
    pub bandwidth_down: Vec<f32>,
    pub bandwidth_up: Vec<f32>,
    pub active_flows: u32,
    pub unique_peers: u32,
    /// 0..100 fused risk score.
    pub risk: f32,
    pub risk_level: RiskLevel,
    /// Change in risk score since the previous evaluation.
    #[serde(default)]
    pub risk_delta: f32,
    /// Per-5s risk score history, oldest -> newest (max 60 samples).
    #[serde(default)]
    pub risk_history: Vec<f32>,
    /// Latest streaming-anomaly score 0..1 and session peak.
    pub anomaly: f32,
    pub anomaly_peak: f32,
    /// Ids of currently active findings for this device.
    pub finding_ids: Vec<String>,
    pub top_finding: Option<String>,
    /// Best single suggestion for this device (plain sentence), if any.
    pub recommendation: Option<String>,
    /// Honest hostname-derived owner hint (never verified identity).
    #[serde(default)]
    pub owner_hint: Option<String>,
    /// Dominant observed traffic rhythm (e.g. "periodic", "bursty", "streaming").
    #[serde(default)]
    pub dominant_rhythm: Option<String>,
}

impl Default for Device {
    fn default() -> Self {
        Self {
            ip: Ipv4Addr::UNSPECIFIED,
            mac: None,
            vendor: None,
            hostname: None,
            display_name: String::new(),
            is_gateway: false,
            is_local: false,
            online: false,
            device_type: "unknown".to_owned(),
            type_confidence: 0.0,
            type_probs: Vec::new(),
            evidence: Vec::new(),
            open_ports: Vec::new(),
            services: Vec::new(),
            discovered_by: Vec::new(),
            first_seen: 0.0,
            last_seen: 0.0,
            bytes_down: 0,
            bytes_up: 0,
            down_mbps: 0.0,
            up_mbps: 0.0,
            bandwidth_down: Vec::new(),
            bandwidth_up: Vec::new(),
            active_flows: 0,
            unique_peers: 0,
            risk: 0.0,
            risk_level: RiskLevel::Ok,
            risk_delta: 0.0,
            risk_history: Vec::new(),
            anomaly: 0.0,
            anomaly_peak: 0.0,
            finding_ids: Vec::new(),
            top_finding: None,
            recommendation: None,
            owner_hint: None,
            dominant_rhythm: None,
        }
    }
}

impl Default for FlowView {
    fn default() -> Self {
        Self {
            id: 0,
            src_ip: Ipv4Addr::UNSPECIFIED,
            dst_ip: Ipv4Addr::UNSPECIFIED,
            src_port: 0,
            dst_port: 0,
            proto: String::new(),
            device_ip: Ipv4Addr::UNSPECIFIED,
            device_name: String::new(),
            peer_ip: Ipv4Addr::UNSPECIFIED,
            peer_port: 0,
            peer_label: String::new(),
            class_id: 0,
            class_label: String::new(),
            confidence: 0.0,
            packets: 0,
            bytes: 0,
            fwd_packets: 0,
            rev_packets: 0,
            rate_mbps: 0.0,
            first_seen: 0.0,
            last_seen: 0.0,
            direction: String::new(),
            sni_host: None,
            http_host: None,
            dns_name: None,
            tls_version: None,
            tcp_flags: 0,
            scan_like: false,
            own_scan: false,
            service_owner: None,
            service_role: None,
            rhythm: String::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FlowView {
    pub id: u64,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    /// "TCP" | "UDP" | "ICMP" | "IP"
    pub proto: String,
    /// The LAN device this flow belongs to.
    pub device_ip: Ipv4Addr,
    pub device_name: String,
    /// The other side (non-LAN peer if there is one, else the other LAN endpoint).
    pub peer_ip: Ipv4Addr,
    pub peer_port: u16,
    /// Extracted app name (SNI / HTTP Host / DNS name), or "".
    pub peer_label: String,
    pub class_id: usize,
    pub class_label: String,
    pub confidence: f32,
    pub packets: u64,
    pub bytes: u64,
    pub fwd_packets: u64,
    pub rev_packets: u64,
    pub rate_mbps: f32,
    pub first_seen: f64,
    pub last_seen: f64,
    /// "outbound" (device -> internet), "inbound", "local" (this PC), "lan" (device <-> device).
    pub direction: String,
    pub sni_host: Option<String>,
    pub http_host: Option<String>,
    pub dns_name: Option<String>,
    pub tls_version: Option<String>,
    pub tcp_flags: u8,
    /// True when the flow looks like an unanswered probe (SYN-only, tiny).
    pub scan_like: bool,
    /// True when this flow is networkpanda's own discovery activity (local host -> LAN)
    /// so it is never counted as a threat against the machine running the scan.
    #[serde(default)]
    pub own_scan: bool,
    /// Attributed service owner from passive metadata (SNI/HTTP Host/DNS).
    #[serde(default)]
    pub service_owner: Option<String>,
    /// Short service role description (e.g. "Apple software update CDN").
    #[serde(default)]
    pub service_role: Option<String>,
    /// Traffic rhythm classification ("periodic", "bursty", "streaming", "interactive", "beacon", "idle").
    #[serde(default)]
    pub rhythm: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Finding {
    /// Stable dedup id, e.g. "scan:192.168.140.201".
    pub id: String,
    pub severity: Severity,
    /// "scan" | "dns" | "arp" | "dhcp" | "exfil" | "beacon" | "bandwidth" | "exposure" | "tls" | "device"
    pub category: String,
    pub title: String,
    pub device_ip: Option<Ipv4Addr>,
    pub device_name: String,
    /// What we observed, in plain numbers.
    pub detail: String,
    /// Why it matters, in plain language.
    pub meaning: String,
    /// What the user can do about it.
    pub advice: String,
    pub first_seen: f64,
    pub last_seen: f64,
    pub hits: u32,
    /// Unix time when the finding cleared; archived findings keep this set.
    #[serde(default)]
    pub resolved_at: Option<f64>,
}

impl Finding {
    /// True while the condition is still being observed.
    pub fn is_active(&self) -> bool {
        self.resolved_at.is_none()
    }

    /// Seconds from first observation until resolution (or `now` while active).
    pub fn duration(&self, now: f64) -> f64 {
        (self.resolved_at.unwrap_or(now) - self.first_seen).max(0.0)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Recommendation {
    /// 0 = most urgent.
    pub priority: u8,
    /// "investigate" | "throttle" | "secure" | "block" | "watch" | "all-clear"
    pub kind: String,
    pub severity: Severity,
    pub title: String,
    pub body: String,
    pub device_ip: Option<Ipv4Addr>,
    pub device_name: Option<String>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, Default)]
pub struct TrafficSample {
    pub t: f64,
    pub down_mbps: f32,
    pub up_mbps: f32,
    pub pps: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ClassTotal {
    pub class_id: usize,
    pub label: String,
    /// Bytes in flows of this class (this session).
    pub bytes: u64,
    pub flows: u64,
    /// Current rate in Mbps (smoothed, from active flows).
    pub rate_mbps: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Totals {
    pub devices: usize,
    pub online: usize,
    pub flows_active: u32,
    pub flows_total: u64,
    pub bytes_total: u64,
    pub down_mbps: f32,
    pub up_mbps: f32,
    pub packets: u64,
    pub risk_critical: usize,
    pub risk_suspicious: usize,
    pub risk_watch: usize,
    pub risk_ok: usize,
    pub findings_high: usize,
    pub findings_total: usize,
    pub ipv6_packets: u64,
    pub ipv6_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ScanSummary {
    pub running: bool,
    pub started_unix: f64,
    pub finished_unix: Option<f64>,
    pub duration_ms: u64,
    pub subnets: Vec<String>,
    pub hosts_found: u32,
    pub notes: Vec<String>,
    pub last_error: Option<String>,
    /// "idle" | "scanning" | "done" | "failed"
    pub state: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct CaptureInfo {
    /// "live" | "replay" | "demo"
    pub mode: String,
    pub iface: Option<String>,
    /// "dumpcap" | "tcpdump" | "af_packet" | "pcap" | "synthetic"
    pub link: String,
    pub running: bool,
    pub error: Option<String>,
    pub packets: u64,
    pub bytes: u64,
    pub dropped: u64,
    pub packet_rate: f32,
    pub mbps: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct MlInfo {
    pub version: String,
    pub flow_trees: u32,
    pub device_trees: u32,
    pub flow_train_acc: f32,
    pub device_train_acc: f32,
    pub simd_enabled: bool,
    pub flow_infers: u64,
    pub flow_infer_ns: u64,
    pub device_infers: u64,
    pub online_updates: u64,
    pub anomaly_updates: u64,
    pub weak_labels: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct EventItem {
    pub t: f64,
    /// "scan" | "device" | finding categories | "resolved"
    pub kind: String,
    pub text: String,
    pub severity: Severity,
    /// Device this event belongs to, when known.
    #[serde(default)]
    pub device_ip: Option<Ipv4Addr>,
    /// Finding id this event refers to, when known.
    #[serde(default)]
    pub finding_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Snapshot {
    pub now: f64,
    pub started: f64,
    pub version: String,
    pub capture: CaptureInfo,
    pub scan: ScanSummary,
    pub devices: Vec<Device>,
    pub flows: Vec<FlowView>,
    pub findings: Vec<Finding>,
    /// Findings that cleared during this session (most recently resolved first).
    #[serde(default)]
    pub resolved_findings: Vec<Finding>,
    pub recommendations: Vec<Recommendation>,
    pub traffic_history: Vec<TrafficSample>,
    pub class_totals: Vec<ClassTotal>,
    pub totals: Totals,
    pub ml: MlInfo,
    pub events: Vec<EventItem>,
    /// True while the engine is producing a simulated network (demo mode).
    pub simulated: bool,
    /// Short human status line for the footer/header (e.g. scan progress).
    pub status_line: String,
    /// Autonomous detected network patterns for IT admins.
    #[serde(default)]
    pub patterns: Vec<NetworkPattern>,
    /// Rolling multi-class traffic history for stacked trend charts.
    #[serde(default)]
    pub class_history: Vec<ClassHistorySample>,
    /// Distribution of flow traffic rhythms/frequencies.
    #[serde(default)]
    pub frequency_buckets: Vec<FrequencyBucket>,
    /// Read-only host network interfaces and counters.
    #[serde(default)]
    pub interfaces: Vec<InterfaceStat>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkPattern {
    pub id: String,
    pub severity: Severity,
    pub kind: String,
    pub device_ip: Ipv4Addr,
    pub device_name: String,
    pub device_type: String,
    pub owner_hint: Option<String>,
    pub service_owner: String,
    pub service_role: String,
    pub observed_hosts: Vec<String>,
    pub flow_count: u32,
    pub requests_per_min: f32,
    pub bytes: u64,
    pub rate_mbps: f32,
    pub rhythm: String,
    pub interval_cv: Option<f32>,
    pub confidence: f32,
    pub summary: String,
    pub why_it_matters: String,
    pub admin_action: String,
    pub contact_note: String,
    pub visibility_note: String,
    pub finding_id: Option<String>,
    pub trend: Vec<f32>,
    pub first_seen: f64,
    pub last_seen: f64,
}

impl Default for NetworkPattern {
    fn default() -> Self {
        Self {
            id: String::new(),
            severity: Severity::Info,
            kind: String::new(),
            device_ip: Ipv4Addr::UNSPECIFIED,
            device_name: String::new(),
            device_type: String::new(),
            owner_hint: None,
            service_owner: String::new(),
            service_role: String::new(),
            observed_hosts: Vec::new(),
            flow_count: 0,
            requests_per_min: 0.0,
            bytes: 0,
            rate_mbps: 0.0,
            rhythm: String::new(),
            interval_cv: None,
            confidence: 0.0,
            summary: String::new(),
            why_it_matters: String::new(),
            admin_action: String::new(),
            contact_note: String::new(),
            visibility_note: String::new(),
            finding_id: None,
            trend: Vec::new(),
            first_seen: 0.0,
            last_seen: 0.0,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ClassHistorySample {
    pub t: f64,
    pub classes: Vec<(String, f32)>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct FrequencyBucket {
    pub label: String,
    pub flows: u32,
    pub bytes: u64,
    pub share: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct InterfaceStat {
    pub name: String,
    pub operstate: String,
    pub is_up: bool,
    pub is_loopback: bool,
    pub is_wireless: bool,
    pub mac: Option<String>,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub mtu: Option<u32>,
    pub speed_mbps: Option<i32>,
    pub link_type: String,
    pub driver: Option<String>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub visibility_note: String,
}
