//! Bounded L2-L7 telemetry tracking for TCP transport health, DNS intelligence,
//! TLS posture, L4/port mix, east-west LAN matrix, per-interface live rate
//! history, local probe health, and autonomous drift detection.
//!
//! Every dynamic map enforces an explicit upper bound and TTL eviction so
//! spoofed floods or noisy links cannot grow memory unboundedly.

use crate::ffi::{self, Packet};
use crate::model::*;
use crate::patterns;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::Ipv4Addr;

pub const MAX_PENDING_SYN: usize = 4096;
pub const MAX_TCP_SEQ_TRACK: usize = 4096;
pub const MAX_PENDING_DNS: usize = 4096;
pub const MAX_DOMAINS: usize = 2048;
pub const MAX_DNS_CLIENTS: usize = 1024;
pub const MAX_PORTS: usize = 512;
pub const MAX_EAST_WEST: usize = 2048;
pub const MAX_HISTORY_SECS: usize = 600;
pub const MAX_IFACE_HISTORY: usize = 120;
pub const MAX_PROBE_HISTORY: usize = 120;
pub const MAX_RTT_SAMPLES: usize = 512;
pub const MAX_SEC_SAMPLES: usize = 64;
pub const MAX_DNS_QTYPES: usize = 64;
pub const MAX_L4_PROTOS: usize = 32;
pub const MAX_RESOLVER_STATS: usize = 64;
pub const MAX_NEW_DEVICE_ALERTS: usize = 256;
pub const MAX_NEW_PORT_ALERTS: usize = 512;

const SYN_TTL_SECS: f64 = 15.0;
const DNS_TTL_SECS: f64 = 10.0;
const SEQ_TTL_SECS: f64 = 180.0;
const MAX_VALID_RTT_MS: f64 = 30_000.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct SynKey {
    client: Ipv4Addr,
    client_port: u16,
    server: Ipv4Addr,
    server_port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct DirTcpKey {
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct DnsPendingKey {
    client: Ipv4Addr,
    client_port: u16,
    txid: u16,
}

#[derive(Clone, Debug)]
struct DnsPendingVal {
    ts: f64,
    domain: String,
}

#[derive(Clone, Copy, Debug, Default)]
struct TcpSeqState {
    max_next_seq: u32,
    last_ts: f64,
}

#[derive(Clone, Debug, Default)]
struct DomainAcc {
    queries: u64,
    nxdomain: u64,
    entropy_sum: f64,
    last_seen: f64,
}

#[derive(Clone, Copy, Debug, Default)]
struct DnsClientAcc {
    queries: u64,
    nxdomain: u64,
    txt_queries: u64,
    recent_nxdomain: u32,
    recent_responses: u32,
    last_window_sec: i64,
}

#[derive(Clone, Debug, Default)]
struct SecTransportAcc {
    syn: u32,
    rst: u32,
    retransmits: u32,
    zero_window: u32,
    tcp_data: u32,
    rtt_samples: Vec<f32>,
    rtt_seen: u32,
}

#[derive(Clone, Debug, Default)]
struct SecDnsAcc {
    queries: u32,
    responses: u32,
    nxdomain: u32,
    latency_samples: Vec<f32>,
    latency_seen: u32,
}

fn push_bounded_sample(buf: &mut Vec<f32>, seen: &mut u32, val: f32) {
    if !val.is_finite() {
        return;
    }
    if buf.len() < MAX_SEC_SAMPLES {
        buf.push(val);
    } else {
        let idx = (*seen as usize) % MAX_SEC_SAMPLES;
        buf[idx] = val;
    }
    *seen = seen.wrapping_add(1);
}

#[derive(Clone, Debug, Default)]
struct IfacePrev {
    ts: f64,
    rx_bytes: u64,
    tx_bytes: u64,
    rx_dropped: u64,
    tx_dropped: u64,
    rx_errors: u64,
    tx_errors: u64,
    history: VecDeque<InterfaceSample>,
}

/// Human-readable TLS cipher suite name and strength classification.
pub fn cipher_name_and_strength(code: u16) -> (&'static str, &'static str) {
    match code {
        0x1301 => ("TLS_AES_128_GCM_SHA256", "strong"),
        0x1302 => ("TLS_AES_256_GCM_SHA384", "strong"),
        0x1303 => ("TLS_CHACHA20_POLY1305_SHA256", "strong"),
        0x1304 => ("TLS_AES_128_CCM_SHA256", "strong"),
        0x1305 => ("TLS_AES_128_CCM_8_SHA256", "strong"),
        0xc02f => ("ECDHE-RSA-AES128-GCM-SHA256", "strong"),
        0xc030 => ("ECDHE-RSA-AES256-GCM-SHA384", "strong"),
        0xc02b => ("ECDHE-ECDSA-AES128-GCM-SHA256", "strong"),
        0xc02c => ("ECDHE-ECDSA-AES256-GCM-SHA384", "strong"),
        0xcca8 => ("ECDHE-RSA-CHACHA20-POLY1305", "strong"),
        0xcca9 => ("ECDHE-ECDSA-CHACHA20-POLY1305", "strong"),
        0x009e => ("DHE-RSA-AES128-GCM-SHA256", "strong"),
        0x009f => ("DHE-RSA-AES256-GCM-SHA384", "strong"),
        0x009c => ("AES128-GCM-SHA256 (RSA)", "legacy"),
        0x009d => ("AES256-GCM-SHA384 (RSA)", "legacy"),
        0xc013 => ("ECDHE-RSA-AES128-CBC-SHA", "legacy"),
        0xc014 => ("ECDHE-RSA-AES256-CBC-SHA", "legacy"),
        0x002f => ("AES128-CBC-SHA (RSA)", "legacy"),
        0x0035 => ("AES256-CBC-SHA (RSA)", "legacy"),
        0x0000..=0x000a => ("NULL/RC4/3DES-WEAK", "weak"),
        0x003b | 0xc007 | 0xc011 => ("RC4-SHA-WEAK", "weak"),
        _ => ("TLS_CIPHER_OTHER", "legacy"),
    }
}

pub fn port_service_name(port: u16) -> &'static str {
    match port {
        20 | 21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 | 587 => "SMTP",
        53 => "DNS",
        67 | 68 => "DHCP",
        80 | 8080 => "HTTP",
        123 => "NTP",
        137..=139 => "NetBIOS",
        161 | 162 => "SNMP",
        443 | 8443 => "HTTPS/QUIC",
        445 => "SMB",
        515 | 631 | 9100 => "Print",
        554 => "RTSP",
        853 => "DoT",
        1883 | 8883 => "MQTT",
        1900 => "SSDP",
        3306 => "MySQL",
        3389 => "RDP",
        5000 => "UPnP/API",
        5353 => "mDNS",
        5432 => "Postgres",
        5900 => "VNC",
        6379 => "Redis",
        _ => "other",
    }
}

pub fn dns_qtype_label(qt: u16) -> &'static str {
    match qt {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        _ => "OTHER",
    }
}

fn percentile_slice_f32(vals: &[f32], p: f32) -> Option<f32> {
    if vals.is_empty() {
        return None;
    }
    let mut sorted: Vec<f32> = vals.iter().copied().filter(|v| v.is_finite()).collect();
    if sorted.is_empty() {
        return None;
    }
    sorted.sort_by(|a, b| a.total_cmp(b));
    let p_clamped = if p.is_finite() { p.clamp(0.0, 1.0) } else { 0.0 };
    let idx = ((sorted.len().saturating_sub(1)) as f32 * p_clamped).round() as usize;
    sorted.get(idx).copied()
}

fn percentile_f32(vals: &VecDeque<f32>, p: f32) -> Option<f32> {
    let (a, b) = vals.as_slices();
    if b.is_empty() {
        percentile_slice_f32(a, p)
    } else {
        let mut buf = Vec::with_capacity(vals.len());
        buf.extend_from_slice(a);
        buf.extend_from_slice(b);
        percentile_slice_f32(&buf, p)
    }
}

fn dns_entropy_simple(name: &str) -> f32 {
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
    for &c in &counts {
        if c > 0 {
            let p = c as f32 * inv;
            h -= p * p.log2();
        }
    }
    h.clamp(0.0, 8.0)
}

/// Outcome of observing one TCP/DNS packet so `Analyzer` can annotate the flow.
#[derive(Clone, Copy, Debug, Default)]
pub struct PacketTelemetryHit {
    pub rtt_ms: Option<f32>,
    pub retransmitted: bool,
    pub zero_window: bool,
}

/// Bounded tracker for deep networking telemetry and autonomous drift detection.
pub struct TelemetryTracker {
    pending_syn: HashMap<SynKey, (f64, u32)>,
    tcp_seq: HashMap<DirTcpKey, TcpSeqState>,
    rtt_samples: VecDeque<f32>,
    jitter_ema: Option<f32>,
    last_rtt: Option<f32>,
    syn_count: u64,
    syn_ack_count: u64,
    retransmits_total: u64,
    tcp_data_packets: u64,
    rst_count: u64,
    rst_recent: VecDeque<f64>,
    zero_window_events: u64,
    l4_counts: HashMap<u8, (u64, u64)>,
    transport_sec: BTreeMap<i64, SecTransportAcc>,

    pending_dns: HashMap<DnsPendingKey, DnsPendingVal>,
    dns_latencies: VecDeque<f32>,
    dns_queries_total: u64,
    dns_responses_total: u64,
    dns_noerror: u64,
    dns_nxdomain: u64,
    dns_servfail: u64,
    dns_refused: u64,
    dns_qtypes: HashMap<u16, u64>,
    dns_domains: HashMap<String, DomainAcc>,
    dns_clients: HashMap<Ipv4Addr, DnsClientAcc>,
    dns_sec: BTreeMap<i64, SecDnsAcc>,

    iface_prev: HashMap<String, IfacePrev>,

    // Local active probes (gateway + configured resolvers)
    pub probes: ProbeHealth,
    gw_rtts: VecDeque<f32>,
    gw_recent: VecDeque<bool>,
    gw_sent: u64,
    gw_ok: u64,
    resolver_stats: HashMap<Ipv4Addr, (u64, u64, Option<f32>, Option<f64>)>,

    // Autonomous status metadata
    pub autonomous: AutonomousStatus,

    // Autonomous baseline tracking (devices & open ports seen in first settled scan)
    baseline_ready: bool,
    baseline_devices: BTreeSet<Ipv4Addr>,
    baseline_ports: HashMap<Ipv4Addr, BTreeSet<u16>>,
    new_device_alerts: HashMap<Ipv4Addr, f64>,
    new_port_alerts: HashMap<(Ipv4Addr, u16), f64>,
}

impl Default for TelemetryTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetryTracker {
    pub fn new() -> Self {
        Self {
            pending_syn: HashMap::new(),
            tcp_seq: HashMap::new(),
            rtt_samples: VecDeque::new(),
            jitter_ema: None,
            last_rtt: None,
            syn_count: 0,
            syn_ack_count: 0,
            retransmits_total: 0,
            tcp_data_packets: 0,
            rst_count: 0,
            rst_recent: VecDeque::new(),
            zero_window_events: 0,
            l4_counts: HashMap::new(),
            transport_sec: BTreeMap::new(),
            pending_dns: HashMap::new(),
            dns_latencies: VecDeque::new(),
            dns_queries_total: 0,
            dns_responses_total: 0,
            dns_noerror: 0,
            dns_nxdomain: 0,
            dns_servfail: 0,
            dns_refused: 0,
            dns_qtypes: HashMap::new(),
            dns_domains: HashMap::new(),
            dns_clients: HashMap::new(),
            dns_sec: BTreeMap::new(),
            iface_prev: HashMap::new(),
            probes: ProbeHealth::default(),
            gw_rtts: VecDeque::new(),
            gw_recent: VecDeque::new(),
            gw_sent: 0,
            gw_ok: 0,
            resolver_stats: HashMap::new(),
            autonomous: AutonomousStatus {
                enabled: true,
                capture_backend: "init".to_owned(),
                auto_scan_interval_secs: 300,
                probe_interval_secs: 15,
                watchers_active: 5,
                ..AutonomousStatus::default()
            },
            baseline_ready: false,
            baseline_devices: BTreeSet::new(),
            baseline_ports: HashMap::new(),
            new_device_alerts: HashMap::new(),
            new_port_alerts: HashMap::new(),
        }
    }

    pub fn observe_l4(&mut self, l4_proto: u8, wire_bytes: u64) {
        let key = match l4_proto {
            6 | 17 | 1 | 58 => l4_proto,
            _ => 0,
        };
        if !self.l4_counts.contains_key(&key) && self.l4_counts.len() >= MAX_L4_PROTOS {
            return;
        }
        let entry = self.l4_counts.entry(key).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = entry.1.saturating_add(wire_bytes);
    }

    /// Observe an IPv4 packet (excluding networkpanda's own discovery probes).
    pub fn observe_ipv4_packet(
        &mut self,
        pkt: &Packet,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        ts: f64,
        own_scan: bool,
    ) -> PacketTelemetryHit {
        let mut hit = PacketTelemetryHit::default();
        if !ts.is_finite() || ts <= 0.0 || own_scan {
            return hit;
        }
        let sec = ts.floor() as i64;
        if pkt.l4_proto == 6 {
            self.observe_tcp(pkt, src, dst, ts, sec, &mut hit);
        }
        if (pkt.l4_proto == 17 || pkt.l4_proto == 6) && (pkt.src_port == 53 || pkt.dst_port == 53) {
            self.observe_dns(pkt, src, dst, ts, sec);
        }
        hit
    }

    fn observe_tcp(
        &mut self,
        pkt: &Packet,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        ts: f64,
        sec: i64,
        hit: &mut PacketTelemetryHit,
    ) {
        let flags = pkt.tcp_flags;
        let syn = (flags & ffi::TCP_SYN) != 0;
        let ack = (flags & ffi::TCP_ACK) != 0;
        let rst = (flags & ffi::TCP_RST) != 0;
        let fin = (flags & ffi::TCP_FIN) != 0;
        let tsec = self.transport_sec.entry(sec).or_default();

        if syn && !ack {
            self.syn_count = self.syn_count.saturating_add(1);
            tsec.syn = tsec.syn.saturating_add(1);
            if self.pending_syn.len() >= MAX_PENDING_SYN {
                self.pending_syn.retain(|_, (t, _)| ts - *t <= SYN_TTL_SECS);
                if self.pending_syn.len() >= MAX_PENDING_SYN {
                    if let Some(k) = self.pending_syn.keys().next().copied() {
                        self.pending_syn.remove(&k);
                    }
                }
            }
            self.pending_syn.insert(
                SynKey {
                    client: src,
                    client_port: pkt.src_port,
                    server: dst,
                    server_port: pkt.dst_port,
                },
                (ts, pkt.tcp_seq),
            );
        } else if syn && ack {
            self.syn_ack_count = self.syn_ack_count.saturating_add(1);
            let key = SynKey {
                client: dst,
                client_port: pkt.dst_port,
                server: src,
                server_port: pkt.src_port,
            };
            if let Some((syn_ts, syn_seq)) = self.pending_syn.remove(&key) {
                if pkt.tcp_ack == syn_seq.wrapping_add(1) {
                    let rtt_ms = (ts - syn_ts) * 1000.0;
                    if rtt_ms.is_finite() && (0.0..=MAX_VALID_RTT_MS).contains(&rtt_ms) {
                        let rtt_f = rtt_ms as f32;
                        hit.rtt_ms = Some(rtt_f);
                        self.record_rtt(rtt_f, sec);
                    }
                }
            }
        }

        if rst {
            self.rst_count = self.rst_count.saturating_add(1);
            let tsec = self.transport_sec.entry(sec).or_default();
            tsec.rst = tsec.rst.saturating_add(1);
            self.rst_recent.push_back(ts);
            while let Some(&front) = self.rst_recent.front() {
                if ts - front > 60.0 || self.rst_recent.len() > 4096 {
                    self.rst_recent.pop_front();
                } else {
                    break;
                }
            }
        }

        if !rst && !syn && pkt.tcp_window == 0 && (ack || pkt.payload_len > 0) {
            self.zero_window_events = self.zero_window_events.saturating_add(1);
            hit.zero_window = true;
            let tsec = self.transport_sec.entry(sec).or_default();
            tsec.zero_window = tsec.zero_window.saturating_add(1);
        }

        // Track directed TCP sequence advance to detect retransmissions.
        let seg_len = pkt.payload_len + u32::from(syn) + u32::from(fin);
        if seg_len > 0 {
            self.tcp_data_packets = self.tcp_data_packets.saturating_add(1);
            let tsec = self.transport_sec.entry(sec).or_default();
            tsec.tcp_data = tsec.tcp_data.saturating_add(1);
            let dkey = DirTcpKey {
                src,
                src_port: pkt.src_port,
                dst,
                dst_port: pkt.dst_port,
            };
            let next_seq = pkt.tcp_seq.wrapping_add(seg_len);
            if let Some(st) = self.tcp_seq.get_mut(&dkey) {
                // Signed modular diff: negative means this segment starts before max_next_seq.
                let diff = pkt.tcp_seq.wrapping_sub(st.max_next_seq) as i32;
                if diff < 0 && diff > -1_048_576 {
                    self.retransmits_total = self.retransmits_total.saturating_add(1);
                    hit.retransmitted = true;
                    let tsec = self.transport_sec.entry(sec).or_default();
                    tsec.retransmits = tsec.retransmits.saturating_add(1);
                }
                if (next_seq.wrapping_sub(st.max_next_seq) as i32) > 0 {
                    st.max_next_seq = next_seq;
                }
                st.last_ts = ts;
            } else {
                if self.tcp_seq.len() >= MAX_TCP_SEQ_TRACK {
                    self.tcp_seq.retain(|_, s| ts - s.last_ts <= SEQ_TTL_SECS);
                    if self.tcp_seq.len() >= MAX_TCP_SEQ_TRACK {
                        if let Some(k) = self.tcp_seq.keys().next().copied() {
                            self.tcp_seq.remove(&k);
                        }
                    }
                }
                self.tcp_seq.insert(
                    dkey,
                    TcpSeqState {
                        max_next_seq: next_seq,
                        last_ts: ts,
                    },
                );
            }
        }
    }

    fn record_rtt(&mut self, rtt_ms: f32, sec: i64) {
        if let Some(prev) = self.last_rtt {
            let delta = (rtt_ms - prev).abs();
            self.jitter_ema = Some(match self.jitter_ema {
                Some(j) => j + (delta - j) * 0.125,
                None => delta,
            });
        }
        self.last_rtt = Some(rtt_ms);
        self.rtt_samples.push_back(rtt_ms);
        while self.rtt_samples.len() > MAX_RTT_SAMPLES {
            self.rtt_samples.pop_front();
        }
        let tsec = self.transport_sec.entry(sec).or_default();
        push_bounded_sample(&mut tsec.rtt_samples, &mut tsec.rtt_seen, rtt_ms);
    }

    fn observe_dns(&mut self, pkt: &Packet, src: Ipv4Addr, dst: Ipv4Addr, ts: f64, sec: i64) {
        let dsec = self.dns_sec.entry(sec).or_default();
        if !pkt.dns_is_response {
            if pkt.app_kind != ffi::NP_APP_DNS_QUERY && pkt.dns_qtype == 0 {
                return;
            }
            self.dns_queries_total = self.dns_queries_total.saturating_add(1);
            dsec.queries = dsec.queries.saturating_add(1);
            if pkt.dns_qtype != 0
                && (self.dns_qtypes.contains_key(&pkt.dns_qtype)
                    || self.dns_qtypes.len() < MAX_DNS_QTYPES)
            {
                let c = self.dns_qtypes.entry(pkt.dns_qtype).or_insert(0);
                *c = c.saturating_add(1);
            }
            let dom = pkt.app_data.trim().to_ascii_lowercase();
            if !dom.is_empty() {
                if !self.dns_domains.contains_key(&dom) && self.dns_domains.len() >= MAX_DOMAINS {
                    if let Some(old_k) = self
                        .dns_domains
                        .iter()
                        .min_by(|a, b| {
                            a.1.last_seen
                                .partial_cmp(&b.1.last_seen)
                                .unwrap_or(std::cmp::Ordering::Equal)
                        })
                        .map(|(k, _)| k.clone())
                    {
                        self.dns_domains.remove(&old_k);
                    }
                }
                if self.dns_domains.contains_key(&dom) || self.dns_domains.len() < MAX_DOMAINS {
                    let acc = self.dns_domains.entry(dom.clone()).or_default();
                    acc.queries = acc.queries.saturating_add(1);
                    acc.entropy_sum += dns_entropy_simple(&dom) as f64;
                    acc.last_seen = acc.last_seen.max(ts);
                }
            }
            if self.dns_clients.contains_key(&src) || self.dns_clients.len() < MAX_DNS_CLIENTS {
                let c = self.dns_clients.entry(src).or_default();
                c.queries = c.queries.saturating_add(1);
                if pkt.dns_qtype == 16 {
                    c.txt_queries = c.txt_queries.saturating_add(1);
                }
            }
            if self.pending_dns.len() >= MAX_PENDING_DNS {
                self.pending_dns.retain(|_, v| ts - v.ts <= DNS_TTL_SECS);
                if self.pending_dns.len() >= MAX_PENDING_DNS {
                    if let Some(k) = self.pending_dns.keys().next().copied() {
                        self.pending_dns.remove(&k);
                    }
                }
            }
            self.pending_dns.insert(
                DnsPendingKey {
                    client: src,
                    client_port: pkt.src_port,
                    txid: pkt.dns_txid,
                },
                DnsPendingVal { ts, domain: dom },
            );
        } else {
            self.dns_responses_total = self.dns_responses_total.saturating_add(1);
            dsec.responses = dsec.responses.saturating_add(1);
            match pkt.dns_rcode {
                0 => self.dns_noerror = self.dns_noerror.saturating_add(1),
                2 => self.dns_servfail = self.dns_servfail.saturating_add(1),
                3 => {
                    self.dns_nxdomain = self.dns_nxdomain.saturating_add(1);
                    dsec.nxdomain = dsec.nxdomain.saturating_add(1);
                }
                5 => self.dns_refused = self.dns_refused.saturating_add(1),
                _ => {}
            }
            let key = DnsPendingKey {
                client: dst,
                client_port: pkt.dst_port,
                txid: pkt.dns_txid,
            };
            let matched = self.pending_dns.remove(&key);
            let dom_name = if !pkt.app_data.is_empty() {
                pkt.app_data.trim().to_ascii_lowercase()
            } else {
                matched.as_ref().map(|m| m.domain.clone()).unwrap_or_default()
            };
            if let Some(pending) = matched {
                let lat_ms = (ts - pending.ts) * 1000.0;
                if lat_ms.is_finite() && (0.0..=MAX_VALID_RTT_MS).contains(&lat_ms) {
                    let lf = lat_ms as f32;
                    self.dns_latencies.push_back(lf);
                    while self.dns_latencies.len() > MAX_RTT_SAMPLES {
                        self.dns_latencies.pop_front();
                    }
                    push_bounded_sample(&mut dsec.latency_samples, &mut dsec.latency_seen, lf);
                }
            }
            if pkt.dns_rcode == 3 && !dom_name.is_empty() {
                if let Some(acc) = self.dns_domains.get_mut(&dom_name) {
                    acc.nxdomain = acc.nxdomain.saturating_add(1);
                }
            }
            if let Some(c) = self.dns_clients.get_mut(&dst) {
                if c.last_window_sec == 0 || sec - c.last_window_sec > 120 {
                    c.recent_nxdomain = 0;
                    c.recent_responses = 0;
                    c.last_window_sec = sec;
                }
                c.recent_responses = c.recent_responses.saturating_add(1);
                if pkt.dns_rcode == 3 {
                    c.nxdomain = c.nxdomain.saturating_add(1);
                    c.recent_nxdomain = c.recent_nxdomain.saturating_add(1);
                }
            }
        }
    }

    pub fn prune(&mut self, now: f64) {
        if !now.is_finite() {
            return;
        }
        self.pending_syn.retain(|_, (t, _)| now - *t <= SYN_TTL_SECS);
        self.pending_dns.retain(|_, v| now - v.ts <= DNS_TTL_SECS);
        self.tcp_seq.retain(|_, s| now - s.last_ts <= SEQ_TTL_SECS);
        while let Some(&front) = self.rst_recent.front() {
            if now - front > 60.0 {
                self.rst_recent.pop_front();
            } else {
                break;
            }
        }
        let sec_cut = now.floor() as i64 - (MAX_HISTORY_SECS as i64 + 10);
        while let Some((&s, _)) = self.transport_sec.iter().next() {
            if s < sec_cut {
                self.transport_sec.remove(&s);
            } else {
                break;
            }
        }
        while let Some((&s, _)) = self.dns_sec.iter().next() {
            if s < sec_cut {
                self.dns_sec.remove(&s);
            } else {
                break;
            }
        }
    }

    /// Compute per-interface live RX/TX Mbps and drop/error deltas, appending to rolling history.
    pub fn enrich_interfaces(&mut self, now: f64, interfaces: &mut [InterfaceStat]) {
        for iface in interfaces.iter_mut() {
            if !self.iface_prev.contains_key(&iface.name) && self.iface_prev.len() >= 64 {
                continue;
            }
            let prev = self.iface_prev.entry(iface.name.clone()).or_default();
            if prev.ts > 0.0 && (!now.is_finite() || now < prev.ts) {
                continue;
            }
            let (rx_mbps, tx_mbps, drops_delta, errors_delta) = if prev.ts > 0.0 && now > prev.ts {
                let dt = (now - prev.ts).clamp(0.1, 30.0);
                let rx_d = iface.rx_bytes.saturating_sub(prev.rx_bytes);
                let tx_d = iface.tx_bytes.saturating_sub(prev.tx_bytes);
                let dd = iface.rx_dropped.saturating_sub(prev.rx_dropped)
                    + iface.tx_dropped.saturating_sub(prev.tx_dropped);
                let ed = iface.rx_errors.saturating_sub(prev.rx_errors)
                    + iface.tx_errors.saturating_sub(prev.tx_errors);
                let rx_m = (rx_d as f64 * 8.0 / dt / 1_000_000.0) as f32;
                let tx_m = (tx_d as f64 * 8.0 / dt / 1_000_000.0) as f32;
                (
                    if rx_m.is_finite() { rx_m.clamp(0.0, 100_000.0) } else { 0.0 },
                    if tx_m.is_finite() { tx_m.clamp(0.0, 100_000.0) } else { 0.0 },
                    dd,
                    ed,
                )
            } else {
                (0.0, 0.0, 0, 0)
            };
            prev.ts = now;
            prev.rx_bytes = iface.rx_bytes;
            prev.tx_bytes = iface.tx_bytes;
            prev.rx_dropped = iface.rx_dropped;
            prev.tx_dropped = iface.tx_dropped;
            prev.rx_errors = iface.rx_errors;
            prev.tx_errors = iface.tx_errors;
            prev.history.push_back(InterfaceSample {
                t: now,
                rx_mbps,
                tx_mbps,
                drops_delta,
                errors_delta,
            });
            while prev.history.len() > MAX_IFACE_HISTORY {
                prev.history.pop_front();
            }
            iface.rx_mbps = rx_mbps;
            iface.tx_mbps = tx_mbps;
            iface.drops_delta = drops_delta;
            iface.errors_delta = errors_delta;
            iface.history = prev.history.iter().copied().collect();
        }
    }

    /// Record one local-only gateway & configured-resolver reachability probe cycle.
    pub fn record_probe_round(
        &mut self,
        now: f64,
        gateway_ip: Option<Ipv4Addr>,
        gateway_rtt_ms: Option<f32>,
        resolvers: &[(Ipv4Addr, Option<f32>)],
    ) {
        self.probes.gateway_ip = gateway_ip;
        if gateway_ip.is_some() {
            self.gw_sent = self.gw_sent.saturating_add(1);
            let ok_gw = gateway_rtt_ms.filter(|v| v.is_finite() && *v >= 0.0 && *v <= 10_000.0);
            self.gw_recent.push_back(ok_gw.is_some());
            while self.gw_recent.len() > 20 {
                self.gw_recent.pop_front();
            }
            if let Some(rtt) = ok_gw {
                self.gw_ok = self.gw_ok.saturating_add(1);
                self.probes.gateway_reachable = Some(true);
                self.probes.gateway_rtt_ms = Some(rtt);
                self.gw_rtts.push_back(rtt);
                while self.gw_rtts.len() > 60 {
                    self.gw_rtts.pop_front();
                }
                if self.gw_rtts.len() >= 2 {
                    let slice = self.gw_rtts.make_contiguous();
                    let mut sum = 0.0f32;
                    for w in slice.windows(2) {
                        sum += (w[1] - w[0]).abs();
                    }
                    let pairs = (slice.len() - 1) as f32;
                    self.probes.gateway_jitter_ms = Some(sum / pairs.max(1.0));
                }
            } else {
                self.probes.gateway_reachable = Some(false);
            }
            let recent_len = self.gw_recent.len().max(1) as f32;
            let recent_fail = self.gw_recent.iter().filter(|&&ok| !ok).count() as f32;
            self.probes.gateway_loss_pct = (recent_fail / recent_len * 100.0).clamp(0.0, 100.0);
        }
        let mut best_dns_rtt: Option<f32> = None;
        let mut out_resolvers = Vec::with_capacity(resolvers.len());
        for &(ip, rtt_opt) in resolvers {
            if !self.resolver_stats.contains_key(&ip)
                && self.resolver_stats.len() >= MAX_RESOLVER_STATS
            {
                continue;
            }
            let entry = self.resolver_stats.entry(ip).or_insert((0, 0, None, None));
            entry.0 = entry.0.saturating_add(1);
            let ok_rtt = rtt_opt.filter(|v| v.is_finite() && *v >= 0.0 && *v <= 10_000.0);
            if let Some(rtt) = ok_rtt {
                entry.1 = entry.1.saturating_add(1);
                entry.2 = Some(rtt);
                entry.3 = Some(now);
                best_dns_rtt = Some(match best_dns_rtt {
                    Some(cur) => cur.min(rtt),
                    None => rtt,
                });
            }
            let loss = ((entry.0.saturating_sub(entry.1)) as f32 / entry.0.max(1) as f32 * 100.0)
                .clamp(0.0, 100.0);
            out_resolvers.push(ResolverProbe {
                ip,
                reachable: ok_rtt.is_some(),
                rtt_ms: entry.2,
                loss_pct: loss,
                last_ok_unix: entry.3,
            });
        }
        self.probes.dns_resolvers = out_resolvers;
        self.probes.history.push(ProbeSample {
            t: now,
            gateway_rtt_ms: gateway_rtt_ms.unwrap_or(0.0),
            dns_rtt_ms: best_dns_rtt.unwrap_or(0.0),
            loss_pct: self.probes.gateway_loss_pct,
        });
        if self.probes.history.len() > MAX_PROBE_HISTORY {
            let drop_n = self.probes.history.len() - MAX_PROBE_HISTORY;
            self.probes.history.drain(0..drop_n);
        }
        self.autonomous.last_probe_unix = Some(now);
    }

    /// Update autonomous device/port baseline after each completed LAN scan.
    pub fn observe_scan_baseline(&mut self, now: f64, hosts: &[(Ipv4Addr, Vec<u16>)]) {
        if !self.baseline_ready {
            if !hosts.is_empty() {
                for (ip, ports) in hosts {
                    self.baseline_devices.insert(*ip);
                    self.baseline_ports.insert(*ip, ports.iter().copied().collect());
                }
                self.baseline_ready = true;
                self.autonomous.baseline_samples = 1;
            }
            return;
        }
        self.autonomous.baseline_samples = self.autonomous.baseline_samples.saturating_add(1);
        // Expire drift alerts after 15 minutes before enforcing caps.
        self.new_device_alerts.retain(|_, &mut t| now - t <= 900.0);
        self.new_port_alerts.retain(|_, &mut t| now - t <= 900.0);
        for (ip, ports) in hosts {
            if !self.baseline_devices.contains(ip) {
                self.baseline_devices.insert(*ip);
                if !self.new_device_alerts.contains_key(ip)
                    && self.new_device_alerts.len() >= MAX_NEW_DEVICE_ALERTS
                {
                    if let Some(old_k) = self
                        .new_device_alerts
                        .iter()
                        .min_by(|a, b| a.1.total_cmp(b.1))
                        .map(|(k, _)| *k)
                    {
                        self.new_device_alerts.remove(&old_k);
                    }
                }
                self.new_device_alerts.insert(*ip, now);
            }
            let known = self.baseline_ports.entry(*ip).or_default();
            for &port in ports {
                if !known.contains(&port) {
                    known.insert(port);
                    let key = (*ip, port);
                    if !self.new_port_alerts.contains_key(&key)
                        && self.new_port_alerts.len() >= MAX_NEW_PORT_ALERTS
                    {
                        if let Some(old_k) = self
                            .new_port_alerts
                            .iter()
                            .min_by(|a, b| a.1.total_cmp(b.1))
                            .map(|(k, _)| *k)
                        {
                            self.new_port_alerts.remove(&old_k);
                        }
                    }
                    self.new_port_alerts.insert(key, now);
                }
            }
        }
    }

    pub fn build_transport(&self, now: f64, flows: &[FlowView]) -> TransportTelemetry {
        let total_l4_bytes: u64 = self.l4_counts.values().map(|(_, b)| *b).sum::<u64>().max(1);
        let mut l4_protocols: Vec<ProtoShare> = self
            .l4_counts
            .iter()
            .map(|(&proto, &(packets, bytes))| ProtoShare {
                label: match proto {
                    6 => "TCP",
                    17 => "UDP",
                    1 => "ICMP",
                    58 => "ICMPv6",
                    _ => "Other",
                }
                .to_owned(),
                packets,
                bytes,
                share: (bytes as f64 / total_l4_bytes as f64) as f32,
            })
            .collect();
        l4_protocols.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.label.cmp(&b.label)));

        let mut port_map: HashMap<(u16, String), (u32, u64, f32)> = HashMap::new();
        let mut dir = DirectionBytes::default();
        for f in flows {
            if f.own_scan {
                continue;
            }
            match f.direction.as_str() {
                "inbound" => dir.inbound = dir.inbound.saturating_add(f.bytes),
                "outbound" => dir.outbound = dir.outbound.saturating_add(f.bytes),
                "lan" => dir.lan = dir.lan.saturating_add(f.bytes),
                _ => dir.local = dir.local.saturating_add(f.bytes),
            }
            let p = f.peer_port;
            if p == 0 {
                continue;
            }
            let key = (p, f.proto.clone());
            if port_map.contains_key(&key) || port_map.len() < MAX_PORTS {
                let e = port_map.entry(key).or_insert((0, 0, 0.0));
                e.0 = e.0.saturating_add(1);
                e.1 = e.1.saturating_add(f.bytes);
                e.2 += f.rate_mbps;
            }
        }
        let mut top_ports: Vec<PortStat> = port_map
            .into_iter()
            .map(|((port, proto), (flows, bytes, rate_mbps))| PortStat {
                port,
                service: port_service_name(port).to_owned(),
                proto,
                flows,
                bytes,
                rate_mbps,
            })
            .collect();
        top_ports.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.port.cmp(&b.port)));
        top_ports.truncate(20);

        let cur = now.floor() as i64;
        let mut history = Vec::with_capacity(MAX_HISTORY_SECS);
        for i in 0..MAX_HISTORY_SECS {
            let sec = cur - (MAX_HISTORY_SECS as i64 - 1 - i as i64);
            let acc = self.transport_sec.get(&sec);
            let rtt_p50_ms = acc
                .and_then(|a| percentile_slice_f32(&a.rtt_samples, 0.50))
                .unwrap_or(0.0);
            let rtt_p95_ms = acc
                .and_then(|a| percentile_slice_f32(&a.rtt_samples, 0.95))
                .unwrap_or(0.0);
            history.push(TransportSample {
                t: sec as f64,
                syn: acc.map(|a| a.syn).unwrap_or(0),
                rst: acc.map(|a| a.rst).unwrap_or(0),
                retransmits: acc.map(|a| a.retransmits).unwrap_or(0),
                zero_window: acc.map(|a| a.zero_window).unwrap_or(0),
                rtt_p50_ms,
                rtt_p95_ms,
            });
        }

        let retransmit_rate = if self.tcp_data_packets > 0 {
            (self.retransmits_total as f64 / self.tcp_data_packets as f64).clamp(0.0, 1.0) as f32
        } else {
            0.0
        };
        let rst_rate_per_min = self
            .rst_recent
            .iter()
            .filter(|&&t| now - t <= 60.0)
            .count() as f32;
        let rtt_ms_max = self
            .rtt_samples
            .iter()
            .copied()
            .filter(|v| v.is_finite())
            .fold(None, |acc: Option<f32>, v| Some(acc.map_or(v, |m| m.max(v))));

        TransportTelemetry {
            syn_count: self.syn_count,
            syn_ack_count: self.syn_ack_count,
            syn_backlog: self.pending_syn.len() as u32,
            retransmits_total: self.retransmits_total,
            retransmit_rate,
            rst_count: self.rst_count,
            rst_rate_per_min,
            zero_window_events: self.zero_window_events,
            rtt_ms_p50: percentile_f32(&self.rtt_samples, 0.50),
            rtt_ms_p95: percentile_f32(&self.rtt_samples, 0.95),
            rtt_ms_max,
            jitter_ms: self.jitter_ema,
            l4_protocols,
            top_ports,
            direction_bytes: dir,
            history,
        }
    }

    pub fn build_dns(&self, now: f64, dev_names: &HashMap<Ipv4Addr, String>) -> DnsTelemetry {
        let total_qt: u64 = self.dns_qtypes.values().sum::<u64>().max(1);
        let mut qtypes: Vec<NamedCount> = self
            .dns_qtypes
            .iter()
            .map(|(&qt, &count)| NamedCount {
                label: dns_qtype_label(qt).to_owned(),
                count,
                share: (count as f64 / total_qt as f64) as f32,
            })
            .collect();
        qtypes.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.label.cmp(&b.label)));

        let mut top_domains: Vec<DomainStat> = self
            .dns_domains
            .iter()
            .map(|(dom, acc)| DomainStat {
                domain: dom.clone(),
                queries: acc.queries,
                nxdomain: acc.nxdomain,
                avg_entropy: if acc.queries > 0 {
                    (acc.entropy_sum / acc.queries as f64) as f32
                } else {
                    0.0
                },
                last_seen: acc.last_seen,
                service_owner: patterns::identify_service(dom).map(|s| s.owner.to_owned()),
            })
            .collect();
        top_domains.sort_by(|a, b| b.queries.cmp(&a.queries).then_with(|| a.domain.cmp(&b.domain)));
        top_domains.truncate(24);

        let mut top_clients: Vec<DnsClientStat> = self
            .dns_clients
            .iter()
            .map(|(&ip, acc)| DnsClientStat {
                ip,
                device_name: dev_names.get(&ip).cloned().unwrap_or_else(|| ip.to_string()),
                queries: acc.queries,
                nxdomain: acc.nxdomain,
                txt_queries: acc.txt_queries,
            })
            .collect();
        top_clients.sort_by(|a, b| b.queries.cmp(&a.queries).then_with(|| a.ip.cmp(&b.ip)));
        top_clients.truncate(16);

        let cur = now.floor() as i64;
        let mut history = Vec::with_capacity(MAX_HISTORY_SECS);
        for i in 0..MAX_HISTORY_SECS {
            let sec = cur - (MAX_HISTORY_SECS as i64 - 1 - i as i64);
            let acc = self.dns_sec.get(&sec);
            let qps = acc.map(|a| a.queries as f32).unwrap_or(0.0);
            let nx_rate = acc
                .filter(|a| a.responses > 0)
                .map(|a| a.nxdomain as f32 / a.responses as f32)
                .unwrap_or(0.0);
            history.push(DnsSample {
                t: sec as f64,
                qps,
                nxdomain_rate: nx_rate,
                latency_p95_ms: acc
                    .and_then(|a| percentile_slice_f32(&a.latency_samples, 0.95))
                    .unwrap_or(0.0),
            });
        }

        let errors = self.dns_nxdomain + self.dns_servfail + self.dns_refused;
        let error_rate = if self.dns_responses_total > 0 {
            (errors as f64 / self.dns_responses_total as f64).clamp(0.0, 1.0) as f32
        } else {
            0.0
        };

        DnsTelemetry {
            queries_total: self.dns_queries_total,
            responses_total: self.dns_responses_total,
            noerror_count: self.dns_noerror,
            nxdomain_count: self.dns_nxdomain,
            servfail_count: self.dns_servfail,
            refused_count: self.dns_refused,
            error_rate,
            latency_ms_p50: percentile_f32(&self.dns_latencies, 0.50),
            latency_ms_p95: percentile_f32(&self.dns_latencies, 0.95),
            qtypes,
            top_domains,
            top_clients,
            history,
        }
    }

    pub fn build_tls(&self, flows: &[FlowView], simulated: bool) -> TlsTelemetry {
        let mut flows_tls = 0u32;
        let mut flows_cleartext_http = 0u32;
        let mut legacy_flows = 0u32;
        let mut weak_cipher_flows = 0u32;
        let mut version_counts: HashMap<String, u64> = HashMap::new();
        let mut cipher_counts: HashMap<(String, String), u32> = HashMap::new();
        let mut sni_map: HashMap<String, (u32, u64, Option<String>)> = HashMap::new();

        for f in flows {
            if f.own_scan {
                continue;
            }
            if f.tls_version.is_some() || f.sni_host.is_some() {
                flows_tls = flows_tls.saturating_add(1);
                let vlabel = f.tls_version.clone().unwrap_or_else(|| "TLS (unknown)".to_owned());
                if matches!(vlabel.as_str(), "TLS 1.0" | "TLS 1.1" | "SSL 3.0") {
                    legacy_flows = legacy_flows.saturating_add(1);
                }
                *version_counts.entry(vlabel).or_insert(0) += 1;
                if let Some(ref c) = f.tls_cipher {
                    let strength = if c.contains("WEAK") {
                        weak_cipher_flows = weak_cipher_flows.saturating_add(1);
                        "weak"
                    } else if c.contains("CBC") || c.contains("(RSA)") || c == "TLS_CIPHER_OTHER" {
                        "legacy"
                    } else {
                        "strong"
                    };
                    *cipher_counts.entry((c.clone(), strength.to_owned())).or_insert(0) += 1;
                }
                if let Some(ref sni) = f.sni_host {
                    if sni_map.contains_key(sni) || sni_map.len() < 512 {
                        let e = sni_map.entry(sni.clone()).or_insert((0, 0, None));
                        e.0 = e.0.saturating_add(1);
                        e.1 = e.1.saturating_add(f.bytes);
                        if e.2.is_none() {
                            e.2 = f.tls_version.clone();
                        }
                    }
                }
            } else if f.http_host.is_some() || (f.proto == "TCP" && f.peer_port == 80) {
                flows_cleartext_http = flows_cleartext_http.saturating_add(1);
            }
        }

        let denom = flows_tls + flows_cleartext_http;
        let unencrypted_ratio = if denom > 0 {
            (flows_cleartext_http as f32 / denom as f32).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let vtotal = version_counts.values().sum::<u64>().max(1);
        let mut versions: Vec<NamedCount> = version_counts
            .into_iter()
            .map(|(label, count)| NamedCount {
                label,
                count,
                share: (count as f64 / vtotal as f64) as f32,
            })
            .collect();
        versions.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.label.cmp(&b.label)));

        let mut ciphers: Vec<CipherStat> = cipher_counts
            .into_iter()
            .map(|((suite, strength), flows)| CipherStat { suite, strength, flows })
            .collect();
        ciphers.sort_by(|a, b| b.flows.cmp(&a.flows).then_with(|| a.suite.cmp(&b.suite)));
        ciphers.truncate(12);

        let mut top_snis: Vec<SniStat> = sni_map
            .into_iter()
            .map(|(sni, (flows, bytes, tls_version))| SniStat {
                service_owner: patterns::identify_service(&sni).map(|s| s.owner.to_owned()),
                sni,
                flows,
                bytes,
                tls_version,
            })
            .collect();
        top_snis.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.sni.cmp(&b.sni)));
        top_snis.truncate(16);

        TlsTelemetry {
            flows_tls,
            flows_cleartext_http,
            unencrypted_ratio,
            versions,
            ciphers,
            legacy_flows,
            weak_cipher_flows,
            top_snis,
            visibility_note: if simulated {
                "Simulated TLS handshakes. In live mode, versions/ciphers come strictly from passive ClientHello/ServerHello metadata — payloads stay encrypted.".to_owned()
            } else {
                "Observed passively from ClientHello SNI, supported_versions (0x002b), and ServerHello selected cipher. Encrypted payloads are never decrypted.".to_owned()
            },
        }
    }

    pub fn build_lan_matrix(
        &self,
        flows: &[FlowView],
        dev_names: &HashMap<Ipv4Addr, String>,
    ) -> Vec<LanMatrixEntry> {
        struct LanPairAcc {
            bytes: u64,
            packets: u64,
            rate_mbps: f32,
            flows: u32,
            top_port: u16,
            top_proto: String,
            top_port_bytes: u64,
        }
        let mut pairs: HashMap<(Ipv4Addr, Ipv4Addr), LanPairAcc> = HashMap::new();
        for f in flows {
            if f.own_scan || (f.direction != "lan" && f.direction != "local") {
                continue;
            }
            if f.src_ip == f.dst_ip || f.dst_ip.is_multicast() || f.dst_ip.is_broadcast() {
                continue;
            }
            let (a, b) = if f.src_ip <= f.dst_ip {
                (f.src_ip, f.dst_ip)
            } else {
                (f.dst_ip, f.src_ip)
            };
            if !pairs.contains_key(&(a, b)) && pairs.len() >= MAX_EAST_WEST {
                continue;
            }
            let e = pairs.entry((a, b)).or_insert_with(|| LanPairAcc {
                bytes: 0,
                packets: 0,
                rate_mbps: 0.0,
                flows: 0,
                top_port: f.peer_port,
                top_proto: f.proto.clone(),
                top_port_bytes: 0,
            });
            e.bytes = e.bytes.saturating_add(f.bytes);
            e.packets = e.packets.saturating_add(f.packets);
            e.rate_mbps += f.rate_mbps;
            e.flows = e.flows.saturating_add(1);
            if f.peer_port != 0 && (e.top_port == 0 || f.bytes >= e.top_port_bytes) {
                e.top_port = f.peer_port;
                e.top_proto = f.proto.clone();
                e.top_port_bytes = f.bytes;
            }
        }
        let mut out: Vec<LanMatrixEntry> = pairs
            .into_iter()
            .map(|((src_ip, dst_ip), acc)| LanMatrixEntry {
                src_name: dev_names.get(&src_ip).cloned().unwrap_or_else(|| src_ip.to_string()),
                dst_name: dev_names.get(&dst_ip).cloned().unwrap_or_else(|| dst_ip.to_string()),
                src_ip,
                dst_ip,
                bytes: acc.bytes,
                packets: acc.packets,
                rate_mbps: acc.rate_mbps,
                flows: acc.flows,
                top_port: acc.top_port,
                top_proto: acc.top_proto,
            })
            .collect();
        out.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.src_ip.cmp(&b.src_ip)));
        out.truncate(48);
        out
    }

    /// Produce autonomous drift and transport/DNS/probe findings.
    pub fn autonomous_findings(
        &self,
        now: f64,
        dev_names: &HashMap<Ipv4Addr, String>,
    ) -> Vec<Finding> {
        let mut out = Vec::new();
        // 1. New LAN devices seen after initial scan baseline.
        for (&ip, &ts) in &self.new_device_alerts {
            if now - ts <= 900.0 {
                let name = dev_names.get(&ip).cloned().unwrap_or_else(|| ip.to_string());
                out.push(Finding {
                    id: format!("drift-device:{ip}"),
                    severity: Severity::Low,
                    category: "device".to_owned(),
                    title: format!("New device joined LAN: {name}"),
                    device_ip: Some(ip),
                    device_name: name,
                    detail: format!("{ip} appeared after the initial baseline scan settled."),
                    meaning: "An unrecognized host joined the monitored subnet autonomously.".to_owned(),
                    advice: "Confirm the device belongs on this network or assign a friendly alias.".to_owned(),
                    first_seen: ts,
                    last_seen: now,
                    hits: 1,
                    resolved_at: None,
                });
            }
        }
        // 2. Newly exposed open ports vs baseline.
        for (&(ip, port), &ts) in &self.new_port_alerts {
            if now - ts <= 900.0 {
                let name = dev_names.get(&ip).cloned().unwrap_or_else(|| ip.to_string());
                let svc = port_service_name(port);
                let sev = if matches!(port, 23 | 445 | 3389 | 5900) {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                out.push(Finding {
                    id: format!("drift-port:{ip}:{port}"),
                    severity: sev,
                    category: "exposure".to_owned(),
                    title: format!("New port {port} ({svc}) opened on {name}"),
                    device_ip: Some(ip),
                    device_name: name,
                    detail: format!("TCP/{port} was not open in the initial baseline scan on {ip}."),
                    meaning: "A newly listening service expands the host's local attack surface.".to_owned(),
                    advice: "Verify whether this service was intentionally started and restrict access if unneeded.".to_owned(),
                    first_seen: ts,
                    last_seen: now,
                    hits: 1,
                    resolved_at: None,
                });
            }
        }
        // 3. DNS NXDOMAIN surge per client (expires once client is quiet > 300s).
        let now_sec = now.floor() as i64;
        for (&ip, acc) in &self.dns_clients {
            if now_sec.saturating_sub(acc.last_window_sec) <= 300
                && acc.recent_nxdomain >= 15
                && acc.recent_responses >= 20
                && (acc.recent_nxdomain as f32 / acc.recent_responses as f32) >= 0.35
            {
                let name = dev_names.get(&ip).cloned().unwrap_or_else(|| ip.to_string());
                let pct = (acc.recent_nxdomain as f32 / acc.recent_responses as f32 * 100.0).round() as u32;
                out.push(Finding {
                    id: format!("dns-nxdomain:{ip}"),
                    severity: Severity::Medium,
                    category: "dns".to_owned(),
                    title: format!("High DNS NXDOMAIN rate from {name}"),
                    device_ip: Some(ip),
                    device_name: name,
                    detail: format!("{} NXDOMAIN responses ({pct}% of {} recent replies).", acc.recent_nxdomain, acc.recent_responses),
                    meaning: "Sustained failed lookups can indicate misconfigured software, stale endpoints, or DGA-like probing.".to_owned(),
                    advice: "Check the top NXDOMAIN hostnames in Dashboards → DNS & TLS Intelligence.".to_owned(),
                    first_seen: now,
                    last_seen: now,
                    hits: acc.recent_nxdomain,
                    resolved_at: None,
                });
            }
        }
        // 4. TCP retransmit / RST transport degradation (windowed over recent 60s).
        let (recent_retx, recent_data): (u64, u64) = self
            .transport_sec
            .range((now_sec.saturating_sub(60))..=now_sec)
            .fold((0u64, 0u64), |(r, d), (_, s)| {
                (r.saturating_add(s.retransmits as u64), d.saturating_add(s.tcp_data as u64))
            });
        let (win_retx, win_data) = if recent_data >= 40 {
            (recent_retx, recent_data)
        } else if self.transport_sec.len() < 10 {
            (self.retransmits_total, self.tcp_data_packets)
        } else {
            (0, 0)
        };
        if win_data >= 40 {
            let rate = win_retx as f32 / win_data as f32;
            if rate >= 0.08 {
                out.push(Finding {
                    id: "transport:retransmit-spike".to_owned(),
                    severity: Severity::Medium,
                    category: "bandwidth".to_owned(),
                    title: format!("Elevated TCP retransmissions ({:.1}%)", rate * 100.0),
                    device_ip: None,
                    device_name: "LAN transport".to_owned(),
                    detail: format!("{win_retx} retransmitted segments across {win_data} recent TCP data segments."),
                    meaning: "High retransmission rates point to Wi-Fi congestion, bad cabling, or upstream bufferbloat.".to_owned(),
                    advice: "Inspect TCP/L4 Transport Health and Interface drops to isolate the bottleneck.".to_owned(),
                    first_seen: now,
                    last_seen: now,
                    hits: self.retransmits_total.min(u32::MAX as u64) as u32,
                    resolved_at: None,
                });
            }
        }
        // 5. Local gateway reachability loss.
        if self.gw_sent >= 3 && self.probes.gateway_loss_pct >= 25.0 {
            if let Some(gw) = self.probes.gateway_ip {
                out.push(Finding {
                    id: format!("probe-gw:{gw}"),
                    severity: if self.probes.gateway_reachable == Some(false) { Severity::High } else { Severity::Medium },
                    category: "bandwidth".to_owned(),
                    title: format!("Gateway {gw} experiencing {:.0}% probe loss", self.probes.gateway_loss_pct),
                    device_ip: Some(gw),
                    device_name: dev_names.get(&gw).cloned().unwrap_or_else(|| gw.to_string()),
                    detail: format!("{} of {} local gateway probes succeeded.", self.gw_ok, self.gw_sent),
                    meaning: "Packet loss to the local router disrupts all LAN and internet connectivity.".to_owned(),
                    advice: "Check Wi-Fi signal quality, Ethernet link errors, or router load.".to_owned(),
                    first_seen: now,
                    last_seen: now,
                    hits: (self.gw_sent - self.gw_ok).min(u32::MAX as u64) as u32,
                    resolved_at: None,
                });
            }
        }
        out
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn tcp_pkt(_src: Ipv4Addr, sp: u16, _dst: Ipv4Addr, dp: u16, seq: u32, ack: u32, flags: u8, win: u16, plen: u32) -> Packet {
        Packet {
            ip_version: 4,
            l4_proto: 6,
            src_port: sp,
            dst_port: dp,
            tcp_seq: seq,
            tcp_ack: ack,
            tcp_flags: flags,
            tcp_window: win,
            payload_len: plen,
            wirelen: 60 + plen,
            caplen: 60 + plen,
            ..Packet::default()
        }
    }

    #[test]
    fn tcp_rtt_wraparound_retransmit_and_zero_window() {
        let mut tr = TelemetryTracker::new();
        let cli = Ipv4Addr::new(192, 168, 1, 10);
        let srv = Ipv4Addr::new(93, 184, 216, 34);
        // Sequence wraparound at u32::MAX -> SYN-ACK ack = 0
        let syn = tcp_pkt(cli, 50000, srv, 443, u32::MAX, 0, ffi::TCP_SYN, 64240, 0);
        tr.observe_ipv4_packet(&syn, cli, srv, 1000.000, false);
        let synack = tcp_pkt(srv, 443, cli, 50000, 100, 0, ffi::TCP_SYN | ffi::TCP_ACK, 65535, 0);
        let hit = tr.observe_ipv4_packet(&synack, srv, cli, 1000.025, false);
        assert!((hit.rtt_ms.unwrap() - 25.0).abs() < 0.01);
        // Data segment + retransmit + zero-window stall
        let d1 = tcp_pkt(cli, 50000, srv, 443, 10, 101, ffi::TCP_ACK, 64240, 500);
        assert!(!tr.observe_ipv4_packet(&d1, cli, srv, 1000.050, false).retransmitted);
        let d1_retx = tcp_pkt(cli, 50000, srv, 443, 10, 101, ffi::TCP_ACK, 0, 500);
        let h2 = tr.observe_ipv4_packet(&d1_retx, cli, srv, 1000.100, false);
        assert!(h2.retransmitted);
        assert!(h2.zero_window);
        let snap = tr.build_transport(1001.0, &[]);
        assert_eq!(snap.retransmits_total, 1);
        assert_eq!(snap.zero_window_events, 1);
        assert!((snap.rtt_ms_p50.unwrap() - 25.0).abs() < 0.01);
    }

    #[test]
    fn dns_port53_gating_latency_and_nxdomain() {
        let mut tr = TelemetryTracker::new();
        let cli = Ipv4Addr::new(192, 168, 1, 20);
        let resolver = Ipv4Addr::new(192, 168, 1, 1);
        let q = Packet {
            ip_version: 4, l4_proto: 17, src_port: 54000, dst_port: 53,
            dns_txid: 0xBEEF, dns_qtype: 1, app_kind: ffi::NP_APP_DNS_QUERY,
            app_data: "missing.example".to_owned(), ..Packet::default()
        };
        tr.observe_ipv4_packet(&q, cli, resolver, 2000.000, false);
        // mDNS on port 5353 must be ignored by DNS tracker
        let mdns = Packet {
            ip_version: 4, l4_proto: 17, src_port: 5353, dst_port: 5353,
            dns_is_response: true, dns_rcode: 3, ..Packet::default()
        };
        tr.observe_ipv4_packet(&mdns, resolver, cli, 2000.005, false);
        let r = Packet {
            ip_version: 4, l4_proto: 17, src_port: 53, dst_port: 54000,
            dns_txid: 0xBEEF, dns_is_response: true, dns_rcode: 3,
            app_data: "missing.example".to_owned(), ..Packet::default()
        };
        tr.observe_ipv4_packet(&r, resolver, cli, 2000.018, false);
        let dns = tr.build_dns(2001.0, &HashMap::new());
        assert_eq!(dns.queries_total, 1);
        assert_eq!(dns.responses_total, 1);
        assert_eq!(dns.nxdomain_count, 1);
        assert!((dns.latency_ms_p50.unwrap() - 18.0).abs() < 0.05);
    }

    #[test]
    fn flood_bounds_cap_pending_maps_and_domains() {
        let mut tr = TelemetryTracker::new();
        let srv = Ipv4Addr::new(10, 0, 0, 1);
        for i in 0..(MAX_PENDING_SYN + 500) {
            let cli = Ipv4Addr::new(10, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8, 2);
            let p = tcp_pkt(cli, 40000 + (i % 1000) as u16, srv, 80, i as u32, 0, ffi::TCP_SYN, 1024, 0);
            tr.observe_ipv4_packet(&p, cli, srv, 500.0 + (i as f64) * 0.0001, false);
        }
        assert!(tr.pending_syn.len() <= MAX_PENDING_SYN);
        assert!(tr.tcp_seq.len() <= MAX_TCP_SEQ_TRACK);
    }

    #[test]
    fn autonomous_baseline_detects_new_device_and_new_port() {
        let mut tr = TelemetryTracker::new();
        let a = Ipv4Addr::new(192, 168, 1, 10);
        let b = Ipv4Addr::new(192, 168, 1, 99);
        tr.observe_scan_baseline(100.0, &[(a, vec![80])]);
        assert!(tr.autonomous_findings(101.0, &HashMap::new()).is_empty());
        tr.observe_scan_baseline(200.0, &[(a, vec![80, 23]), (b, vec![443])]);
        let findings = tr.autonomous_findings(205.0, &HashMap::new());
        assert!(findings.iter().any(|f| f.id == format!("drift-device:{b}")));
        assert!(findings.iter().any(|f| f.id == format!("drift-port:{a}:23") && f.severity == Severity::Medium));
    }

    #[test]
    fn legacy_snapshot_json_deserializes_with_defaults() {
        let mut val = serde_json::to_value(Snapshot::default()).expect("serialize");
        let obj = val.as_object_mut().expect("object");
        for k in ["transport", "dns", "tls", "lan_matrix", "ipv6", "probes", "autonomous"] {
            obj.remove(k);
        }
        let snap: Snapshot = serde_json::from_value(val).expect("legacy snapshot");
        assert!(snap.transport.history.is_empty());
        assert!(snap.dns.top_domains.is_empty());
        assert!(!snap.autonomous.enabled);
    }

    #[test]
    fn resolv_conf_and_fallback_domain_owner_work() {
        let cfg = "# comment\nnameserver 192.168.140.1\nnameserver 127.0.0.53\nnameserver ::1\n";
        let res = crate::scanner::parse_resolv_conf_nameservers(cfg);
        assert_eq!(res, vec![Ipv4Addr::new(192, 168, 140, 1), Ipv4Addr::new(127, 0, 0, 53)]);
        let (owner, _) = crate::patterns::fallback_domain_owner("cdn.example.co.uk").unwrap();
        assert_eq!(owner, "example.co.uk");
        assert!(crate::patterns::fallback_domain_owner("printer.local").is_none());
    }

    #[test]
    fn interface_enrichment_computes_monotonic_deltas_and_rates() {
        let mut tr = TelemetryTracker::new();
        let mut ifaces = vec![InterfaceStat {
            name: "eth0".to_owned(),
            rx_bytes: 1_000_000,
            tx_bytes: 500_000,
            rx_dropped: 2,
            ..InterfaceStat::default()
        }];
        tr.enrich_interfaces(100.0, &mut ifaces);
        assert_eq!(ifaces[0].rx_mbps, 0.0);
        ifaces[0].rx_bytes = 2_000_000; // +1 MB in 2s = 4 Mbps
        ifaces[0].tx_bytes = 750_000;   // +0.25 MB in 2s = 1 Mbps
        ifaces[0].rx_dropped = 5;       // +3 drops
        tr.enrich_interfaces(102.0, &mut ifaces);
        assert!((ifaces[0].rx_mbps - 4.0).abs() < 0.05);
        assert!((ifaces[0].tx_mbps - 1.0).abs() < 0.05);
        assert_eq!(ifaces[0].drops_delta, 3);
        assert_eq!(ifaces[0].history.len(), 2);
    }

    #[test]
    fn gateway_jitter_stays_exact_after_ring_wrap() {
        let mut tr = TelemetryTracker::new();
        let gw = Ipv4Addr::new(192, 168, 1, 1);
        for i in 0..75u32 {
            let rtt = if i % 2 == 0 { 10.0 } else { 20.0 };
            tr.record_probe_round(1000.0 + i as f64 * 15.0, Some(gw), Some(rtt), &[]);
        }
        let jitter = tr.probes.gateway_jitter_ms.expect("jitter");
        assert!((jitter - 10.0).abs() < 0.01, "expected 10.0ms jitter after wrap, got {jitter}");
    }

    #[test]
    fn lan_matrix_preserves_heaviest_port_not_last_flow() {
        let tr = TelemetryTracker::new();
        let a = Ipv4Addr::new(192, 168, 1, 10);
        let b = Ipv4Addr::new(192, 168, 1, 20);
        let heavy = FlowView {
            src_ip: a,
            dst_ip: b,
            device_ip: a,
            peer_ip: b,
            peer_port: 445,
            proto: "TCP".to_owned(),
            direction: "lan".to_owned(),
            bytes: 250_000,
            packets: 200,
            rate_mbps: 2.0,
            ..FlowView::default()
        };
        let tiny = FlowView {
            src_ip: a,
            dst_ip: b,
            device_ip: a,
            peer_ip: b,
            peer_port: 5353,
            proto: "UDP".to_owned(),
            direction: "lan".to_owned(),
            bytes: 120,
            packets: 1,
            rate_mbps: 0.01,
            ..FlowView::default()
        };
        let m = tr.build_lan_matrix(&[heavy, tiny], &HashMap::new());
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].top_port, 445);
        assert_eq!(m[0].top_proto, "TCP");
        assert_eq!(m[0].bytes, 250_120);
    }

    #[test]
    fn autonomous_findings_detect_nxdomain_retransmits_and_gateway_loss() {
        let mut tr = TelemetryTracker::new();
        let cli = Ipv4Addr::new(192, 168, 1, 50);
        let dns = Ipv4Addr::new(192, 168, 1, 1);
        let srv = Ipv4Addr::new(93, 184, 216, 34);
        // 1. Trigger NXDOMAIN surge (20 responses, 16 NXDOMAIN = 80%)
        for i in 0..20u16 {
            let q = Packet {
                ip_version: 4,
                l4_proto: 17,
                src_port: 50000 + i,
                dst_port: 53,
                app_kind: ffi::NP_APP_DNS_QUERY,
                app_data: format!("x{i}.dga.test"),
                dns_txid: i + 1,
                dns_qtype: 1,
                ..Packet::default()
            };
            tr.observe_ipv4_packet(&q, cli, dns, 100.0 + i as f64 * 0.1, false);
            let r = Packet {
                ip_version: 4,
                l4_proto: 17,
                src_port: 53,
                dst_port: 50000 + i,
                app_data: format!("x{i}.dga.test"),
                dns_txid: i + 1,
                dns_is_response: true,
                dns_rcode: if i < 16 { 3 } else { 0 },
                dns_qtype: 1,
                ..Packet::default()
            };
            tr.observe_ipv4_packet(&r, dns, cli, 100.01 + i as f64 * 0.1, false);
        }
        // 2. Trigger TCP retransmit spike (40 data pkts + 6 retransmits = 15%)
        for i in 0..40u32 {
            let seg = tcp_pkt(cli, 41000, srv, 443, 1000 + i * 100, 1, ffi::TCP_ACK, 32768, 100);
            tr.observe_ipv4_packet(&seg, cli, srv, 200.0 + i as f64 * 0.01, false);
        }
        for i in 0..6u32 {
            let retx = tcp_pkt(cli, 41000, srv, 443, 1000 + i * 100, 1, ffi::TCP_ACK, 32768, 100);
            tr.observe_ipv4_packet(&retx, cli, srv, 201.0 + i as f64 * 0.01, false);
        }
        // 3. Trigger gateway probe loss (2 ok, 2 failed = 50% loss, last unreachable)
        tr.record_probe_round(300.0, Some(dns), Some(2.0), &[]);
        tr.record_probe_round(315.0, Some(dns), Some(2.5), &[]);
        tr.record_probe_round(330.0, Some(dns), None, &[]);
        tr.record_probe_round(345.0, Some(dns), None, &[]);

        let findings = tr.autonomous_findings(350.0, &HashMap::new());
        assert!(findings.iter().any(|f| f.id == format!("dns-nxdomain:{cli}")));
        assert!(findings.iter().any(|f| f.id == "transport:retransmit-spike"));
        assert!(findings.iter().any(|f| f.id == format!("probe-gw:{dns}") && f.severity == Severity::High));
        // Stale DNS NXDOMAIN surge expires once quiet past the 300s window.
        let later = tr.autonomous_findings(700.0, &HashMap::new());
        assert!(!later.iter().any(|f| f.id == format!("dns-nxdomain:{cli}")));
    }

    #[test]
    fn rst_flood_cap_servfail_refused_and_legacy_iface_json() {
        let mut tr = TelemetryTracker::new();
        assert_eq!(tr.autonomous.watchers_active, 5);
        let cli = Ipv4Addr::new(192, 168, 1, 10);
        let srv = Ipv4Addr::new(198, 51, 100, 20);
        for i in 0..4500u32 {
            let rst = tcp_pkt(cli, 40000 + (i % 1000) as u16, srv, 443, 1, 1, ffi::TCP_RST, 0, 0);
            tr.observe_ipv4_packet(&rst, cli, srv, 100.0 + i as f64 * 0.001, false);
        }
        assert!(tr.rst_recent.len() <= 4096);
        assert_eq!(tr.rst_count, 4500);

        // SERVFAIL (2) and REFUSED (5) responses increment their counters and error rate.
        let dns = Ipv4Addr::new(192, 168, 1, 1);
        for (i, rcode) in [2u8, 2, 5].into_iter().enumerate() {
            let p = Packet {
                l4_proto: 17,
                src_port: 53,
                dst_port: 53000 + i as u16,
                dns_txid: 100 + i as u16,
                dns_is_response: true,
                dns_rcode: rcode,
                dns_qtype: 1,
                ..Packet::default()
            };
            tr.observe_ipv4_packet(&p, dns, cli, 200.0 + i as f64, false);
        }
        let dt = tr.build_dns(205.0, &HashMap::new());
        assert_eq!(dt.servfail_count, 2);
        assert_eq!(dt.refused_count, 1);
        assert!(dt.error_rate > 0.99);

        // Legacy InterfaceStat JSON omitting `ipv6` and newer telemetry fields deserializes cleanly.
        let legacy = r#"{
            "name":"eth0","operstate":"up","is_up":true,"is_loopback":false,
            "is_wireless":false,"mac":null,"ipv4":["192.168.1.2"],"mtu":1500,
            "speed_mbps":1000,"link_type":"ethernet","driver":null,
            "rx_bytes":10,"tx_bytes":20,"rx_packets":1,"tx_packets":2,
            "rx_dropped":0,"tx_dropped":0,"rx_errors":0,"tx_errors":0,
            "visibility_note":""
        }"#;
        let st: InterfaceStat = serde_json::from_str(legacy).expect("legacy iface json");
        assert_eq!(st.name, "eth0");
        assert!(st.ipv6.is_empty());
    }

    #[test]
    fn enrich_interfaces_ignores_backward_ts_and_caps_map() {
        let mut tr = TelemetryTracker::new();
        let mut one = vec![InterfaceStat {
            name: "eth0".to_owned(),
            rx_bytes: 1_000,
            tx_bytes: 500,
            ..Default::default()
        }];
        tr.enrich_interfaces(10.0, &mut one);
        one[0].rx_bytes = 2_000;
        tr.enrich_interfaces(5.0, &mut one);
        assert_eq!(tr.iface_prev["eth0"].ts, 10.0);
        let mut many: Vec<InterfaceStat> = (0..80)
            .map(|i| InterfaceStat { name: format!("if{i}"), ..Default::default() })
            .collect();
        tr.enrich_interfaces(20.0, &mut many);
        assert!(tr.iface_prev.len() <= 64);
    }

    #[test]
    fn percentile_f32_filters_non_finite_and_handles_wrapped_deque() {
        let empty = VecDeque::new();
        assert_eq!(percentile_f32(&empty, 0.50), None);

        let only_bad = VecDeque::from([f32::NAN, f32::INFINITY, f32::NEG_INFINITY]);
        assert_eq!(percentile_f32(&only_bad, 0.95), None);

        let mut wrapped = VecDeque::with_capacity(8);
        wrapped.extend([999.0, 999.0, 999.0, 999.0, 10.0, 20.0, f32::NAN, 30.0]);
        for _ in 0..4 {
            wrapped.pop_front();
        }
        wrapped.push_back(f32::INFINITY);
        wrapped.push_back(40.0);
        wrapped.push_back(f32::NEG_INFINITY);
        wrapped.push_back(50.0);
        // Forces two slices in the ring buffer.
        assert!(!wrapped.as_slices().1.is_empty());
        assert_eq!(percentile_f32(&wrapped, 0.0), Some(10.0));
        assert_eq!(percentile_f32(&wrapped, 0.50), Some(30.0));
        assert_eq!(percentile_f32(&wrapped, 1.0), Some(50.0));
        assert_eq!(percentile_f32(&wrapped, f32::NAN), Some(10.0));
    }

    #[test]
    fn per_second_percentiles_are_truthful_on_skewed_samples_and_bounded() {
        let mut tr = TelemetryTracker::new();
        let cli = Ipv4Addr::new(192, 168, 1, 10);
        let srv = Ipv4Addr::new(93, 184, 216, 34);
        let dns = Ipv4Addr::new(192, 168, 1, 1);
        let base_sec = 3000.0;

        // 12 TCP RTT samples in the same second: 11 x 10ms + 1 x 500ms.
        // Mean ~= 50.83ms, max = 500ms, p50 = 10ms, p95 = sorted[10] = 10ms.
        let mut rtt_sum = 0.0f32;
        for i in 0..12u16 {
            let rtt_s: f64 = if i == 11 { 0.500 } else { 0.010 };
            rtt_sum += (rtt_s * 1000.0) as f32;
            let syn = tcp_pkt(cli, 50000 + i, srv, 443, 100, 0, ffi::TCP_SYN, 64240, 0);
            tr.observe_ipv4_packet(&syn, cli, srv, base_sec + i as f64 * 0.01, false);
            let synack = tcp_pkt(srv, 443, cli, 50000 + i, 200, 101, ffi::TCP_SYN | ffi::TCP_ACK, 65535, 0);
            tr.observe_ipv4_packet(&synack, srv, cli, base_sec + i as f64 * 0.01 + rtt_s, false);
        }
        let rtt_mean = rtt_sum / 12.0;

        // 12 DNS latency samples in the same second: 11 x 5ms + 1 x 400ms.
        // Max = 400ms, p95 = sorted[10] = 5ms.
        for i in 0..12u16 {
            let lat_s = if i == 11 { 0.400 } else { 0.005 };
            let q = Packet {
                ip_version: 4, l4_proto: 17, src_port: 55000 + i, dst_port: 53,
                dns_txid: 1 + i, dns_qtype: 1, app_kind: ffi::NP_APP_DNS_QUERY,
                app_data: "example.com".to_owned(), ..Packet::default()
            };
            tr.observe_ipv4_packet(&q, cli, dns, base_sec + i as f64 * 0.01, false);
            let r = Packet {
                ip_version: 4, l4_proto: 17, src_port: 53, dst_port: 55000 + i,
                dns_txid: 1 + i, dns_is_response: true, dns_rcode: 0,
                app_data: "example.com".to_owned(), ..Packet::default()
            };
            tr.observe_ipv4_packet(&r, dns, cli, base_sec + i as f64 * 0.01 + lat_s, false);
        }

        let transport = tr.build_transport(base_sec, &[]);
        let t_sample = transport.history.last().expect("transport sample");
        assert!((t_sample.rtt_p50_ms - 10.0).abs() < 0.1, "got p50={}", t_sample.rtt_p50_ms);
        assert!((t_sample.rtt_p50_ms - rtt_mean).abs() > 30.0, "p50 must differ from mean");
        assert!(t_sample.rtt_p95_ms < 500.0, "p95 {} must be < max 500ms", t_sample.rtt_p95_ms);

        let dns_tel = tr.build_dns(base_sec, &HashMap::new());
        let d_sample = dns_tel.history.last().expect("dns sample");
        assert!((d_sample.latency_p95_ms - 5.0).abs() < 0.1, "got dns p95={}", d_sample.latency_p95_ms);
        assert!(d_sample.latency_p95_ms < 400.0, "dns p95 must be < max 400ms");

        // Verify per-second sample ring cap under burst > MAX_SEC_SAMPLES.
        let burst_sec = 3010.0;
        for i in 0..(MAX_SEC_SAMPLES + 30) {
            tr.record_rtt(1.0 + i as f32, burst_sec as i64);
        }
        assert_eq!(tr.transport_sec.get(&(burst_sec as i64)).unwrap().rtt_samples.len(), MAX_SEC_SAMPLES);
    }

    #[test]
    fn bounded_caps_enforce_limits_on_qtypes_l4_resolvers_and_drift_alerts() {
        let mut tr = TelemetryTracker::new();
        let cli = Ipv4Addr::new(192, 168, 1, 10);
        let dns = Ipv4Addr::new(192, 168, 1, 1);

        // dns_qtypes capped at MAX_DNS_QTYPES.
        for qt in 1..=(MAX_DNS_QTYPES + 40) as u16 {
            let q = Packet {
                ip_version: 4, l4_proto: 17, src_port: 50000, dst_port: 53,
                dns_txid: qt, dns_qtype: qt, app_kind: ffi::NP_APP_DNS_QUERY,
                app_data: "a.example".to_owned(), ..Packet::default()
            };
            tr.observe_ipv4_packet(&q, cli, dns, 100.0, false);
        }
        assert!(tr.dns_qtypes.len() <= MAX_DNS_QTYPES);

        // l4_counts folds unknown protocols into a single "Other" bucket.
        for proto in [6u8, 17, 1, 58, 47, 50, 89, 132] {
            tr.observe_l4(proto, 100);
        }
        assert_eq!(tr.l4_counts.len(), 5);
        let transport = tr.build_transport(100.0, &[]);
        let other_rows: Vec<_> = transport.l4_protocols.iter().filter(|p| p.label == "Other").collect();
        assert_eq!(other_rows.len(), 1);
        assert_eq!(other_rows[0].bytes, 400);

        // resolver_stats capped at MAX_RESOLVER_STATS.
        let resolvers: Vec<_> = (0..(MAX_RESOLVER_STATS + 25))
            .map(|i| (Ipv4Addr::new(10, 1, (i / 256) as u8, (i % 256) as u8), Some(2.0)))
            .collect();
        tr.record_probe_round(110.0, Some(dns), Some(1.5), &resolvers);
        assert!(tr.resolver_stats.len() <= MAX_RESOLVER_STATS);

        // new_device_alerts and new_port_alerts capped at configured maxima.
        tr.observe_scan_baseline(200.0, &[(Ipv4Addr::new(192, 168, 1, 1), vec![80])]);
        let flood_hosts: Vec<_> = (0..(MAX_NEW_DEVICE_ALERTS + 50))
            .map(|i| {
                let ip = Ipv4Addr::new(10, 2, (i / 256) as u8, (i % 256) as u8);
                (ip, vec![1000u16, 1001, 1002])
            })
            .collect();
        tr.observe_scan_baseline(210.0, &flood_hosts);
        assert!(tr.new_device_alerts.len() <= MAX_NEW_DEVICE_ALERTS);
        assert!(tr.new_port_alerts.len() <= MAX_NEW_PORT_ALERTS);
    }
}


