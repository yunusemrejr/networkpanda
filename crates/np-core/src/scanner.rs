//! Self-contained (std-only) IPv4 LAN scanner used by networkpanda.
//!
//! No external crates are used; the few libc entry points needed (`getifaddrs`,
//! `freeifaddrs`, `getnameinfo`) are declared directly via `extern "C"`.

use serde::Serialize;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::ffi::CStr;
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::os::raw::{c_char, c_int, c_uint, c_ushort, c_void};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Public data types
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize)]
pub struct InterfaceInfo {
    pub name: String,
    pub mac: Option<[u8; 6]>,
    pub ipv4: Vec<Ipv4Addr>,
    pub netmask: Vec<Ipv4Addr>,
    pub is_up: bool,
    pub is_loopback: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScanHost {
    pub ip: Ipv4Addr,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub hostname: Option<String>,
    pub open_ports: Vec<u16>,
    pub banners: Vec<(u16, String)>,
    pub services: Vec<String>,
    pub discovered_by: Vec<String>,
    pub is_gateway: bool,
}

impl Default for ScanHost {
    fn default() -> Self {
        Self {
            ip: Ipv4Addr::UNSPECIFIED,
            mac: None,
            vendor: None,
            hostname: None,
            open_ports: Vec::new(),
            banners: Vec::new(),
            services: Vec::new(),
            discovered_by: Vec::new(),
            is_gateway: false,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct SubnetInfo {
    pub interface: String,
    pub cidr: String,
    pub network: Ipv4Addr,
    pub prefix_len: u8,
    pub broadcast: Ipv4Addr,
    pub gateway: Option<Ipv4Addr>,
    pub our_ips: Vec<Ipv4Addr>,
    pub planned_hosts: u32,
    pub from_extra: bool,
}

impl Default for SubnetInfo {
    fn default() -> Self {
        Self {
            interface: String::new(),
            cidr: String::new(),
            network: Ipv4Addr::UNSPECIFIED,
            prefix_len: 0,
            broadcast: Ipv4Addr::UNSPECIFIED,
            gateway: None,
            our_ips: Vec::new(),
            planned_hosts: 0,
            from_extra: false,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ScanReport {
    pub started_unix: u64,
    pub duration_ms: u64,
    pub interfaces: Vec<InterfaceInfo>,
    pub subnets: Vec<SubnetInfo>,
    pub hosts: Vec<ScanHost>,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub include_loopback: bool,
    pub max_hosts_per_subnet: u32,
    pub extra_cidrs: Vec<String>,
    pub ping: bool,
    pub ssdp: bool,
    pub mdns: bool,
    pub reverse_dns: bool,
    pub timeout_ms: u64,
    pub enrich: bool,
    /// Cooperative cancellation flag. Workers poll this and return partial results.
    pub stop: Option<Arc<AtomicBool>>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            include_loopback: false,
            max_hosts_per_subnet: 1024,
            extra_cidrs: Vec::new(),
            ping: true,
            ssdp: true,
            mdns: true,
            reverse_dns: true,
            timeout_ms: 300,
            enrich: true,
            stop: None,
        }
    }
}

fn stop_requested(stop: Option<&Arc<AtomicBool>>) -> bool {
    stop.map(|s| s.load(Ordering::Relaxed)).unwrap_or(false)
}

/// Sleep in short slices, returning true as soon as `stop` becomes set.
fn sleep_with_stop(duration: Duration, stop: Option<&Arc<AtomicBool>>) -> bool {
    let deadline = Instant::now() + duration;
    loop {
        if stop_requested(stop) {
            return true;
        }
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let remaining = deadline.saturating_duration_since(now);
        thread::sleep(remaining.min(Duration::from_millis(25)));
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SsdpInfo {
    pub ip: Ipv4Addr,
    pub server: Option<String>,
    pub usn: Option<String>,
    pub st: Option<String>,
    pub location: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MdnsRecord {
    pub name: String,
    pub rr_type: u16,
    pub value: String,
    pub ip: Option<Ipv4Addr>,
}

// ---------------------------------------------------------------------------
// libc FFI (Linux / x86_64)
// ---------------------------------------------------------------------------

const AF_INET: c_ushort = 2;
const AF_INET6: c_ushort = 10;
const IFF_UP: c_uint = 0x1;
const IFF_LOOPBACK: c_uint = 0x8;
const NI_NAMEREQD: c_int = 0x4;

#[repr(C)]
struct SockAddr {
    sa_family: c_ushort,
    sa_data: [c_char; 14],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct InAddr {
    s_addr: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrIn {
    sin_family: c_ushort,
    sin_port: u16,
    sin_addr: InAddr,
    sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrIn6 {
    sin6_family: c_ushort,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

#[repr(C)]
struct IfAddrs {
    ifa_next: *mut IfAddrs,
    ifa_name: *mut c_char,
    ifa_flags: c_uint,
    ifa_addr: *mut SockAddr,
    ifa_netmask: *mut SockAddr,
    ifa_ifu: *mut SockAddr,
    ifa_data: *mut c_void,
}

extern "C" {
    fn getifaddrs(ifap: *mut *mut IfAddrs) -> c_int;
    fn freeifaddrs(ifa: *mut IfAddrs);
    fn getnameinfo(
        sa: *const SockAddr,
        salen: u32,
        host: *mut c_char,
        hostlen: u32,
        serv: *mut c_char,
        servlen: u32,
        flags: c_int,
    ) -> c_int;
}

// ---------------------------------------------------------------------------
// Ports
// ---------------------------------------------------------------------------

const FIRST_PASS_PORTS: [u16; 8] = [80, 443, 22, 445, 554, 631, 3389, 8080];

const EXTENDED_PORTS: [u16; 36] = [
    21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 515, 548, 554, 631, 993, 1883, 2049, 3000,
    3389, 5000, 5001, 5353, 7547, 8000, 8008, 8060, 8080, 8443, 8554, 8888, 9000, 9100, 32400,
    37777, 62078,
];

// Ports where we only read a banner and never send an HTTP/RTSP probe.
const PASSIVE_ONLY_PORTS: [u16; 10] = [22, 25, 53, 139, 445, 993, 1883, 2049, 3389, 5353];

const HTTP_PROBE_PORTS: [u16; 16] = [
    80, 443, 3000, 5000, 5001, 631, 7547, 8000, 8008, 8060, 8080, 8443, 8888, 9000, 9100, 32400,
];

// ---------------------------------------------------------------------------
// OUI database
// ---------------------------------------------------------------------------

static OUI_TABLE: OnceLock<HashMap<[u8; 3], String>> = OnceLock::new();

fn oui_table() -> &'static HashMap<[u8; 3], String> {
    OUI_TABLE.get_or_init(|| {
        let mut table = HashMap::new();
        for line in include_str!("../data/oui.tsv").lines() {
            let Some((prefix, vendor)) = line.split_once('\t') else {
                continue;
            };
            let bytes = prefix.as_bytes();
            if bytes.len() != 6 {
                continue;
            }
            let Ok(b0) = u8::from_str_radix(&prefix[0..2], 16) else {
                continue;
            };
            let Ok(b1) = u8::from_str_radix(&prefix[2..4], 16) else {
                continue;
            };
            let Ok(b2) = u8::from_str_radix(&prefix[4..6], 16) else {
                continue;
            };
            let vendor = vendor.trim();
            if !vendor.is_empty() {
                table.insert([b0, b1, b2], vendor.to_string());
            }
        }
        table
    })
}

pub fn oui_vendor(mac: &[u8; 6]) -> Option<String> {
    oui_table().get(&[mac[0], mac[1], mac[2]]).cloned()
}

pub fn oui_vendor_str(mac: &str) -> Option<String> {
    let bytes = parse_mac_str(mac)?;
    oui_vendor(&bytes)
}

pub fn is_randomized_mac(mac: &[u8; 6]) -> bool {
    (mac[0] & 0x02) != 0
}

fn parse_mac_str(s: &str) -> Option<[u8; 6]> {
    let mut hex = Vec::with_capacity(12);
    for ch in s.chars() {
        match ch {
            ':' | '-' | '.' | ' ' | '\t' => {}
            c if c.is_ascii_hexdigit() => hex.push(c),
            _ => return None,
        }
    }
    if hex.len() != 12 {
        return None;
    }
    let mut out = [0u8; 6];
    for i in 0..6 {
        let hi = hex[i * 2].to_digit(16)?;
        let lo = hex[i * 2 + 1].to_digit(16)?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

fn mac_bytes_to_string(bytes: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

// ---------------------------------------------------------------------------
// Interface / gateway enumeration
// ---------------------------------------------------------------------------

fn read_sys_mac(name: &str) -> Option<[u8; 6]> {
    let path = format!("/sys/class/net/{}/address", name);
    let text = fs::read_to_string(path).ok()?;
    parse_mac_str(text.trim())
}

fn read_sys_carrier(name: &str) -> Option<bool> {
    let path = format!("/sys/class/net/{}/carrier", name);
    let text = fs::read_to_string(path).ok()?;
    Some(text.trim() != "0")
}

pub fn list_interfaces() -> Vec<InterfaceInfo> {
    let mut map: HashMap<String, InterfaceInfo> = HashMap::new();
    unsafe {
        let mut head: *mut IfAddrs = std::ptr::null_mut();
        if getifaddrs(&mut head) != 0 || head.is_null() {
            return Vec::new();
        }
        let mut cur = head;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() && !ifa.ifa_netmask.is_null() {
                let family = (*ifa.ifa_addr).sa_family;
                if family == AF_INET {
                    let name = CStr::from_ptr(ifa.ifa_name).to_string_lossy().into_owned();
                    let addr: SockAddrIn =
                        std::ptr::read_unaligned(ifa.ifa_addr as *const SockAddrIn);
                    let mask: SockAddrIn =
                        std::ptr::read_unaligned(ifa.ifa_netmask as *const SockAddrIn);
                    let ip = Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes());
                    let netmask = Ipv4Addr::from(mask.sin_addr.s_addr.to_ne_bytes());
                    let flags_up = (ifa.ifa_flags & IFF_UP) != 0;
                    // IFF_UP stays set on administratively up but carrier-less
                    // bridges (docker0, lxcbr0, ...); treat linkdown as down so
                    // we do not sweep unused container /16 networks.
                    let carrier_ok = read_sys_carrier(&name).unwrap_or(true);
                    let entry = map.entry(name.clone()).or_insert_with(|| {
                        let mac = read_sys_mac(&name);
                        InterfaceInfo {
                            name,
                            mac,
                            ipv4: Vec::new(),
                            netmask: Vec::new(),
                            is_up: flags_up && carrier_ok,
                            is_loopback: (ifa.ifa_flags & IFF_LOOPBACK) != 0,
                        }
                    });
                    entry.is_up = flags_up && carrier_ok;
                    entry.is_loopback = (ifa.ifa_flags & IFF_LOOPBACK) != 0;
                    if !entry.ipv4.contains(&ip) {
                        entry.ipv4.push(ip);
                        entry.netmask.push(netmask);
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        freeifaddrs(head);
    }
    let mut out: Vec<InterfaceInfo> = map.into_values().collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn read_sys_text(name: &str, rel: &str) -> Option<String> {
    fs::read_to_string(format!("/sys/class/net/{name}/{rel}"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn read_sys_u64(name: &str, rel: &str) -> u64 {
    read_sys_text(name, rel).and_then(|s| s.parse().ok()).unwrap_or(0)
}

/// Read-only interface inventory with kernel counters, MTU, link speed, driver,
/// IPv6 addresses, and an honest note about switched-LAN visibility.
fn list_ipv6_by_iface() -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    unsafe {
        let mut head: *mut IfAddrs = std::ptr::null_mut();
        if getifaddrs(&mut head) != 0 || head.is_null() {
            return map;
        }
        let mut cur = head;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() && (*ifa.ifa_addr).sa_family == AF_INET6 {
                let name = CStr::from_ptr(ifa.ifa_name).to_string_lossy().into_owned();
                let addr6: SockAddrIn6 = std::ptr::read_unaligned(ifa.ifa_addr as *const SockAddrIn6);
                let ip6 = std::net::Ipv6Addr::from(addr6.sin6_addr).to_string();
                let list = map.entry(name).or_default();
                if !list.contains(&ip6) && list.len() < 8 {
                    list.push(ip6);
                }
            }
            cur = ifa.ifa_next;
        }
        freeifaddrs(head);
    }
    map
}

pub fn list_interface_stats() -> Vec<crate::model::InterfaceStat> {
    let basic: HashMap<String, InterfaceInfo> = list_interfaces()
        .into_iter()
        .map(|i| (i.name.clone(), i))
        .collect();
    let ipv6_map = list_ipv6_by_iface();
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in entries.flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        if name.is_empty() {
            continue;
        }
        let operstate = read_sys_text(&name, "operstate").unwrap_or_else(|| "unknown".to_owned());
        let type_id = read_sys_u64(&name, "type");
        let is_loopback = type_id == 772 || name == "lo";
        let is_wireless = fs::metadata(format!("/sys/class/net/{name}/wireless")).is_ok();
        let link_type = if is_loopback {
            "loopback".to_owned()
        } else if is_wireless {
            "wi-fi".to_owned()
        } else if type_id == 1 {
            "ethernet".to_owned()
        } else if type_id == 65534 {
            "tun/raw-ip".to_owned()
        } else {
            format!("arphrd-{type_id}")
        };
        let driver = fs::read_link(format!("/sys/class/net/{name}/device/driver"))
            .ok()
            .and_then(|p| p.file_name().map(|f| f.to_string_lossy().into_owned()));
        let mtu = read_sys_text(&name, "mtu").and_then(|s| s.parse().ok());
        let speed_mbps = read_sys_text(&name, "speed")
            .and_then(|s| s.parse::<i32>().ok())
            .filter(|&v| v > 0);
        let info = basic.get(&name);
        let is_up = operstate == "up" || info.is_some_and(|i| i.is_up);
        let mac = info
            .and_then(|i| i.mac)
            .map(|m| format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5]))
            .or_else(|| read_sys_text(&name, "address"));
        let ipv4 = info
            .map(|i| i.ipv4.iter().map(|ip| ip.to_string()).collect())
            .unwrap_or_default();
        let visibility_note = if is_loopback {
            "Local host loopback only.".to_owned()
        } else if !is_up {
            "Link down — no traffic visible.".to_owned()
        } else {
            "On a switched LAN or WPA Wi-Fi, only local/broadcast/multicast traffic is visible unless port-mirror/monitor mode is enabled.".to_owned()
        };
        out.push(crate::model::InterfaceStat {
            name: name.clone(),
            operstate,
            is_up,
            is_loopback,
            is_wireless,
            mac,
            ipv4,
            ipv6: ipv6_map.get(&name).cloned().unwrap_or_default(),
            mtu,
            speed_mbps,
            link_type,
            driver,
            rx_bytes: read_sys_u64(&name, "statistics/rx_bytes"),
            tx_bytes: read_sys_u64(&name, "statistics/tx_bytes"),
            rx_packets: read_sys_u64(&name, "statistics/rx_packets"),
            tx_packets: read_sys_u64(&name, "statistics/tx_packets"),
            rx_dropped: read_sys_u64(&name, "statistics/rx_dropped"),
            tx_dropped: read_sys_u64(&name, "statistics/tx_dropped"),
            rx_errors: read_sys_u64(&name, "statistics/rx_errors"),
            tx_errors: read_sys_u64(&name, "statistics/tx_errors"),
            visibility_note,
            rx_mbps: 0.0,
            tx_mbps: 0.0,
            drops_delta: 0,
            errors_delta: 0,
            history: Vec::new(),
        });
    }
    out.sort_by(|a, b| b.is_up.cmp(&a.is_up).then_with(|| a.name.cmp(&b.name)));
    out
}

pub fn default_gateway() -> Option<Ipv4Addr> {
    let text = fs::read_to_string("/proc/net/route").ok()?;
    let mut best: Option<(u32, Ipv4Addr)> = None;
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        if cols[1] != "00000000" {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(cols[3], 16) else {
            continue;
        };
        // RTF_UP (0x1) | RTF_GATEWAY (0x2)
        if (flags & 0x3) != 0x3 {
            continue;
        }
        let Ok(gw_raw) = u32::from_str_radix(cols[2], 16) else {
            continue;
        };
        let Ok(metric) = cols[6].parse::<u32>() else {
            continue;
        };
        let gw = Ipv4Addr::from(gw_raw.to_ne_bytes());
        if gw.is_unspecified() {
            continue;
        }
        match best {
            Some((m, _)) if metric >= m => {}
            _ => best = Some((metric, gw)),
        }
    }
    best.map(|(_, gw)| gw)
}

/// Read IPv4 DNS nameservers configured in `/etc/resolv.conf` (local-only, capped at 4).
pub fn system_dns_resolvers() -> Vec<Ipv4Addr> {
    let Ok(text) = fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    parse_resolv_conf_nameservers(&text)
}

pub fn parse_resolv_conf_nameservers(text: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if parts.next() == Some("nameserver") {
            if let Some(ip_str) = parts.next() {
                if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                    if !ip.is_unspecified() && !out.contains(&ip) && out.len() < 4 {
                        out.push(ip);
                    }
                }
            }
        }
    }
    out
}

fn probe_tcp_rtt_ms(ip: Ipv4Addr, ports: &[u16], timeout: Duration) -> Option<f32> {
    for &port in ports {
        let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
        let t0 = Instant::now();
        if let Ok(stream) = TcpStream::connect_timeout(&addr, timeout) {
            let ms = t0.elapsed().as_secs_f32() * 1000.0;
            let _ = stream.shutdown(std::net::Shutdown::Both);
            return Some(ms.clamp(0.05, 10_000.0));
        }
    }
    None
}

fn probe_udp_dns_rtt_ms(resolver: Ipv4Addr, timeout: Duration) -> Option<f32> {
    // Minimal DNS query (TXID=0x4E50, RD=1, QNAME="localhost.", QTYPE=A, QCLASS=IN).
    // Queries only the local/configured resolver with no external domain lookup.
    const QUERY: &[u8] = &[
        0x4e, 0x50, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        9, b'l', b'o', b'c', b'a', b'l', b'h', b'o', b's', b't', 0,
        0x00, 0x01, 0x00, 0x01,
    ];
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(timeout)).ok()?;
    sock.set_write_timeout(Some(timeout)).ok()?;
    let target = SocketAddr::V4(SocketAddrV4::new(resolver, 53));
    let t0 = Instant::now();
    sock.send_to(QUERY, target).ok()?;
    let mut buf = [0u8; 512];
    let (n, _) = sock.recv_from(&mut buf).ok()?;
    if n >= 12 && buf[0] == 0x4e && buf[1] == 0x50 && (buf[2] & 0x80) != 0 {
        Some((t0.elapsed().as_secs_f32() * 1000.0).clamp(0.05, 10_000.0))
    } else {
        None
    }
}

/// Local-only reachability and RTT probe against the default gateway and
/// system-configured `/etc/resolv.conf` nameservers.
pub fn probe_local_health(
    gateway: Option<Ipv4Addr>,
    resolvers: &[Ipv4Addr],
    timeout: Duration,
) -> (Option<f32>, Vec<(Ipv4Addr, Option<f32>)>) {
    let bounded = timeout.min(Duration::from_millis(500));
    let gw_rtt = gateway.and_then(|gw| {
        probe_udp_dns_rtt_ms(gw, bounded)
            .or_else(|| probe_tcp_rtt_ms(gw, &[53, 80, 443], bounded))
            .or_else(|| {
                let t0 = Instant::now();
                let ok = Command::new("ping")
                    .args(["-n", "-c", "1", "-W", "1", &gw.to_string()])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if ok {
                    Some((t0.elapsed().as_secs_f32() * 1000.0).clamp(0.1, 10_000.0))
                } else {
                    None
                }
            })
    });
    let res: Vec<(Ipv4Addr, Option<f32>)> = resolvers
        .iter()
        .take(4)
        .map(|&r| (r, probe_udp_dns_rtt_ms(r, bounded)))
        .collect();
    (gw_rtt, res)
}

// ---------------------------------------------------------------------------
// CIDR / subnet math
// ---------------------------------------------------------------------------

fn mask_from_prefix(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn network_addr(ip: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let p = prefix.min(32);
    Ipv4Addr::from(u32::from(ip) & mask_from_prefix(p))
}

fn subnet_broadcast(network: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let p = prefix.min(32);
    Ipv4Addr::from(u32::from(network) | !mask_from_prefix(p))
}

fn prefix_from_netmask(mask: Ipv4Addr) -> u8 {
    u32::from(mask).leading_ones() as u8
}

fn is_in_subnet(ip: Ipv4Addr, network: Ipv4Addr, prefix: u8) -> bool {
    let p = prefix.min(32);
    (u32::from(ip) & mask_from_prefix(p)) == u32::from(network)
}

fn usable_host_count(prefix: u8) -> u64 {
    match prefix.min(32) {
        0..=30 => {
            let total = 1u64 << (32 - prefix);
            total.saturating_sub(2)
        }
        31 => 2,
        _ => 1,
    }
}

pub fn parse_cidr(cidr: &str) -> Option<(Ipv4Addr, u8)> {
    let text = cidr.trim();
    let (ip_part, prefix_part) = text.split_once('/')?;
    if ip_part.is_empty() || prefix_part.is_empty() || prefix_part.contains('/') {
        return None;
    }
    if prefix_part.len() > 2 || !prefix_part.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let ip: Ipv4Addr = ip_part.parse().ok()?;
    let prefix: u8 = prefix_part.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    Some((network_addr(ip, prefix), prefix))
}

pub fn subnet_hosts(network: Ipv4Addr, prefix: u8, cap: u32) -> Vec<Ipv4Addr> {
    let p = prefix.min(32);
    let net = network_addr(network, p);
    let mut out = Vec::new();
    let cap = cap as usize;
    if cap == 0 {
        return out;
    }
    let start: u64;
    let end: u64;
    match p {
        0..=30 => {
            let bcast = u32::from(subnet_broadcast(net, p)) as u64;
            start = u32::from(net) as u64 + 1;
            if bcast <= start {
                return out;
            }
            end = bcast - 1;
        }
        31 => {
            start = u32::from(net) as u64;
            end = start + 1;
        }
        _ => {
            start = u32::from(net) as u64;
            end = start;
        }
    }
    let mut cur = start;
    while cur <= end && out.len() < cap {
        out.push(Ipv4Addr::from(cur as u32));
        cur += 1;
    }
    out
}

// ---------------------------------------------------------------------------
// Text helpers
// ---------------------------------------------------------------------------

fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

fn sanitize_text(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| {
            if c == '\t' || c == ' ' || c.is_ascii_graphic() {
                c
            } else {
                ' '
            }
        })
        .collect();
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn first_ascii_line(data: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(data);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if !line.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
            return None;
        }
        return Some(truncate_chars(line, 140));
    }
    None
}

fn find_header(text: &str, name: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        if let Some((key, value)) = line.split_once(':') {
            if key.trim().eq_ignore_ascii_case(name) {
                let v = sanitize_text(value);
                if !v.is_empty() {
                    return Some(v);
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// SSDP
// ---------------------------------------------------------------------------

pub fn parse_ssdp_response(text: &str, src_ip: Ipv4Addr) -> Option<SsdpInfo> {
    let mut server = None;
    let mut usn = None;
    let mut st = None;
    let mut location = None;
    let mut saw_header = false;
    for raw_line in text.split('\n') {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("HTTP/") || upper.starts_with("NOTIFY ") {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let val = value.trim();
        if val.is_empty() {
            continue;
        }
        match key.trim().to_ascii_uppercase().as_str() {
            "SERVER" => {
                server = Some(val.to_string());
                saw_header = true;
            }
            "USN" => {
                usn = Some(val.to_string());
                saw_header = true;
            }
            "ST" => {
                st = Some(val.to_string());
                saw_header = true;
            }
            "LOCATION" => {
                location = Some(val.to_string());
                saw_header = true;
            }
            _ => {}
        }
    }
    if !saw_header {
        return None;
    }
    Some(SsdpInfo {
        ip: src_ip,
        server,
        usn,
        st,
        location,
    })
}

pub fn build_ssdp_search() -> String {
    "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\nUSER-AGENT: networkpanda/0.1 UPnP/1.1\r\n\r\n".to_string()
}

// ---------------------------------------------------------------------------
// mDNS
// ---------------------------------------------------------------------------

pub fn build_mdns_query(service: &str) -> Vec<u8> {
    let mut pkt = vec![0u8; 12];
    pkt[5] = 1; // QDCOUNT = 1
    let service = service.trim().trim_end_matches('.');
    let mut encoded_len = 0usize;
    for label in service.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() {
            continue;
        }
        let take = bytes.len().min(63);
        if encoded_len + take + 2 > 254 {
            break;
        }
        pkt.push(take as u8);
        pkt.extend_from_slice(&bytes[..take]);
        encoded_len += take + 1;
    }
    pkt.push(0);
    pkt.extend_from_slice(&12u16.to_be_bytes()); // QTYPE PTR
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    pkt
}

fn decode_dns_name(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    if start >= pkt.len() {
        return None;
    }
    let mut labels: Vec<String> = Vec::new();
    let mut off = start;
    let mut next_off: Option<usize> = None;
    let mut jumps = 0usize;
    let mut total_len = 0usize;
    loop {
        if off >= pkt.len() {
            return None;
        }
        let len = pkt[off];
        if (len & 0xC0) == 0xC0 {
            if off + 1 >= pkt.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[off + 1] as usize);
            if next_off.is_none() {
                next_off = Some(off + 2);
            }
            jumps += 1;
            if jumps > 32 || ptr >= pkt.len() {
                return None;
            }
            off = ptr;
        } else if len == 0 {
            if next_off.is_none() {
                next_off = Some(off + 1);
            }
            break;
        } else if (len & 0xC0) != 0 {
            return None;
        } else {
            let l = len as usize;
            if off + 1 + l > pkt.len() {
                return None;
            }
            total_len += l + 1;
            if total_len > 255 {
                return None;
            }
            let label = String::from_utf8_lossy(&pkt[off + 1..off + 1 + l]).into_owned();
            labels.push(label);
            off += 1 + l;
        }
    }
    Some((labels.join("."), next_off.unwrap_or(off)))
}

pub fn parse_mdns_response(pkt: &[u8]) -> Vec<MdnsRecord> {
    let mut out = Vec::new();
    if pkt.len() < 12 {
        return out;
    }
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let an = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let ns = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
    let ar = u16::from_be_bytes([pkt[10], pkt[11]]) as usize;
    let rr_count = an.saturating_add(ns).saturating_add(ar).min(512);
    let mut pos = 12usize;
    for _ in 0..qd.min(128) {
        let Some((_qname, next)) = decode_dns_name(pkt, pos) else {
            return out;
        };
        if next + 4 > pkt.len() {
            return out;
        }
        pos = next + 4;
    }
    for _ in 0..rr_count {
        let Some((name, next)) = decode_dns_name(pkt, pos) else {
            break;
        };
        if next + 10 > pkt.len() {
            break;
        }
        let rr_type = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rstart = next + 10;
        let Some(rend) = rstart.checked_add(rdlen).filter(|e| *e <= pkt.len()) else {
            break;
        };
        match rr_type {
            1 => {
                // A
                if rdlen == 4 {
                    let ip = Ipv4Addr::new(
                        pkt[rstart],
                        pkt[rstart + 1],
                        pkt[rstart + 2],
                        pkt[rstart + 3],
                    );
                    out.push(MdnsRecord {
                        name,
                        rr_type,
                        value: ip.to_string(),
                        ip: Some(ip),
                    });
                }
            }
            12 => {
                // PTR
                if let Some((target, tnext)) = decode_dns_name(pkt, rstart) {
                    if tnext <= rend {
                        out.push(MdnsRecord {
                            name,
                            rr_type,
                            value: target,
                            ip: None,
                        });
                    }
                }
            }
            16 => {
                // TXT
                let mut parts: Vec<String> = Vec::new();
                let mut i = rstart;
                while i < rend {
                    let l = pkt[i] as usize;
                    i += 1;
                    if i + l > rend {
                        break;
                    }
                    let part = String::from_utf8_lossy(&pkt[i..i + l]).into_owned();
                    if !part.is_empty() {
                        parts.push(part);
                    }
                    i += l;
                }
                out.push(MdnsRecord {
                    name,
                    rr_type,
                    value: parts.join(" "),
                    ip: None,
                });
            }
            33
                // SRV
                if rdlen >= 6 => {
                    let port = u16::from_be_bytes([pkt[rstart + 4], pkt[rstart + 5]]);
                    if let Some((target, tnext)) = decode_dns_name(pkt, rstart + 6) {
                        if tnext <= rend {
                            out.push(MdnsRecord {
                                name,
                                rr_type,
                                value: format!("{}:{}", target, port),
                                ip: None,
                            });
                        }
                    }
                }
            _ => {}
        }
        pos = rend;
    }
    out
}

fn norm_dns_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn strip_local_suffix(name: &str) -> String {
    let trimmed = name.trim().trim_end_matches('.');
    let lower = trimmed.to_ascii_lowercase();
    for suffix in [".local", ".lan", ".home"] {
        if lower.ends_with(suffix) && trimmed.len() > suffix.len() {
            return trimmed[..trimmed.len() - suffix.len()].to_string();
        }
    }
    trimmed.to_string()
}

fn short_hostname(name: &str) -> String {
    let stripped = strip_local_suffix(name);
    let short = match stripped.find('.') {
        Some(pos) => &stripped[..pos],
        None => stripped.as_str(),
    };
    truncate_chars(short.trim(), 79)
}

fn service_name_from_ptr(name: &str) -> Option<String> {
    let stripped = strip_local_suffix(name);
    if stripped.is_empty() || stripped.to_ascii_lowercase().starts_with("_services") {
        return None;
    }
    Some(stripped)
}

fn apply_mdns_records(
    host_map: &mut HashMap<Ipv4Addr, ScanHost>,
    collected: &[(MdnsRecord, Ipv4Addr)],
) {
    let mut a_by_name: HashMap<String, Ipv4Addr> = HashMap::new();
    let mut display_by_name: HashMap<String, String> = HashMap::new();
    let mut ptr_by_instance: HashMap<String, String> = HashMap::new();
    let mut srv_target_by_instance: HashMap<String, String> = HashMap::new();
    let mut src_by_instance: HashMap<String, Ipv4Addr> = HashMap::new();

    for (rec, src) in collected {
        match rec.rr_type {
            1 => {
                if let Some(ip) = rec.ip {
                    let key = norm_dns_name(&rec.name);
                    a_by_name.insert(key.clone(), ip);
                    display_by_name
                        .entry(key)
                        .or_insert_with(|| rec.name.clone());
                }
            }
            12 => {
                let inst = norm_dns_name(&rec.value);
                if let Some(svc) = service_name_from_ptr(&rec.name) {
                    ptr_by_instance.entry(inst.clone()).or_insert(svc);
                    src_by_instance.entry(inst).or_insert(*src);
                }
            }
            33 => {
                let inst = norm_dns_name(&rec.name);
                let target = rec
                    .value
                    .rsplit_once(':')
                    .map(|(t, _)| t)
                    .unwrap_or(&rec.value);
                srv_target_by_instance.insert(inst.clone(), norm_dns_name(target));
                src_by_instance.entry(inst).or_insert(*src);
            }
            _ => {}
        }
    }

    // A records: direct hostname -> IP mapping.
    for (rec, _src) in collected {
        if rec.rr_type != 1 {
            continue;
        }
        let Some(ip) = rec.ip else {
            continue;
        };
        let host = host_map.entry(ip).or_insert_with(|| ScanHost {
            ip,
            ..Default::default()
        });
        discover(host, "mdns");
        if host.hostname.is_none() {
            let h = short_hostname(&rec.name);
            if !h.is_empty() {
                host.hostname = Some(h);
            }
        }
    }

    // PTR + SRV resolution to the target host IP.
    for (instance, service) in ptr_by_instance {
        let target_key = srv_target_by_instance.get(&instance).cloned();
        let mut resolved_ip: Option<Ipv4Addr> = None;
        let mut resolved_name: Option<String> = None;
        if let Some(tkey) = target_key {
            if let Some(ip) = a_by_name.get(&tkey) {
                resolved_ip = Some(*ip);
            }
            if let Some(disp) = display_by_name.get(&tkey) {
                resolved_name = Some(disp.clone());
            }
        }
        if resolved_ip.is_none() {
            if let Some(src) = src_by_instance.get(&instance) {
                if !src.is_unspecified() {
                    resolved_ip = Some(*src);
                }
            }
        }
        let Some(ip) = resolved_ip else {
            continue;
        };
        let host = host_map.entry(ip).or_insert_with(|| ScanHost {
            ip,
            ..Default::default()
        });
        discover(host, "mdns");
        let service_entry = truncate_chars(&format!("mdns:{}", service), 140);
        if !service_entry.is_empty() && !host.services.contains(&service_entry) {
            host.services.push(service_entry);
        }
        if host.hostname.is_none() {
            let name_source = resolved_name.unwrap_or_else(|| {
                let before_service = instance
                    .split_once("._")
                    .map(|(n, _)| n)
                    .unwrap_or(&instance);
                before_service.to_string()
            });
            let h = short_hostname(&name_source);
            if !h.is_empty() {
                host.hostname = Some(h);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Local /proc helpers
// ---------------------------------------------------------------------------

fn read_proc_tcp_listeners() -> Vec<(Ipv4Addr, u16)> {
    let Ok(text) = fs::read_to_string("/proc/net/tcp") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 || cols[3] != "0A" {
            continue;
        }
        let Some((ip_hex, port_hex)) = cols[1].split_once(':') else {
            continue;
        };
        let Ok(ip_raw) = u32::from_str_radix(ip_hex, 16) else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        if port == 0 {
            continue;
        }
        // /proc/net/tcp stores the address as little-endian hex octets.
        let ip = Ipv4Addr::from(ip_raw.swap_bytes());
        out.push((ip, port));
    }
    out
}

fn apply_local_listeners(
    host_map: &mut HashMap<Ipv4Addr, ScanHost>,
    candidates: &HashSet<Ipv4Addr>,
    local_ips: &HashSet<Ipv4Addr>,
) {
    let listeners = read_proc_tcp_listeners();
    if listeners.is_empty() {
        return;
    }
    for (lip, port) in listeners {
        if lip.is_unspecified() {
            let targets: Vec<Ipv4Addr> = host_map
                .keys()
                .copied()
                .filter(|ip| local_ips.contains(ip) || ip.is_loopback())
                .collect();
            for ip in targets {
                if let Some(host) = host_map.get_mut(&ip) {
                    push_port(host, port);
                    discover(host, "passive");
                }
            }
        } else {
            let is_local = local_ips.contains(&lip) || lip.is_loopback();
            if !is_local {
                continue;
            }
            if candidates.contains(&lip) || host_map.contains_key(&lip) {
                let host = host_map.entry(lip).or_insert_with(|| ScanHost {
                    ip: lip,
                    ..Default::default()
                });
                push_port(host, port);
                discover(host, "passive");
            }
        }
    }
}

fn read_arp_entries() -> Vec<(Ipv4Addr, String)> {
    let Ok(text) = fs::read_to_string("/proc/net/arp") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let Ok(ip) = cols[0].parse::<Ipv4Addr>() else {
            continue;
        };
        let flags = u32::from_str_radix(cols[2].trim_start_matches("0x"), 16).unwrap_or(0);
        // ATF_COM (0x2) means the entry is complete.
        if (flags & 0x2) == 0 {
            continue;
        }
        let Some(bytes) = parse_mac_str(cols[3]) else {
            continue;
        };
        if bytes == [0u8; 6] {
            continue;
        }
        out.push((ip, mac_bytes_to_string(&bytes)));
    }
    out
}

fn apply_arp(host_map: &mut HashMap<Ipv4Addr, ScanHost>, local_subnets: &[(Ipv4Addr, u8)]) {
    for (ip, mac) in read_arp_entries() {
        let in_local = local_subnets
            .iter()
            .any(|(net, prefix)| is_in_subnet(ip, *net, *prefix));
        if !in_local {
            continue;
        }
        let host = host_map.entry(ip).or_insert_with(|| ScanHost {
            ip,
            ..Default::default()
        });
        if host.mac.is_none() {
            host.mac = Some(mac);
        }
        discover(host, "arp");
    }
}

// ---------------------------------------------------------------------------
// Host map helpers
// ---------------------------------------------------------------------------

fn discover(host: &mut ScanHost, source: &str) {
    if !host.discovered_by.iter().any(|s| s == source) {
        host.discovered_by.push(source.to_string());
    }
}

fn push_port(host: &mut ScanHost, port: u16) {
    if !host.open_ports.contains(&port) {
        host.open_ports.push(port);
    }
}

fn set_banner(host: &mut ScanHost, port: u16, banner: String) {
    if banner.is_empty() {
        return;
    }
    if let Some(existing) = host.banners.iter_mut().find(|(p, _)| *p == port) {
        if existing.1.is_empty() {
            existing.1 = banner;
        }
    } else {
        host.banners.push((port, banner));
    }
}

fn push_service(host: &mut ScanHost, service: String) {
    if !service.is_empty() && !host.services.contains(&service) {
        host.services.push(service);
    }
}

// ---------------------------------------------------------------------------
// Discovery: TCP + ping
// ---------------------------------------------------------------------------

fn run_tcp_discovery(
    candidates: &[Ipv4Addr],
    timeout: Duration,
    discovered: &Mutex<HashSet<Ipv4Addr>>,
    stop: Option<&Arc<AtomicBool>>,
) -> HashMap<Ipv4Addr, Vec<u16>> {
    let queue: Mutex<VecDeque<Ipv4Addr>> = Mutex::new(candidates.iter().copied().collect());
    let found: Mutex<HashMap<Ipv4Addr, Vec<u16>>> = Mutex::new(HashMap::new());
    let workers = 128.min(candidates.len().max(1));
    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                if stop_requested(stop) {
                    break;
                }
                let ip = {
                    let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
                    match q.pop_front() {
                        Some(ip) => ip,
                        None => break,
                    }
                };
                {
                    let seen = discovered.lock().unwrap_or_else(|e| e.into_inner());
                    if seen.contains(&ip) {
                        continue;
                    }
                }
                for &port in FIRST_PASS_PORTS.iter() {
                    if stop_requested(stop) {
                        break;
                    }
                    let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
                    if TcpStream::connect_timeout(&addr, timeout).is_ok() {
                        {
                            let mut seen = discovered.lock().unwrap_or_else(|e| e.into_inner());
                            seen.insert(ip);
                        }
                        let mut f = found.lock().unwrap_or_else(|e| e.into_inner());
                        f.entry(ip).or_default().push(port);
                        break;
                    }
                }
            });
        }
    });
    found.into_inner().unwrap_or_default()
}

fn ping_command_available() -> bool {
    Command::new("ping")
        .arg("-c")
        .arg("1")
        .arg("-W")
        .arg("1")
        .arg("-n")
        .arg("127.0.0.1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

fn ping_alive(ip: Ipv4Addr, stop: Option<&Arc<AtomicBool>>) -> bool {
    if stop_requested(stop) {
        return false;
    }
    let mut child = match Command::new("ping")
        .arg("-c")
        .arg("1")
        .arg("-W")
        .arg("1")
        .arg("-n")
        .arg(ip.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return false,
    };
    let deadline = Instant::now() + Duration::from_millis(1500);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                if Instant::now() >= deadline || stop_requested(stop) {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

fn run_ping_discovery(
    candidates: &[Ipv4Addr],
    discovered: &Mutex<HashSet<Ipv4Addr>>,
    ping_found: &Mutex<Vec<Ipv4Addr>>,
    stop: Option<&Arc<AtomicBool>>,
) {
    let queue: Mutex<VecDeque<Ipv4Addr>> = Mutex::new(candidates.iter().copied().collect());
    let workers = 128.min(candidates.len().max(1));
    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                if stop_requested(stop) {
                    break;
                }
                let ip = {
                    let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
                    match q.pop_front() {
                        Some(ip) => ip,
                        None => break,
                    }
                };
                {
                    let seen = discovered.lock().unwrap_or_else(|e| e.into_inner());
                    if seen.contains(&ip) {
                        continue;
                    }
                }
                if ping_alive(ip, stop) {
                    {
                        let mut seen = discovered.lock().unwrap_or_else(|e| e.into_inner());
                        seen.insert(ip);
                    }
                    let mut found = ping_found.lock().unwrap_or_else(|e| e.into_inner());
                    found.push(ip);
                }
            });
        }
    });
}

// ---------------------------------------------------------------------------
// Banner grabbing / enrichment
// ---------------------------------------------------------------------------

fn read_with_deadline(
    stream: &mut TcpStream,
    max: usize,
    deadline: Instant,
    stop: Option<&Arc<AtomicBool>>,
) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    while buf.len() < max {
        if stop_requested(stop) {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(now);
        let slice = remaining
            .min(Duration::from_millis(100))
            .max(Duration::from_millis(1));
        let _ = stream.set_read_timeout(Some(slice));
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                let take = (max - buf.len()).min(n);
                buf.extend_from_slice(&tmp[..take]);
                if buf.len() >= max {
                    break;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => break,
        }
    }
    buf
}

fn has_known_banner_prefix(line: &str) -> bool {
    const PREFIXES: [&str; 11] = [
        "SSH-", "HTTP/", "RTSP/", "220 ", "220-", "+OK", "* OK", "RFB ", "AMQP", "MQTT", "SIP/",
    ];
    PREFIXES.iter().any(|p| line.starts_with(p))
}

fn handle_rtsp_response(data: &[u8]) -> (Option<String>, Option<String>) {
    let text = String::from_utf8_lossy(data);
    let first = text.lines().next().unwrap_or("").trim();
    if first.to_ascii_uppercase().starts_with("RTSP/") {
        if let Some(server) = find_header(&text, "server") {
            let server = truncate_chars(&server, 140);
            let service = truncate_chars(&format!("rtsp:Server={}", server), 180);
            return (Some(server), Some(service));
        }
        return (Some(truncate_chars(first, 140)), None);
    }
    if let Some(line) = first_ascii_line(data) {
        return (Some(line), None);
    }
    (None, None)
}

fn handle_http_response(data: &[u8]) -> (Option<String>, Option<String>) {
    let text = String::from_utf8_lossy(data);
    let first = text.lines().next().unwrap_or("").trim();
    if first.to_ascii_uppercase().starts_with("HTTP/") {
        if let Some(server) = find_header(&text, "server") {
            let server = truncate_chars(&server, 140);
            let service = truncate_chars(&format!("http:Server={}", server), 180);
            return (Some(server), Some(service));
        }
        return (Some(truncate_chars(first, 140)), None);
    }
    if let Some(line) = first_ascii_line(data) {
        return (Some(line), None);
    }
    (None, None)
}

fn handle_passive_response(data: &[u8], port: u16) -> (Option<String>, Option<String>) {
    let Some(line) = first_ascii_line(data) else {
        return (None, None);
    };
    if line.to_ascii_uppercase().starts_with("SSH-") {
        let service = truncate_chars(&format!("ssh:{}", line), 180);
        return (Some(line), Some(service));
    }
    if port == 22 || has_known_banner_prefix(&line) {
        return (Some(line), None);
    }
    if port == 21 || port == 25 || port == 110 || port == 143 || port == 548 || port == 23 {
        // These protocols do not use the prefixes above consistently, but a
        // clean printable line is still a useful banner.
        return (Some(line), None);
    }
    (None, None)
}

fn grab_banner(
    stream: &mut TcpStream,
    ip: Ipv4Addr,
    port: u16,
    stop: Option<&Arc<AtomicBool>>,
) -> (Option<String>, Option<String>) {
    let _ = stream.set_write_timeout(Some(Duration::from_millis(250)));

    if PASSIVE_ONLY_PORTS.contains(&port) || port == 22 {
        let deadline = Instant::now() + Duration::from_millis(300);
        let data = read_with_deadline(stream, 512, deadline, stop);
        return handle_passive_response(&data, port);
    }

    if port == 554 || port == 8554 {
        let request = format!(
            "OPTIONS rtsp://{}:{}/ RTSP/1.0\r\nCSeq: 1\r\n\r\n",
            ip, port
        );
        let _ = stream.write_all(request.as_bytes());
        let _ = stream.flush();
        let deadline = Instant::now() + Duration::from_millis(500);
        let data = read_with_deadline(stream, 1024, deadline, stop);
        return handle_rtsp_response(&data);
    }

    if HTTP_PROBE_PORTS.contains(&port) {
        let request = format!("HEAD / HTTP/1.0\r\nHost: {}\r\n\r\n", ip);
        let _ = stream.write_all(request.as_bytes());
        let _ = stream.flush();
        let deadline = Instant::now() + Duration::from_millis(500);
        let data = read_with_deadline(stream, 2048, deadline, stop);
        return handle_http_response(&data);
    }

    let deadline = Instant::now() + Duration::from_millis(300);
    let data = read_with_deadline(stream, 200, deadline, stop);
    handle_passive_response(&data, port)
}

fn enrich_hosts(
    host_map: &mut HashMap<Ipv4Addr, ScanHost>,
    timeout: Duration,
    stop: Option<&Arc<AtomicBool>>,
) {
    let mut work: Vec<(Ipv4Addr, u16)> = Vec::new();
    for (ip, host) in host_map.iter() {
        for &port in EXTENDED_PORTS.iter() {
            if !host.open_ports.contains(&port) {
                work.push((*ip, port));
            }
        }
    }
    if work.is_empty() {
        return;
    }
    let queue: Mutex<VecDeque<(Ipv4Addr, u16)>> = Mutex::new(work.into_iter().collect());
    // (ip, port, banner, service)
    type BannerHit = (Ipv4Addr, u16, Option<String>, Option<String>);
    let results: Mutex<Vec<BannerHit>> = Mutex::new(Vec::new());
    let workers = 48.min({
        let q = queue.lock().unwrap_or_else(|e| e.into_inner());
        q.len().max(1)
    });
    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                if stop_requested(stop) {
                    break;
                }
                let item = {
                    let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
                    match q.pop_front() {
                        Some(item) => item,
                        None => break,
                    }
                };
                let (ip, port) = item;
                if stop_requested(stop) {
                    break;
                }
                let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
                if let Ok(mut stream) = TcpStream::connect_timeout(&addr, timeout) {
                    let (banner, service) = grab_banner(&mut stream, ip, port, stop);
                    let mut res = results.lock().unwrap_or_else(|e| e.into_inner());
                    res.push((ip, port, banner, service));
                }
            });
        }
    });
    let results = results.into_inner().unwrap_or_default();
    for (ip, port, banner, service) in results {
        let host = host_map.entry(ip).or_insert_with(|| ScanHost {
            ip,
            ..Default::default()
        });
        push_port(host, port);
        discover(host, "tcp");
        if let Some(banner) = banner {
            let banner = truncate_chars(&sanitize_text(&banner), 140);
            set_banner(host, port, banner);
        }
        if let Some(service) = service {
            let service = truncate_chars(service.trim(), 180);
            push_service(host, service);
        }
    }
}

// ---------------------------------------------------------------------------
// SSDP / mDNS active scans
// ---------------------------------------------------------------------------

fn apply_ssdp_info(host_map: &mut HashMap<Ipv4Addr, ScanHost>, info: SsdpInfo) {
    let host = host_map.entry(info.ip).or_insert_with(|| ScanHost {
        ip: info.ip,
        ..Default::default()
    });
    discover(host, "ssdp");
    let mut parts: Vec<String> = Vec::new();
    if let Some(server) = info.server {
        let server = sanitize_text(&server);
        if !server.is_empty() {
            parts.push(format!("SERVER={}", truncate_chars(&server, 100)));
        }
    }
    if let Some(usn) = info.usn {
        let usn = sanitize_text(&usn);
        if !usn.is_empty() {
            parts.push(format!("USN={}", truncate_chars(&usn, 100)));
        }
    }
    if let Some(st) = info.st {
        let st = sanitize_text(&st);
        if !st.is_empty() {
            parts.push(format!("ST={}", truncate_chars(&st, 100)));
        }
    }
    if !parts.is_empty() {
        let svc = truncate_chars(&format!("ssdp:{}", parts.join(";")), 180);
        push_service(host, svc);
    }
}

fn active_ssdp(host_map: &mut HashMap<Ipv4Addr, ScanHost>, stop: Option<&Arc<AtomicBool>>) {
    if stop_requested(stop) {
        return;
    }
    let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else {
        return;
    };
    let _ = socket.set_read_timeout(Some(Duration::from_millis(50)));
    let search = build_ssdp_search();
    if socket
        .send_to(search.as_bytes(), "239.255.255.250:1900")
        .is_err()
    {
        return;
    }
    let deadline = Instant::now() + Duration::from_millis(1500);
    let mut buf = [0u8; 4096];
    let mut responses = 0usize;
    while responses < 256 {
        if stop_requested(stop) {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(now);
        let _ = socket.set_read_timeout(Some(
            remaining
                .min(Duration::from_millis(50))
                .max(Duration::from_millis(1)),
        ));
        match socket.recv_from(&mut buf) {
            Ok((n, addr)) => {
                let SocketAddr::V4(v4) = addr else {
                    continue;
                };
                let text = String::from_utf8_lossy(&buf[..n.min(buf.len())]);
                if let Some(info) = parse_ssdp_response(&text, *v4.ip()) {
                    apply_ssdp_info(host_map, info);
                    responses += 1;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if Instant::now() >= deadline {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

fn mdns_services() -> [&'static str; 18] {
    [
        "_services._dns-sd._udp.local",
        "_http._tcp.local",
        "_https._tcp.local",
        "_googlecast._tcp.local",
        "_airplay._tcp.local",
        "_raop._tcp.local",
        "_ipp._tcp.local",
        "_printer._tcp.local",
        "_ssh._tcp.local",
        "_sftp-ssh._tcp.local",
        "_smb._tcp.local",
        "_workstation._tcp.local",
        "_hap._tcp.local",
        "_rtsp._tcp.local",
        "_androidtvremote2._tcp.local",
        "_spotify-connect._tcp.local",
        "_sonos._tcp.local",
        "_companion-link._tcp.local",
    ]
}

fn active_mdns(host_map: &mut HashMap<Ipv4Addr, ScanHost>, stop: Option<&Arc<AtomicBool>>) {
    if stop_requested(stop) {
        return;
    }
    let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else {
        return;
    };
    let _ = socket.set_read_timeout(Some(Duration::from_millis(50)));
    let target = "224.0.0.251:5353";
    let services = mdns_services();
    let start = Instant::now();
    for (idx, service) in services.iter().enumerate() {
        if stop_requested(stop) {
            return;
        }
        let query = build_mdns_query(service);
        if socket.send_to(&query, target).is_err() {
            return;
        }
        if idx + 1 < services.len() && sleep_with_stop(Duration::from_millis(15), stop) {
            return;
        }
    }
    let deadline = start + Duration::from_millis(1750);
    let mut buf = [0u8; 9000];
    let mut collected: Vec<(MdnsRecord, Ipv4Addr)> = Vec::new();
    while collected.len() < 2000 {
        if stop_requested(stop) {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(now);
        let _ = socket.set_read_timeout(Some(
            remaining
                .min(Duration::from_millis(50))
                .max(Duration::from_millis(1)),
        ));
        match socket.recv_from(&mut buf) {
            Ok((n, addr)) => {
                let SocketAddr::V4(v4) = addr else {
                    continue;
                };
                let records = parse_mdns_response(&buf[..n.min(buf.len())]);
                for rec in records {
                    collected.push((rec, *v4.ip()));
                    if collected.len() >= 2000 {
                        break;
                    }
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if Instant::now() >= deadline {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if !collected.is_empty() {
        apply_mdns_records(host_map, &collected);
    }
}

// ---------------------------------------------------------------------------
// Reverse DNS
// ---------------------------------------------------------------------------

fn reverse_lookup(ip: Ipv4Addr) -> Option<String> {
    let sa = SockAddrIn {
        sin_family: AF_INET,
        sin_port: 0,
        sin_addr: InAddr {
            s_addr: u32::from_ne_bytes(ip.octets()),
        },
        sin_zero: [0; 8],
    };
    let mut buf = [0 as c_char; 1025];
    let ret = unsafe {
        getnameinfo(
            &sa as *const SockAddrIn as *const SockAddr,
            std::mem::size_of::<SockAddrIn>() as u32,
            buf.as_mut_ptr(),
            buf.len() as u32,
            std::ptr::null_mut(),
            0,
            NI_NAMEREQD,
        )
    };
    if ret != 0 {
        return None;
    }
    let name = unsafe { CStr::from_ptr(buf.as_ptr()) }.to_string_lossy();
    let cleaned: String = name
        .trim()
        .trim_end_matches('.')
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let cleaned = cleaned.trim().to_string();
    if cleaned.is_empty()
        || cleaned.chars().count() >= 80
        || cleaned == ip.to_string()
        || cleaned.parse::<Ipv4Addr>().is_ok()
    {
        None
    } else {
        Some(cleaned)
    }
}

fn apply_reverse_dns(host_map: &mut HashMap<Ipv4Addr, ScanHost>, stop: Option<&Arc<AtomicBool>>) {
    if stop_requested(stop) {
        return;
    }
    let targets: Vec<Ipv4Addr> = host_map
        .values()
        .filter(|h| h.hostname.is_none() && !h.ip.is_loopback())
        .map(|h| h.ip)
        .collect();
    if targets.is_empty() {
        return;
    }
    let total = targets.len();
    let (tx, rx) = mpsc::channel::<(Ipv4Addr, Option<String>)>();
    let queue: Mutex<VecDeque<Ipv4Addr>> = Mutex::new(targets.into_iter().collect());
    let workers = 16.min(total);
    let cancel = AtomicBool::new(false);
    let deadline = Instant::now() + Duration::from_millis(1500);
    let mut remaining = total;
    thread::scope(|scope| {
        for _ in 0..workers {
            let q = &queue;
            let tx = tx.clone();
            let cancel_ref = &cancel;
            scope.spawn(move || loop {
                if cancel_ref.load(Ordering::Relaxed) || stop_requested(stop) {
                    break;
                }
                let ip = {
                    let mut guard = q.lock().unwrap_or_else(|e| e.into_inner());
                    match guard.pop_front() {
                        Some(ip) => ip,
                        None => break,
                    }
                };
                let name = reverse_lookup(ip);
                if tx.send((ip, name)).is_err() {
                    break;
                }
            });
        }
        drop(tx);
        while remaining > 0 {
            if stop_requested(stop) {
                cancel.store(true, Ordering::Relaxed);
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                cancel.store(true, Ordering::Relaxed);
                break;
            }
            let wait = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(50));
            match rx.recv_timeout(wait) {
                Ok((ip, Some(name))) => {
                    if let Some(host) = host_map.get_mut(&ip) {
                        if host.hostname.is_none() {
                            host.hostname = Some(name);
                        }
                    }
                    remaining -= 1;
                }
                Ok((_ip, None)) => {
                    remaining -= 1;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        cancel.store(true, Ordering::Relaxed);
    });
}

// ---------------------------------------------------------------------------
// High-level scan
// ---------------------------------------------------------------------------

fn build_subnets(
    interfaces: &[InterfaceInfo],
    gateway: Option<Ipv4Addr>,
    opts: &ScanOptions,
    notes: &mut Vec<String>,
) -> Vec<SubnetInfo> {
    let mut subnets: Vec<SubnetInfo> = Vec::new();
    let cap = opts.max_hosts_per_subnet;

    for iface in interfaces {
        if !iface.is_up {
            continue;
        }
        if iface.is_loopback && !opts.include_loopback {
            continue;
        }
        for (idx, ip) in iface.ipv4.iter().enumerate() {
            let mask = iface
                .netmask
                .get(idx)
                .copied()
                .unwrap_or(Ipv4Addr::new(255, 255, 255, 255));
            let prefix = prefix_from_netmask(mask);
            if prefix >= 31 && !(iface.is_loopback && prefix == 32) {
                continue;
            }
            let network = network_addr(*ip, prefix);
            let broadcast = subnet_broadcast(network, prefix);
            let total = usable_host_count(prefix);
            let planned = total.min(cap as u64) as u32;
            let cidr = format!("{}/{}", network, prefix);
            if total > cap as u64 {
                let note = format!(
                    "subnet {} capped at {} of {} usable hosts",
                    cidr, cap, total
                );
                if !notes.contains(&note) {
                    notes.push(note);
                }
            }
            let our_ips: Vec<Ipv4Addr> = iface
                .ipv4
                .iter()
                .copied()
                .filter(|x| is_in_subnet(*x, network, prefix))
                .collect();
            let sub_gw = gateway.filter(|gw| is_in_subnet(*gw, network, prefix));
            subnets.push(SubnetInfo {
                interface: iface.name.clone(),
                cidr,
                network,
                prefix_len: prefix,
                broadcast,
                gateway: sub_gw,
                our_ips,
                planned_hosts: planned,
                from_extra: false,
            });
        }
    }

    let all_ips: Vec<Ipv4Addr> = interfaces
        .iter()
        .flat_map(|i| i.ipv4.iter().copied())
        .collect();

    for extra in &opts.extra_cidrs {
        let Some((network, prefix)) = parse_cidr(extra) else {
            notes.push(format!("ignoring invalid extra CIDR: {}", extra));
            continue;
        };
        let broadcast = subnet_broadcast(network, prefix);
        let total = usable_host_count(prefix);
        let planned = total.min(cap as u64) as u32;
        let cidr = format!("{}/{}", network, prefix);
        if total > cap as u64 {
            let note = format!(
                "extra subnet {} capped at {} of {} usable hosts",
                cidr, cap, total
            );
            if !notes.contains(&note) {
                notes.push(note);
            }
        }
        let our_ips: Vec<Ipv4Addr> = all_ips
            .iter()
            .copied()
            .filter(|x| is_in_subnet(*x, network, prefix))
            .collect();
        let sub_gw = gateway.filter(|gw| is_in_subnet(*gw, network, prefix));
        subnets.push(SubnetInfo {
            interface: "extra".to_string(),
            cidr,
            network,
            prefix_len: prefix,
            broadcast,
            gateway: sub_gw,
            our_ips,
            planned_hosts: planned,
            from_extra: true,
        });
    }

    subnets
}

fn merge_discovered_hosts(
    host_map: &mut HashMap<Ipv4Addr, ScanHost>,
    extra: HashMap<Ipv4Addr, ScanHost>,
) {
    for (ip, other) in extra {
        let host = host_map.entry(ip).or_insert_with(|| ScanHost {
            ip,
            ..Default::default()
        });
        if host.mac.is_none() {
            host.mac = other.mac;
        }
        if host.vendor.is_none() {
            host.vendor = other.vendor;
        }
        if host.hostname.is_none() {
            host.hostname = other.hostname;
        }
        for p in other.open_ports {
            push_port(host, p);
        }
        for (p, b) in other.banners {
            if !host.banners.iter().any(|(ep, _)| *ep == p) {
                host.banners.push((p, b));
            }
        }
        for s in other.services {
            push_service(host, s);
        }
        for d in other.discovered_by {
            discover(host, &d);
        }
        host.is_gateway |= other.is_gateway;
    }
}

fn finalize_hosts(
    host_map: HashMap<Ipv4Addr, ScanHost>,
    mut notes: Vec<String>,
) -> (Vec<ScanHost>, Vec<String>) {
    let mut hosts: Vec<ScanHost> = host_map.into_values().collect();
    for host in &mut hosts {
        host.open_ports.sort_unstable();
        host.open_ports.dedup();
        host.banners.sort_by_key(|(port, _)| *port);
        host.services.sort();
        host.services.dedup();
        host.discovered_by.sort();
        host.discovered_by.dedup();

        if let Some(name) = &host.hostname {
            let cleaned = sanitize_text(name);
            let cleaned = truncate_chars(&cleaned, 79);
            host.hostname = if cleaned.is_empty() {
                None
            } else {
                Some(cleaned)
            };
        }

        host.vendor = host.mac.as_deref().and_then(|mac_str| {
            let bytes = parse_mac_str(mac_str)?;
            if is_randomized_mac(&bytes) {
                None
            } else {
                oui_vendor(&bytes)
            }
        });
    }
    hosts.sort_by_key(|h| u32::from(h.ip));
    notes.push(format!("discovered {} host(s)", hosts.len()));
    (hosts, notes)
}

pub fn scan(opts: &ScanOptions) -> ScanReport {
    let started_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let started = Instant::now();
    let mut notes: Vec<String> = Vec::new();

    let interfaces = list_interfaces();
    let gateway = default_gateway();
    let subnets = build_subnets(&interfaces, gateway, opts, &mut notes);

    if subnets.iter().all(|s| s.from_extra) && !subnets.is_empty() {
        // Extra CIDRs still produce subnets; nothing to note.
    }
    if subnets.is_empty() {
        notes.push("no IPv4 subnets discovered".to_string());
    }

    let stop = opts.stop.as_ref();
    let mut canceled = false;
    let mut candidate_set: HashSet<Ipv4Addr> = HashSet::new();
    let mut extra_candidates: HashSet<Ipv4Addr> = HashSet::new();
    'candidates: for subnet in &subnets {
        if stop_requested(stop) {
            canceled = true;
            break;
        }
        let hosts = subnet_hosts(subnet.network, subnet.prefix_len, opts.max_hosts_per_subnet);
        for ip in hosts {
            if stop_requested(stop) {
                canceled = true;
                break 'candidates;
            }
            candidate_set.insert(ip);
            if subnet.from_extra {
                extra_candidates.insert(ip);
            }
        }
    }
    let candidates: Vec<Ipv4Addr> = candidate_set
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let timeout = Duration::from_millis(opts.timeout_ms.clamp(1, 200));
    let discovered = Mutex::new(HashSet::<Ipv4Addr>::new());
    let ping_found: Mutex<Vec<Ipv4Addr>> = Mutex::new(Vec::new());

    let ping_ok = if !canceled && !stop_requested(stop) && opts.ping && !candidates.is_empty() {
        let ok = ping_command_available();
        if !ok {
            notes.push("ping command unavailable; skipping ping sweep".to_string());
        }
        ok
    } else {
        false
    };

    let (tcp_found, ssdp_hosts, mdns_hosts) = if canceled || stop_requested(stop) {
        (HashMap::new(), HashMap::new(), HashMap::new())
    } else {
        thread::scope(|scope| {
            let ping_handle = if ping_ok {
                let discovered_ref = &discovered;
                let ping_found_ref = &ping_found;
                let candidates_ref = &candidates;
                Some(scope.spawn(move || {
                    run_ping_discovery(candidates_ref, discovered_ref, ping_found_ref, stop);
                }))
            } else {
                None
            };
            let ssdp_handle = if opts.ssdp {
                Some(scope.spawn(move || {
                    let mut found = HashMap::new();
                    if !stop_requested(stop) {
                        active_ssdp(&mut found, stop);
                    }
                    found
                }))
            } else {
                None
            };
            let mdns_handle = if opts.mdns {
                Some(scope.spawn(move || {
                    let mut found = HashMap::new();
                    if !stop_requested(stop) {
                        active_mdns(&mut found, stop);
                    }
                    found
                }))
            } else {
                None
            };
            let tcp = run_tcp_discovery(&candidates, timeout, &discovered, stop);
            if let Some(handle) = ping_handle {
                let _ = handle.join();
            }
            let ssdp = ssdp_handle
                .map(|h| h.join().unwrap_or_default())
                .unwrap_or_default();
            let mdns = mdns_handle
                .map(|h| h.join().unwrap_or_default())
                .unwrap_or_default();
            (tcp, ssdp, mdns)
        })
    };

    let mut host_map: HashMap<Ipv4Addr, ScanHost> = HashMap::new();
    for (ip, ports) in tcp_found {
        let host = host_map.entry(ip).or_insert_with(|| ScanHost {
            ip,
            ..Default::default()
        });
        discover(host, "tcp");
        if extra_candidates.contains(&ip) {
            discover(host, "extra");
        }
        for port in ports {
            push_port(host, port);
        }
    }
    {
        let mut pf = ping_found.into_inner().unwrap_or_default();
        pf.sort_unstable_by_key(|ip| u32::from(*ip));
        pf.dedup();
        for ip in pf {
            let host = host_map.entry(ip).or_insert_with(|| ScanHost {
                ip,
                ..Default::default()
            });
            discover(host, "ping");
            if extra_candidates.contains(&ip) {
                discover(host, "extra");
            }
        }
    }

    // Gateway is always included, even if no probe succeeded.
    if let Some(gw) = gateway {
        let host = host_map.entry(gw).or_insert_with(|| ScanHost {
            ip: gw,
            ..Default::default()
        });
        host.is_gateway = true;
        discover(host, "gateway");
    }

    let local_ips: HashSet<Ipv4Addr> = interfaces
        .iter()
        .flat_map(|i| i.ipv4.iter().copied())
        .collect();
    apply_local_listeners(&mut host_map, &candidate_set, &local_ips);

    let local_subnets: Vec<(Ipv4Addr, u8)> = subnets
        .iter()
        .filter(|s| !s.from_extra)
        .map(|s| (s.network, s.prefix_len))
        .collect();
    apply_arp(&mut host_map, &local_subnets);

    if opts.enrich && !stop_requested(stop) {
        enrich_hosts(&mut host_map, timeout, stop);
    }

    // Pick up ARP entries populated by the enrichment probes as well.
    apply_arp(&mut host_map, &local_subnets);

    merge_discovered_hosts(&mut host_map, ssdp_hosts);
    merge_discovered_hosts(&mut host_map, mdns_hosts);
    if opts.reverse_dns && !stop_requested(stop) {
        apply_reverse_dns(&mut host_map, stop);
    }

    // Ensure extra-CIDR hosts found by SSDP/mDNS/local probes carry the marker.
    for (ip, host) in host_map.iter_mut() {
        if extra_candidates.contains(ip) {
            discover(host, "extra");
        }
    }

    if (canceled || stop_requested(stop))
        && !notes.iter().any(|n| n == "scan canceled") {
            notes.push("scan canceled".to_string());
        }

    let duration_ms = started.elapsed().as_millis() as u64;
    let (hosts, notes) = finalize_hosts(host_map, notes);
    ScanReport {
        started_unix,
        duration_ms,
        interfaces,
        subnets,
        hosts,
        notes,
    }
}

pub fn quick_scan() -> ScanReport {
    scan(&ScanOptions::default())
}

pub fn scan_cidr(cidr: &str, opts: &ScanOptions) -> Vec<ScanHost> {
    let stop = opts.stop.as_ref();
    if stop_requested(stop) {
        return Vec::new();
    }
    let Some((network, prefix)) = parse_cidr(cidr) else {
        return Vec::new();
    };
    let hosts = subnet_hosts(network, prefix, opts.max_hosts_per_subnet);
    if hosts.is_empty() || stop_requested(stop) {
        return Vec::new();
    }
    let candidate_set: HashSet<Ipv4Addr> = hosts.iter().copied().collect();
    let timeout = Duration::from_millis(opts.timeout_ms.clamp(1, 200));
    let discovered = Mutex::new(HashSet::<Ipv4Addr>::new());
    let ping_found: Mutex<Vec<Ipv4Addr>> = Mutex::new(Vec::new());
    let ping_ok = if !stop_requested(stop) && opts.ping {
        ping_command_available()
    } else {
        false
    };

    let tcp_found = if stop_requested(stop) {
        HashMap::new()
    } else {
        thread::scope(|scope| {
            let ping_handle = if ping_ok {
                let discovered_ref = &discovered;
                let ping_found_ref = &ping_found;
                let hosts_ref = &hosts;
                Some(scope.spawn(move || {
                    run_ping_discovery(hosts_ref, discovered_ref, ping_found_ref, stop);
                }))
            } else {
                None
            };
            let tcp = run_tcp_discovery(&hosts, timeout, &discovered, stop);
            if let Some(handle) = ping_handle {
                let _ = handle.join();
            }
            tcp
        })
    };

    let mut host_map: HashMap<Ipv4Addr, ScanHost> = HashMap::new();
    for (ip, ports) in tcp_found {
        let host = host_map.entry(ip).or_insert_with(|| ScanHost {
            ip,
            ..Default::default()
        });
        discover(host, "tcp");
        for port in ports {
            push_port(host, port);
        }
    }
    for ip in ping_found.into_inner().unwrap_or_default() {
        if stop_requested(stop) {
            break;
        }
        let host = host_map.entry(ip).or_insert_with(|| ScanHost {
            ip,
            ..Default::default()
        });
        discover(host, "ping");
    }

    let local_ips: HashSet<Ipv4Addr> = list_interfaces()
        .iter()
        .flat_map(|i| i.ipv4.iter().copied())
        .collect();
    apply_local_listeners(&mut host_map, &candidate_set, &local_ips);

    if opts.enrich && !stop_requested(stop) {
        enrich_hosts(&mut host_map, timeout, stop);
    }
    if opts.reverse_dns && !stop_requested(stop) {
        apply_reverse_dns(&mut host_map, stop);
    }

    let (hosts, _notes) = finalize_hosts(host_map, Vec::new());
    hosts
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn parse_cidr_valid_and_invalid() {
        assert_eq!(
            parse_cidr("192.168.140.109/24"),
            Some((Ipv4Addr::new(192, 168, 140, 0), 24))
        );
        assert_eq!(
            parse_cidr("10.0.0.1/32"),
            Some((Ipv4Addr::new(10, 0, 0, 1), 32))
        );
        assert_eq!(
            parse_cidr(" 172.16.5.4/16 "),
            Some((Ipv4Addr::new(172, 16, 0, 0), 16))
        );
        assert_eq!(
            parse_cidr("0.0.0.0/0"),
            Some((Ipv4Addr::new(0, 0, 0, 0), 0))
        );
        assert_eq!(parse_cidr("192.168.1.0/33"), None);
        assert_eq!(parse_cidr("192.168.1.0"), None);
        assert_eq!(parse_cidr("192.168.1.0/"), None);
        assert_eq!(parse_cidr("192.168.1.0/24/1"), None);
        assert_eq!(parse_cidr("999.1.1.1/24"), None);
        assert_eq!(parse_cidr("192.168.1.0/-1"), None);
        assert_eq!(parse_cidr("192.168.1.0/24x"), None);
        assert_eq!(parse_cidr(""), None);
    }

    #[test]
    fn subnet_hosts_ranges_and_cap() {
        let net = Ipv4Addr::new(192, 168, 1, 0);
        let hosts = subnet_hosts(net, 24, 1024);
        assert_eq!(hosts.len(), 254);
        assert_eq!(hosts.first(), Some(&Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(hosts.last(), Some(&Ipv4Addr::new(192, 168, 1, 254)));

        let hosts30 = subnet_hosts(Ipv4Addr::new(10, 0, 0, 4), 30, 100);
        assert_eq!(
            hosts30,
            vec![Ipv4Addr::new(10, 0, 0, 5), Ipv4Addr::new(10, 0, 0, 6)]
        );

        let hosts31 = subnet_hosts(Ipv4Addr::new(10, 0, 0, 2), 31, 100);
        assert_eq!(
            hosts31,
            vec![Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 3)]
        );

        let hosts32 = subnet_hosts(Ipv4Addr::new(127, 0, 0, 1), 32, 100);
        assert_eq!(hosts32, vec![Ipv4Addr::new(127, 0, 0, 1)]);

        let capped = subnet_hosts(net, 24, 10);
        assert_eq!(capped.len(), 10);
        assert_eq!(capped[0], Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(capped[9], Ipv4Addr::new(192, 168, 1, 10));

        // Host bits in the input are normalized.
        let from_host = subnet_hosts(Ipv4Addr::new(192, 168, 1, 77), 24, 5);
        assert_eq!(from_host[0], Ipv4Addr::new(192, 168, 1, 1));
        assert!(subnet_hosts(net, 24, 0).is_empty());
    }

    #[test]
    fn network_and_broadcast_math() {
        assert_eq!(
            network_addr(Ipv4Addr::new(192, 168, 140, 109), 24),
            Ipv4Addr::new(192, 168, 140, 0)
        );
        assert_eq!(
            subnet_broadcast(Ipv4Addr::new(192, 168, 140, 0), 24),
            Ipv4Addr::new(192, 168, 140, 255)
        );
        assert_eq!(
            network_addr(Ipv4Addr::new(172, 31, 250, 1), 16),
            Ipv4Addr::new(172, 31, 0, 0)
        );
        assert_eq!(
            subnet_broadcast(Ipv4Addr::new(172, 31, 0, 0), 16),
            Ipv4Addr::new(172, 31, 255, 255)
        );
        assert_eq!(
            network_addr(Ipv4Addr::new(10, 1, 2, 3), 30),
            Ipv4Addr::new(10, 1, 2, 0)
        );
        assert_eq!(
            subnet_broadcast(Ipv4Addr::new(10, 1, 2, 0), 30),
            Ipv4Addr::new(10, 1, 2, 3)
        );
        assert_eq!(
            network_addr(Ipv4Addr::new(10, 1, 2, 5), 32),
            Ipv4Addr::new(10, 1, 2, 5)
        );
        assert_eq!(
            subnet_broadcast(Ipv4Addr::new(10, 1, 2, 5), 32),
            Ipv4Addr::new(10, 1, 2, 5)
        );
        assert_eq!(prefix_from_netmask(Ipv4Addr::new(255, 255, 255, 0)), 24);
        assert_eq!(prefix_from_netmask(Ipv4Addr::new(255, 255, 0, 0)), 16);
        assert_eq!(usable_host_count(24), 254);
        assert_eq!(usable_host_count(31), 2);
        assert_eq!(usable_host_count(32), 1);
    }

    #[test]
    fn oui_lookup_known_and_unknown() {
        assert_eq!(
            oui_vendor(&[0xF0, 0xEE, 0x7A, 0x01, 0x02, 0x03]).as_deref(),
            Some("Apple, Inc.")
        );
        assert_eq!(
            oui_vendor_str("d4:8a:fc:11:22:33").as_deref(),
            Some("Espressif Inc.")
        );
        assert_eq!(
            oui_vendor_str("34-F7-16-AA-BB-CC").as_deref(),
            Some("TP-LINK TECHNOLOGIES CO.,LTD.")
        );
        assert_eq!(
            oui_vendor_str("34f716aabbcc").as_deref(),
            Some("TP-LINK TECHNOLOGIES CO.,LTD.")
        );
        assert_eq!(oui_vendor(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]), None);
        assert_eq!(oui_vendor(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]), None);
        assert_eq!(oui_vendor_str("not a mac"), None);

        assert!(is_randomized_mac(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]));
        assert!(is_randomized_mac(&[0xB6, 0x6E, 0xAE, 0xE8, 0x73, 0xF3]));
        assert!(!is_randomized_mac(&[0xF0, 0xEE, 0x7A, 0x01, 0x02, 0x03]));
        assert!(!is_randomized_mac(&[0xD4, 0x8A, 0xFC, 0x00, 0x00, 0x01]));
    }

    #[test]
    fn ssdp_parser_and_search() {
        let crlf = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nSERVER: Linux/5.15 UPnP/1.1 MiniDLNA/1.3.3\r\nUSN: uuid:1234::urn:schemas-upnp-org:device:MediaServer:1\r\nST: urn:schemas-upnp-org:device:MediaServer:1\r\nLOCATION: http://192.168.1.5:8200/rootDesc.xml\r\n\r\n";
        let info = parse_ssdp_response(crlf, Ipv4Addr::new(192, 168, 1, 5)).unwrap();
        assert_eq!(info.ip, Ipv4Addr::new(192, 168, 1, 5));
        assert_eq!(
            info.server.as_deref(),
            Some("Linux/5.15 UPnP/1.1 MiniDLNA/1.3.3")
        );
        assert_eq!(
            info.usn.as_deref(),
            Some("uuid:1234::urn:schemas-upnp-org:device:MediaServer:1")
        );
        assert_eq!(
            info.st.as_deref(),
            Some("urn:schemas-upnp-org:device:MediaServer:1")
        );
        assert_eq!(
            info.location.as_deref(),
            Some("http://192.168.1.5:8200/rootDesc.xml")
        );

        let lf = "HTTP/1.1 200 OK\nserver: TestServer/1.0\nst: upnp:rootdevice\n";
        let info2 = parse_ssdp_response(lf, Ipv4Addr::new(10, 0, 0, 1)).unwrap();
        assert_eq!(info2.server.as_deref(), Some("TestServer/1.0"));
        assert_eq!(info2.st.as_deref(), Some("upnp:rootdevice"));
        assert_eq!(info2.usn, None);

        assert!(
            parse_ssdp_response("garbage without headers", Ipv4Addr::new(1, 2, 3, 4)).is_none()
        );
        assert!(parse_ssdp_response("", Ipv4Addr::new(1, 2, 3, 4)).is_none());

        let search = build_ssdp_search();
        assert!(search.starts_with("M-SEARCH * HTTP/1.1\r\n"));
        assert!(search.contains("HOST: 239.255.255.250:1900"));
        assert!(search.contains("MX: 1"));
        assert!(search.contains("ST: ssdp:all"));
        assert!(search.ends_with("\r\n\r\n"));
    }

    fn push_u16(v: &mut Vec<u8>, x: u16) {
        v.extend_from_slice(&x.to_be_bytes());
    }

    fn push_u32(v: &mut Vec<u8>, x: u32) {
        v.extend_from_slice(&x.to_be_bytes());
    }

    fn push_name(v: &mut Vec<u8>, name: &str) {
        for label in name.split('.') {
            if label.is_empty() {
                continue;
            }
            v.push(label.len() as u8);
            v.extend_from_slice(label.as_bytes());
        }
        v.push(0);
    }

    #[test]
    fn mdns_query_builder() {
        let q = build_mdns_query("_http._tcp.local");
        assert_eq!(&q[0..2], &[0, 0]); // ID 0
        assert_eq!(&q[2..4], &[0, 0]); // flags 0
        assert_eq!(&q[4..6], &[0, 1]); // QDCOUNT 1
        assert_eq!(&q[6..12], &[0, 0, 0, 0, 0, 0]);
        // QNAME: \x05_http\x04_tcp\x05local\x00
        let expected_qname: Vec<u8> = {
            let mut v = Vec::new();
            push_name(&mut v, "_http._tcp.local");
            v
        };
        assert_eq!(&q[12..12 + expected_qname.len()], &expected_qname[..]);
        let tail = &q[12 + expected_qname.len()..];
        assert_eq!(tail, &[0, 12, 0, 1]); // PTR, IN
    }

    #[test]
    fn mdns_parse_crafted_response() {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&[0x12, 0x34, 0x84, 0x00]); // ID, flags response
        push_u16(&mut pkt, 0); // QDCOUNT
        push_u16(&mut pkt, 4); // ANCOUNT
        push_u16(&mut pkt, 0); // NSCOUNT
        push_u16(&mut pkt, 0); // ARCOUNT

        // Record 1: PTR _http._tcp.local -> "My Device._http._tcp.local"
        // Name at offset 12: _http._tcp.local (label encode)
        let ptr_name_offset = pkt.len();
        push_name(&mut pkt, "_http._tcp.local");
        push_u16(&mut pkt, 12); // PTR
        push_u16(&mut pkt, 1); // IN
        push_u32(&mut pkt, 120); // TTL
        let mut rdata = Vec::new();
        // "My Device" label + pointer to _http._tcp.local at ptr_name_offset
        rdata.push(9);
        rdata.extend_from_slice(b"My Device");
        let ptr_target_ptr = (0xC000u16 | ptr_name_offset as u16).to_be_bytes();
        rdata.extend_from_slice(&ptr_target_ptr);
        push_u16(&mut pkt, rdata.len() as u16);
        pkt.extend_from_slice(&rdata);

        // Record 2: SRV for "My Device._http._tcp.local" -> host.local:8080
        // Use compressed name: label "My Device" + pointer to ptr_name_offset
        pkt.push(9);
        pkt.extend_from_slice(b"My Device");
        pkt.extend_from_slice(&ptr_target_ptr);
        push_u16(&mut pkt, 33); // SRV
        push_u16(&mut pkt, 1);
        push_u32(&mut pkt, 120);
        let mut srv_data = Vec::new();
        push_u16(&mut srv_data, 0); // priority
        push_u16(&mut srv_data, 0); // weight
        push_u16(&mut srv_data, 8080); // port
        push_name(&mut srv_data, "myhost.local");
        push_u16(&mut pkt, srv_data.len() as u16);
        pkt.extend_from_slice(&srv_data);

        // Record 3: TXT for the instance
        pkt.push(9);
        pkt.extend_from_slice(b"My Device");
        pkt.extend_from_slice(&ptr_target_ptr);
        push_u16(&mut pkt, 16); // TXT
        push_u16(&mut pkt, 1);
        push_u32(&mut pkt, 120);
        let txt = b"\x0bpath=/index\x09version=1";
        push_u16(&mut pkt, txt.len() as u16);
        pkt.extend_from_slice(txt);

        // Record 4: A myhost.local -> 192.168.1.50
        push_name(&mut pkt, "myhost.local");
        push_u16(&mut pkt, 1); // A
        push_u16(&mut pkt, 1);
        push_u32(&mut pkt, 120);
        push_u16(&mut pkt, 4);
        pkt.extend_from_slice(&[192, 168, 1, 50]);

        let records = parse_mdns_response(&pkt);
        assert_eq!(records.len(), 4, "records: {:?}", records);
        assert_eq!(records[0].rr_type, 12);
        assert_eq!(records[0].name, "_http._tcp.local");
        assert_eq!(records[0].value, "My Device._http._tcp.local");
        assert_eq!(records[1].rr_type, 33);
        assert_eq!(records[1].name, "My Device._http._tcp.local");
        assert_eq!(records[1].value, "myhost.local:8080");
        assert_eq!(records[2].rr_type, 16);
        assert_eq!(records[2].value, "path=/index version=1");
        assert_eq!(records[3].rr_type, 1);
        assert_eq!(records[3].name, "myhost.local");
        assert_eq!(records[3].ip, Some(Ipv4Addr::new(192, 168, 1, 50)));
        assert_eq!(records[3].value, "192.168.1.50");

        // Apply to a host map: service + hostname resolved via SRV -> A.
        let mut map: HashMap<Ipv4Addr, ScanHost> = HashMap::new();
        let collected: Vec<(MdnsRecord, Ipv4Addr)> = records
            .into_iter()
            .map(|r| (r, Ipv4Addr::new(192, 168, 1, 50)))
            .collect();
        apply_mdns_records(&mut map, &collected);
        let host = map.get(&Ipv4Addr::new(192, 168, 1, 50)).unwrap();
        assert_eq!(host.hostname.as_deref(), Some("myhost"));
        assert!(host.services.iter().any(|s| s == "mdns:_http._tcp"));
        assert!(host.discovered_by.iter().any(|s| s == "mdns"));

        // Truncated prefixes of a valid packet must not panic.
        for end in 0..pkt.len() {
            let _ = parse_mdns_response(&pkt[..end]);
        }

        // Self-referential compression pointer must terminate.
        let loop_pkt = [0u8, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0, 0x0C];
        let _ = parse_mdns_response(&loop_pkt);

        // Fuzz 500 random short buffers.
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for i in 0..500 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let len = (state as usize) % 97;
            let mut buf = Vec::with_capacity(len);
            let mut s = state;
            for _ in 0..len {
                s = s
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                buf.push((s >> 33) as u8);
            }
            let _ = parse_mdns_response(&buf);
            let _ = i;
        }
    }

    #[test]
    fn local_probe_finds_listener_on_extra_cidr() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_thread.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((_stream, _addr)) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let opts = ScanOptions {
            include_loopback: false,
            max_hosts_per_subnet: 1024,
            extra_cidrs: vec!["127.0.0.1/32".to_string()],
            ping: false,
            ssdp: false,
            mdns: false,
            reverse_dns: false,
            timeout_ms: 200,
            enrich: true,
            stop: None,
        };
        let report = scan(&opts);

        stop.store(true, Ordering::Relaxed);
        let _ = handle.join();

        let host = report
            .hosts
            .iter()
            .find(|h| h.ip == Ipv4Addr::new(127, 0, 0, 1))
            .expect("127.0.0.1 should appear in scan report");
        assert!(
            host.open_ports.contains(&port),
            "listener port {} not in open ports {:?} (host {:?})",
            port,
            host.open_ports,
            host
        );
        assert!(!report.hosts.is_empty());
        let mut sorted = report.hosts.clone();
        sorted.sort_by_key(|h| u32::from(h.ip));
        let ips: Vec<Ipv4Addr> = report.hosts.iter().map(|h| h.ip).collect();
        let sorted_ips: Vec<Ipv4Addr> = sorted.iter().map(|h| h.ip).collect();
        assert_eq!(ips, sorted_ips);
    }

    #[test]
    fn default_options_have_no_stop_flag() {
        assert!(ScanOptions::default().stop.is_none());
    }

    #[test]
    fn stop_flag_cancels_scan_promptly() {
        let stop = Arc::new(AtomicBool::new(true));
        let opts = ScanOptions {
            extra_cidrs: vec!["10.255.255.0/24".to_string()],
            ping: false,
            enrich: false,
            ssdp: false,
            mdns: false,
            reverse_dns: false,
            stop: Some(stop),
            ..ScanOptions::default()
        };
        let started = Instant::now();
        let report = scan(&opts);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "canceled scan took {:?}",
            started.elapsed()
        );
        assert!(
            report.notes.iter().any(|n| n == "scan canceled"),
            "notes: {:?}",
            report.notes
        );
    }

    #[test]
    fn list_interfaces_nonempty_or_graceful() {
        let ifaces = list_interfaces();
        assert!(!ifaces.is_empty(), "expected at least loopback interface");
        assert!(
            ifaces.iter().any(|i| i.name == "lo"),
            "expected lo in {:?}",
            ifaces.iter().map(|i| &i.name).collect::<Vec<_>>()
        );
        for i in &ifaces {
            assert_eq!(i.ipv4.len(), i.netmask.len());
        }
    }
    #[test]
    fn read_with_deadline_waits_through_timeout_slices() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        let writer = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            stream.write_all(b"HTTP/1.0 200 OK\r\n").unwrap();
            stream.flush().unwrap();
            thread::sleep(Duration::from_millis(180));
            stream.write_all(b"Server: split/1.0\r\n\r\n").unwrap();
            stream.flush().unwrap();
        });
        let mut stream = TcpStream::connect(addr).expect("connect");
        let deadline = Instant::now() + Duration::from_millis(800);
        let data = read_with_deadline(&mut stream, 1024, deadline, None);
        writer.join().unwrap();
        let text = String::from_utf8_lossy(&data);
        assert!(
            text.contains("Server: split/1.0"),
            "banner truncated after first timeout slice: {:?}",
            text
        );
    }
    #[test]
    fn read_with_deadline_still_terminates_at_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (_stream, _) = listener.accept().expect("accept");
            thread::sleep(Duration::from_millis(700));
        });
        let mut stream = TcpStream::connect(addr).expect("connect");
        let started = Instant::now();
        let deadline = started + Duration::from_millis(220);
        let data = read_with_deadline(&mut stream, 1024, deadline, None);
        let elapsed = started.elapsed();
        assert!(data.is_empty());
        assert!(
            elapsed < Duration::from_millis(600),
            "elapsed {:?}",
            elapsed
        );
        handle.join().unwrap();
    }
}
