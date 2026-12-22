//! Safe wrappers around the C capture parser (`c/np_capture.c`) and the C++ ML
//! engine (`cpp/np_ml.cpp`). All unsafe code and C layout assumptions live here.

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::ptr::null_mut;
use std::os::fd::RawFd;
use std::path::Path;

// ---------------------------------------------------------------------------
// C capture ABI (mirrors c/np_capture.h)
// ---------------------------------------------------------------------------

pub const NP_APP_NONE: u8 = 0;
pub const NP_APP_DNS_QUERY: u8 = 1;
pub const NP_APP_TLS_SNI: u8 = 2;
pub const NP_APP_HTTP_HOST: u8 = 3;
pub const NP_APP_HTTP_SERVER: u8 = 4;
pub const NP_APP_DHCP: u8 = 5;
pub const NP_APP_SSDP: u8 = 6;
pub const NP_APP_SSH_BANNER: u8 = 7;
pub const NP_APP_RTSP_SERVER: u8 = 8;
pub const NP_APP_MDNS: u8 = 9;

#[repr(C)]
struct NpPacket {
    ts_ns: u64,
    caplen: u32,
    wirelen: u32,
    payload_len: u32,
    tcp_seq: u32,
    tcp_ack: u32,
    src_port: u16,
    dst_port: u16,
    eth_type: u16,
    tcp_window: u16,
    tls_version: u16,
    dns_qtype: u16,
    ip_version: u8,
    l4_proto: u8,
    tcp_flags: u8,
    ttl: u8,
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    arp_op: u8,
    is_broadcast: u8,
    is_multicast: u8,
    dns_is_response: u8,
    app_kind: u8,
    _pad: [u8; 3],
    app_data: [c_char; 128],
    app_extra: [c_char; 96],
}

type RawPacketCb = extern "C" fn(*const NpPacket, *mut c_void) -> c_int;

extern "C" {
    fn np_capture_stream_fd(fd: c_int, cb: RawPacketCb, user: *mut c_void) -> i64;
    fn np_capture_file(path: *const c_char, cb: RawPacketCb, user: *mut c_void) -> i64;
    fn np_capture_live_afpacket(iface: *const c_char, cb: RawPacketCb, user: *mut c_void) -> i64;
    fn np_capture_check_linktype(linktype: u32) -> c_int;
}

/// Owned copy of one decoded packet (IPv4 stored in the first four bytes of ip fields).
#[derive(Clone, Debug, Default)]
pub struct Packet {
    pub ts_ns: u64,
    pub caplen: u32,
    pub wirelen: u32,
    pub payload_len: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub eth_type: u16,
    pub tls_version: u16,
    pub dns_qtype: u16,
    pub ip_version: u8,
    pub l4_proto: u8,
    pub tcp_flags: u8,
    pub ttl: u8,
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub arp_op: u8,
    pub is_broadcast: bool,
    pub is_multicast: bool,
    pub dns_is_response: bool,
    pub app_kind: u8,
    pub app_data: String,
    pub app_extra: String,
}

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_ACK: u8 = 0x10;

fn c_buf_string(buf: &[c_char]) -> String {
    let mut bytes = Vec::new();
    for &c in buf {
        if c == 0 {
            break;
        }
        bytes.push(c as u8);
    }
    if bytes.is_empty() {
        String::new()
    } else {
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

impl Packet {
    fn from_raw(raw: &NpPacket) -> Self {
        let mut src_ip = [0u8; 16];
        let mut dst_ip = [0u8; 16];
        src_ip.copy_from_slice(&raw.src_ip);
        dst_ip.copy_from_slice(&raw.dst_ip);
        Self {
            ts_ns: raw.ts_ns,
            caplen: raw.caplen,
            wirelen: raw.wirelen,
            payload_len: raw.payload_len,
            src_port: raw.src_port,
            dst_port: raw.dst_port,
            eth_type: raw.eth_type,
            tls_version: raw.tls_version,
            dns_qtype: raw.dns_qtype,
            ip_version: raw.ip_version,
            l4_proto: raw.l4_proto,
            tcp_flags: raw.tcp_flags,
            ttl: raw.ttl,
            src_mac: raw.src_mac,
            dst_mac: raw.dst_mac,
            src_ip,
            dst_ip,
            arp_op: raw.arp_op,
            is_broadcast: raw.is_broadcast != 0,
            is_multicast: raw.is_multicast != 0,
            dns_is_response: raw.dns_is_response != 0,
            app_kind: raw.app_kind,
            app_data: c_buf_string(&raw.app_data),
            app_extra: c_buf_string(&raw.app_extra),
        }
    }

    /// IPv4 source/destination when the packet is IPv4.
    pub fn src_v4(&self) -> Option<std::net::Ipv4Addr> {
        if self.ip_version != 4 {
            return None;
        }
        Some(std::net::Ipv4Addr::new(
            self.src_ip[0],
            self.src_ip[1],
            self.src_ip[2],
            self.src_ip[3],
        ))
    }

    pub fn dst_v4(&self) -> Option<std::net::Ipv4Addr> {
        if self.ip_version != 4 {
            return None;
        }
        Some(std::net::Ipv4Addr::new(
            self.dst_ip[0],
            self.dst_ip[1],
            self.dst_ip[2],
            self.dst_ip[3],
        ))
    }

    /// IPv4 sender address carried by an ARP packet (eth_type 0x0806). ARP
    /// keeps ip_version == 0 (L2), but the sender/target IPs live in the first
    /// four bytes of src_ip/dst_ip, so passive ARP discovery must read them
    /// directly instead of going through src_v4().
    pub fn arp_src_v4(&self) -> Option<std::net::Ipv4Addr> {
        if self.eth_type != 0x0806 {
            return None;
        }
        Some(std::net::Ipv4Addr::new(
            self.src_ip[0],
            self.src_ip[1],
            self.src_ip[2],
            self.src_ip[3],
        ))
    }

    pub fn wire_bytes(&self) -> u64 {
        self.wirelen
            .max(self.caplen)
            .max(if self.wirelen == 0 { 60 } else { 0 }) as u64
    }
}

pub fn check_linktype(linktype: u32) -> bool {
    unsafe { np_capture_check_linktype(linktype) == 0 }
}

fn run_with_callback<F: FnMut(Packet) -> bool>(
    call: impl FnOnce(RawPacketCb, *mut c_void) -> i64,
    mut on_packet: F,
) -> Result<i64, c_int> {
    extern "C" fn trampoline<F: FnMut(Packet) -> bool>(
        pkt: *const NpPacket,
        user: *mut c_void,
    ) -> c_int {
        if pkt.is_null() || user.is_null() {
            return 1;
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let cb = unsafe { &mut *(user as *mut F) };
            let packet = unsafe { Packet::from_raw(&*pkt) };
            if cb(packet) {
                1
            } else {
                0
            }
        }));
        result.unwrap_or(1)
    }
    let user = &mut on_packet as *mut F as *mut c_void;
    let ret = call(trampoline::<F>, user);
    if ret < 0 {
        Err(ret as c_int)
    } else {
        Ok(ret)
    }
}

pub fn capture_file<F: FnMut(Packet) -> bool>(path: &Path, on_packet: F) -> Result<i64, c_int> {
    let cpath = CString::new(path.to_string_lossy().as_bytes()).map_err(|_| -2)?;
    run_with_callback(
        |cb, user| unsafe { np_capture_file(cpath.as_ptr(), cb, user) },
        on_packet,
    )
}

pub fn capture_stream_fd<F: FnMut(Packet) -> bool>(fd: RawFd, on_packet: F) -> Result<i64, c_int> {
    run_with_callback(
        |cb, user| unsafe { np_capture_stream_fd(fd, cb, user) },
        on_packet,
    )
}

pub fn capture_live_afpacket<F: FnMut(Packet) -> bool>(
    iface: &str,
    on_packet: F,
) -> Result<i64, c_int> {
    let cname = CString::new(iface).map_err(|_| -5)?;
    run_with_callback(
        |cb, user| unsafe { np_capture_live_afpacket(cname.as_ptr(), cb, user) },
        on_packet,
    )
}

/// Human-readable capture error for a negative `np_capture` return code.
pub fn capture_error_text(code: i32) -> &'static str {
    match code {
        -1 => "capture stream read failed",
        -2 => "invalid or unsupported pcap capture",
        -3 => "capture file could not be opened",
        -4 => "no permission for raw capture",
        -5 => "network interface not found",
        -6 => "unsupported capture link type",
        -7 => "out of memory while capturing",
        _ => "capture failed",
    }
}

pub fn capture_error_text_cstr(code: i32) -> &'static str {
    capture_error_text(code)
}

// ---------------------------------------------------------------------------
// C++ ML ABI (mirrors cpp/np_ml.h)
// ---------------------------------------------------------------------------

pub const NP_FLOW_CLASS_COUNT: usize = 15;
pub const NP_DEV_CLASS_COUNT: usize = 11;
// ABI sizes mirrored from cpp/np_ml.h (NP_FLOW_FEATURES_BYTES / NP_DEVICE_OBS_BYTES).
pub const NP_FLOW_FEATURES_BYTES: usize = 84;
pub const NP_DEVICE_OBS_BYTES: usize = 420;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FlowFeatures {
    pub l4_proto: u8,
    pub has_tls_sni: u8,
    pub has_http_host: u8,
    pub has_dns: u8,
    pub server_port: u16,
    pub client_port: u16,
    pub tcp_flags_seen: u8,
    pub handshake_complete: u8,
    pub rst_seen: u8,
    pub has_syn_only: u8,
    pub pkt_count: u16,
    pub ssh_banner: u8,
    pub has_app_name: u8,
    pub bytes_total: u32,
    pub pkts_fwd: u32,
    pub pkts_rev: u32,
    pub bytes_fwd: u32,
    pub bytes_rev: u32,
    pub payload_bytes: u32,
    pub duration_s: f32,
    pub pkts_per_s: f32,
    pub bytes_per_s: f32,
    pub avg_pkt_size: f32,
    pub fwd_rev_ratio: f32,
    pub payload_ratio: f32,
    pub ia_cv: f32,
    pub tls_version: f32,
    pub dns_qtype: u16,
    pub dns_query_count: u8,
    pub dns_name_entropy: u8,
    pub dns_name_len: u8,
    pub app_known_iot: u8,
    pub app_known_streaming: u8,
    pub app_known_chat: u8,
    pub _pad: u8,
}

impl FlowFeatures {
    pub fn zeroed() -> Self {
        // All fields are POD integers/floats; zero is the C "absent" value.
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DeviceObs {
    pub vendor: [c_char; 48],
    pub hostname: [c_char; 80],
    pub services: [c_char; 192],
    pub open_ports: [u16; 32],
    pub n_open_ports: u8,
    pub ttl: u8,
    pub is_random_mac: u8,
    pub have_traffic: u8,
    pub traffic_profile: [f32; 8],
}

impl DeviceObs {
    pub fn zeroed() -> Self {
        unsafe { std::mem::zeroed() }
    }
    pub fn set_vendor(&mut self, s: &str) {
        set_c_str(&mut self.vendor, s);
    }
    pub fn set_hostname(&mut self, s: &str) {
        set_c_str(&mut self.hostname, s);
    }
    pub fn set_services(&mut self, s: &str) {
        set_c_str(&mut self.services, s);
    }
}

fn set_c_str(buf: &mut [c_char], s: &str) {
    for c in buf.iter_mut() {
        *c = 0;
    }
    let bytes = s.as_bytes();
    let n = bytes.len().min(buf.len().saturating_sub(1));
    for (i, &b) in bytes[..n].iter().enumerate() {
        buf[i] = b as c_char;
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct MlStats {
    pub flow_infer_ns: u64,
    pub flow_infer_count: u64,
    pub device_infer_ns: u64,
    pub device_infer_count: u64,
    pub anomaly_updates: u64,
    pub flow_online_updates: u64,
    pub forest_nodes: u64,
    pub flow_trees: u32,
    pub device_trees: u32,
    pub flow_train_acc: f32,
    pub device_train_acc: f32,
    pub simd_enabled: u32,
    pub anomaly_detectors: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct MlBench {
    pub flow_ops_per_sec: f64,
    pub flow_ns_per_op: f64,
    pub batch_flow_ops_per_sec: f64,
    pub device_ops_per_sec: f64,
    pub anomaly_ops_per_sec: f64,
    pub anomaly_score_ops_per_sec: f64,
    pub simd_speedup: f64,
    pub flow_train_acc: f32,
    pub device_train_acc: f32,
    pub anomaly_attack_score: f32,
    pub anomaly_normal_score: f32,
    pub flow_batch_matches_scalar: c_int,
    pub simd_enabled: c_int,
}

enum MlEngineRaw {}
enum AnomalyRaw {}

extern "C" {
    fn np_ml_new(seed: u32) -> *mut MlEngineRaw;
    fn np_ml_free(e: *mut MlEngineRaw);
    fn np_ml_classify_flow(e: *mut MlEngineRaw, f: *const FlowFeatures, probs: *mut f32) -> c_int;
    fn np_ml_observe_flow(e: *mut MlEngineRaw, f: *const FlowFeatures, label: c_int, weight: f32);
    fn np_ml_weak_flow_label(f: *const FlowFeatures, conf: *mut f32) -> c_int;
    fn np_ml_classify_device(e: *mut MlEngineRaw, obs: *const DeviceObs, probs: *mut f32) -> c_int;
    fn np_ml_flow_class_name(cls: c_int) -> *const c_char;
    fn np_ml_device_class_name(cls: c_int) -> *const c_char;
    fn np_ml_version() -> *const c_char;
    fn np_ml_stats(e: *mut MlEngineRaw, out: *mut MlStats);
    fn np_ml_self_test(out: *mut MlBench) -> c_int;
    fn np_anomaly_new(dims: c_int, seed: u32) -> *mut AnomalyRaw;
    fn np_anomaly_free(a: *mut AnomalyRaw);
    fn np_anomaly_update(a: *mut AnomalyRaw, x: *const f32) -> f32;
    fn np_anomaly_score_only(a: *const AnomalyRaw, x: *const f32) -> f32;
}

unsafe fn cstr_static(p: *const c_char) -> &'static str {
    if p.is_null() {
        return "unknown";
    }
    CStr::from_ptr(p).to_str().unwrap_or("unknown")
}

pub struct MlEngine {
    raw: *mut MlEngineRaw,
}

// The C++ engine has no internal locks; callers serialise access through a Mutex.
unsafe impl Send for MlEngine {}

impl MlEngine {
    pub fn new(seed: u32) -> Option<Self> {
        let raw = unsafe { np_ml_new(seed) };
        if raw.is_null() {
            None
        } else {
            Some(Self { raw })
        }
    }

    /// Degraded engine used when even the fallback seed fails to allocate;
    /// every call is a null-guarded no-op returning unknowns.
    pub fn null() -> Self {
        Self { raw: null_mut() }
    }

    pub fn is_null(&self) -> bool {
        self.raw.is_null()
    }

    pub fn classify_flow(
        &mut self,
        features: &FlowFeatures,
    ) -> (usize, [f32; NP_FLOW_CLASS_COUNT]) {
        let mut probs = [0.0f32; NP_FLOW_CLASS_COUNT];
        let cls = unsafe { np_ml_classify_flow(self.raw, features, probs.as_mut_ptr()) };
        let idx = if cls < 0 || cls as usize >= NP_FLOW_CLASS_COUNT {
            0
        } else {
            cls as usize
        };
        (idx, probs)
    }

    pub fn observe_flow(&mut self, features: &FlowFeatures, label: usize, weight: f32) {
        if label >= NP_FLOW_CLASS_COUNT {
            return;
        }
        unsafe { np_ml_observe_flow(self.raw, features, label as c_int, weight) };
    }

    pub fn classify_device(&mut self, obs: &DeviceObs) -> (usize, [f32; NP_DEV_CLASS_COUNT]) {
        let mut probs = [0.0f32; NP_DEV_CLASS_COUNT];
        let cls = unsafe { np_ml_classify_device(self.raw, obs, probs.as_mut_ptr()) };
        let idx = if cls < 0 || cls as usize >= NP_DEV_CLASS_COUNT {
            0
        } else {
            cls as usize
        };
        (idx, probs)
    }

    pub fn stats(&mut self) -> MlStats {
        let mut out = MlStats::default();
        unsafe { np_ml_stats(self.raw, &mut out) };
        out
    }

    pub fn version() -> &'static str {
        unsafe { cstr_static(np_ml_version()) }
    }
}

impl Drop for MlEngine {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { np_ml_free(self.raw) };
        }
    }
}

pub fn weak_flow_label(features: &FlowFeatures) -> (Option<usize>, f32) {
    let mut conf = 0.0f32;
    let cls = unsafe { np_ml_weak_flow_label(features, &mut conf) };
    if cls < 0 || cls as usize >= NP_FLOW_CLASS_COUNT {
        (None, 0.0)
    } else {
        (Some(cls as usize), conf.clamp(0.0, 1.0))
    }
}

pub fn flow_class_name(cls: usize) -> &'static str {
    unsafe { cstr_static(np_ml_flow_class_name(cls as c_int)) }
}

pub fn device_class_name(cls: usize) -> &'static str {
    unsafe { cstr_static(np_ml_device_class_name(cls as c_int)) }
}

pub fn ml_self_test() -> (c_int, MlBench) {
    let mut out = MlBench::default();
    let rc = unsafe { np_ml_self_test(&mut out) };
    (rc, out)
}

pub struct AnomalyDetector {
    raw: *mut AnomalyRaw,
    dims: usize,
}

unsafe impl Send for AnomalyDetector {}

impl AnomalyDetector {
    pub fn new(dims: usize, seed: u32) -> Option<Self> {
        if dims == 0 || dims > 32 {
            return None;
        }
        let raw = unsafe { np_anomaly_new(dims as c_int, seed) };
        if raw.is_null() {
            None
        } else {
            Some(Self { raw, dims })
        }
    }

    pub fn update(&mut self, x: &[f32]) -> f32 {
        if x.len() != self.dims || self.raw.is_null() {
            return 0.0;
        }
        let s = unsafe { np_anomaly_update(self.raw, x.as_ptr()) };
        if s.is_finite() {
            s.clamp(0.0, 1.0)
        } else {
            0.0
        }
    }

    pub fn score_only(&self, x: &[f32]) -> f32 {
        if x.len() != self.dims || self.raw.is_null() {
            return 0.0;
        }
        let s = unsafe { np_anomaly_score_only(self.raw, x.as_ptr()) };
        if s.is_finite() {
            s.clamp(0.0, 1.0)
        } else {
            0.0
        }
    }
}

impl Drop for AnomalyDetector {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { np_anomaly_free(self.raw) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_engine_constructs_and_classifies() {
        let mut ml = MlEngine::new(42).expect("ml engine");
        let f = FlowFeatures {
            l4_proto: 6,
            has_tls_sni: 1,
            server_port: 443,
            client_port: 45000,
            pkt_count: 12,
            bytes_total: 4000,
            pkts_fwd: 4,
            pkts_rev: 8,
            bytes_fwd: 800,
            bytes_rev: 3200,
            payload_bytes: 3200,
            duration_s: 1.0,
            pkts_per_s: 12.0,
            bytes_per_s: 4000.0,
            avg_pkt_size: 333.0,
            fwd_rev_ratio: 0.25,
            payload_ratio: 0.8,
            ia_cv: 0.4,
            handshake_complete: 1,
            has_app_name: 1,
            ..FlowFeatures::zeroed()
        };
        let (cls, probs) = ml.classify_flow(&f);
        assert!(cls < NP_FLOW_CLASS_COUNT);
        assert!(probs.iter().all(|p| p.is_finite() && *p >= 0.0));
        assert!(flow_class_name(cls) != "unknown");
        let stats = ml.stats();
        assert!(stats.flow_infer_count >= 1);
        assert!(!MlEngine::version().is_empty());
    }

    #[test]
    fn anomaly_detector_rejects_bad_dims_and_is_finite() {
        assert!(AnomalyDetector::new(0, 1).is_none());
        assert!(AnomalyDetector::new(33, 1).is_none());
        let mut a = AnomalyDetector::new(8, 7).expect("anomaly");
        let x = [0.2f32, 0.1, 0.3, 0.2, 0.05, 0.1, 0.4, 0.2];
        for _ in 0..30 {
            let s = a.update(&x);
            assert!(s.is_finite() && (0.0..=1.0).contains(&s));
        }
        assert!(a.score_only(&x).is_finite());
    }

    #[test]
    fn ml_self_test_passes() {
        let (rc, bench) = ml_self_test();
        assert_eq!(rc, 0, "bench={bench:?}");
        assert!(bench.flow_train_acc > 0.85);
        assert!(bench.device_train_acc > 0.8);
    }

    #[test]
    fn capture_error_text_covers_codes() {
        for code in -7..=0 {
            assert!(!capture_error_text(code).is_empty());
        }
    }

    #[test]
    fn np_packet_abi_matches_c() {
        // NP_PACKET_BYTES in c/np_capture.h; _Static_assert guards the C side.
        assert_eq!(std::mem::size_of::<NpPacket>(), 320);
        assert_eq!(std::mem::align_of::<NpPacket>(), 8);
        assert_eq!(std::mem::offset_of!(NpPacket, ts_ns), 0);
        assert_eq!(std::mem::offset_of!(NpPacket, caplen), 8);
        assert_eq!(std::mem::offset_of!(NpPacket, wirelen), 12);
        assert_eq!(std::mem::offset_of!(NpPacket, payload_len), 16);
        assert_eq!(std::mem::offset_of!(NpPacket, tcp_seq), 20);
        assert_eq!(std::mem::offset_of!(NpPacket, tcp_ack), 24);
        assert_eq!(std::mem::offset_of!(NpPacket, src_port), 28);
        assert_eq!(std::mem::offset_of!(NpPacket, dst_port), 30);
        assert_eq!(std::mem::offset_of!(NpPacket, eth_type), 32);
        assert_eq!(std::mem::offset_of!(NpPacket, tcp_window), 34);
        assert_eq!(std::mem::offset_of!(NpPacket, tls_version), 36);
        assert_eq!(std::mem::offset_of!(NpPacket, dns_qtype), 38);
        assert_eq!(std::mem::offset_of!(NpPacket, ip_version), 40);
        assert_eq!(std::mem::offset_of!(NpPacket, l4_proto), 41);
        assert_eq!(std::mem::offset_of!(NpPacket, tcp_flags), 42);
        assert_eq!(std::mem::offset_of!(NpPacket, ttl), 43);
        assert_eq!(std::mem::offset_of!(NpPacket, src_mac), 44);
        assert_eq!(std::mem::offset_of!(NpPacket, dst_mac), 50);
        assert_eq!(std::mem::offset_of!(NpPacket, src_ip), 56);
        assert_eq!(std::mem::offset_of!(NpPacket, dst_ip), 72);
        assert_eq!(std::mem::offset_of!(NpPacket, arp_op), 88);
        assert_eq!(std::mem::offset_of!(NpPacket, is_broadcast), 89);
        assert_eq!(std::mem::offset_of!(NpPacket, is_multicast), 90);
        assert_eq!(std::mem::offset_of!(NpPacket, dns_is_response), 91);
        assert_eq!(std::mem::offset_of!(NpPacket, app_kind), 92);
        assert_eq!(std::mem::offset_of!(NpPacket, _pad), 93);
        assert_eq!(std::mem::offset_of!(NpPacket, app_data), 96);
        assert_eq!(std::mem::offset_of!(NpPacket, app_extra), 224);
    }

    #[test]
    fn ml_abi_matches_cpp() {
        assert_eq!(std::mem::size_of::<FlowFeatures>(), NP_FLOW_FEATURES_BYTES);
        assert_eq!(std::mem::align_of::<FlowFeatures>(), 4);
        assert_eq!(std::mem::offset_of!(FlowFeatures, l4_proto), 0);
        assert_eq!(std::mem::offset_of!(FlowFeatures, has_tls_sni), 1);
        assert_eq!(std::mem::offset_of!(FlowFeatures, has_http_host), 2);
        assert_eq!(std::mem::offset_of!(FlowFeatures, has_dns), 3);
        assert_eq!(std::mem::offset_of!(FlowFeatures, server_port), 4);
        assert_eq!(std::mem::offset_of!(FlowFeatures, client_port), 6);
        assert_eq!(std::mem::offset_of!(FlowFeatures, tcp_flags_seen), 8);
        assert_eq!(std::mem::offset_of!(FlowFeatures, handshake_complete), 9);
        assert_eq!(std::mem::offset_of!(FlowFeatures, rst_seen), 10);
        assert_eq!(std::mem::offset_of!(FlowFeatures, has_syn_only), 11);
        assert_eq!(std::mem::offset_of!(FlowFeatures, pkt_count), 12);
        assert_eq!(std::mem::offset_of!(FlowFeatures, ssh_banner), 14);
        assert_eq!(std::mem::offset_of!(FlowFeatures, has_app_name), 15);
        assert_eq!(std::mem::offset_of!(FlowFeatures, bytes_total), 16);
        assert_eq!(std::mem::offset_of!(FlowFeatures, pkts_fwd), 20);
        assert_eq!(std::mem::offset_of!(FlowFeatures, pkts_rev), 24);
        assert_eq!(std::mem::offset_of!(FlowFeatures, bytes_fwd), 28);
        assert_eq!(std::mem::offset_of!(FlowFeatures, bytes_rev), 32);
        assert_eq!(std::mem::offset_of!(FlowFeatures, payload_bytes), 36);
        assert_eq!(std::mem::offset_of!(FlowFeatures, duration_s), 40);
        assert_eq!(std::mem::offset_of!(FlowFeatures, pkts_per_s), 44);
        assert_eq!(std::mem::offset_of!(FlowFeatures, bytes_per_s), 48);
        assert_eq!(std::mem::offset_of!(FlowFeatures, avg_pkt_size), 52);
        assert_eq!(std::mem::offset_of!(FlowFeatures, fwd_rev_ratio), 56);
        assert_eq!(std::mem::offset_of!(FlowFeatures, payload_ratio), 60);
        assert_eq!(std::mem::offset_of!(FlowFeatures, ia_cv), 64);
        assert_eq!(std::mem::offset_of!(FlowFeatures, tls_version), 68);
        assert_eq!(std::mem::offset_of!(FlowFeatures, dns_qtype), 72);
        assert_eq!(std::mem::offset_of!(FlowFeatures, dns_query_count), 74);
        assert_eq!(std::mem::offset_of!(FlowFeatures, dns_name_entropy), 75);
        assert_eq!(std::mem::offset_of!(FlowFeatures, dns_name_len), 76);
        assert_eq!(std::mem::offset_of!(FlowFeatures, app_known_iot), 77);
        assert_eq!(std::mem::offset_of!(FlowFeatures, app_known_streaming), 78);
        assert_eq!(std::mem::offset_of!(FlowFeatures, app_known_chat), 79);
        assert_eq!(std::mem::offset_of!(FlowFeatures, _pad), 80);
        assert_eq!(std::mem::size_of::<DeviceObs>(), NP_DEVICE_OBS_BYTES);
        assert_eq!(std::mem::align_of::<DeviceObs>(), 4);
        assert_eq!(std::mem::offset_of!(DeviceObs, vendor), 0);
        assert_eq!(std::mem::offset_of!(DeviceObs, hostname), 48);
        assert_eq!(std::mem::offset_of!(DeviceObs, services), 128);
        assert_eq!(std::mem::offset_of!(DeviceObs, open_ports), 320);
        assert_eq!(std::mem::offset_of!(DeviceObs, n_open_ports), 384);
        assert_eq!(std::mem::offset_of!(DeviceObs, ttl), 385);
        assert_eq!(std::mem::offset_of!(DeviceObs, is_random_mac), 386);
        assert_eq!(std::mem::offset_of!(DeviceObs, have_traffic), 387);
        assert_eq!(std::mem::offset_of!(DeviceObs, traffic_profile), 388);
    }
}
