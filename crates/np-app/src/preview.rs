//! Preview backend: deterministic, evolving simulated home network used until
//! the real analysis engine is plugged in. Also doubles as a demo mode.

use crate::gui::Backend;
use np_core::model::*;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const LEGACY_CLASSES: [&str; 14] = [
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

/// Demo class labels line up with the native C++ ABI order (unknown = 0,
/// web = 1 ... email = 14), so demo class ids match live analysis.
fn class_id(label: &str) -> usize {
    LEGACY_CLASSES
        .iter()
        .position(|c| *c == label)
        .map(|i| i + 1)
        .unwrap_or(0)
}

fn legacy_label(id: usize) -> &'static str {
    if id >= 1 && id <= LEGACY_CLASSES.len() {
        LEGACY_CLASSES[id - 1]
    } else {
        "unknown"
    }
}

fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}

const GW: Ipv4Addr = Ipv4Addr::new(192, 168, 140, 1);
const PC: Ipv4Addr = Ipv4Addr::new(192, 168, 140, 42);
const TV: Ipv4Addr = Ipv4Addr::new(192, 168, 140, 23);
const IPHONE: Ipv4Addr = Ipv4Addr::new(192, 168, 140, 57);
const PIXEL: Ipv4Addr = Ipv4Addr::new(192, 168, 140, 61);
const ESP: Ipv4Addr = Ipv4Addr::new(192, 168, 140, 77);
const CAM: Ipv4Addr = Ipv4Addr::new(192, 168, 140, 88);
const HP: Ipv4Addr = Ipv4Addr::new(192, 168, 140, 95);
const NAS: Ipv4Addr = Ipv4Addr::new(192, 168, 140, 120);
const PS5: Ipv4Addr = Ipv4Addr::new(192, 168, 140, 132);
const JOE_ASUS: Ipv4Addr = Ipv4Addr::new(192, 168, 140, 145);
const IPC: Ipv4Addr = Ipv4Addr::new(192, 168, 140, 201);

fn device_name(ip: Ipv4Addr) -> &'static str {
    match ip {
        GW => "RTK_GW",
        PC => "panda-workstation",
        TV => "LivingRoomTV",
        IPHONE => "iPhone",
        PIXEL => "Pixel",
        ESP => "esp-plug-01",
        CAM => "front-door-cam",
        HP => "HP-LaserJet",
        NAS => "diskstation",
        PS5 => "PS5",
        JOE_ASUS => "joes-asus-laptop",
        IPC => "IPC-001",
        _ => "unknown",
    }
}

struct DeviceDef {
    ip: Ipv4Addr,
    mac: &'static str,
    vendor: &'static str,
    hostname: &'static str,
    display_name: &'static str,
    is_gateway: bool,
    is_local: bool,
    device_type: &'static str,
    type_conf: f32,
    open_ports: &'static [u16],
    services: &'static [&'static str],
    discovered_by: &'static [&'static str],
    risk: f32,
    anomaly: f32,
    anomaly_peak: f32,
    down_share: f32,
    idle_rate: f32,
    evidence: &'static [&'static str],
    recommendation: Option<&'static str>,
    type_probs: &'static [(&'static str, f32)],
}

fn device_defs() -> Vec<DeviceDef> {
    vec![
        DeviceDef {
            ip: GW,
            mac: "b0:4e:26:11:00:01",
            vendor: "RouterTek",
            hostname: "RTK_GW",
            display_name: "RTK_GW",
            is_gateway: true,
            is_local: false,
            device_type: "router",
            type_conf: 0.98,
            open_ports: &[53, 80, 443],
            services: &["dns", "http", "https"],
            discovered_by: &["gateway", "arp"],
            risk: 8.0,
            anomaly: 0.09,
            anomaly_peak: 0.14,
            down_share: 0.7,
            idle_rate: 0.0,
            evidence: &[
                "Gateway / default route for 192.168.140.0/24",
                "Vendor: RouterTek",
                "DNS + admin UI reachable on LAN",
            ],
            recommendation: None,
            type_probs: &[("router", 0.98), ("unknown", 0.02)],
        },
        DeviceDef {
            ip: PC,
            mac: "54:e1:ad:41:90:2a",
            vendor: "Framework",
            hostname: "panda-workstation",
            display_name: "panda-workstation",
            is_gateway: false,
            is_local: true,
            device_type: "laptop/pc",
            type_conf: 0.97,
            open_ports: &[22],
            services: &["ssh"],
            discovered_by: &["this-pc", "arp"],
            risk: 12.0,
            anomaly: 0.17,
            anomaly_peak: 0.34,
            down_share: 0.78,
            idle_rate: 0.0,
            evidence: &[
                "This computer — local capture source",
                "Vendor: Framework",
                "Hostname: panda-workstation",
                "SSH listening on LAN interface only",
            ],
            recommendation: None,
            type_probs: &[("laptop/pc", 0.97), ("nas/server", 0.03)],
        },
        DeviceDef {
            ip: TV,
            mac: "8c:79:f5:aa:23:11",
            vendor: "NovaDisplay",
            hostname: "LivingRoomTV",
            display_name: "LivingRoomTV",
            is_gateway: false,
            is_local: false,
            device_type: "tv/media",
            type_conf: 0.95,
            open_ports: &[8009, 8080],
            services: &["cast", "http-alt"],
            discovered_by: &["ssdp", "mdns", "arp"],
            risk: 14.0,
            anomaly: 0.31,
            anomaly_peak: 0.57,
            down_share: 0.97,
            idle_rate: 0.0,
            evidence: &[
                "Vendor: NovaDisplay",
                "Hostname: LivingRoomTV",
                "SSDP + mDNS advertise casting services",
            ],
            recommendation: None,
            type_probs: &[("tv/media", 0.95), ("iot", 0.05)],
        },
        DeviceDef {
            ip: IPHONE,
            mac: "da:91:33:7c:57:4a",
            vendor: "PearTech",
            hostname: "iPhone",
            display_name: "iPhone",
            is_gateway: false,
            is_local: false,
            device_type: "phone",
            type_conf: 0.94,
            open_ports: &[],
            services: &[],
            discovered_by: &["dhcp", "mdns"],
            risk: 16.0,
            anomaly: 0.22,
            anomaly_peak: 0.41,
            down_share: 0.88,
            idle_rate: 0.0,
            evidence: &[
                "Vendor: PearTech",
                "Hostname: iPhone",
                "MAC is locally administered (randomized)",
                "No listening ports visible",
            ],
            recommendation: None,
            type_probs: &[("phone", 0.94), ("wearable", 0.04), ("unknown", 0.02)],
        },
        DeviceDef {
            ip: PIXEL,
            mac: "f2:6a:14:9d:61:0c",
            vendor: "Alphabet Devices",
            hostname: "Pixel",
            display_name: "Pixel",
            is_gateway: false,
            is_local: false,
            device_type: "phone",
            type_conf: 0.93,
            open_ports: &[],
            services: &[],
            discovered_by: &["dhcp", "arp"],
            risk: 17.0,
            anomaly: 0.25,
            anomaly_peak: 0.44,
            down_share: 0.88,
            idle_rate: 0.0,
            evidence: &[
                "Vendor: Alphabet Devices",
                "Hostname: Pixel",
                "MAC is locally administered (randomized)",
            ],
            recommendation: None,
            type_probs: &[("phone", 0.93), ("wearable", 0.05), ("unknown", 0.02)],
        },
        DeviceDef {
            ip: PS5,
            mac: "70:20:84:5e:9c:32",
            vendor: "PlayBox",
            hostname: "PS5",
            display_name: "PS5",
            is_gateway: false,
            is_local: false,
            device_type: "game console",
            type_conf: 0.92,
            open_ports: &[9295, 9303],
            services: &["remote-play", "gaming"],
            discovered_by: &["ssdp", "arp", "mdns"],
            risk: 18.0,
            anomaly: 0.29,
            anomaly_peak: 0.52,
            down_share: 0.88,
            idle_rate: 0.0,
            evidence: &[
                "Vendor: PlayBox",
                "Hostname: PS5",
                "Gaming ports 9295/9303 open on LAN",
            ],
            recommendation: None,
            type_probs: &[
                ("game console", 0.92),
                ("tv/media", 0.06),
                ("unknown", 0.02),
            ],
        },
        DeviceDef {
            ip: HP,
            mac: "3c:52:82:1f:95:07",
            vendor: "Hewlett-Packard",
            hostname: "HP-LaserJet",
            display_name: "HP-LaserJet",
            is_gateway: false,
            is_local: false,
            device_type: "printer",
            type_conf: 0.93,
            open_ports: &[80, 443, 161, 9100],
            services: &["http", "https", "snmp", "jetdirect"],
            discovered_by: &["mdns", "arp"],
            risk: 22.0,
            anomaly: 0.11,
            anomaly_peak: 0.18,
            down_share: 0.5,
            idle_rate: 0.02,
            evidence: &[
                "Vendor: Hewlett-Packard",
                "Hostname: HP-LaserJet",
                "SNMP UDP 161 answers with default community",
                "JetDirect raw printing on TCP 9100",
            ],
            recommendation: Some(
                "Disable SNMP or change its community string; turn off unused services.",
            ),
            type_probs: &[("printer", 0.93), ("iot", 0.05), ("unknown", 0.02)],
        },
        DeviceDef {
            ip: ESP,
            mac: "24:6f:28:77:50:6e",
            vendor: "Espressif",
            hostname: "esp-plug-01",
            display_name: "esp-plug-01",
            is_gateway: false,
            is_local: false,
            device_type: "iot",
            type_conf: 0.89,
            open_ports: &[1883],
            services: &["mqtt"],
            discovered_by: &["arp", "mdns"],
            risk: 28.0,
            anomaly: 0.36,
            anomaly_peak: 0.48,
            down_share: 0.5,
            idle_rate: 0.0,
            evidence: &[
                "Vendor: Espressif",
                "Hostname: esp-plug-01",
                "MQTT keepalive every 30s to IoT broker",
                "No inbound ports open from LAN",
            ],
            recommendation: None,
            type_probs: &[("iot", 0.89), ("unknown", 0.08), ("phone", 0.03)],
        },
        DeviceDef {
            ip: CAM,
            mac: "a4:5e:60:88:32:0b",
            vendor: "CamLink",
            hostname: "front-door-cam",
            display_name: "front-door-cam",
            is_gateway: false,
            is_local: false,
            device_type: "camera",
            type_conf: 0.91,
            open_ports: &[80, 554, 9000],
            services: &["http", "rtsp", "vendor-api"],
            discovered_by: &["arp", "mdns"],
            risk: 48.0,
            anomaly: 0.58,
            anomaly_peak: 0.66,
            down_share: 0.25,
            idle_rate: 0.0,
            evidence: &[
                "Vendor: CamLink",
                "Hostname: front-door-cam",
                "RTSP stream reachable on port 554",
                "Vendor cloud API on port 9000",
            ],
            recommendation: Some(
                "Set a strong camera password and turn off cloud access you don't use.",
            ),
            type_probs: &[("camera", 0.91), ("iot", 0.07), ("unknown", 0.02)],
        },
        DeviceDef {
            ip: NAS,
            mac: "00:11:32:4a:78:05",
            vendor: "SynoStorage",
            hostname: "diskstation",
            display_name: "diskstation",
            is_gateway: false,
            is_local: false,
            device_type: "nas/server",
            type_conf: 0.94,
            open_ports: &[22, 139, 445, 5000, 5001],
            services: &["ssh", "smb", "https-alt", "admin-ui"],
            discovered_by: &["arp", "ssdp"],
            risk: 30.0,
            anomaly: 0.44,
            anomaly_peak: 0.61,
            down_share: 0.82,
            idle_rate: 0.0,
            evidence: &[
                "Vendor: SynoStorage",
                "Hostname: diskstation",
                "SMB + SSH exposed to the LAN",
                "HTTPS admin UI on port 5001",
            ],
            recommendation: Some("Disable SMB or SSH if unused and enforce strong NAS passwords."),
            type_probs: &[("nas/server", 0.94), ("laptop/pc", 0.04), ("unknown", 0.02)],
        },
        DeviceDef {
            ip: IPC,
            mac: "4c:11:bf:7a:20:01",
            vendor: "Xiongmai",
            hostname: "IPC-001",
            display_name: "IPC-001",
            is_gateway: false,
            is_local: false,
            device_type: "camera",
            type_conf: 0.72,
            open_ports: &[23, 80, 554, 8080],
            services: &["telnet", "http", "rtsp", "http-alt"],
            discovered_by: &["arp", "tcp-scan"],
            risk: 86.0,
            anomaly: 0.82,
            anomaly_peak: 0.91,
            down_share: 0.16,
            idle_rate: 0.0,
            evidence: &[
                "Vendor: Xiongmai (OUI 4c:11:bf)",
                "Hostname: IPC-001",
                "MAC is globally administered (not randomized)",
                "Discovered via: ARP, TCP connect scan",
                "Legacy Telnet port 23 exposed",
            ],
            recommendation: Some(
                "Disconnect IPC-001 now, reset its firmware and review what it uploaded.",
            ),
            type_probs: &[("camera", 0.72), ("iot", 0.21), ("unknown", 0.07)],
        },
        DeviceDef {
            ip: JOE_ASUS,
            mac: "04:d4:c4:8e:12:6b",
            vendor: "ASUSTek",
            hostname: "joes-asus-laptop",
            display_name: "joes-asus-laptop",
            is_gateway: false,
            is_local: false,
            device_type: "laptop/pc",
            type_conf: 0.94,
            open_ports: &[],
            services: &["https", "mdns"],
            discovered_by: &["arp", "mdns"],
            risk: 28.0,
            anomaly: 0.44,
            anomaly_peak: 0.56,
            down_share: 0.88,
            idle_rate: 0.0,
            evidence: &[
                "Vendor: ASUSTek (OUI 04:d4:c4)",
                "Hostname: joes-asus-laptop",
                "Repeated distinct TLS connections to Apple update hosts",
            ],
            recommendation: Some(
                "Check with Joe (hostname hint) whether an app/OS update loop is running on joes-asus-laptop.",
            ),
            type_probs: &[("laptop/pc", 0.94), ("phone", 0.04), ("unknown", 0.02)],
        },
    ]
}

struct FlowDef {
    dev: Ipv4Addr,
    peer: Ipv4Addr,
    port: u16,
    proto: &'static str,
    label: &'static str,
    class: &'static str,
    rate: f32,
    dir: &'static str,
    scan: bool,
    conf: f32,
    tls: bool,
    http: bool,
    dns: bool,
    phase: f32,
}

#[allow(clippy::too_many_arguments)]
fn fl(
    dev: Ipv4Addr,
    a: u8,
    b: u8,
    c: u8,
    d: u8,
    port: u16,
    proto: &'static str,
    label: &'static str,
    class: &'static str,
    rate: f32,
    dir: &'static str,
    scan: bool,
    conf: f32,
    phase: f32,
) -> FlowDef {
    FlowDef {
        dev,
        peer: ip(a, b, c, d),
        port,
        proto,
        label,
        class,
        rate,
        dir,
        scan,
        conf,
        tls: port == 443 || port == 8443,
        http: port == 80 || port == 8080,
        dns: port == 53,
        phase,
    }
}

fn flow_defs() -> Vec<FlowDef> {
    use std::f32::consts::PI;
    vec![
        // LivingRoomTV — heavy streaming
        fl(
            JOE_ASUS,
            17,
            253,
            144,
            201,
            443,
            "TCP",
            "swscan.apple.com",
            "web",
            0.48,
            "inbound",
            false,
            0.96,
            0.3,
        ),
        fl(
            JOE_ASUS,
            17,
            253,
            144,
            202,
            443,
            "TCP",
            "mesu.apple.com",
            "web",
            0.42,
            "inbound",
            false,
            0.95,
            1.1,
        ),
        fl(
            JOE_ASUS,
            17,
            253,
            144,
            203,
            443,
            "TCP",
            "updates.cdn-apple.com",
            "file-transfer",
            1.35,
            "inbound",
            false,
            0.94,
            1.9,
        ),
        fl(
            JOE_ASUS,
            17,
            253,
            144,
            204,
            443,
            "TCP",
            "swscan.apple.com",
            "web",
            0.36,
            "inbound",
            false,
            0.95,
            2.5,
        ),
        fl(
            JOE_ASUS,
            17,
            253,
            144,
            205,
            443,
            "TCP",
            "mesu.apple.com",
            "web",
            0.31,
            "inbound",
            false,
            0.94,
            3.2,
        ),
        fl(
            TV,
            54,
            155,
            150,
            45,
            443,
            "TCP",
            "netflix.com",
            "streaming",
            6.2,
            "inbound",
            false,
            0.97,
            0.2,
        ),
        fl(
            TV,
            142,
            250,
            185,
            22,
            443,
            "TCP",
            "youtube.com",
            "streaming",
            2.1,
            "inbound",
            false,
            0.96,
            1.4,
        ),
        fl(
            TV,
            45,
            57,
            195,
            10,
            443,
            "TCP",
            "nflxvideo.net",
            "streaming",
            1.2,
            "inbound",
            false,
            0.95,
            2.6,
        ),
        fl(
            TV,
            35,
            186,
            200,
            30,
            443,
            "TCP",
            "spotify.com",
            "streaming",
            0.4,
            "inbound",
            false,
            0.93,
            3.1,
        ),
        // panda-workstation — this PC
        fl(
            PC,
            140,
            82,
            112,
            5,
            443,
            "TCP",
            "github.com",
            "web",
            0.6,
            "local",
            false,
            0.96,
            0.7,
        ),
        fl(
            PC,
            104,
            18,
            34,
            9,
            443,
            "TCP",
            "cdn.cloudflare.net",
            "web",
            0.9,
            "local",
            false,
            0.94,
            1.9,
        ),
        fl(
            PC,
            44,
            224,
            68,
            12,
            443,
            "TCP",
            "slack.com",
            "chat",
            0.35,
            "local",
            false,
            0.95,
            0.4,
        ),
        fl(
            PC,
            162,
            159,
            70,
            4,
            443,
            "TCP",
            "discord.com",
            "chat",
            0.45,
            "local",
            false,
            0.95,
            2.2,
        ),
        fl(
            PC,
            142,
            250,
            74,
            109,
            465,
            "TCP",
            "smtp.gmail.com",
            "email",
            0.12,
            "local",
            false,
            0.92,
            1.1,
        ),
        fl(
            PC,
            52,
            113,
            20,
            19,
            443,
            "TCP",
            "teams.microsoft.com",
            "voip",
            0.32,
            "local",
            false,
            0.91,
            2.9,
        ),
        fl(
            PC,
            192,
            168,
            140,
            120,
            22,
            "TCP",
            "diskstation-ssh",
            "ssh",
            0.06,
            "lan",
            false,
            0.97,
            0.9,
        ),
        fl(
            PC,
            192,
            168,
            140,
            1,
            80,
            "TCP",
            "router-admin",
            "http",
            0.02,
            "lan",
            false,
            0.94,
            2.4,
        ),
        fl(
            PC,
            192,
            168,
            140,
            1,
            53,
            "UDP",
            "router-dns",
            "dns",
            0.01,
            "lan",
            false,
            0.98,
            0.3,
        ),
        fl(
            PC,
            162,
            125,
            70,
            20,
            443,
            "TCP",
            "dropbox.com",
            "file-transfer",
            0.4,
            "local",
            false,
            0.93,
            1.7,
        ),
        // iPhone
        fl(
            IPHONE,
            157,
            240,
            3,
            55,
            443,
            "TCP",
            "instagram.com",
            "web",
            0.9,
            "inbound",
            false,
            0.95,
            0.5,
        ),
        fl(
            IPHONE,
            17,
            253,
            140,
            1,
            443,
            "TCP",
            "apple.com",
            "web",
            0.3,
            "inbound",
            false,
            0.96,
            1.5,
        ),
        fl(
            IPHONE,
            31,
            13,
            68,
            10,
            443,
            "TCP",
            "whatsapp.net",
            "chat",
            0.2,
            "inbound",
            false,
            0.94,
            2.7,
        ),
        fl(
            IPHONE,
            23,
            44,
            195,
            8,
            443,
            "TCP",
            "tiktok.com",
            "streaming",
            0.5,
            "inbound",
            false,
            0.9,
            3.3,
        ),
        fl(
            IPHONE,
            17,
            253,
            140,
            2,
            443,
            "TCP",
            "icloud.com",
            "web",
            0.15,
            "inbound",
            false,
            0.95,
            1.0,
        ),
        // Pixel
        fl(
            PIXEL,
            142,
            250,
            74,
            100,
            443,
            "TCP",
            "google.com",
            "web",
            0.4,
            "inbound",
            false,
            0.96,
            0.8,
        ),
        fl(
            PIXEL,
            142,
            250,
            74,
            101,
            443,
            "TCP",
            "googlevideo.com",
            "streaming",
            0.8,
            "inbound",
            false,
            0.94,
            2.0,
        ),
        fl(
            PIXEL,
            142,
            250,
            74,
            102,
            443,
            "TCP",
            "android.clients.google.com",
            "web",
            0.15,
            "inbound",
            false,
            0.91,
            2.5,
        ),
        fl(
            PIXEL,
            192,
            168,
            140,
            1,
            53,
            "UDP",
            "router-dns",
            "dns",
            0.01,
            "lan",
            false,
            0.98,
            0.15,
        ),
        // PS5
        fl(
            PS5,
            104,
            40,
            150,
            20,
            443,
            "TCP",
            "playstation.net",
            "gaming",
            2.8,
            "inbound",
            false,
            0.95,
            0.6,
        ),
        fl(
            PS5,
            104,
            40,
            150,
            21,
            3074,
            "UDP",
            "psn-voice.sony.com",
            "voip",
            0.5,
            "inbound",
            false,
            0.89,
            1.3,
        ),
        fl(
            PS5,
            203,
            0,
            113,
            7,
            6881,
            "UDP",
            "tracker.p2p.example",
            "p2p",
            0.6,
            "outbound",
            false,
            0.79,
            2.1,
        ),
        fl(
            PS5,
            104,
            40,
            150,
            22,
            443,
            "TCP",
            "playstation.net",
            "gaming",
            0.8,
            "inbound",
            false,
            0.94,
            1.0,
        ),
        // diskstation
        fl(
            NAS,
            203,
            0,
            113,
            9,
            443,
            "TCP",
            "backup.example",
            "file-transfer",
            1.6,
            "inbound",
            false,
            0.94,
            0.35,
        ),
        fl(
            NAS,
            192,
            168,
            140,
            42,
            445,
            "TCP",
            "workstation-smb",
            "file-transfer",
            0.2,
            "lan",
            false,
            0.93,
            1.2,
        ),
        fl(
            NAS,
            104,
            18,
            34,
            12,
            443,
            "TCP",
            "update.synology.com",
            "web",
            0.1,
            "inbound",
            false,
            0.92,
            2.3,
        ),
        // esp-plug-01
        fl(
            ESP,
            203,
            0,
            113,
            14,
            1883,
            "TCP",
            "mqtt.iot-cloud.example",
            "iot",
            0.05,
            "outbound",
            false,
            0.92,
            0.25,
        ),
        fl(
            ESP,
            192,
            168,
            140,
            1,
            53,
            "UDP",
            "router-dns",
            "dns",
            0.005,
            "lan",
            false,
            0.98,
            1.8,
        ),
        // front-door-cam
        fl(
            CAM,
            203,
            0,
            113,
            16,
            443,
            "TCP",
            "cam-cloud.example",
            "remote",
            0.8,
            "outbound",
            false,
            0.9,
            0.45,
        ),
        // IPC-001 — compromised camera
        fl(
            IPC,
            203,
            0,
            113,
            20,
            443,
            "TCP",
            "dropzone.example",
            "file-transfer",
            5.4,
            "outbound",
            false,
            0.88,
            0.1,
        ),
        fl(
            IPC,
            203,
            0,
            113,
            21,
            53,
            "UDP",
            "a7f3.tunnel.example",
            "dns",
            0.18,
            "outbound",
            false,
            0.86,
            0.55,
        ),
        fl(
            IPC,
            192,
            168,
            140,
            23,
            22,
            "TCP",
            "LivingRoomTV:22",
            "scanning",
            0.02,
            "lan",
            true,
            0.99,
            1.1,
        ),
        fl(
            IPC,
            192,
            168,
            140,
            42,
            80,
            "TCP",
            "panda-workstation:80",
            "scanning",
            0.02,
            "lan",
            true,
            0.99,
            1.6,
        ),
        fl(
            IPC,
            192,
            168,
            140,
            95,
            161,
            "TCP",
            "HP-LaserJet:161",
            "scanning",
            0.02,
            "lan",
            true,
            0.99,
            2.2,
        ),
        fl(
            IPC,
            45,
            33,
            12,
            88,
            4444,
            "TCP",
            "45.33.12.88:4444",
            "remote",
            0.3,
            "outbound",
            false,
            0.84,
            0.85 + PI * 0.1,
        ),
    ]
}

fn flow_rate(base: f32, t: f32, phase: f32) -> f32 {
    let wave = 0.87 + 0.14 * (t * 0.55 + phase).sin() + 0.05 * (t * 1.7 + phase * 2.3).sin();
    let p = (t * 0.09 + phase * 0.37).sin().max(0.0);
    let spike = 0.75 * p.powi(24);
    (base * (wave + spike)).max(0.0)
}

pub struct PreviewBackend {
    base_unix: f64,
    started: Instant,
    scan_started: Mutex<Option<f64>>,
    tracker: Mutex<np_core::patterns::PatternTracker>,
}

impl Default for PreviewBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl PreviewBackend {
    pub fn new() -> Self {
        let base_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(1_700_000_000.0);
        Self {
            base_unix,
            started: Instant::now(),
            scan_started: Mutex::new(None),
            tracker: Mutex::new(np_core::patterns::PatternTracker::new()),
        }
    }

    fn elapsed(&self) -> f64 {
        self.started.elapsed().as_secs_f64()
    }
}

impl Backend for PreviewBackend {
    fn scan_busy_signal(&self) -> bool {
        let elapsed = self.elapsed();
        let guard = self.scan_started.lock().unwrap_or_else(|e| e.into_inner());
        matches!(*guard, Some(s) if elapsed - s < 4.2)
    }

    fn snapshot(&self) -> Snapshot {
        let elapsed = self.elapsed();
        let now = self.base_unix + elapsed;
        let started = self.base_unix - 1830.0;
        // Warm-up offset ensures full 120s traffic/device histories oscillate naturally from frame 0.
        let sim_t = elapsed + 240.0;

        // Scan state
        let scan_start = *self.scan_started.lock().unwrap_or_else(|e| e.into_inner());
        let (
            scan_running,
            scan_state,
            scan_started_unix,
            scan_finished_unix,
            scan_dur,
            hosts_found,
            scan_status,
        ) = match scan_start {
            Some(s) if elapsed - s < 4.2 => {
                let frac = ((elapsed - s) / 4.2).clamp(0.0, 1.0);
                (
                    true,
                    "scanning",
                    self.base_unix + s,
                    None,
                    ((elapsed - s) * 1000.0) as u64,
                    (frac * 12.0).floor() as u32,
                    format!(
                        "Scanning 192.168.140.0/24 — probing 64 hosts ({}/64)",
                        (frac * 64.0).floor() as u32
                    ),
                )
            }
            Some(s) => (
                false,
                "done",
                self.base_unix + s,
                Some(self.base_unix + s + 4.2),
                4200,
                12,
                "Scan complete — 12 hosts on 192.168.140.0/24".to_owned(),
            ),
            None => (
                false,
                "done",
                self.base_unix - 420.0,
                Some(self.base_unix - 408.0),
                12_400,
                12,
                "Last scan finished — 12 hosts on 192.168.140.0/24".to_owned(),
            ),
        };

        let flows_def = flow_defs();
        let defs = device_defs();

        // Current flow rates
        let mut flow_rates: Vec<f32> = flows_def
            .iter()
            .map(|f| flow_rate(f.rate, sim_t as f32, f.phase))
            .collect();

        let mut flows: Vec<FlowView> = Vec::with_capacity(flows_def.len());
        let mut bytes_down_by_dev: HashMap<Ipv4Addr, u64> = HashMap::new();
        let mut bytes_up_by_dev: HashMap<Ipv4Addr, u64> = HashMap::new();
        let mut peer_sets: HashMap<Ipv4Addr, Vec<Ipv4Addr>> = HashMap::new();
        let mut flow_count_by_dev: HashMap<Ipv4Addr, u32> = HashMap::new();

        for (idx, (fd, rate)) in flows_def.iter().zip(flow_rates.iter_mut()).enumerate() {
            let id = 1001 + idx as u64;
            let dev_local = fd.dev == PC;
            let (src_ip, dst_ip, src_port, dst_port) = match fd.dir {
                "inbound" => (fd.peer, fd.dev, 443, fd.port),
                _ => (
                    fd.dev,
                    fd.peer,
                    41_000 + (idx as u16 * 37) % 20_000,
                    fd.port,
                ),
            };
            let session_secs = 90.0
                + ((id * 37) % 520) as f64
                + if fd.class == "file-transfer" && fd.dev == IPC {
                    0.0
                } else {
                    60.0
                };
            let wave_ratio = if fd.rate > 0.0 { *rate / fd.rate } else { 1.0 };
            let bytes_f =
                fd.rate as f64 * 125_000.0 * session_secs * (0.7 + 0.3 * wave_ratio as f64)
                    + elapsed * fd.rate as f64 * 125_000.0 * 0.08;
            let bytes = bytes_f.max(64.0) as u64;
            let pkt_size = match fd.class {
                "scanning" => 64.0,
                "dns" | "gaming" | "voip" | "p2p" => 220.0,
                _ => 980.0,
            };
            let packets = (bytes as f64 / pkt_size).max(1.0) as u64;
            let fwd_packets = if fd.dir == "inbound" {
                (packets / 4).max(1)
            } else {
                (packets * 3 / 4).max(1)
            };
            let rev_packets = packets.saturating_sub(fwd_packets);
            let peer_label = fd.label.to_owned();
            flows.push(FlowView {
                id,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                proto: fd.proto.to_owned(),
                device_ip: fd.dev,
                device_name: device_name(fd.dev).to_owned(),
                peer_ip: fd.peer,
                peer_port: fd.port,
                peer_label: if fd.scan || fd.class == "dns" || fd.dev == PC && fd.dir == "lan" {
                    String::new()
                } else {
                    peer_label.clone()
                },
                class_id: class_id(fd.class),
                class_label: fd.class.to_owned(),
                confidence: fd.conf,
                packets,
                bytes,
                fwd_packets,
                rev_packets,
                rate_mbps: *rate,
                first_seen: started + 30.0 + (idx as f64 * 7.0) % 600.0,
                last_seen: now - 0.1 - ((idx % 4) as f64) * 0.2,
                direction: fd.dir.to_owned(),
                sni_host: if fd.tls && !fd.scan {
                    Some(peer_label.clone())
                } else {
                    None
                },
                http_host: if fd.http && !fd.scan {
                    Some(peer_label.clone())
                } else {
                    None
                },
                dns_name: if fd.dns {
                    Some(peer_label.clone())
                } else {
                    None
                },
                tls_version: if fd.tls && !fd.scan {
                    if fd.dev == IPC {
                        Some("TLS 1.0".to_owned())
                    } else if idx % 3 == 0 {
                        Some("TLS 1.2".to_owned())
                    } else {
                        Some("TLS 1.3".to_owned())
                    }
                } else {
                    None
                },
                tcp_flags: if fd.scan {
                    0x02
                } else if fd.proto == "TCP" {
                    0x18
                } else {
                    0
                },
                scan_like: fd.scan,
                own_scan: fd.scan && fd.dev == PC,
                service_owner: np_core::patterns::identify_service(&peer_label)
                    .map(|s| s.owner.to_owned()),
                service_role: np_core::patterns::identify_service(&peer_label)
                    .map(|s| s.role.to_owned()),
                tls_cipher: if fd.tls && !fd.scan {
                    Some(if fd.dev == IPC {
                        "AES128-CBC-SHA (RSA)".to_owned()
                    } else if idx % 3 == 0 {
                        "ECDHE-RSA-AES128-GCM-SHA256".to_owned()
                    } else {
                        "TLS_AES_128_GCM_SHA256".to_owned()
                    })
                } else {
                    None
                },
                rtt_ms: if fd.proto == "TCP" && !fd.scan {
                    Some((4.5 + (idx as f32 * 3.7) % 38.0 + if fd.dev == IPC { 22.0 } else { 0.0 }).max(1.2))
                } else {
                    None
                },
                retransmits: if fd.proto == "TCP" && !fd.scan && (fd.dev == IPC || idx % 5 == 0) {
                    2 + (idx as u32 % 5)
                } else {
                    0
                },
                zero_window: if fd.dev == IPC && fd.class == "file-transfer" { 2 } else { 0 },
                rhythm: if fd.scan {
                    "probe"
                } else if fd.class == "iot" || (fd.dev == IPC && fd.port == 4444) {
                    "beacon"
                } else if fd.class == "streaming" || *rate >= 1.2 {
                    "streaming"
                } else if fd.dev == JOE_ASUS && peer_label.contains("apple.com") {
                    "periodic"
                } else if fd.class == "dns" || fd.class == "chat" {
                    "bursty"
                } else {
                    "interactive"
                }
                .to_owned(),
            });

            // device byte attribution
            let down_share = defs
                .iter()
                .find(|d| d.ip == fd.dev)
                .map(|d| d.down_share)
                .unwrap_or(0.75);
            let total_bytes = bytes;
            let down_bytes = (total_bytes as f64 * down_share as f64) as u64;
            let up_bytes = total_bytes.saturating_sub(down_bytes);
            *bytes_down_by_dev.entry(fd.dev).or_insert(0) += down_bytes;
            *bytes_up_by_dev.entry(fd.dev).or_insert(0) += up_bytes;
            if !fd.scan {
                let peers = peer_sets.entry(fd.dev).or_default();
                if !peers.contains(&fd.peer) {
                    peers.push(fd.peer);
                }
            }
            *flow_count_by_dev.entry(fd.dev).or_insert(0) += 1;
            let _ = dev_local;
        }

        // Per-device current rate derived from flows (or idle rate)
        let device_rate_at = |dev_ip: Ipv4Addr, t: f32, down_share: f32, idle: f32| -> (f32, f32) {
            let mut total = 0.0f32;
            for fd in &flows_def {
                if fd.dev == dev_ip {
                    total += flow_rate(fd.rate, t, fd.phase);
                }
            }
            total += idle * (0.75 + 0.25 * (t * 0.9 + dev_ip.octets()[3] as f32).sin());
            (total * down_share, total * (1.0 - down_share))
        };

        // Risk trajectory: a deterministic recent ramp for flagged devices,
        // gentle drift for healthy ones, sampled every 5 seconds.
        let risk_at = |d: &DeviceDef, t: f32| -> f32 {
            let phase = d.ip.octets()[3] as f32;
            let wave = 0.8 * (t * 0.13 + phase).sin();
            if d.risk >= 70.0 {
                let ramp = ((t - (sim_t as f32 - 150.0)) / 150.0).clamp(0.0, 1.0);
                (26.0 + (d.risk - 26.0) * ramp + wave * 0.4).clamp(0.0, 100.0)
            } else if d.risk >= 45.0 {
                let ramp = ((t - (sim_t as f32 - 120.0)) / 120.0).clamp(0.0, 1.0);
                ((d.risk - 14.0) + 14.0 * ramp + wave).clamp(0.0, 100.0)
            } else {
                (d.risk + wave).clamp(0.0, 100.0)
            }
        };

        // Build devices
        let mut devices: Vec<Device> = defs
            .iter()
            .map(|d| {
                let (down_now, up_now) =
                    device_rate_at(d.ip, sim_t as f32, d.down_share, d.idle_rate);
                let mut bw_down = Vec::with_capacity(60);
                let mut bw_up = Vec::with_capacity(60);
                for i in 0..60 {
                    let t = (sim_t - (59 - i) as f64).max(0.0) as f32;
                    let (dn, up) = device_rate_at(d.ip, t, d.down_share, d.idle_rate);
                    bw_down.push(dn);
                    bw_up.push(up);
                }
                let bytes_down = bytes_down_by_dev.get(&d.ip).copied().unwrap_or(0);
                let bytes_up = bytes_up_by_dev.get(&d.ip).copied().unwrap_or(0);
                let first_seen = started + 20.0 + (d.ip.octets()[3] as f64) * 4.0;
                let last_seen = now - 0.5 - (d.ip.octets()[3] % 5) as f64 * 0.4;
                let finding_ids = finding_ids_for(d.ip);
                let risk_now = risk_at(d, sim_t as f32);
                let risk_delta = risk_now - risk_at(d, sim_t as f32 - 5.0);
                let risk_history: Vec<f32> = (0..60)
                    .map(|i| risk_at(d, sim_t as f32 - (59 - i) as f32 * 5.0))
                    .collect();
                Device {
                    ip: d.ip,
                    mac: Some(d.mac.to_owned()),
                    vendor: Some(d.vendor.to_owned()),
                    hostname: Some(d.hostname.to_owned()),
                    display_name: d.display_name.to_owned(),
                    is_gateway: d.is_gateway,
                    is_local: d.is_local,
                    online: true,
                    device_type: d.device_type.to_owned(),
                    type_confidence: d.type_conf,
                    type_probs: d
                        .type_probs
                        .iter()
                        .map(|(l, p)| (l.to_string(), *p))
                        .collect(),
                    evidence: d.evidence.iter().map(|e| e.to_string()).collect(),
                    open_ports: d.open_ports.to_vec(),
                    services: d.services.iter().map(|s| s.to_string()).collect(),
                    discovered_by: d.discovered_by.iter().map(|s| s.to_string()).collect(),
                    first_seen,
                    last_seen,
                    bytes_down,
                    bytes_up,
                    down_mbps: down_now,
                    up_mbps: up_now,
                    bandwidth_down: bw_down,
                    bandwidth_up: bw_up,
                    active_flows: flow_count_by_dev.get(&d.ip).copied().unwrap_or(0),
                    unique_peers: peer_sets.get(&d.ip).map(|v| v.len() as u32).unwrap_or(0),
                    risk: risk_now,
                    risk_level: RiskLevel::from_score(risk_now),
                    risk_delta,
                    risk_history,
                    anomaly: (d.anomaly
                        + 0.03 * (sim_t as f32 * 0.4 + d.ip.octets()[3] as f32).sin())
                    .clamp(0.0, 1.0),
                    anomaly_peak: d.anomaly_peak,
                    finding_ids,
                    top_finding: top_finding_for(d.ip),
                    recommendation: d.recommendation.map(|r| r.to_owned()),
                    owner_hint: np_core::patterns::owner_hint_from_hostname(Some(d.hostname)),
                    dominant_rhythm: flows
                        .iter()
                        .find(|f| f.device_ip == d.ip && !f.rhythm.is_empty())
                        .map(|f| f.rhythm.clone()),
                }
            })
            .collect();

        devices.sort_by(|a, b| {
            b.risk
                .partial_cmp(&a.risk)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| {
                    (b.down_mbps + b.up_mbps)
                        .partial_cmp(&(a.down_mbps + a.up_mbps))
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
        });

        // Traffic history built from all flows per sample (10-minute / 600s window)
        let mut traffic_history: Vec<TrafficSample> = Vec::with_capacity(600);
        for i in 0..600 {
            let t = (sim_t + 600.0 - (599 - i) as f64) as f32;
            let mut down = 0.0f32;
            let mut up = 0.0f32;
            let mut pps_acc = 0.0f32;
            for (fd, _) in flows_def.iter().zip(flow_rates.iter()) {
                let r = flow_rate(fd.rate, t, fd.phase);
                match fd.dir {
                    "inbound" => down += r,
                    "outbound" => up += r,
                    "lan" => {
                        down += r * 0.5;
                        up += r * 0.5;
                    }
                    _ => {
                        // local PC traffic split by the device profile
                        down += r * 0.78;
                        up += r * 0.22;
                    }
                }
                let pkt = if fd.proto == "UDP" { 420.0 } else { 980.0 };
                pps_acc += r * 125_000.0 / pkt;
            }
            // Small always-on background noise keeps the chart alive.
            down += 0.35 + 0.10 * (t * 0.8).sin();
            up += 0.12;
            traffic_history.push(TrafficSample {
                t: now - (599 - i) as f64,
                down_mbps: down,
                up_mbps: up,
                pps: pps_acc + 120.0,
            });
        }
        let cur_down = traffic_history.last().map(|s| s.down_mbps).unwrap_or(0.0);
        let cur_up = traffic_history.last().map(|s| s.up_mbps).unwrap_or(0.0);

        // Class totals from current flows
        let mut class_map: HashMap<&'static str, (u64, u64, f32)> = HashMap::new();
        for (fd, rate) in flows_def.iter().zip(flow_rates.iter()) {
            let entry = class_map.entry(fd.class).or_insert((0, 0, 0.0));
            // Accumulate bytes from the matching built flow (same index) via id lookup below.
            entry.1 += 1;
            entry.2 += *rate;
        }
        for f in &flows {
            let label = legacy_label(f.class_id);
            let entry = class_map.entry(label).or_insert((0, 0, 0.0));
            entry.0 += f.bytes;
        }
        let mut class_totals: Vec<ClassTotal> = class_map
            .into_iter()
            .map(|(label, (bytes, flows_n, rate))| ClassTotal {
                class_id: class_id(label),
                label: label.to_owned(),
                bytes,
                flows: flows_n,
                rate_mbps: rate,
            })
            .collect();
        class_totals.sort_by(|a, b| {
            b.rate_mbps
                .partial_cmp(&a.rate_mbps)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.bytes.cmp(&a.bytes))
        });

        // Findings
        let findings = build_findings(now, started);
        let resolved_findings = build_resolved_findings(now, started);
        let recs = build_recommendations();

        let devs_online = devices.iter().filter(|d| d.online).count();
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
        let findings_high = findings.iter().filter(|f| f.severity.rank() >= 3).count();
        let findings_total = findings.len();
        let flow_packets_sum: u64 = flows.iter().map(|f| f.packets).sum();
        let packets: u64 = flow_packets_sum.max(182_450 + (elapsed * 240.0) as u64);
        let dev_bytes_sum: u64 = devices
            .iter()
            .map(|d| d.bytes_down.saturating_add(d.bytes_up))
            .sum();
        let bytes_total: u64 = dev_bytes_sum.max(214_870_000 + (elapsed * 2_600_000.0) as u64);

        let flow_infers = 18_400u64 + (elapsed * 46.0) as u64;
        let flow_infer_ns = flow_infers * 1_350 + 27_000;
        let ml = MlInfo {
            version: "np-ml 0.1.0".to_owned(),
            flow_trees: 64,
            device_trees: 24,
            flow_train_acc: 0.964,
            device_train_acc: 0.918,
            simd_enabled: true,
            flow_infers,
            flow_infer_ns,
            device_infers: 412 + (elapsed * 1.2) as u64,
            online_updates: 37 + (elapsed * 0.3) as u64,
            anomaly_updates: 1_120 + (elapsed * 2.0) as u64,
            weak_labels: 284,
        };

        let events = build_events(now);

        let capture = CaptureInfo {
            mode: "demo".to_owned(),
            iface: Some("wlan0".to_owned()),
            link: "synthetic".to_owned(),
            running: true,
            error: None,
            packets,
            bytes: bytes_total,
            dropped: 0,
            packet_rate: 2_360.0 + 180.0 * (sim_t as f32 * 0.7).sin(),
            mbps: cur_down + cur_up,
        };

        let scan = ScanSummary {
            running: scan_running,
            started_unix: scan_started_unix,
            finished_unix: scan_finished_unix,
            duration_ms: scan_dur,
            subnets: vec!["192.168.140.0/24".to_owned()],
            hosts_found,
            notes: vec![
                "Gateway 192.168.140.1 answered ARP and ICMP.".to_owned(),
                "SSDP + mDNS identified the TV, printer and NAS.".to_owned(),
                "TCP connect probes found 4 open ports on IPC-001.".to_owned(),
            ],
            last_error: None,
            state: scan_state.to_owned(),
        };

        let frequency_buckets = np_core::patterns::build_frequency_buckets(&flows);
        let mut class_history: Vec<ClassHistorySample> = Vec::with_capacity(600);
        let top_classes: Vec<&ClassTotal> = class_totals.iter().take(6).collect();
        for i in 0..600 {
            let t = now - (599 - i) as f64;
            let phase = sim_t + i as f64 * 0.22;
            let classes = top_classes
                .iter()
                .enumerate()
                .map(|(k, c)| {
                    let wave = 0.78 + 0.22 * (phase * (0.6 + k as f64 * 0.17) + k as f64).sin();
                    (c.label.clone(), (c.rate_mbps * wave as f32).max(0.0))
                })
                .collect();
            class_history.push(ClassHistorySample { t, classes });
        }
        let interfaces = vec![
            InterfaceStat {
                name: "wlan0".to_owned(),
                operstate: "up".to_owned(),
                is_up: true,
                is_loopback: false,
                is_wireless: true,
                mac: Some("54:e1:ad:41:90:2a".to_owned()),
                ipv4: vec!["192.168.140.42/24".to_owned()],
                ipv6: vec!["fe80::56e1:adff:fe41:902a/64".to_owned()],
                mtu: Some(1500),
                speed_mbps: Some(866),
                link_type: "wifi".to_owned(),
                driver: Some("iwlwifi".to_owned()),
                rx_bytes: bytes_total * 7 / 10,
                tx_bytes: bytes_total * 3 / 10,
                rx_packets: packets * 7 / 10,
                tx_packets: packets * 3 / 10,
                rx_dropped: 12,
                tx_dropped: 0,
                rx_errors: 0,
                tx_errors: 0,
                visibility_note: "Demo capture (simulated). Live Wi-Fi only observes broadcast/multicast and local-host traffic without monitor mode.".to_owned(),
                rx_mbps: cur_down,
                tx_mbps: cur_up,
                drops_delta: if (sim_t as u64).is_multiple_of(9) { 2 } else { 0 },
                errors_delta: 0,
                history: (0..120)
                    .map(|i| {
                        let src = traffic_history.get(traffic_history.len().saturating_sub(120) + i);
                        InterfaceSample {
                            t: now - (119 - i) as f64,
                            rx_mbps: src.map(|s| s.down_mbps).unwrap_or(cur_down),
                            tx_mbps: src.map(|s| s.up_mbps).unwrap_or(cur_up),
                            drops_delta: if i % 17 == 0 { 1 } else { 0 },
                            errors_delta: 0,
                        }
                    })
                    .collect(),
            },
            InterfaceStat {
                name: "eth0".to_owned(),
                operstate: "down".to_owned(),
                is_up: false,
                is_loopback: false,
                is_wireless: false,
                mac: Some("54:e1:ad:41:90:2b".to_owned()),
                ipv4: Vec::new(),
                ipv6: Vec::new(),
                mtu: Some(1500),
                speed_mbps: None,
                link_type: "ethernet".to_owned(),
                driver: Some("r8169".to_owned()),
                rx_bytes: 0,
                tx_bytes: 0,
                rx_packets: 0,
                tx_packets: 0,
                rx_dropped: 0,
                tx_dropped: 0,
                rx_errors: 0,
                tx_errors: 0,
                visibility_note: "Link down — no carrier.".to_owned(),
                rx_mbps: 0.0,
                tx_mbps: 0.0,
                drops_delta: 0,
                errors_delta: 0,
                history: Vec::new(),
            },
        ];
        let dev_ctxs: Vec<np_core::patterns::DeviceContext> = devices
            .iter()
            .map(|d| np_core::patterns::DeviceContext {
                ip: d.ip,
                name: d.display_name.clone(),
                device_type: d.device_type.clone(),
                owner_hint: d.owner_hint.clone(),
                is_local: d.is_local,
            })
            .collect();
        let mut tracker = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
        let mut patterns = tracker.build_patterns(
            now,
            &dev_ctxs,
            &flows,
            &findings,
            &interfaces,
            "demo",
            Some("wlan0"),
        );
        // Seed smooth 24-point historical rate trends in demo mode so pattern sparklines are populated immediately.
        for (pidx, pat) in patterns.iter_mut().enumerate() {
            if pat.trend.len() < 16 {
                let base = pat.rate_mbps.max(0.08);
                let phase = pidx as f32 * 0.73;
                pat.trend = (0..24)
                    .map(|k| {
                        let u = (sim_t as f32 - (23 - k) as f32 * 4.0) * 0.14 + phase;
                        let mod_wave = match pat.rhythm.as_str() {
                            "streaming" => 0.86 + 0.14 * u.sin() + 0.06 * (u * 2.1).cos(),
                            "periodic" | "beacon" => 0.72 + 0.28 * (u * 1.6).sin().abs(),
                            "bursty" => 0.45 + 0.55 * (0.5 + 0.5 * (u * 1.9).sin()).powi(2),
                            _ => 0.65 + 0.35 * (0.5 + 0.5 * u.sin()),
                        };
                        (base * mod_wave).max(0.02)
                    })
                    .collect();
            }
        }
        drop(tracker);

        let (transport, dns, tls, lan_matrix, ipv6, probes, autonomous) =
            build_demo_telemetry(now, started, sim_t, elapsed, &devices, &flows, &traffic_history);
        let total_devices = devices.len();
        let total_flows = flows.len();
        Snapshot {
            now,
            started,
            version: np_core::VERSION.to_owned(),
            capture,
            scan,
            devices,
            flows,
            findings,
            resolved_findings,
            recommendations: recs,
            traffic_history,
            class_totals,
            totals: Totals {
                devices: total_devices,
                online: devs_online,
                flows_active: total_flows as u32,
                flows_total: total_flows as u64 + 168,
                bytes_total,
                down_mbps: cur_down,
                up_mbps: cur_up,
                packets,
                risk_critical,
                risk_suspicious,
                risk_watch,
                risk_ok,
                findings_high,
                findings_total,
                ipv6_packets: 14_280 + (elapsed * 18.0) as u64,
                ipv6_bytes: 18_420_000 + (elapsed * 210_000.0) as u64,
            },
            ml,
            events,
            simulated: true,
            status_line: scan_status,
            patterns,
            class_history,
            frequency_buckets,
            interfaces,
            transport,
            dns,
            tls,
            lan_matrix,
            ipv6,
            probes,
            autonomous,
        }
    }

    fn request_scan(&self) {
        let elapsed = self.elapsed();
        let mut guard = self.scan_started.lock().unwrap_or_else(|e| e.into_inner());
        let running = matches!(*guard, Some(s) if elapsed - s < 4.2);
        if !running {
            *guard = Some(elapsed);
        }
    }

    fn request_scan_cancel(&self) {
        let elapsed = self.elapsed();
        let mut guard = self.scan_started.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(*guard, Some(s) if elapsed - s < 4.2) {
            // End the simulated scan immediately; the elapsed clamp keeps the
            // completed state deterministic.
            *guard = Some(elapsed - 4.3);
        }
    }
}

fn finding_ids_for(dev: Ipv4Addr) -> Vec<String> {
    match dev {
        IPC => vec![
            "scan:192.168.140.201".to_owned(),
            "dns:192.168.140.201".to_owned(),
            "exfil:192.168.140.201".to_owned(),
            "exposure:192.168.140.201".to_owned(),
        ],
        HP => vec!["device:192.168.140.95".to_owned()],
        _ => Vec::new(),
    }
}

fn top_finding_for(dev: Ipv4Addr) -> Option<String> {
    match dev {
        IPC => Some("Large upload to dropzone.example".to_owned()),
        HP => Some("Default SNMP community enabled".to_owned()),
        _ => None,
    }
}

fn build_findings(now: f64, started: f64) -> Vec<Finding> {
    vec![
        Finding {
            id: "exfil:192.168.140.201".to_owned(),
            severity: Severity::Critical,
            category: "exfil".to_owned(),
            title: "Large upload from IPC-001 to dropzone.example".to_owned(),
            device_ip: Some(IPC),
            device_name: "IPC-001".to_owned(),
            detail: "62.4 MB uploaded in 4 minutes (5.4 Mbps sustained) to file-sharing host dropzone.example."
                .to_owned(),
            meaning: "A camera has no reason to upload large files — this looks like recorded data leaving your network."
                .to_owned(),
            advice: "Disconnect IPC-001 from Wi-Fi/Ethernet now and review what was stored or recorded."
                .to_owned(),
            first_seen: started + 1_480.0,
            last_seen: now - 2.0,
            hits: 1,
            resolved_at: None,
        },
        Finding {
            id: "scan:192.168.140.201".to_owned(),
            severity: Severity::High,
            category: "scan".to_owned(),
            title: "Port scan detected from IPC-001".to_owned(),
            device_ip: Some(IPC),
            device_name: "IPC-001".to_owned(),
            detail: "IPC-001 probed 34 ports across 3 LAN hosts in 12 seconds (SYN-only, mostly unanswered)."
                .to_owned(),
            meaning: "This device is actively looking for open services on other machines — compromised cameras often do this to spread."
                .to_owned(),
            advice: "Review IPC-001: check its firmware and admin password, and isolate it from the LAN if it cannot be trusted."
                .to_owned(),
            first_seen: started + 1_200.0,
            last_seen: now - 8.0,
            hits: 3,
            resolved_at: None,
        },
        Finding {
            id: "dns:192.168.140.201".to_owned(),
            severity: Severity::High,
            category: "dns".to_owned(),
            title: "DNS tunneling pattern on IPC-001".to_owned(),
            device_ip: Some(IPC),
            device_name: "IPC-001".to_owned(),
            detail: "412 TXT queries to *.tunnel.example with encoded subdomains in the last 10 minutes."
                .to_owned(),
            meaning: "DNS tunneling hides a command-and-control channel inside normal-looking DNS queries."
                .to_owned(),
            advice: "Review outbound DNS from IoT devices: allow only your resolver, and inspect IPC-001."
                .to_owned(),
            first_seen: started + 900.0,
            last_seen: now - 14.0,
            hits: 412,
            resolved_at: None,
        },
        Finding {
            id: "exposure:192.168.140.201".to_owned(),
            severity: Severity::Medium,
            category: "exposure".to_owned(),
            title: "Telnet open on IPC-001".to_owned(),
            device_ip: Some(IPC),
            device_name: "IPC-001".to_owned(),
            detail: "TCP port 23 accepts connections and presents a Telnet banner on 192.168.140.201."
                .to_owned(),
            meaning: "Telnet is unencrypted; credentials and commands travel in clear text and default passwords are common."
                .to_owned(),
            advice: "Disable Telnet in the camera settings or replace the device if it cannot be disabled."
                .to_owned(),
            first_seen: started + 250.0,
            last_seen: now - 22.0,
            hits: 5,
            resolved_at: None,
        },
        Finding {
            id: "device:192.168.140.95".to_owned(),
            severity: Severity::Low,
            category: "device".to_owned(),
            title: "Default SNMP community on HP-LaserJet".to_owned(),
            device_ip: Some(HP),
            device_name: "HP-LaserJet".to_owned(),
            detail: "UDP port 161 on 192.168.140.95 answers to the default 'public' community string."
                .to_owned(),
            meaning: "SNMP exposes printer details and, on some models, allows configuration changes."
                .to_owned(),
            advice: "Disable SNMP or set a strong community string on the printer."
                .to_owned(),
            first_seen: started + 1_700.0,
            last_seen: now - 45.0,
            hits: 2,
            resolved_at: None,
        },
    ]
}

fn build_resolved_findings(now: f64, started: f64) -> Vec<Finding> {
    vec![Finding {
        id: "beacon:192.168.140.57".to_owned(),
        severity: Severity::Low,
        category: "beacon".to_owned(),
        title: "Periodic connection from iPhone".to_owned(),
        device_ip: Some(IPHONE),
        device_name: "iPhone".to_owned(),
        detail: "iPhone contacted 17.253.144.10 18 times, about every 30 seconds with 4% jitter. The pattern stopped after an app update."
            .to_owned(),
        meaning: "Small, regular outbound connections can be malware checking in, though apps also poll on a schedule."
            .to_owned(),
        advice: "No action needed now — the polling stopped and the destination is an Apple service."
            .to_owned(),
        first_seen: started + 240.0,
        last_seen: now - 480.0,
        hits: 18,
        resolved_at: Some(now - 420.0),
    }]
}

fn build_recommendations() -> Vec<Recommendation> {
    vec![
        Recommendation {
            priority: 0,
            kind: "review".to_owned(),
            severity: Severity::Critical,
            title: "Review IPC-001 now".to_owned(),
            body: "The camera at 192.168.140.201 scanned your LAN, tunnelled DNS and uploaded 62 MB. Disconnect it and check its firmware."
                .to_owned(),
            device_ip: Some(IPC),
            device_name: Some("IPC-001".to_owned()),
        },
        Recommendation {
            priority: 1,
            kind: "review".to_owned(),
            severity: Severity::High,
            title: "Review IPC-001 outbound traffic".to_owned(),
            body: "Restrict IPC-001 to local traffic only — it has no reason to query tunnel.example or reach file-sharing sites."
                .to_owned(),
            device_ip: Some(IPC),
            device_name: Some("IPC-001".to_owned()),
        },
        Recommendation {
            priority: 2,
            kind: "advise".to_owned(),
            severity: Severity::Medium,
            title: "Review Telnet on IPC-001".to_owned(),
            body: "Port 23 is open and exposes an unencrypted login. Turn it off, or replace the camera if the option is missing."
                .to_owned(),
            device_ip: Some(IPC),
            device_name: Some("IPC-001".to_owned()),
        },
        Recommendation {
            priority: 3,
            kind: "watch".to_owned(),
            severity: Severity::Medium,
            title: "Review front-door-cam stream".to_owned(),
            body: "The front-door camera streams RTSP without a strong password. Set one and disable cloud access you do not use."
                .to_owned(),
            device_ip: Some(CAM),
            device_name: Some("front-door-cam".to_owned()),
        },
    ]
}

fn build_events(now: f64) -> Vec<EventItem> {
    let mk = |delta: f64,
              kind: &str,
              text: &str,
              severity: Severity,
              device_ip: Option<Ipv4Addr>,
              finding_id: Option<&str>| EventItem {
        t: now - delta,
        kind: kind.to_owned(),
        text: text.to_owned(),
        severity,
        device_ip,
        finding_id: finding_id.map(str::to_owned),
    };
    vec![
        mk(
            2.0,
            "exfil",
            "Large upload from IPC-001 to dropzone.example",
            Severity::Critical,
            Some(IPC),
            Some("exfil:192.168.140.201"),
        ),
        mk(
            8.0,
            "scan",
            "Port scan detected from IPC-001",
            Severity::High,
            Some(IPC),
            Some("scan:192.168.140.201"),
        ),
        mk(
            14.0,
            "exposure",
            "Telnet open on IPC-001",
            Severity::Medium,
            Some(IPC),
            Some("exposure:192.168.140.201"),
        ),
        mk(
            22.0,
            "dns",
            "DNS tunneling pattern on IPC-001",
            Severity::High,
            Some(IPC),
            Some("dns:192.168.140.201"),
        ),
        mk(
            30.0,
            "device",
            "Default SNMP community on HP-LaserJet",
            Severity::Low,
            Some(HP),
            Some("device:192.168.140.95"),
        ),
        mk(
            36.0,
            "streaming",
            "LivingRoomTV started streaming netflix.com",
            Severity::Info,
            Some(TV),
            None,
        ),
        mk(
            52.0,
            "remote",
            "front-door-cam opened a cloud stream",
            Severity::Info,
            Some(CAM),
            None,
        ),
        mk(
            74.0,
            "iot",
            "esp-plug-01 reconnected to MQTT broker",
            Severity::Info,
            Some(ESP),
            None,
        ),
        mk(
            96.0,
            "device",
            "iPhone joined 192.168.140.0/24",
            Severity::Info,
            Some(IPHONE),
            None,
        ),
        mk(
            160.0,
            "scan",
            "Network scan finished — 12 hosts found",
            Severity::Low,
            None,
            None,
        ),
        mk(
            420.0,
            "resolved",
            "Resolved: Periodic connection from iPhone",
            Severity::Low,
            Some(IPHONE),
            Some("beacon:192.168.140.57"),
        ),
    ]
}

fn build_demo_telemetry(
    now: f64,
    started: f64,
    sim_t: f64,
    elapsed: f64,
    devices: &[Device],
    flows: &[FlowView],
    traffic_history: &[TrafficSample],
) -> (
    TransportTelemetry,
    DnsTelemetry,
    TlsTelemetry,
    Vec<LanMatrixEntry>,
    Ipv6Telemetry,
    ProbeHealth,
    AutonomousStatus,
) {
    let dev_names: HashMap<Ipv4Addr, String> = devices
        .iter()
        .map(|d| (d.ip, d.display_name.clone()))
        .collect();
    let tcp_bytes: u64 = flows.iter().filter(|f| f.proto == "TCP").map(|f| f.bytes).sum();
    let udp_bytes: u64 = flows.iter().filter(|f| f.proto == "UDP").map(|f| f.bytes).sum();
    let v6_bytes = 18_420_000 + (elapsed * 210_000.0) as u64;
    let total_l4 = (tcp_bytes + udp_bytes + v6_bytes + 420_000).max(1);
    let l4_protocols = vec![
        ProtoShare {
            label: "TCP".to_owned(),
            packets: 128_400 + (elapsed * 165.0) as u64,
            bytes: tcp_bytes,
            share: (tcp_bytes as f64 / total_l4 as f64) as f32,
        },
        ProtoShare {
            label: "UDP".to_owned(),
            packets: 42_600 + (elapsed * 58.0) as u64,
            bytes: udp_bytes,
            share: (udp_bytes as f64 / total_l4 as f64) as f32,
        },
        ProtoShare {
            label: "ICMPv6".to_owned(),
            packets: 14_280 + (elapsed * 18.0) as u64,
            bytes: v6_bytes,
            share: (v6_bytes as f64 / total_l4 as f64) as f32,
        },
        ProtoShare {
            label: "ICMP".to_owned(),
            packets: 1_170 + (elapsed * 2.0) as u64,
            bytes: 420_000,
            share: (420_000.0 / total_l4 as f64) as f32,
        },
    ];
    let mut port_map: HashMap<(u16, String), (u32, u64, f32)> = HashMap::new();
    let mut dir = DirectionBytes::default();
    for f in flows {
        if f.own_scan {
            continue;
        }
        match f.direction.as_str() {
            "inbound" => dir.inbound += f.bytes,
            "outbound" => dir.outbound += f.bytes,
            "lan" => dir.lan += f.bytes,
            _ => dir.local += f.bytes,
        }
        if f.peer_port != 0 {
            let e = port_map.entry((f.peer_port, f.proto.clone())).or_insert((0, 0, 0.0));
            e.0 += 1;
            e.1 += f.bytes;
            e.2 += f.rate_mbps;
        }
    }
    let mut top_ports: Vec<PortStat> = port_map
        .into_iter()
        .map(|((port, proto), (fcount, bytes, rate_mbps))| PortStat {
            port,
            service: np_core::telemetry::port_service_name(port).to_owned(),
            proto,
            flows: fcount,
            bytes,
            rate_mbps,
        })
        .collect();
    top_ports.sort_by_key(|b| std::cmp::Reverse(b.bytes));
    top_ports.truncate(16);

    let mut t_hist = Vec::with_capacity(600);
    let mut d_hist = Vec::with_capacity(600);
    for i in 0..600 {
        let t = now - (599 - i) as f64;
        let u = (sim_t + i as f64) * 0.08;
        let load = traffic_history.get(i).map(|s| s.down_mbps + s.up_mbps).unwrap_or(18.0);
        let rtt50 = (11.5 + 3.2 * u.sin() as f32 + load * 0.14).max(3.0);
        let rtt95 = (rtt50 * 2.4 + 9.0 + 5.5 * (u * 1.7).cos().abs() as f32).max(rtt50 + 4.0);
        let retx = if i % 11 == 0 { 4 } else if i % 4 == 0 { 2 } else { 1 };
        t_hist.push(TransportSample {
            t,
            syn: 6 + ((u * 2.1).sin().abs() * 14.0) as u32,
            rst: if i % 13 == 0 { 3 } else { (i % 2) as u32 },
            retransmits: retx,
            zero_window: if i % 47 == 0 { 1 } else { 0 },
            rtt_p50_ms: rtt50,
            rtt_p95_ms: rtt95,
        });
        d_hist.push(DnsSample {
            t,
            qps: 4.5 + 3.2 * (u * 1.3).sin().abs() as f32 + if i % 19 == 0 { 4.0 } else { 0.0 },
            nxdomain_rate: if i > 420 { 0.16 + 0.06 * (u * 0.9).sin().abs() as f32 } else { 0.04 },
            latency_p95_ms: 19.0 + 11.0 * (u * 1.1).cos().abs() as f32,
        });
    }
    let transport = TransportTelemetry {
        syn_count: 1_840 + (elapsed * 4.0) as u64,
        syn_ack_count: 1_612 + (elapsed * 3.5) as u64,
        syn_backlog: 14,
        retransmits_total: 412 + (elapsed * 0.6) as u64,
        retransmit_rate: 0.018,
        rst_count: 89 + (elapsed * 0.2) as u64,
        rst_rate_per_min: 7.4,
        zero_window_events: 6,
        rtt_ms_p50: Some(14.2 + 0.6 * (sim_t * 0.3).sin() as f32),
        rtt_ms_p95: Some(42.8 + 2.4 * (sim_t * 0.5).cos() as f32),
        rtt_ms_max: Some(98.4),
        jitter_ms: Some(3.1),
        l4_protocols,
        top_ports,
        direction_bytes: dir,
        history: t_hist,
    };

    let dns = DnsTelemetry {
        queries_total: 4_820 + (elapsed * 6.0) as u64,
        responses_total: 4_786 + (elapsed * 6.0) as u64,
        noerror_count: 4_290 + (elapsed * 5.0) as u64,
        nxdomain_count: 438 + (elapsed * 0.9) as u64,
        servfail_count: 42,
        refused_count: 16,
        error_rate: 0.103,
        latency_ms_p50: Some(9.4),
        latency_ms_p95: Some(28.6),
        qtypes: vec![
            NamedCount { label: "A".to_owned(), count: 2_210, share: 0.459 },
            NamedCount { label: "HTTPS".to_owned(), count: 1_040, share: 0.216 },
            NamedCount { label: "AAAA".to_owned(), count: 810, share: 0.168 },
            NamedCount { label: "TXT".to_owned(), count: 432, share: 0.090 },
            NamedCount { label: "PTR".to_owned(), count: 214, share: 0.044 },
            NamedCount { label: "SRV".to_owned(), count: 114, share: 0.023 },
        ],
        top_domains: vec![
            DomainStat { domain: "a7f3.tunnel.example".to_owned(), queries: 412, nxdomain: 218, avg_entropy: 4.32, last_seen: now - 1.0, service_owner: Some("Unverified external".to_owned()) },
            DomainStat { domain: "netflix.com".to_owned(), queries: 348, nxdomain: 0, avg_entropy: 2.84, last_seen: now - 2.0, service_owner: Some("Netflix".to_owned()) },
            DomainStat { domain: "googlevideo.com".to_owned(), queries: 294, nxdomain: 0, avg_entropy: 3.12, last_seen: now - 1.5, service_owner: Some("Google".to_owned()) },
            DomainStat { domain: "swscan.apple.com".to_owned(), queries: 186, nxdomain: 0, avg_entropy: 3.21, last_seen: now - 8.0, service_owner: Some("Apple".to_owned()) },
            DomainStat { domain: "dropzone.example".to_owned(), queries: 164, nxdomain: 14, avg_entropy: 3.45, last_seen: now - 1.0, service_owner: Some("Unverified external".to_owned()) },
            DomainStat { domain: "cloudflare.net".to_owned(), queries: 152, nxdomain: 0, avg_entropy: 3.05, last_seen: now - 3.0, service_owner: Some("Cloudflare".to_owned()) },
            DomainStat { domain: "playstation.net".to_owned(), queries: 129, nxdomain: 2, avg_entropy: 3.18, last_seen: now - 4.0, service_owner: Some("Sony".to_owned()) },
            DomainStat { domain: "iot-cloud.example".to_owned(), queries: 118, nxdomain: 8, avg_entropy: 3.28, last_seen: now - 5.0, service_owner: Some("IoT Cloud".to_owned()) },
        ],
        top_clients: vec![
            DnsClientStat { ip: IPC, device_name: "IPC-001".to_owned(), queries: 742, nxdomain: 248, txt_queries: 412 },
            DnsClientStat { ip: PC, device_name: "panda-workstation".to_owned(), queries: 680, nxdomain: 24, txt_queries: 8 },
            DnsClientStat { ip: TV, device_name: "LivingRoomTV".to_owned(), queries: 540, nxdomain: 12, txt_queries: 2 },
            DnsClientStat { ip: JOE_ASUS, device_name: "joes-asus-laptop".to_owned(), queries: 492, nxdomain: 18, txt_queries: 6 },
            DnsClientStat { ip: IPHONE, device_name: "iPhone".to_owned(), queries: 415, nxdomain: 9, txt_queries: 4 },
        ],
        history: d_hist,
    };

    let tracker = np_core::telemetry::TelemetryTracker::new();
    let tls = tracker.build_tls(flows, true);
    let mut lan_matrix = tracker.build_lan_matrix(flows, &dev_names);
    if lan_matrix.len() < 4 {
        for (a, b, bytes, rate, port, proto) in [
            (PC, NAS, 48_200_000u64, 2.45f32, 445u16, "TCP"),
            (TV, NAS, 31_400_000, 1.82, 8008, "TCP"),
            (IPC, NAS, 8_420_000, 0.42, 445, "TCP"),
            (JOE_ASUS, HP, 2_180_000, 0.14, 9100, "TCP"),
            (IPC, GW, 1_940_000, 0.19, 53, "UDP"),
        ] {
            if !lan_matrix.iter().any(|e| (e.src_ip == a && e.dst_ip == b) || (e.src_ip == b && e.dst_ip == a)) {
                lan_matrix.push(LanMatrixEntry {
                    src_name: dev_names.get(&a).cloned().unwrap_or_else(|| a.to_string()),
                    dst_name: dev_names.get(&b).cloned().unwrap_or_else(|| b.to_string()),
                    src_ip: a,
                    dst_ip: b,
                    bytes,
                    packets: bytes / 740,
                    rate_mbps: rate,
                    flows: 3,
                    top_port: port,
                    top_proto: proto.to_owned(),
                });
            }
        }
    }

    let ipv6 = Ipv6Telemetry {
        packets: 14_280 + (elapsed * 18.0) as u64,
        bytes: v6_bytes,
        active_hosts: 7,
        active_flows: 6,
        l4_protocols: vec![
            ProtoShare { label: "TCP".to_owned(), packets: 8_410, bytes: v6_bytes * 64 / 100, share: 0.64 },
            ProtoShare { label: "UDP".to_owned(), packets: 4_120, bytes: v6_bytes * 29 / 100, share: 0.29 },
            ProtoShare { label: "ICMPv6".to_owned(), packets: 1_750, bytes: v6_bytes * 7 / 100, share: 0.07 },
        ],
        top_flows: vec![
            Ipv6FlowView { src: "fd14:80a1::42".to_owned(), dst: "2606:4700:4700::1111".to_owned(), src_port: 51422, dst_port: 443, proto: "UDP".to_owned(), packets: 3_420, bytes: 4_820_000, last_seen: now - 0.5 },
            Ipv6FlowView { src: "fd14:80a1::23".to_owned(), dst: "2607:f8b0:4005:80b::200e".to_owned(), src_port: 49210, dst_port: 443, proto: "TCP".to_owned(), packets: 4_810, bytes: 6_940_000, last_seen: now - 0.3 },
            Ipv6FlowView { src: "fd14:80a1::57".to_owned(), dst: "2620:149:a43::10".to_owned(), src_port: 53810, dst_port: 443, proto: "TCP".to_owned(), packets: 2_310, bytes: 3_120_000, last_seen: now - 1.2 },
            Ipv6FlowView { src: "fe80::56e1:adff:fe41:902a".to_owned(), dst: "fe80::1".to_owned(), src_port: 0, dst_port: 0, proto: "ICMPv6".to_owned(), packets: 980, bytes: 118_000, last_seen: now - 2.0 },
        ],
    };

    let probe_hist: Vec<ProbeSample> = (0..60)
        .map(|i| {
            let t = now - (59 - i) as f64 * 15.0;
            let u = (sim_t + i as f64) * 0.25;
            ProbeSample {
                t,
                gateway_rtt_ms: (1.7 + 0.45 * u.sin() as f32).max(0.6),
                dns_rtt_ms: (6.1 + 1.8 * (u * 1.4).cos().abs() as f32).max(2.0),
                loss_pct: 0.0,
            }
        })
        .collect();
    let probes = ProbeHealth {
        gateway_ip: Some(GW),
        gateway_reachable: Some(true),
        gateway_rtt_ms: Some(1.8 + 0.2 * (sim_t * 0.4).sin() as f32),
        gateway_jitter_ms: Some(0.38),
        gateway_loss_pct: 0.0,
        dns_resolvers: vec![ResolverProbe {
            ip: GW,
            reachable: true,
            rtt_ms: Some(6.2),
            loss_pct: 0.0,
            last_ok_unix: Some(now - 2.5),
        }],
        history: probe_hist,
    };

    let cycle_rem = 300u64.saturating_sub((elapsed as u64) % 300);
    let autonomous = AutonomousStatus {
        enabled: true,
        capture_backend: "demo".to_owned(),
        capture_fallback_reason: None,
        auto_scan_interval_secs: 300,
        last_scan_unix: now - 142.0,
        next_scan_in_secs: Some(cycle_rem),
        probe_interval_secs: 15,
        last_probe_unix: Some(now - 2.5),
        watchers_active: 5,
        baseline_samples: 3,
        uptime_secs: (now - started).max(0.0),
    };

    (transport, dns, tls, lan_matrix, ipv6, probes, autonomous)
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_snapshot_is_populated_and_sorted() {
        let backend = PreviewBackend::new();
        let snap = backend.snapshot();
        assert!(snap.simulated);
        assert_eq!(snap.devices.len(), 12);
        assert_eq!(snap.traffic_history.len(), 600);
        assert!(!snap.flows.is_empty());
        assert!(snap.flows.len() >= 25 && snap.flows.len() <= 45);
        assert!(!snap.findings.is_empty());
        assert_eq!(snap.resolved_findings.len(), 1);
        assert!(snap.resolved_findings[0].resolved_at.is_some());
        assert!(snap
            .events
            .iter()
            .any(|e| e.kind == "resolved" && e.finding_id.is_some()));
        assert_eq!(snap.recommendations.len(), 4);
        assert!(!snap.class_totals.is_empty());
        assert!(snap.class_totals.len() >= 10);
        assert!(snap.events.len() >= 8);
        // Devices sorted by risk desc then traffic desc.
        for w in snap.devices.windows(2) {
            assert!(w[0].risk >= w[1].risk);
            if (w[0].risk - w[1].risk).abs() < f32::EPSILON {
                assert!(w[0].down_mbps + w[0].up_mbps >= w[1].down_mbps + w[1].up_mbps - 1e-4);
            }
        }
        let ipc = snap
            .devices
            .iter()
            .find(|d| d.display_name == "IPC-001")
            .expect("IPC-001 present");
        assert_eq!(ipc.risk_level, RiskLevel::Critical);
        assert!(ipc.risk >= 80.0);
        assert!(ipc.open_ports.contains(&23));
        assert_eq!(ipc.finding_ids.len(), 4);
        assert_eq!(ipc.risk_history.len(), 60);
        assert!(ipc.risk_delta > 0.0);
        let local = snap
            .devices
            .iter()
            .find(|d| d.is_local)
            .expect("local device");
        assert_eq!(local.display_name, "panda-workstation");
        assert!(snap.totals.down_mbps > 5.0);
        assert!((snap.totals.down_mbps + snap.totals.up_mbps - snap.capture.mbps).abs() < 1e-3);
        assert_eq!(snap.totals.packets, snap.capture.packets);
        assert_eq!(snap.totals.bytes_total, snap.capture.bytes);
        // ML: µs/infer in sane range
        let us = snap.ml.flow_infer_ns as f64 / snap.ml.flow_infers.max(1) as f64 / 1000.0;
        assert!(us > 0.5 && us < 5.0, "infer latency {us}");
    }

    #[test]
    fn preview_evolves_between_snapshots() {
        let backend = PreviewBackend::new();
        let a = backend.snapshot();
        std::thread::sleep(std::time::Duration::from_millis(110));
        let b = backend.snapshot();
        assert!(b.now > a.now);
        assert!(b.ml.flow_infers > a.ml.flow_infers);
        assert!(b.capture.packets > a.capture.packets);
    }

    #[test]
    fn preview_histories_are_non_flat_and_counts_match() {
        let backend = PreviewBackend::new();
        let snap = backend.snapshot();
        assert_eq!(snap.scan.hosts_found as usize, snap.devices.len());
        assert!(snap.totals.ipv6_packets > 0 && snap.totals.ipv6_bytes > 0);
        let dev_bytes: u64 = snap
            .devices
            .iter()
            .map(|d| d.bytes_down.saturating_add(d.bytes_up))
            .sum();
        let flow_pkts: u64 = snap.flows.iter().map(|f| f.packets).sum();
        assert!(
            snap.totals.packets >= flow_pkts && flow_pkts > 0,
            "session packets ({}) must cover summed flow packets ({flow_pkts})",
            snap.totals.packets
        );
        assert!(
            snap.totals.bytes_total >= dev_bytes && dev_bytes > 0,
            "session bytes_total ({}) must cover summed device traffic ({dev_bytes})",
            snap.totals.bytes_total
        );
        // First 80% of 120s traffic history must not be clamped flat.
        let head: Vec<f32> = snap.traffic_history.iter().take(90).map(|s| s.down_mbps).collect();
        let min_h = head.iter().copied().fold(f32::INFINITY, f32::min);
        let max_h = head.iter().copied().fold(0.0_f32, f32::max);
        assert!(max_h - min_h > 1.0, "traffic history head looked flat: min={min_h} max={max_h}");
        // Device sparklines must oscillate across the full 60s window.
        let tv = snap.devices.iter().find(|d| d.display_name == "LivingRoomTV").expect("TV");
        let dmin = tv.bandwidth_down.iter().take(45).copied().fold(f32::INFINITY, f32::min);
        let dmax = tv.bandwidth_down.iter().take(45).copied().fold(0.0_f32, f32::max);
        assert!(dmax - dmin > 0.3, "device history looked flat: min={dmin} max={dmax}");
        // Every demo pattern starts with a populated rate trend.
        assert!(!snap.patterns.is_empty());
        assert!(snap.patterns.iter().all(|p| p.trend.len() >= 16));
        // Deep telemetry parity for all Dashboards Studio views.
        assert_eq!(snap.traffic_history.len(), 600);
        assert_eq!(snap.class_history.len(), 600);
        assert_eq!(snap.transport.history.len(), 600);
        assert_eq!(snap.dns.history.len(), 600);
        assert!(snap.transport.rtt_ms_p50.is_some());
        assert!(!snap.transport.top_ports.is_empty());
        assert!(!snap.dns.top_domains.is_empty());
        assert!(!snap.tls.versions.is_empty());
        assert!(!snap.lan_matrix.is_empty());
        assert!(!snap.ipv6.top_flows.is_empty());
        assert!(snap.probes.gateway_rtt_ms.is_some());
        assert!(snap.autonomous.enabled);
        assert!(snap.interfaces[0].history.len() == 120);
    }
}
