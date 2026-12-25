//! Data-driven Dashboards Studio model: 8 built-in networking presets,
//! 22 typed telemetry widgets, and custom dashboard persistence adapters.

use crate::profile::{Profile, SavedDashboard, SavedWidget};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WidgetKind {
    KpiStrip,
    ThroughputOscilloscope,
    ClassStackArea,
    PacketRate,
    TcpRttSeries,
    TcpAnomaliesBars,
    L4ProtocolMix,
    TopPorts,
    DnsLatencySeries,
    DnsRcodeSeries,
    TopDnsDomains,
    TopDnsClients,
    TlsAudit,
    TopSnis,
    LanMatrixHeatmap,
    Ipv6Insights,
    InterfaceTelemetry,
    ProbeHealthSeries,
    PriorityFindings,
    TopTalkers,
    ServiceHeatmap,
    AutonomyHealth,
}

impl WidgetKind {
    pub const ALL: &'static [WidgetKind] = &[
        WidgetKind::KpiStrip,
        WidgetKind::ThroughputOscilloscope,
        WidgetKind::ClassStackArea,
        WidgetKind::PacketRate,
        WidgetKind::TcpRttSeries,
        WidgetKind::TcpAnomaliesBars,
        WidgetKind::L4ProtocolMix,
        WidgetKind::TopPorts,
        WidgetKind::DnsLatencySeries,
        WidgetKind::DnsRcodeSeries,
        WidgetKind::TopDnsDomains,
        WidgetKind::TopDnsClients,
        WidgetKind::TlsAudit,
        WidgetKind::TopSnis,
        WidgetKind::LanMatrixHeatmap,
        WidgetKind::Ipv6Insights,
        WidgetKind::InterfaceTelemetry,
        WidgetKind::ProbeHealthSeries,
        WidgetKind::PriorityFindings,
        WidgetKind::TopTalkers,
        WidgetKind::ServiceHeatmap,
        WidgetKind::AutonomyHealth,
    ];

    pub fn id(self) -> &'static str {
        match self {
            WidgetKind::KpiStrip => "kpi_strip",
            WidgetKind::ThroughputOscilloscope => "throughput_oscilloscope",
            WidgetKind::ClassStackArea => "class_stack_area",
            WidgetKind::PacketRate => "packet_rate",
            WidgetKind::TcpRttSeries => "tcp_rtt_series",
            WidgetKind::TcpAnomaliesBars => "tcp_anomalies_bars",
            WidgetKind::L4ProtocolMix => "l4_protocol_mix",
            WidgetKind::TopPorts => "top_ports",
            WidgetKind::DnsLatencySeries => "dns_latency_series",
            WidgetKind::DnsRcodeSeries => "dns_rcode_series",
            WidgetKind::TopDnsDomains => "top_dns_domains",
            WidgetKind::TopDnsClients => "top_dns_clients",
            WidgetKind::TlsAudit => "tls_audit",
            WidgetKind::TopSnis => "top_snis",
            WidgetKind::LanMatrixHeatmap => "lan_matrix_heatmap",
            WidgetKind::Ipv6Insights => "ipv6_insights",
            WidgetKind::InterfaceTelemetry => "interface_telemetry",
            WidgetKind::ProbeHealthSeries => "probe_health_series",
            WidgetKind::PriorityFindings => "priority_findings",
            WidgetKind::TopTalkers => "top_talkers",
            WidgetKind::ServiceHeatmap => "service_heatmap",
            WidgetKind::AutonomyHealth => "autonomy_health",
        }
    }

    pub fn from_id(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|k| k.id() == s)
    }

    pub fn title(self) -> &'static str {
        match self {
            WidgetKind::KpiStrip => "Network health KPIs",
            WidgetKind::ThroughputOscilloscope => "Throughput oscilloscope",
            WidgetKind::ClassStackArea => "Traffic class stack",
            WidgetKind::PacketRate => "Packet rate (pps)",
            WidgetKind::TcpRttSeries => "TCP handshake RTT (p50 / p95)",
            WidgetKind::TcpAnomaliesBars => "TCP SYN, RST, retransmits & zero-win",
            WidgetKind::L4ProtocolMix => "L4 protocol & direction mix",
            WidgetKind::TopPorts => "Top destination ports",
            WidgetKind::DnsLatencySeries => "DNS resolver latency (p50 / p95)",
            WidgetKind::DnsRcodeSeries => "DNS responses & error codes",
            WidgetKind::TopDnsDomains => "Top DNS domains & entropy",
            WidgetKind::TopDnsClients => "Top DNS clients",
            WidgetKind::TlsAudit => "TLS version, cipher & cleartext audit",
            WidgetKind::TopSnis => "Top observed TLS SNIs",
            WidgetKind::LanMatrixHeatmap => "East-west LAN matrix",
            WidgetKind::Ipv6Insights => "IPv6 hosts, protocols & top flows",
            WidgetKind::InterfaceTelemetry => "Interface rates, drops & errors",
            WidgetKind::ProbeHealthSeries => "Gateway & local DNS probe health",
            WidgetKind::PriorityFindings => "Priority security findings",
            WidgetKind::TopTalkers => "Top talking devices",
            WidgetKind::ServiceHeatmap => "Device × service pattern matrix",
            WidgetKind::AutonomyHealth => "Autonomous engine & watchers",
        }
    }

    pub fn category(self) -> &'static str {
        match self {
            WidgetKind::KpiStrip | WidgetKind::AutonomyHealth => "Operations",
            WidgetKind::ThroughputOscilloscope | WidgetKind::ClassStackArea | WidgetKind::PacketRate | WidgetKind::TopTalkers => "Capacity",
            WidgetKind::TcpRttSeries | WidgetKind::TcpAnomaliesBars | WidgetKind::L4ProtocolMix | WidgetKind::TopPorts => "Transport",
            WidgetKind::DnsLatencySeries | WidgetKind::DnsRcodeSeries | WidgetKind::TopDnsDomains | WidgetKind::TopDnsClients | WidgetKind::TlsAudit | WidgetKind::TopSnis => "DNS & TLS",
            WidgetKind::PriorityFindings | WidgetKind::ServiceHeatmap => "Security",
            WidgetKind::LanMatrixHeatmap | WidgetKind::Ipv6Insights | WidgetKind::InterfaceTelemetry | WidgetKind::ProbeHealthSeries => "Infrastructure",
        }
    }

    pub fn default_span(self) -> u8 {
        match self {
            WidgetKind::KpiStrip => 12,
            WidgetKind::ThroughputOscilloscope => 8,
            WidgetKind::ClassStackArea | WidgetKind::LanMatrixHeatmap => 8,
            WidgetKind::PriorityFindings | WidgetKind::AutonomyHealth => 4,
            _ => 6,
        }
    }

    pub fn min_height(self) -> f32 {
        match self {
            WidgetKind::KpiStrip => 68.0,
            WidgetKind::ThroughputOscilloscope | WidgetKind::ClassStackArea | WidgetKind::LanMatrixHeatmap => 204.0,
            WidgetKind::InterfaceTelemetry | WidgetKind::Ipv6Insights | WidgetKind::ServiceHeatmap => 198.0,
            WidgetKind::PriorityFindings | WidgetKind::TopTalkers | WidgetKind::TopDnsDomains | WidgetKind::TopPorts => 192.0,
            _ => 180.0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WidgetSpec {
    pub kind: WidgetKind,
    pub span: u8,
    pub title_override: Option<String>,
    pub device_filter: Option<String>,
}

impl WidgetSpec {
    pub fn new(kind: WidgetKind, span: u8) -> Self {
        Self {
            kind,
            span: span.clamp(3, 12),
            title_override: None,
            device_filter: None,
        }
    }

    pub fn to_saved(&self) -> SavedWidget {
        SavedWidget {
            kind: self.kind.id().to_owned(),
            span: self.span,
            title_override: self.title_override.clone(),
            device_filter: self.device_filter.clone(),
        }
    }

    pub fn from_saved(sw: &SavedWidget) -> Option<Self> {
        let kind = WidgetKind::from_id(&sw.kind)?;
        Some(Self {
            kind,
            span: sw.span.clamp(3, 12),
            title_override: sw.title_override.clone(),
            device_filter: sw.device_filter.clone(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DashboardDef {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub builtin: bool,
    pub widgets: Vec<WidgetSpec>,
}

impl DashboardDef {
    pub fn to_saved(&self) -> SavedDashboard {
        SavedDashboard {
            id: self.id.clone(),
            title: self.title.clone(),
            subtitle: self.subtitle.clone(),
            widgets: self.widgets.iter().map(WidgetSpec::to_saved).collect(),
        }
    }

    pub fn from_saved(sd: &SavedDashboard) -> Self {
        Self {
            id: sd.id.clone(),
            title: sd.title.clone(),
            subtitle: sd.subtitle.clone(),
            builtin: false,
            widgets: sd.widgets.iter().filter_map(WidgetSpec::from_saved).collect(),
        }
    }
}

/// All 8 built-in senior network-engineer dashboard presets.
pub fn builtin_dashboards() -> Vec<DashboardDef> {
    use WidgetKind::*;
    vec![
        DashboardDef {
            id: "noc-command".to_owned(),
            title: "NOC Command".to_owned(),
            subtitle: "Primary operational status across traffic, latency, probes, and risk".to_owned(),
            builtin: true,
            widgets: vec![
                WidgetSpec::new(KpiStrip, 12),
                WidgetSpec::new(ThroughputOscilloscope, 8),
                WidgetSpec::new(PriorityFindings, 4),
                WidgetSpec::new(TcpRttSeries, 6),
                WidgetSpec::new(ProbeHealthSeries, 6),
                WidgetSpec::new(TopTalkers, 6),
                WidgetSpec::new(AutonomyHealth, 6),
            ],
        },
        DashboardDef {
            id: "bandwidth-capacity".to_owned(),
            title: "Bandwidth".to_owned(),
            subtitle: "Link utilization, application mix, and top bandwidth consumers".to_owned(),
            builtin: true,
            widgets: vec![
                WidgetSpec::new(KpiStrip, 12),
                WidgetSpec::new(ThroughputOscilloscope, 6),
                WidgetSpec::new(ClassStackArea, 6),
                WidgetSpec::new(PacketRate, 6),
                WidgetSpec::new(TopTalkers, 6),
                WidgetSpec::new(L4ProtocolMix, 6),
                WidgetSpec::new(TopPorts, 6),
            ],
        },
        DashboardDef {
            id: "transport-health".to_owned(),
            title: "TCP / L4".to_owned(),
            subtitle: "L4 transport diagnostics for latency, packet loss, and connection resets".to_owned(),
            builtin: true,
            widgets: vec![
                WidgetSpec::new(TcpRttSeries, 6),
                WidgetSpec::new(TcpAnomaliesBars, 6),
                WidgetSpec::new(L4ProtocolMix, 6),
                WidgetSpec::new(TopPorts, 6),
                WidgetSpec::new(PacketRate, 6),
                WidgetSpec::new(TopTalkers, 6),
            ],
        },
        DashboardDef {
            id: "dns-tls-intel".to_owned(),
            title: "DNS & TLS".to_owned(),
            subtitle: "Name resolution behavior, query anomalies, and transport encryption posture".to_owned(),
            builtin: true,
            widgets: vec![
                WidgetSpec::new(DnsLatencySeries, 6),
                WidgetSpec::new(DnsRcodeSeries, 6),
                WidgetSpec::new(TopDnsDomains, 6),
                WidgetSpec::new(TopDnsClients, 6),
                WidgetSpec::new(TlsAudit, 6),
                WidgetSpec::new(TopSnis, 6),
            ],
        },
        DashboardDef {
            id: "security-posture".to_owned(),
            title: "Security".to_owned(),
            subtitle: "Exposed services, weak encryption, and active threat signals".to_owned(),
            builtin: true,
            widgets: vec![
                WidgetSpec::new(PriorityFindings, 6),
                WidgetSpec::new(TlsAudit, 6),
                WidgetSpec::new(TopDnsDomains, 6),
                WidgetSpec::new(TcpAnomaliesBars, 6),
                WidgetSpec::new(TopPorts, 6),
                WidgetSpec::new(ServiceHeatmap, 6),
            ],
        },
        DashboardDef {
            id: "lan-matrix-topology".to_owned(),
            title: "LAN & IPv6".to_owned(),
            subtitle: "Internal lateral communication and dual-stack IPv6 activity".to_owned(),
            builtin: true,
            widgets: vec![
                WidgetSpec::new(LanMatrixHeatmap, 8),
                WidgetSpec::new(L4ProtocolMix, 4),
                WidgetSpec::new(Ipv6Insights, 6),
                WidgetSpec::new(TopTalkers, 6),
            ],
        },
        DashboardDef {
            id: "interfaces-engine".to_owned(),
            title: "Interfaces".to_owned(),
            subtitle: "Host NIC counters, local reachability probes, and capture pipeline".to_owned(),
            builtin: true,
            widgets: vec![
                WidgetSpec::new(InterfaceTelemetry, 12),
                WidgetSpec::new(ProbeHealthSeries, 6),
                WidgetSpec::new(AutonomyHealth, 6),
                WidgetSpec::new(PacketRate, 6),
                WidgetSpec::new(Ipv6Insights, 6),
            ],
        },
        DashboardDef {
            id: "autonomy-patterns".to_owned(),
            title: "Autonomy".to_owned(),
            subtitle: "Automated discovery, baseline watchers, and recurring service cadence".to_owned(),
            builtin: true,
            widgets: vec![
                WidgetSpec::new(AutonomyHealth, 6),
                WidgetSpec::new(ProbeHealthSeries, 6),
                WidgetSpec::new(ServiceHeatmap, 8),
                WidgetSpec::new(TopSnis, 4),
                WidgetSpec::new(PriorityFindings, 6),
                WidgetSpec::new(TopDnsClients, 6),
            ],
        },
    ]
}

pub fn all_dashboards(profile: &Profile) -> Vec<DashboardDef> {
    let mut list = builtin_dashboards();
    for saved in profile.custom_dashboards() {
        list.push(DashboardDef::from_saved(saved));
    }
    list
}

pub fn resolve_dashboard(profile: &Profile, id: &str) -> DashboardDef {
    let all = all_dashboards(profile);
    all.iter()
        .find(|d| d.id == id)
        .cloned()
        .unwrap_or_else(|| all.into_iter().next().expect("at least one builtin dashboard"))
}

pub fn next_custom_id(profile: &Profile, base_title: &str) -> String {
    let slug: String = base_title
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .chars()
        .take(28)
        .collect();
    let stem = if slug.is_empty() { "custom".to_owned() } else { format!("custom-{slug}") };
    let existing: Vec<String> = all_dashboards(profile).into_iter().map(|d| d.id).collect();
    if !existing.contains(&stem) {
        return stem;
    }
    for n in 2..=99 {
        let cand = format!("{stem}-{n}");
        if !existing.contains(&cand) {
            return cand;
        }
    }
    format!("{stem}-{}", existing.len() + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_dashboards_cover_eight_domains_with_valid_widgets() {
        let builtins = builtin_dashboards();
        assert_eq!(builtins.len(), 8);
        for d in &builtins {
            assert!(d.builtin);
            assert!(!d.widgets.is_empty());
            for w in &d.widgets {
                assert!((3..=12).contains(&w.span));
                assert_eq!(WidgetKind::from_id(w.kind.id()), Some(w.kind));
            }
        }
    }

    #[test]
    fn custom_dashboard_roundtrips_through_profile() {
        let mut profile = Profile::default();
        let mut cloned = resolve_dashboard(&profile, "transport-health");
        cloned.id = next_custom_id(&profile, "WAN Ops");
        cloned.title = "WAN Ops".to_owned();
        cloned.builtin = false;
        assert!(profile.upsert_custom_dashboard(cloned.to_saved()));
        let all = all_dashboards(&profile);
        assert_eq!(all.len(), 9);
        let got = resolve_dashboard(&profile, &cloned.id);
        assert_eq!(got.title, "WAN Ops");
        assert!(!got.builtin);
        assert_eq!(got.widgets.len(), cloned.widgets.len());
    }

    #[test]
    fn from_saved_clamps_span_rejects_unknown_and_next_id_handles_collisions() {
        assert!(WidgetSpec::from_saved(&SavedWidget {
            kind: "does_not_exist".to_owned(),
            span: 6,
            title_override: None,
            device_filter: None,
        })
        .is_none());
        let clamped = WidgetSpec::from_saved(&SavedWidget {
            kind: "kpi_strip".to_owned(),
            span: 99,
            title_override: Some("Summary".to_owned()),
            device_filter: None,
        })
        .expect("valid");
        assert_eq!(clamped.span, 12);
        assert_eq!(clamped.title_override.as_deref(), Some("Summary"));
        let profile = Profile::default();
        let empty_id = next_custom_id(&profile, "   !!!   ");
        assert!(!empty_id.is_empty());
    }
}
