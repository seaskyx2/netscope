use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullSnapshot {
    pub timestamp: String,
    pub mode: String, // "quick" | "deep"
    pub health_score: u8,
    pub health_grade: String,
    pub headline_verdict: String,
    pub scenes: Vec<SceneSummary>,
    pub previous_comparison: Option<BeforeAfterDiff>,
    pub history: Vec<SnapshotHistoryItem>,
    pub host: HostStackInfo,
    pub wifi: WifiEnvironment,
    pub neighbors: Vec<NeighborDevice>,
    pub topology: TopologyGraph,
    pub active_probe: ActiveProbeReport,
    pub findings: Vec<DiagnosticFinding>,
    pub room_records: Vec<RoomSpeedRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SceneSummary {
    pub id: String,
    pub icon: String,
    pub title: String,
    pub status: String, // "good" | "warn" | "bad"
    pub summary: String,
    pub metric_badge: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BeforeAfterDiff {
    pub prev_timestamp: String,
    pub score_delta: i32,
    pub dl_before_mbps: Option<f64>,
    pub dl_after_mbps: Option<f64>,
    pub bloat_before_ms: Option<f64>,
    pub bloat_after_ms: Option<f64>,
    pub resolved_titles: Vec<String>,
    pub new_titles: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotHistoryItem {
    pub timestamp: String,
    pub mode: String,
    pub health_score: u8,
    pub best_dl_mbps: Option<f64>,
    pub ul_mbps: Option<f64>,
    pub bloat_delta_ms: Option<f64>,
    pub issue_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostStackInfo {
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub kernel: String,
    pub interfaces: Vec<InterfaceInfo>,
    pub routes_v4: Vec<RouteEntry>,
    pub routes_v6: Vec<RouteEntry>,
    pub dns_servers: Vec<String>,
    pub proxy: ProxyState,
    pub ipv6_sysctl: Ipv6SysctlState,
    pub container_bridges: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceInfo {
    pub name: String,
    pub kind: String, // "Ethernet" | "WiFi" | "Bridge" | "TunVpn" | "Container" | "Awdl" | "Loopback" | "Other"
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub mtu: u32,
    pub is_up: bool,
    pub speed_mbps: Option<u32>,
    pub duplex: Option<String>,
    pub eee_enabled: Option<bool>,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<Ipv6AddrInfo>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub errors: NicErrors,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NicErrors {
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_crc_errors: u64,
    pub rx_dropped: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ipv6AddrInfo {
    pub address: String,
    pub prefix_len: u8,
    pub scope: String, // "global" | "link" | "ula"
    pub preferred_lft_sec: Option<u64>,
    pub is_deprecated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteEntry {
    pub destination: String,
    pub gateway: Option<String>,
    pub interface: String,
    pub metric: Option<u32>,
    pub protocol: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProxyState {
    pub has_tun_hijack: bool,
    pub tun_interfaces: Vec<String>,
    pub has_system_http_proxy: bool,
    pub system_proxy_endpoint: Option<String>,
    pub dual_proxy_conflict: bool,
    pub active_proxy_processes: Vec<String>,
    pub local_proxy_ports: Vec<u16>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Ipv6SysctlState {
    pub forwarding_enabled: bool,
    pub primary_accept_ra: Option<i32>,
    pub ra_swallowed_risk: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WifiEnvironment {
    pub connected: Option<WifiConnection>,
    pub has_24g_autojoin_risk: bool,
    pub saved_24g_ssids: Vec<String>,
    pub awdl_active: bool,
    pub scanned_bss: Vec<ScannedBss>,
    pub co_channel_conflicts: Vec<RfConflict>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WifiConnection {
    pub interface: String,
    pub ssid: String,
    pub bssid: String,
    pub freq_mhz: u32,
    pub band: String, // "2.4GHz" | "5GHz" | "6GHz"
    pub channel: u32,
    pub width_mhz: u32,
    pub is_dfs_channel: bool,
    pub rssi_dbm: i32,
    pub noise_dbm: Option<i32>,
    pub snr_db: Option<i32>,
    pub rx_phy_mbps: Option<f64>,
    pub tx_phy_mbps: Option<f64>,
    pub wifi_gen: String, // "Wi-Fi 4" | "Wi-Fi 5" | "Wi-Fi 6" | "Wi-Fi 7"
    pub mcs: Option<u32>,
    pub nss: Option<u32>,
    pub security: String,
    pub theoretical_goodput_mbps: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannedBss {
    pub bssid: String,
    pub ssid: String,
    pub vendor: Option<String>,
    pub freq_mhz: u32,
    pub channel: u32,
    pub width_mhz: u32,
    pub rssi_dbm: i32,
    pub security: String,
    pub is_same_network: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RfConflict {
    pub interferer_bssid: String,
    pub interferer_ssid: String,
    pub channel: u32,
    pub rssi_dbm: i32,
    pub conflict_type: String, // "CCI_CoChannel" | "ACI_AdjacentOverlap"
    pub severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NeighborDevice {
    pub ip: String,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub hostname: Option<String>,
    pub custom_label: Option<String>,
    pub interface: String,
    pub state: String,
    pub min_rtt_ms: Option<f64>,
    pub role: String, // "PrimaryGateway" | "MeshSubRouter" | "UpstreamModem" | "LocalServer" | "Client"
    pub router_fp: Option<RouterFingerprint>,
    pub clustered_bssids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterFingerprint {
    pub brand: String,
    pub model_name: String,
    pub hardware_code: Option<String>,
    pub firmware: Option<String>,
    pub has_25g_port: bool,
    pub supports_mlo: bool,
    pub is_mesh_capable: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TopologyGraph {
    pub nodes: Vec<TopoNode>,
    pub edges: Vec<TopoEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopoNode {
    pub id: String,
    pub zone: String, // "wan" | "gateway" | "lan_infra" | "endpoints"
    pub layer_rank: u8,
    pub title: String,
    pub subtitle: String,
    pub badge: String,
    pub status: String, // "healthy" | "warning" | "critical" | "info"
    pub metrics: Vec<String>,
    pub details: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopoEdge {
    pub from: String,
    pub to: String,
    pub medium: String, // "wired" | "wifi" | "wan" | "interference" | "virtual"
    pub label: String,
    pub sublabel: Option<String>,
    pub status: String, // "healthy" | "warning" | "critical"
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ActiveProbeReport {
    pub hops: Vec<HopMetrics>,
    pub nat: NatAnalysis,
    pub pmtu: PmtuResult,
    pub ipv6_health: Ipv6HealthResult,
    pub dns_audits: Vec<DnsServerAudit>,
    pub lan_health: LanHealthResult,
    pub bandwidth: Option<BandwidthBenchmark>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HopMetrics {
    pub hop: u8,
    pub ip: Option<String>,
    pub label: String,
    pub scope: String, // "LAN_AP" | "LAN_Gateway" | "Upstream_ONT" | "ISP_CGNAT" | "Public_WAN"
    pub idle_min_ms: Option<f64>,
    pub idle_avg_ms: Option<f64>,
    pub idle_p95_ms: Option<f64>,
    pub load_dl_avg_ms: Option<f64>,
    pub load_dl_p95_ms: Option<f64>,
    pub load_ul_avg_ms: Option<f64>,
    pub load_ul_p95_ms: Option<f64>,
    pub loss_pct: f64,
    pub is_icmp_policed_false_loss: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NatAnalysis {
    pub nat_layers: u8,
    pub ont_is_routed_double_nat: bool,
    pub isp_is_cgnat: bool,
    pub cgnat_hop_ip: Option<String>,
    pub stun_mapped_ip: Option<String>,
    pub stun_nat_type: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PmtuResult {
    pub ipv4_pmtu: Option<u32>,
    pub ipv6_pmtu: Option<u32>,
    pub has_pmtud_blackhole_risk: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Ipv6HealthResult {
    pub native_v6_reachable: bool,
    pub prefix_checks: Vec<Ipv6PrefixCheck>,
    pub has_stale_zombie_prefix: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ipv6PrefixCheck {
    pub address: String,
    pub reachable: bool,
    pub rtt_ms: Option<f64>,
    pub is_stale_blackhole: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsServerAudit {
    pub server: String,
    pub source: String, // "SystemConfigured" | "PublicReference"
    pub reachable: bool,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub timeout_count: usize,
    pub total_queries: usize,
    pub returns_fake_ip: bool,
    pub aaaa_ok: bool,
    pub resolved_sample_ips: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LanHealthResult {
    pub duplicate_ip_macs: Vec<(String, Vec<String>)>,
    pub gateway_ping_jitter_spike_ms: Option<f64>,
    pub periodic_awdl_spike_detected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BandwidthBenchmark {
    pub primary_interface: String,
    pub selected_v4_source: String,
    pub selected_v6_source: String,
    pub wan_ipv4_dl_peak_mbps: f64,
    pub wan_ipv4_dl_sustained_mbps: f64,
    pub wan_ipv4_per_sec: Vec<f64>,
    pub wan_ipv6_dl_peak_mbps: f64,
    pub wan_ipv6_dl_sustained_mbps: f64,
    pub wan_ipv6_per_sec: Vec<f64>,
    pub wan_ul_peak_mbps: f64,
    pub token_bucket_drop_detected: bool,
    pub gateway_internal_http_mbps: Option<f64>,
    pub near_ap_internal_http_mbps: Option<f64>,
    pub suspected_100m_backhaul_bottleneck: bool,
    pub bufferbloat_delta_ms: f64,
    pub bufferbloat_grade: String, // "A+" | "A" | "B" | "C" | "D" | "F"
    pub bottleneck_segment: Option<String>,
    pub estimated_rpm: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticFinding {
    pub id: String,
    pub layer: String, // "L1" | "L2" | "L3" | "L4" | "L7"
    pub severity: String, // "critical" | "warning" | "info" | "pass"
    pub title: String,
    pub plain_title: String,
    pub evidence: String,
    pub mechanism: String,
    pub recommendation: String,
    pub plain_steps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomSpeedRecord {
    pub id: String,
    pub timestamp: String,
    pub room_name: String,
    pub client_ip: String,
    pub user_agent_hint: String,
    pub dl_mbps: f64,
    pub ul_mbps: f64,
    pub bidir_dl_mbps: f64,
    pub bidir_ul_mbps: f64,
    pub bidir_symmetry_ratio: f64,
    pub ping_avg_ms: f64,
    pub ping_jitter_ms: f64,
}
