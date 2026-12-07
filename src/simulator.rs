use crate::diagnostics::{build_user_friendly_summary, evaluate_diagnostics};
use crate::models::*;
use crate::topology::build_topology_graph;
use std::collections::{BTreeMap, HashSet, VecDeque};

#[derive(Debug, Clone)]
pub struct SimulatedScenario {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub host: HostStackInfo,
    pub wifi: WifiEnvironment,
    pub neighbors: Vec<NeighborDevice>,
    pub probe: ActiveProbeReport,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct SimulationOutput {
    pub id: String,
    pub name: String,
    pub description: String,
    pub snapshot: FullSnapshot,
    pub audit_warnings: Vec<String>,
}

/// Build 7 completely distinct, unfamiliar & real-world complex network environments for validation.
pub fn build_all_scenarios() -> Vec<SimulatedScenario> {
    vec![
        scenario_1_rental_disaster(),
        scenario_2_wired_nas_bridge(),
        scenario_3_enterprise_strict_fw(),
        scenario_4_geek_mac_tunnel(),
        scenario_5_overseas_clean_fiber(),
        scenario_6_office_crc_conflict(),
        scenario_7_weak_wifi_packetloss(),
    ]
}

pub fn run_scenarios(filter: Option<&str>) -> Vec<SimulationOutput> {
    build_all_scenarios()
        .into_iter()
        .filter(|s| filter.map(|f| s.id == f).unwrap_or(true))
        .map(|s| {
            let topology = build_topology_graph(&s.host, &s.wifi, &s.neighbors, &s.probe);
            let (score, grade, findings) =
                evaluate_diagnostics(&s.host, &s.wifi, &s.neighbors, &s.probe);
            let (headline, scenes) =
                build_user_friendly_summary(score, &s.host, &s.wifi, &s.probe, &findings);

            let snapshot = FullSnapshot {
                timestamp: format!("SIMULATED ({})", s.id),
                mode: if s.probe.bandwidth.is_some() {
                    "deep".to_string()
                } else {
                    "quick".to_string()
                },
                health_score: score,
                health_grade: grade,
                headline_verdict: headline,
                scenes,
                previous_comparison: None,
                history: Vec::new(),
                host: s.host,
                wifi: s.wifi,
                neighbors: s.neighbors,
                topology,
                active_probe: s.probe,
                findings,
                room_records: Vec::new(),
            };
            let audit_warnings = audit_snapshot_consistency(&snapshot);
            SimulationOutput {
                id: s.id.to_string(),
                name: s.name.to_string(),
                description: s.description.to_string(),
                snapshot,
                audit_warnings,
            }
        })
        .collect()
}

/// Automated consistency & anti-hallucination auditor against any FullSnapshot.
pub fn audit_snapshot_consistency(snap: &FullSnapshot) -> Vec<String> {
    let mut errs = Vec::new();
    let topo = &snap.topology;

    // 1. Check graph connectivity: self_host must be reachable from primary_gw (no isolated host!)
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for e in &topo.edges {
        adj.entry(e.from.as_str()).or_default().push(e.to.as_str());
        adj.entry(e.to.as_str()).or_default().push(e.from.as_str());
    }
    let mut visited = HashSet::new();
    let mut q = VecDeque::new();
    q.push_back("primary_gw");
    visited.insert("primary_gw");
    while let Some(cur) = q.pop_front() {
        if let Some(nexts) = adj.get(cur) {
            for &nx in nexts {
                if visited.insert(nx) {
                    q.push_back(nx);
                }
            }
        }
    }
    if !visited.contains("self_host") {
        errs.push("[拓扑孤岛] self_host 未与 primary_gw 连通（纯有线主机缺少连线）".to_string());
    }

    // 2. Check no fabricated IP/RTT/PMTU defaults when probes failed or are missing
    if snap.active_probe.pmtu.ipv4_pmtu.is_none() {
        if let Some(wan) = topo.nodes.iter().find(|n| n.id == "wan_isp") {
            if wan.metrics.iter().any(|m| m.contains("1500B")) {
                errs.push("[伪造数据] PMTU 为 None 时拓扑 WAN 节点竟伪造了 1500B".to_string());
            }
        }
    }
    let gw_ip = snap
        .host
        .routes_v4
        .iter()
        .find(|r| r.destination == "default")
        .and_then(|r| r.gateway.as_deref());
    let gw_hop = gw_ip.and_then(|ip| {
        snap.active_probe
            .hops
            .iter()
            .find(|h| h.ip.as_deref() == Some(ip))
    });
    if gw_hop.and_then(|h| h.idle_avg_ms).is_none() {
        if let Some(gw) = topo.nodes.iter().find(|n| n.id == "primary_gw") {
            if gw.metrics.iter().any(|m| m.contains("1.8ms")) {
                errs.push("[伪造数据] 网关无有效 RTT 时竟伪造了 1.8ms".to_string());
            }
        }
    }
    if snap.active_probe.hops.first().and_then(|h| h.idle_avg_ms).is_none() {
        if let Some(s2) = snap.scenes.iter().find(|s| s.id == "gaming") {
            if s2.metric_badge.contains("2.0ms") {
                errs.push("[伪造数据] 首跳无 RTT 时 Scene 2 竟伪造了 '内网 2.0ms'".to_string());
            }
        }
    }

    // 3. Check L3-05 & NAT4 & IPv6 honesty
    if !snap.active_probe.ipv6_health.native_v6_reachable {
        for f in &snap.findings {
            let text = format!("{}{}", f.recommendation, f.plain_title);
            if text.contains("原生公网 IPv6 已正常打通") || text.contains("原生 IPv6 已通") {
                errs.push(format!("[自相矛盾] 原生 IPv6 不可达，但规则 {} 宣称 IPv6 已打通", f.id));
            }
        }
        if snap.headline_verdict.contains("双栈") {
            errs.push("[预设残留] 原生 IPv6 不可达，总评却写死'双栈均处于满血状态'".to_string());
        }
    }

    if snap.active_probe.nat.stun_nat_type.contains("Symmetric") {
        if !snap.findings.iter().any(|f| f.id == "L3-05B") {
            errs.push("[漏报] 检测到 Symmetric NAT4 但未触发独立 L3-05B 对称型 NAT 告警".to_string());
        }
        if let Some(s4) = snap.scenes.iter().find(|s| s.id == "security") {
            if s4.summary.contains("支持锥形穿透") {
                errs.push("[自相矛盾] STUN 为 Symmetric NAT4，Scene 4 却宣称'支持锥形穿透'".to_string());
            }
        }
    }

    // 4. Check low-speed WAN not praised as gigabit backhaul
    if let Some(ref bw) = snap.active_probe.bandwidth {
        let best_dl = bw.wan_ipv4_dl_peak_mbps.max(bw.wan_ipv6_dl_peak_mbps);
        if best_dl < 50.0 {
            if let Some(f) = snap.findings.iter().find(|f| f.id == "L4-PASS") {
                errs.push(format!("[逻辑失真] 实测下行仅 {:.1}Mbps 却触发 {} ('{}')", best_dl, f.id, f.recommendation));
            }
        }
    }

    // 5. Check wired 100M interface vs Scene 1 badge contradiction
    let has_100m_eth = snap
        .host
        .interfaces
        .iter()
        .any(|i| i.kind == "Ethernet" && i.is_up && i.speed_mbps == Some(100));
    if has_100m_eth && snap.active_probe.bandwidth.is_none() && snap.wifi.connected.is_none() {
        if let Some(s1) = snap.scenes.iter().find(|s| s.id == "streaming") {
            if s1.metric_badge.contains("千兆直连") {
                errs.push("[自相矛盾] 有线网卡已退化为 100Mbps，Scene 1 却硬编码写'千兆直连'".to_string());
            }
        }
    }

    // 6. Check large subnet /16 clients not misclassified as direct wired peers on primary interface
    let primary_if = snap
        .host
        .routes_v4
        .iter()
        .find(|r| r.destination == "default")
        .map(|r| r.interface.as_str())
        .unwrap_or("");
    for nb in &snap.neighbors {
        if nb.interface == primary_if && nb.role == "Client" {
            let expected_peer_id = format!("wired_peer_{}", nb.ip.replace('.', "_"));
            if topo.nodes.iter().any(|n| n.id == expected_peer_id) {
                errs.push(format!("[拓扑误判] 主路由同接口下的大网段普通邻居 {} 被误判为有线专线主机", nb.ip));
            }
        }
    }

    // 7. Check weak Wi-Fi / low PHY rate never gets 'good' on Scene 1 or false firewall on Scene 2
    if let Some(ref w) = snap.wifi.connected {
        if snap.active_probe.bandwidth.is_none() && (w.rssi_dbm < -75 || w.theoretical_goodput_mbps < 50.0) {
            if let Some(s1) = snap.scenes.iter().find(|s| s.id == "streaming") {
                if s1.status == "good" {
                    errs.push(format!(
                        "[自相矛盾] 空口仅 {:.0}M / 信号 {}dBm，Scene 1 却标成 GOOD",
                        w.theoretical_goodput_mbps, w.rssi_dbm
                    ));
                }
            }
        }
        if (w.rssi_dbm < -80 || w.theoretical_goodput_mbps < 50.0)
            && snap.active_probe.hops.first().and_then(|h| h.idle_avg_ms).is_none()
        {
            if let Some(s2) = snap.scenes.iter().find(|s| s.id == "gaming") {
                if s2.metric_badge.contains("ICMP 已屏蔽") {
                    errs.push("[因果误诊] 极弱无线信号丢包导致网关超时，Scene 2 却误标成 'ICMP 已屏蔽'".to_string());
                }
            }
        }
    }

    errs
}

pub fn print_simulation_report(outputs: &[SimulationOutput]) {
    println!("==================================================================");
    println!(" 🧪 NetScope 陌生复杂网络环境仿真校验报告（共 {} 个场景）", outputs.len());
    println!("==================================================================");
    for out in outputs {
        let s = &out.snapshot;
        println!("\n▶ 场景 [{}] {}", out.id, out.name);
        println!("  环境设定: {}", out.description);
        println!("  综合评级: {} 分 | {} | 一句话结论: {}", s.health_score, s.health_grade, s.headline_verdict);
        println!("  拓扑结构: {} 个节点, {} 条连线", s.topology.nodes.len(), s.topology.edges.len());
        for e in &s.topology.edges {
            println!("    - {} ==[{} | {}]==> {}", e.from, e.medium, e.label, e.to);
        }
        println!("  4大场景卡:");
        for sc in &s.scenes {
            println!("    • [{}] {}: {} ({})", sc.status.to_uppercase(), sc.title, sc.summary, sc.metric_badge);
        }
        println!("  触发规则 ({} 项):", s.findings.len());
        for f in &s.findings {
            println!("    * [{}][{}] {} -> 建议: {}", f.severity.to_uppercase(), f.id, f.title, f.recommendation);
        }
        if out.audit_warnings.is_empty() {
            println!("  ✅ 一致性与反编造审计: 通过（0 异常）");
        } else {
            println!("  ❌ 一致性与反编造审计发现 {} 项异常:", out.audit_warnings.len());
            for w in &out.audit_warnings {
                println!("     ! {}", w);
            }
        }
    }
}

fn iface(name: &str, kind: &str, ip: &str, speed: Option<u32>, eee: Option<bool>, crc: u64) -> InterfaceInfo {
    InterfaceInfo {
        name: name.to_string(),
        kind: kind.to_string(),
        mac: Some("aa:bb:cc:dd:ee:01".to_string()),
        vendor: Some("Generic".to_string()),
        mtu: 1500,
        is_up: true,
        speed_mbps: speed,
        duplex: speed.map(|_| "Full".to_string()),
        eee_enabled: eee,
        ipv4: if ip.is_empty() { vec![] } else { vec![ip.to_string()] },
        ipv6: vec![],
        rx_bytes: 1_000_000,
        tx_bytes: 1_000_000,
        errors: NicErrors {
            rx_errors: 0,
            tx_errors: 0,
            rx_crc_errors: crc,
            rx_dropped: 0,
        },
    }
}

fn neighbor(ip: &str, mac: &str, iface: &str, role: &str, rtt: Option<f64>, vendor: &str) -> NeighborDevice {
    NeighborDevice {
        ip: ip.to_string(),
        mac: Some(mac.to_string()),
        vendor: Some(vendor.to_string()),
        hostname: None,
        custom_label: None,
        interface: iface.to_string(),
        state: "REACHABLE".to_string(),
        min_rtt_ms: rtt,
        role: role.to_string(),
        router_fp: None,
        clustered_bssids: vec![],
    }
}

fn dns(server: &str, reachable: bool, avg_ms: Option<f64>, timeouts: usize, fake_ip: bool) -> DnsServerAudit {
    DnsServerAudit {
        server: server.to_string(),
        source: "SystemConfigured".to_string(),
        reachable,
        avg_ms,
        max_ms: avg_ms.map(|v| v * 1.4),
        timeout_count: timeouts,
        total_queries: 3,
        returns_fake_ip: fake_ip,
        aaaa_ok: reachable && !fake_ip,
        resolved_sample_ips: if fake_ip {
            vec!["198.18.0.12".to_string()]
        } else if reachable {
            vec!["93.184.216.34".to_string()]
        } else {
            vec![]
        },
    }
}

fn scenario_1_rental_disaster() -> SimulatedScenario {
    SimulatedScenario {
        id: "rental-disaster",
        name: "场景1：老旧合租房百兆灾难网",
        description: "Windows 11 + 2.4G Ch10 邻频冲突 + TP-Link 主路由 + 房东二级总路由(非光猫) + 死链DNS + 无IPv6 + 对称NAT4 + 百兆瓶颈 + C级Bufferbloat",
        host: HostStackInfo {
            hostname: "LAPTOP-RENTAL".to_string(),
            os: "Windows 11 23H2".to_string(),
            arch: "x86_64".to_string(),
            kernel: "10.0.22631".to_string(),
            interfaces: vec![
                iface("WLAN", "WiFi", "192.168.0.105", None, None, 0),
                iface("Ethernet0", "Ethernet", "", Some(100), None, 0),
            ],
            routes_v4: vec![RouteEntry {
                destination: "default".to_string(),
                gateway: Some("192.168.0.1".to_string()),
                interface: "WLAN".to_string(),
                metric: Some(35),
                protocol: None,
            }],
            routes_v6: vec![],
            dns_servers: vec!["192.168.0.53".to_string(), "114.114.114.114".to_string()],
            proxy: ProxyState::default(),
            ipv6_sysctl: Ipv6SysctlState::default(),
            container_bridges: 0,
        },
        wifi: WifiEnvironment {
            connected: Some(WifiConnection {
                interface: "WLAN".to_string(),
                ssid: "Room302_2.4G".to_string(),
                bssid: "c0:06:c3:11:22:33".to_string(),
                freq_mhz: 2457,
                band: "2.4GHz".to_string(),
                channel: 10,
                width_mhz: 40,
                is_dfs_channel: false,
                rssi_dbm: -66,
                noise_dbm: Some(-90),
                snr_db: Some(24),
                rx_phy_mbps: Some(144.0),
                tx_phy_mbps: Some(144.0),
                wifi_gen: "Wi-Fi 4".to_string(),
                mcs: Some(7),
                nss: Some(2),
                security: "WPA2".to_string(),
                theoretical_goodput_mbps: 78.0,
            }),
            co_channel_conflicts: vec![RfConflict {
                interferer_bssid: "94:d9:b3:88:99:00".to_string(),
                interferer_ssid: "Room301_Strong".to_string(),
                channel: 9,
                rssi_dbm: -48,
                conflict_type: "ACI_AdjacentOverlap".to_string(),
                severity: "critical".to_string(),
            }],
            ..Default::default()
        },
        neighbors: vec![
            neighbor("192.168.0.1", "c0:06:c3:11:22:30", "WLAN", "PrimaryGateway", Some(2.4), "TP-Link"),
            neighbor("192.168.0.118", "44:aa:bb:11:22:33", "WLAN", "Client", None, "Xiaomi Phone"),
        ],
        probe: ActiveProbeReport {
            hops: vec![
                HopMetrics {
                    hop: 1, ip: Some("192.168.0.1".to_string()), label: "Room Router".to_string(),
                    scope: "LAN_Gateway".to_string(), idle_min_ms: Some(1.9), idle_avg_ms: Some(2.6),
                    idle_p95_ms: Some(4.8), load_dl_avg_ms: Some(12.0), load_dl_p95_ms: None,
                    load_ul_avg_ms: None, load_ul_p95_ms: None, loss_pct: 0.0, is_icmp_policed_false_loss: false,
                },
                HopMetrics {
                    hop: 2, ip: Some("192.168.10.1".to_string()), label: "Landlord Main Router".to_string(),
                    scope: "Upstream_ONT".to_string(), idle_min_ms: Some(3.1), idle_avg_ms: Some(4.0),
                    idle_p95_ms: Some(6.0), load_dl_avg_ms: Some(76.5), load_dl_p95_ms: None,
                    load_ul_avg_ms: None, load_ul_p95_ms: None, loss_pct: 0.0, is_icmp_policed_false_loss: false,
                },
                HopMetrics {
                    hop: 3, ip: Some("100.64.22.1".to_string()), label: "ISP CGNAT".to_string(),
                    scope: "ISP_CGNAT".to_string(), idle_min_ms: Some(7.5), idle_avg_ms: Some(9.2),
                    idle_p95_ms: Some(14.0), load_dl_avg_ms: Some(81.7), load_dl_p95_ms: None,
                    load_ul_avg_ms: None, load_ul_p95_ms: None, loss_pct: 0.0, is_icmp_policed_false_loss: false,
                },
            ],
            nat: NatAnalysis {
                nat_layers: 3,
                ont_is_routed_double_nat: true,
                isp_is_cgnat: true,
                cgnat_hop_ip: Some("100.64.22.1".to_string()),
                stun_mapped_ip: Some("112.17.88.45".to_string()),
                stun_nat_type: "Symmetric NAT (NAT4)".to_string(),
            },
            pmtu: PmtuResult { ipv4_pmtu: Some(1492), ipv6_pmtu: None, has_pmtud_blackhole_risk: false },
            ipv6_health: Ipv6HealthResult { native_v6_reachable: false, prefix_checks: vec![], has_stale_zombie_prefix: false },
            dns_audits: vec![
                dns("192.168.0.53", false, None, 3, false),
                dns("114.114.114.114", true, Some(18.5), 0, false),
            ],
            lan_health: LanHealthResult::default(),
            bandwidth: Some(BandwidthBenchmark {
                primary_interface: "WLAN".to_string(),
                selected_v4_source: "阿里云镜像".to_string(),
                selected_v6_source: "未启用".to_string(),
                wan_ipv4_dl_peak_mbps: 92.4,
                wan_ipv4_dl_sustained_mbps: 88.0,
                wan_ipv4_per_sec: vec![91.0, 92.4, 89.2, 86.1, 88.0],
                wan_ipv6_dl_peak_mbps: 0.0,
                wan_ipv6_dl_sustained_mbps: 0.0,
                wan_ipv6_per_sec: vec![],
                wan_ul_peak_mbps: 91.8,
                token_bucket_drop_detected: false,
                gateway_internal_http_mbps: Some(94.1),
                near_ap_internal_http_mbps: None,
                suspected_100m_backhaul_bottleneck: true,
                bufferbloat_delta_ms: 72.5,
                bufferbloat_grade: "C".to_string(),
                bottleneck_segment: Some("Hop 2 (192.168.10.1)".to_string()),
                estimated_rpm: 734,
            }),
        },
    }
}

fn scenario_2_wired_nas_bridge() -> SimulatedScenario {
    SimulatedScenario {
        id: "wired-nas-bridge",
        name: "场景2：纯有线 2.5G NAS/台式机 + 桥接单 NAT",
        description: "Linux 无 Wi-Fi 纯有线主机 + 10.10.0.0/24 网段 + 2.5G 口开启 EEE + 光猫桥接单公网 NAT + 原生 IPv6 正常 + 未跑深度压测",
        host: HostStackInfo {
            hostname: "nas-workstation".to_string(),
            os: "Debian 12".to_string(),
            arch: "x86_64".to_string(),
            kernel: "6.1.0-amd64".to_string(),
            interfaces: vec![iface("enp3s0", "Ethernet", "10.10.0.50", Some(2500), Some(true), 0)],
            routes_v4: vec![RouteEntry {
                destination: "default".to_string(),
                gateway: Some("10.10.0.1".to_string()),
                interface: "enp3s0".to_string(),
                metric: Some(100),
                protocol: None,
            }],
            routes_v6: vec![RouteEntry {
                destination: "default".to_string(),
                gateway: Some("fe80::1".to_string()),
                interface: "enp3s0".to_string(),
                metric: Some(100),
                protocol: None,
            }],
            dns_servers: vec!["10.10.0.1".to_string()],
            proxy: ProxyState::default(),
            ipv6_sysctl: Ipv6SysctlState::default(),
            container_bridges: 2,
        },
        wifi: WifiEnvironment::default(),
        neighbors: vec![
            NeighborDevice {
                ip: "10.10.0.1".to_string(),
                mac: Some("04:42:1a:22:33:44".to_string()),
                vendor: Some("ASUS".to_string()),
                hostname: Some("RT-AX88U".to_string()),
                custom_label: Some("华硕主路由".to_string()),
                interface: "enp3s0".to_string(),
                state: "REACHABLE".to_string(),
                min_rtt_ms: Some(0.28),
                role: "PrimaryGateway".to_string(),
                router_fp: Some(RouterFingerprint {
                    brand: "ASUS".to_string(),
                    model_name: "ASUS RT-AX88U Pro".to_string(),
                    hardware_code: None,
                    firmware: Some("388.2".to_string()),
                    has_25g_port: true,
                    supports_mlo: false,
                    is_mesh_capable: true,
                }),
                clustered_bssids: vec![],
            },
            neighbor("10.10.0.20", "ac:bc:32:11:00:22", "enp3s0", "Client", None, "Apple Inc."),
            neighbor("10.10.0.88", "00:1e:8f:44:55:66", "enp3s0", "Client", None, "Canon"),
        ],
        probe: ActiveProbeReport {
            hops: vec![
                HopMetrics {
                    hop: 1, ip: Some("10.10.0.1".to_string()), label: "ASUS Gateway".to_string(),
                    scope: "LAN_Gateway".to_string(), idle_min_ms: Some(0.25), idle_avg_ms: Some(0.32),
                    idle_p95_ms: Some(0.55), load_dl_avg_ms: None, load_dl_p95_ms: None,
                    load_ul_avg_ms: None, load_ul_p95_ms: None, loss_pct: 0.0, is_icmp_policed_false_loss: false,
                },
                HopMetrics {
                    hop: 2, ip: Some("220.181.38.1".to_string()), label: "ISP BRAS".to_string(),
                    scope: "Public_WAN".to_string(), idle_min_ms: Some(3.8), idle_avg_ms: Some(4.2),
                    idle_p95_ms: Some(5.0), load_dl_avg_ms: None, load_dl_p95_ms: None,
                    load_ul_avg_ms: None, load_ul_p95_ms: None, loss_pct: 0.0, is_icmp_policed_false_loss: false,
                },
            ],
            nat: NatAnalysis {
                nat_layers: 1,
                ont_is_routed_double_nat: false,
                isp_is_cgnat: false,
                cgnat_hop_ip: None,
                stun_mapped_ip: Some("218.76.19.102".to_string()),
                stun_nat_type: "Restricted Cone (NAT2)".to_string(),
            },
            pmtu: PmtuResult { ipv4_pmtu: Some(1492), ipv6_pmtu: Some(1492), has_pmtud_blackhole_risk: false },
            ipv6_health: Ipv6HealthResult { native_v6_reachable: true, prefix_checks: vec![], has_stale_zombie_prefix: false },
            dns_audits: vec![dns("10.10.0.1", true, Some(3.4), 0, false)],
            lan_health: LanHealthResult::default(),
            bandwidth: None,
        },
    }
}

fn scenario_3_enterprise_strict_fw() -> SimulatedScenario {
    SimulatedScenario {
        id: "enterprise-strict-fw",
        name: "场景3：企业/校园严苛防火墙 + /16 大网段 + 禁 Ping 禁 STUN",
        description: "macOS + 172.16.0.0/16 大子网 + 全程禁 ICMP 与 UDP 3478 STUN + 极弱信号 -78dBm + 近场漫游粘滞 AP -54dBm",
        host: HostStackInfo {
            hostname: "MacBook-Office".to_string(),
            os: "macOS 15.2".to_string(),
            arch: "aarch64".to_string(),
            kernel: "24.2.0".to_string(),
            interfaces: vec![iface("en0", "WiFi", "172.16.10.42", None, None, 0)],
            routes_v4: vec![RouteEntry {
                destination: "default".to_string(),
                gateway: Some("172.16.0.1".to_string()),
                interface: "en0".to_string(),
                metric: None,
                protocol: None,
            }],
            routes_v6: vec![],
            dns_servers: vec!["172.16.0.10".to_string()],
            proxy: ProxyState::default(),
            ipv6_sysctl: Ipv6SysctlState::default(),
            container_bridges: 0,
        },
        wifi: WifiEnvironment {
            connected: Some(WifiConnection {
                interface: "en0".to_string(),
                ssid: "Corp-5G".to_string(),
                bssid: "00:1a:1e:10:00:01".to_string(),
                freq_mhz: 5180,
                band: "5GHz".to_string(),
                channel: 36,
                width_mhz: 80,
                is_dfs_channel: false,
                rssi_dbm: -78,
                noise_dbm: None,
                snr_db: None,
                rx_phy_mbps: Some(260.0),
                tx_phy_mbps: Some(216.0),
                wifi_gen: "Wi-Fi 6".to_string(),
                mcs: Some(4),
                nss: Some(2),
                security: "WPA2-Enterprise".to_string(),
                theoretical_goodput_mbps: 140.0,
            }),
            scanned_bss: vec![ScannedBss {
                bssid: "00:1a:1e:10:00:09".to_string(),
                ssid: "Corp-5G".to_string(),
                vendor: Some("Aruba".to_string()),
                freq_mhz: 5745,
                channel: 149,
                width_mhz: 80,
                rssi_dbm: -54,
                security: "WPA2-Enterprise".to_string(),
                is_same_network: true,
            }],
            ..Default::default()
        },
        neighbors: vec![
            neighbor("172.16.0.1", "00:1b:17:00:00:01", "en0", "PrimaryGateway", None, "PaloAlto"),
            NeighborDevice {
                ip: "172.16.0.2".to_string(),
                mac: Some("00:1a:1e:10:00:00".to_string()),
                vendor: Some("Aruba".to_string()),
                hostname: None,
                custom_label: Some("Aruba 楼层 AP".to_string()),
                interface: "en0".to_string(),
                state: "REACHABLE".to_string(),
                min_rtt_ms: None,
                role: "MeshSubRouter".to_string(),
                router_fp: None,
                clustered_bssids: vec!["00:1a:1e:10:00:01".to_string(), "00:1a:1e:10:00:09".to_string()],
            },
            neighbor("172.16.20.5", "3c:22:fb:aa:bb:cc", "en0", "Client", None, "Apple"),
            neighbor("172.16.30.9", "d8:3a:dd:11:22:33", "en0", "Client", None, "RaspberryPi"),
        ],
        probe: ActiveProbeReport {
            hops: vec![HopMetrics {
                hop: 1, ip: Some("172.16.0.1".to_string()), label: "Blocked Gateway".to_string(),
                scope: "LAN_Gateway".to_string(), idle_min_ms: None, idle_avg_ms: None, idle_p95_ms: None,
                load_dl_avg_ms: None, load_dl_p95_ms: None, load_ul_avg_ms: None, load_ul_p95_ms: None,
                loss_pct: 100.0, is_icmp_policed_false_loss: false,
            }],
            nat: NatAnalysis {
                nat_layers: 1,
                ont_is_routed_double_nat: false,
                isp_is_cgnat: false,
                cgnat_hop_ip: None,
                stun_mapped_ip: None,
                stun_nat_type: "Blocked/Timeout".to_string(),
            },
            pmtu: PmtuResult { ipv4_pmtu: None, ipv6_pmtu: None, has_pmtud_blackhole_risk: false },
            ipv6_health: Ipv6HealthResult { native_v6_reachable: false, prefix_checks: vec![], has_stale_zombie_prefix: false },
            dns_audits: vec![dns("172.16.0.10", true, Some(4.8), 0, false)],
            lan_health: LanHealthResult::default(),
            bandwidth: None,
        },
    }
}

fn scenario_4_geek_mac_tunnel() -> SimulatedScenario {
    SimulatedScenario {
        id: "geek-mac-tunnel",
        name: "场景4：极客 Mac + 代理双开 + AWDL 毛刺 + PMTU 1420 黑洞 + 僵尸 IPv6",
        description: "macOS 双开系统代理与 utun4 + FakeIP + 隔空投送切频毛刺 + PMTU 1420 黑洞 + 失效 IPv6 幽灵前缀 + 隧道限速 28.5M",
        host: HostStackInfo {
            hostname: "MacBook-Geek".to_string(),
            os: "macOS 15.1".to_string(),
            arch: "aarch64".to_string(),
            kernel: "24.1.0".to_string(),
            interfaces: vec![iface("en0", "WiFi", "192.168.10.22", None, None, 0)],
            routes_v4: vec![RouteEntry {
                destination: "default".to_string(),
                gateway: Some("192.168.10.1".to_string()),
                interface: "en0".to_string(),
                metric: None,
                protocol: None,
            }],
            routes_v6: vec![],
            dns_servers: vec!["198.18.0.2".to_string()],
            proxy: ProxyState {
                has_tun_hijack: true,
                tun_interfaces: vec!["utun4".to_string()],
                has_system_http_proxy: true,
                system_proxy_endpoint: Some("127.0.0.1:7890".to_string()),
                dual_proxy_conflict: true,
                active_proxy_processes: vec!["mihomo".to_string()],
                local_proxy_ports: vec![7890],
            },
            ipv6_sysctl: Ipv6SysctlState::default(),
            container_bridges: 0,
        },
        wifi: WifiEnvironment {
            connected: Some(WifiConnection {
                interface: "en0".to_string(),
                ssid: "GeekLab_5G".to_string(),
                bssid: "88:c3:97:11:22:33".to_string(),
                freq_mhz: 5745,
                band: "5GHz".to_string(),
                channel: 149,
                width_mhz: 80,
                is_dfs_channel: false,
                rssi_dbm: -50,
                noise_dbm: Some(-94),
                snr_db: Some(44),
                rx_phy_mbps: Some(1201.0),
                tx_phy_mbps: Some(1201.0),
                wifi_gen: "Wi-Fi 6".to_string(),
                mcs: Some(11),
                nss: Some(2),
                security: "WPA3".to_string(),
                theoretical_goodput_mbps: 840.0,
            }),
            awdl_active: true,
            ..Default::default()
        },
        neighbors: vec![neighbor("192.168.10.1", "88:c3:97:11:22:00", "en0", "PrimaryGateway", Some(1.1), "GL.iNet")],
        probe: ActiveProbeReport {
            hops: vec![HopMetrics {
                hop: 1, ip: Some("192.168.10.1".to_string()), label: "OpenWrt Gateway".to_string(),
                scope: "LAN_Gateway".to_string(), idle_min_ms: Some(0.9), idle_avg_ms: Some(1.3),
                idle_p95_ms: Some(68.0), load_dl_avg_ms: Some(9.5), load_dl_p95_ms: None,
                load_ul_avg_ms: None, load_ul_p95_ms: None, loss_pct: 0.0, is_icmp_policed_false_loss: false,
            }],
            nat: NatAnalysis {
                nat_layers: 1,
                ont_is_routed_double_nat: false,
                isp_is_cgnat: false,
                cgnat_hop_ip: None,
                stun_mapped_ip: Some("203.0.113.99".to_string()),
                stun_nat_type: "Restricted Cone (NAT2)".to_string(),
            },
            pmtu: PmtuResult { ipv4_pmtu: Some(1420), ipv6_pmtu: None, has_pmtud_blackhole_risk: true },
            ipv6_health: Ipv6HealthResult {
                native_v6_reachable: false,
                prefix_checks: vec![Ipv6PrefixCheck {
                    address: "2409:8a1e:dead:beef::2".to_string(),
                    reachable: false,
                    rtt_ms: None,
                    is_stale_blackhole: true,
                }],
                has_stale_zombie_prefix: true,
            },
            dns_audits: vec![dns("198.18.0.2", true, Some(1.1), 0, true)],
            lan_health: LanHealthResult {
                duplicate_ip_macs: vec![],
                gateway_ping_jitter_spike_ms: Some(67.1),
                periodic_awdl_spike_detected: true,
            },
            bandwidth: Some(BandwidthBenchmark {
                primary_interface: "en0".to_string(),
                selected_v4_source: "Cloudflare Global".to_string(),
                selected_v6_source: "未启用".to_string(),
                wan_ipv4_dl_peak_mbps: 28.5,
                wan_ipv4_dl_sustained_mbps: 26.2,
                wan_ipv4_per_sec: vec![27.0, 28.5, 25.4, 26.1, 24.0],
                wan_ipv6_dl_peak_mbps: 0.0,
                wan_ipv6_dl_sustained_mbps: 0.0,
                wan_ipv6_per_sec: vec![],
                wan_ul_peak_mbps: 18.0,
                token_bucket_drop_detected: false,
                gateway_internal_http_mbps: Some(720.0),
                near_ap_internal_http_mbps: None,
                suspected_100m_backhaul_bottleneck: false,
                bufferbloat_delta_ms: 8.2,
                bufferbloat_grade: "A".to_string(),
                bottleneck_segment: None,
                estimated_rpm: 2800,
            }),
        },
    }
}

fn scenario_5_overseas_clean_fiber() -> SimulatedScenario {
    SimulatedScenario {
        id: "overseas-clean-fiber",
        name: "场景5：海外纯净单 NAT1 千兆光纤 + 纯 IPv4 + 卧室单弱信号(-79dBm)",
        description: "海外光纤公网 IPv4 Full Cone (NAT1) 无光猫二次 NAT、无 IPv6、无备份 AP 的单点弱信号 -79dBm",
        host: HostStackInfo {
            hostname: "thinkpad-london".to_string(),
            os: "Ubuntu 24.04".to_string(),
            arch: "x86_64".to_string(),
            kernel: "6.8.0-generic".to_string(),
            interfaces: vec![iface("wlan0", "WiFi", "192.168.50.88", None, None, 0)],
            routes_v4: vec![RouteEntry {
                destination: "default".to_string(),
                gateway: Some("192.168.50.1".to_string()),
                interface: "wlan0".to_string(),
                metric: Some(600),
                protocol: None,
            }],
            routes_v6: vec![],
            dns_servers: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
            proxy: ProxyState::default(),
            ipv6_sysctl: Ipv6SysctlState::default(),
            container_bridges: 0,
        },
        wifi: WifiEnvironment {
            connected: Some(WifiConnection {
                interface: "wlan0".to_string(),
                ssid: "LondonFiber_6E".to_string(),
                bssid: "bc:24:11:aa:bb:cc".to_string(),
                freq_mhz: 5220,
                band: "5GHz".to_string(),
                channel: 44,
                width_mhz: 80,
                is_dfs_channel: false,
                rssi_dbm: -79,
                noise_dbm: Some(-95),
                snr_db: Some(16),
                rx_phy_mbps: Some(324.0),
                tx_phy_mbps: Some(270.0),
                wifi_gen: "Wi-Fi 6".to_string(),
                mcs: Some(5),
                nss: Some(2),
                security: "WPA3".to_string(),
                theoretical_goodput_mbps: 185.0,
            }),
            ..Default::default()
        },
        neighbors: vec![neighbor("192.168.50.1", "bc:24:11:aa:bb:00", "wlan0", "PrimaryGateway", Some(1.6), "Ubiquiti")],
        probe: ActiveProbeReport {
            hops: vec![HopMetrics {
                hop: 1, ip: Some("192.168.50.1".to_string()), label: "UniFi Router".to_string(),
                scope: "LAN_Gateway".to_string(), idle_min_ms: Some(1.4), idle_avg_ms: Some(1.9),
                idle_p95_ms: Some(3.0), load_dl_avg_ms: None, load_dl_p95_ms: None,
                load_ul_avg_ms: None, load_ul_p95_ms: None, loss_pct: 0.0, is_icmp_policed_false_loss: false,
            }],
            nat: NatAnalysis {
                nat_layers: 1,
                ont_is_routed_double_nat: false,
                isp_is_cgnat: false,
                cgnat_hop_ip: None,
                stun_mapped_ip: Some("81.187.42.10".to_string()),
                stun_nat_type: "Full Cone (NAT1)".to_string(),
            },
            pmtu: PmtuResult { ipv4_pmtu: Some(1500), ipv6_pmtu: None, has_pmtud_blackhole_risk: false },
            ipv6_health: Ipv6HealthResult { native_v6_reachable: false, prefix_checks: vec![], has_stale_zombie_prefix: false },
            dns_audits: vec![
                dns("1.1.1.1", true, Some(7.2), 0, false),
                dns("8.8.8.8", true, Some(9.5), 0, false),
            ],
            lan_health: LanHealthResult::default(),
            bandwidth: None,
        },
    }
}

fn scenario_6_office_crc_conflict() -> SimulatedScenario {
    SimulatedScenario {
        id: "office-crc-conflict",
        name: "场景6：纯有线百兆退化 + IP 冲突 + CRC 错包 + 突发掉速 + 双层对称 NAT4",
        description: "纯有线 100Mbps 网口且 rx_crc_errors=184 + IP 地址冲突 + 2层对称NAT4 + 原生IPv6通 + 运营商前高后低令牌桶掉速(240M->78M)",
        host: HostStackInfo {
            hostname: "studio-pc".to_string(),
            os: "Ubuntu 22.04".to_string(),
            arch: "x86_64".to_string(),
            kernel: "5.15.0-generic".to_string(),
            interfaces: vec![iface("eth0", "Ethernet", "192.168.8.66", Some(100), Some(false), 184)],
            routes_v4: vec![RouteEntry {
                destination: "default".to_string(),
                gateway: Some("192.168.8.1".to_string()),
                interface: "eth0".to_string(),
                metric: Some(100),
                protocol: None,
            }],
            routes_v6: vec![RouteEntry {
                destination: "default".to_string(),
                gateway: Some("fe80::1".to_string()),
                interface: "eth0".to_string(),
                metric: Some(100),
                protocol: None,
            }],
            dns_servers: vec!["223.5.5.5".to_string()],
            proxy: ProxyState::default(),
            ipv6_sysctl: Ipv6SysctlState::default(),
            container_bridges: 0,
        },
        wifi: WifiEnvironment::default(),
        neighbors: vec![neighbor("192.168.8.1", "9c:9d:7e:11:22:33", "eth0", "PrimaryGateway", Some(0.45), "Huawei")],
        probe: ActiveProbeReport {
            hops: vec![
                HopMetrics {
                    hop: 1, ip: Some("192.168.8.1".to_string()), label: "Gateway".to_string(),
                    scope: "LAN_Gateway".to_string(), idle_min_ms: Some(0.35), idle_avg_ms: Some(0.50),
                    idle_p95_ms: Some(0.8), load_dl_avg_ms: Some(2.2), load_dl_p95_ms: None,
                    load_ul_avg_ms: None, load_ul_p95_ms: None, loss_pct: 0.0, is_icmp_policed_false_loss: false,
                },
                HopMetrics {
                    hop: 2, ip: Some("100.64.5.1".to_string()), label: "ISP CGNAT".to_string(),
                    scope: "ISP_CGNAT".to_string(), idle_min_ms: Some(5.2), idle_avg_ms: Some(6.1),
                    idle_p95_ms: Some(8.0), load_dl_avg_ms: Some(17.2), load_dl_p95_ms: None,
                    load_ul_avg_ms: None, load_ul_p95_ms: None, loss_pct: 0.0, is_icmp_policed_false_loss: false,
                },
            ],
            nat: NatAnalysis {
                nat_layers: 2,
                ont_is_routed_double_nat: false,
                isp_is_cgnat: true,
                cgnat_hop_ip: Some("100.64.5.1".to_string()),
                stun_mapped_ip: Some("183.129.40.12".to_string()),
                stun_nat_type: "Symmetric NAT (NAT4)".to_string(),
            },
            pmtu: PmtuResult { ipv4_pmtu: Some(1492), ipv6_pmtu: Some(1492), has_pmtud_blackhole_risk: false },
            ipv6_health: Ipv6HealthResult { native_v6_reachable: true, prefix_checks: vec![], has_stale_zombie_prefix: false },
            dns_audits: vec![dns("223.5.5.5", true, Some(12.0), 0, false)],
            lan_health: LanHealthResult {
                duplicate_ip_macs: vec![(
                    "192.168.8.66".to_string(),
                    vec!["aa:bb:cc:dd:ee:01".to_string(), "de:ad:be:ef:00:02".to_string()],
                )],
                gateway_ping_jitter_spike_ms: None,
                periodic_awdl_spike_detected: false,
            },
            bandwidth: Some(BandwidthBenchmark {
                primary_interface: "eth0".to_string(),
                selected_v4_source: "腾讯 CDN".to_string(),
                selected_v6_source: "中科大 IPv6".to_string(),
                wan_ipv4_dl_peak_mbps: 94.0,
                wan_ipv4_dl_sustained_mbps: 78.0,
                wan_ipv4_per_sec: vec![94.0, 93.8, 82.0, 78.5, 78.0],
                wan_ipv6_dl_peak_mbps: 240.0,
                wan_ipv6_dl_sustained_mbps: 79.0,
                wan_ipv6_per_sec: vec![220.0, 240.0, 110.0, 80.5, 79.0],
                wan_ul_peak_mbps: 52.0,
                token_bucket_drop_detected: true,
                gateway_internal_http_mbps: Some(94.2),
                near_ap_internal_http_mbps: None,
                suspected_100m_backhaul_bottleneck: false,
                bufferbloat_delta_ms: 12.0,
                bufferbloat_grade: "A".to_string(),
                bottleneck_segment: None,
                estimated_rpm: 3100,
            }),
        },
    }
}

fn scenario_7_weak_wifi_packetloss() -> SimulatedScenario {
    SimulatedScenario {
        id: "weak-wifi-packetloss",
        name: "场景7：实机复刻——极弱信号粘滞 (-83dBm) + 握手 6M + 高丢包",
        description: "Ubuntu 服务器错误粘在 -83dBm 远端主路由上，握手跌至 6M (理论 3.4M)，旁边存在 -33dBm 近端子节点，弱信号丢包导致首跳超时",
        host: HostStackInfo {
            hostname: "homeserver-sim".to_string(),
            os: "Linux".to_string(),
            arch: "x86_64".to_string(),
            kernel: "6.8.0-generic".to_string(),
            interfaces: vec![iface("wlan0", "WiFi", "192.168.88.50", None, None, 0)],
            routes_v4: vec![RouteEntry {
                destination: "default".to_string(),
                gateway: Some("192.168.88.1".to_string()),
                interface: "wlan0".to_string(),
                metric: Some(50),
                protocol: None,
            }],
            routes_v6: vec![],
            dns_servers: vec!["192.168.88.1".to_string(), "223.5.5.5".to_string()],
            proxy: ProxyState::default(),
            ipv6_sysctl: Ipv6SysctlState::default(),
            container_bridges: 6,
        },
        wifi: WifiEnvironment {
            connected: Some(WifiConnection {
                interface: "wlan0".to_string(),
                ssid: "Example_5G".to_string(),
                bssid: "02:00:00:10:00:0b".to_string(),
                freq_mhz: 5200,
                band: "5GHz".to_string(),
                channel: 40,
                width_mhz: 40,
                is_dfs_channel: false,
                rssi_dbm: -83,
                noise_dbm: None,
                snr_db: None,
                rx_phy_mbps: Some(27.0),
                tx_phy_mbps: Some(6.0),
                wifi_gen: "Wi-Fi 5".to_string(),
                mcs: Some(0),
                nss: Some(2),
                security: "WPA2/WPA3 Mixed".to_string(),
                theoretical_goodput_mbps: 3.4,
            }),
            scanned_bss: vec![
                ScannedBss {
                    bssid: "02:00:00:20:00:0f".to_string(),
                    ssid: "Example_5G".to_string(),
                    vendor: Some("Xiaomi".to_string()),
                    freq_mhz: 5200,
                    channel: 40,
                    width_mhz: 160,
                    rssi_dbm: -33,
                    security: "WPA2/WPA3".to_string(),
                    is_same_network: true,
                },
                ScannedBss {
                    bssid: "02:00:00:10:00:0b".to_string(),
                    ssid: "Example_5G".to_string(),
                    vendor: Some("Xiaomi".to_string()),
                    freq_mhz: 5200,
                    channel: 40,
                    width_mhz: 160,
                    rssi_dbm: -83,
                    security: "WPA2/WPA3".to_string(),
                    is_same_network: true,
                },
            ],
            ..Default::default()
        },
        neighbors: vec![neighbor("192.168.88.1", "02:00:00:10:00:08", "wlan0", "PrimaryGateway", None, "Generic")],
        probe: ActiveProbeReport {
            hops: vec![
                HopMetrics {
                    hop: 1, ip: None, label: "Silent Hop".to_string(),
                    scope: "Silent_Hop".to_string(), idle_min_ms: None, idle_avg_ms: None, idle_p95_ms: None,
                    load_dl_avg_ms: None, load_dl_p95_ms: None, load_ul_avg_ms: None, load_ul_p95_ms: None,
                    loss_pct: 100.0, is_icmp_policed_false_loss: false,
                },
                HopMetrics {
                    hop: 12, ip: Some("223.5.5.5".to_string()), label: "AliDNS".to_string(),
                    scope: "Public_WAN".to_string(), idle_min_ms: Some(380.0), idle_avg_ms: Some(407.1), idle_p95_ms: Some(460.0),
                    load_dl_avg_ms: None, load_dl_p95_ms: None, load_ul_avg_ms: None, load_ul_p95_ms: None,
                    loss_pct: 0.0, is_icmp_policed_false_loss: false,
                },
            ],
            nat: NatAnalysis {
                nat_layers: 1,
                ont_is_routed_double_nat: false,
                isp_is_cgnat: false,
                cgnat_hop_ip: None,
                stun_mapped_ip: Some("198.51.100.42:17530".to_string()),
                stun_nat_type: "Cone / Active".to_string(),
            },
            // Because PMTU now returns None under heavy baseline loss (>25% loss), ipv4_pmtu is None here!
            pmtu: PmtuResult { ipv4_pmtu: None, ipv6_pmtu: Some(1492), has_pmtud_blackhole_risk: false },
            ipv6_health: Ipv6HealthResult { native_v6_reachable: true, prefix_checks: vec![], has_stale_zombie_prefix: false },
            dns_audits: vec![dns("192.168.88.1", true, Some(190.2), 0, false)],
            lan_health: LanHealthResult::default(),
            bandwidth: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostics::compute_before_after_diff;

    fn find_out<'a>(outs: &'a [SimulationOutput], id: &str) -> &'a SimulationOutput {
        outs.iter().find(|o| o.id == id).expect("missing simulated scenario")
    }

    #[test]
    fn test_all_seven_unfamiliar_scenarios_pass_consistency_audit() {
        let outputs = run_scenarios(None);
        assert_eq!(outputs.len(), 7);
        for out in &outputs {
            assert!(
                out.audit_warnings.is_empty(),
                "scenario {} failed audit: {:?}",
                out.id,
                out.audit_warnings
            );
        }
    }

    #[test]
    fn test_scenario_1_rental_disaster_honesty_and_hits() {
        let outputs = run_scenarios(Some("rental-disaster"));
        let out = find_out(&outputs, "rental-disaster");
        let ids: Vec<&str> = out.snapshot.findings.iter().map(|f| f.id.as_str()).collect();
        for req in ["L1-01A", "L1-01B", "L1-04", "L1-05A", "L3-05", "L3-05B", "L4-01", "L7-01"] {
            assert!(ids.contains(&req), "missing {} in {:?}", req, ids);
        }
        assert!(!out.snapshot.topology.edges.iter().any(|e| e.label.contains("光纤入户 PON")));
        let s4 = out.snapshot.scenes.iter().find(|s| s.id == "security").unwrap();
        assert_eq!(s4.status, "bad");
    }

    #[test]
    fn test_scenario_2_wired_nas_bridge_connected_and_2500m() {
        let outputs = run_scenarios(Some("wired-nas-bridge"));
        let out = find_out(&outputs, "wired-nas-bridge");
        let s = &out.snapshot;
        assert!(s.topology.edges.iter().any(|e| e.from == "primary_gw" && e.to == "self_host" && e.label.contains("2500Mbps")));
        let s1 = s.scenes.iter().find(|sc| sc.id == "streaming").unwrap();
        assert_eq!(s1.metric_badge, "2500Mbps 有线");
        assert!(s.findings.iter().any(|f| f.id == "L1-03"));
        assert!(s.findings.iter().any(|f| f.id == "ALL-HEALTHY"));
    }

    #[test]
    fn test_scenario_3_enterprise_strict_fw_no_hallucinations() {
        let outputs = run_scenarios(Some("enterprise-strict-fw"));
        let out = find_out(&outputs, "enterprise-strict-fw");
        let s = &out.snapshot;
        let ids: Vec<&str> = s.findings.iter().map(|f| f.id.as_str()).collect();
        for req in ["L1-06B", "L2-05", "L3-05C"] {
            assert!(ids.contains(&req), "missing {} in {:?}", req, ids);
        }
        assert!(s.topology.edges.iter().any(|e| e.label.contains("回程未知")));
        assert!(s.topology.nodes.iter().any(|n| n.id == "lan_clients_pool"));
        let s2 = s.scenes.iter().find(|sc| sc.id == "gaming").unwrap();
        assert_eq!(s2.metric_badge, "ICMP 已屏蔽");
    }

    #[test]
    fn test_scenario_4_geek_mac_tunnel_no_false_gigabit_praise() {
        let outputs = run_scenarios(Some("geek-mac-tunnel"));
        let out = find_out(&outputs, "geek-mac-tunnel");
        let ids: Vec<&str> = out.snapshot.findings.iter().map(|f| f.id.as_str()).collect();
        for req in ["L2-06", "L3-01", "L3-02", "L4-01B", "L7-02A", "L7-02B"] {
            assert!(ids.contains(&req), "missing {} in {:?}", req, ids);
        }
        assert!(!ids.contains(&"L4-PASS"));
    }

    #[test]
    fn test_scenario_5_overseas_clean_fiber_nat1_is_good_and_weak_wifi_flagged() {
        let outputs = run_scenarios(Some("overseas-clean-fiber"));
        let out = find_out(&outputs, "overseas-clean-fiber");
        let s = &out.snapshot;
        assert!(s.findings.iter().any(|f| f.id == "L1-06B"));
        assert!(s.health_score < 92);
        let s3 = s.scenes.iter().find(|sc| sc.id == "wifi").unwrap();
        assert_eq!(s3.status, "bad");
        let s4 = s.scenes.iter().find(|sc| sc.id == "security").unwrap();
        assert_eq!(s4.status, "good");
        assert_eq!(s4.metric_badge, "公网单层 NAT");
    }

    #[test]
    fn test_scenario_6_office_crc_conflict_wired_and_sym_nat() {
        let outputs = run_scenarios(Some("office-crc-conflict"));
        let out = find_out(&outputs, "office-crc-conflict");
        let s = &out.snapshot;
        let ids: Vec<&str> = s.findings.iter().map(|f| f.id.as_str()).collect();
        for req in ["L1-01A", "L1-02", "L2-01", "L3-05B", "L4-02"] {
            assert!(ids.contains(&req), "missing {} in {:?}", req, ids);
        }
        assert!(s.topology.edges.iter().any(|e| e.to == "self_host" && e.label.contains("100Mbps")));
        let s4 = s.scenes.iter().find(|sc| sc.id == "security").unwrap();
        assert_eq!(s4.metric_badge, "NAT4 + IPv6");
    }

    #[test]
    fn test_scenario_7_weak_wifi_packetloss_and_cross_mode_diff() {
        let outputs = run_scenarios(Some("weak-wifi-packetloss"));
        let out = find_out(&outputs, "weak-wifi-packetloss");
        let s = &out.snapshot;
        let ids: Vec<&str> = s.findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains(&"L1-06B"));
        assert!(ids.contains(&"L2-05"));
        assert!(!ids.contains(&"L3-05C"));

        let s1 = s.scenes.iter().find(|sc| sc.id == "streaming").unwrap();
        assert_eq!(s1.status, "bad");
        let s2 = s.scenes.iter().find(|sc| sc.id == "gaming").unwrap();
        assert_eq!(s2.status, "bad");
        assert_eq!(s2.metric_badge, "无线严重丢包");

        // Verify deep -> quick cross-mode diff does not falsely mark L4 issues as resolved
        let mut prev_deep = s.clone();
        prev_deep.mode = "deep".to_string();
        prev_deep.findings.push(DiagnosticFinding {
            id: "L4-00".to_string(),
            layer: "L4".to_string(),
            severity: "warning".to_string(),
            title: "bw timeout".to_string(),
            plain_title: "没能连上公网测速节点".to_string(),
            evidence: "".to_string(),
            mechanism: "".to_string(),
            recommendation: "".to_string(),
            plain_steps: vec![],
        });
        let diff = compute_before_after_diff(&prev_deep, s);
        assert!(!diff.resolved_titles.contains(&"没能连上公网测速节点".to_string()));
    }
}
