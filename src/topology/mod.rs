pub mod fingerprints;

use crate::models::*;
use std::collections::BTreeMap;

pub fn build_topology_graph(
    host: &HostStackInfo,
    wifi: &WifiEnvironment,
    neighbors: &[NeighborDevice],
    probe: &ActiveProbeReport,
) -> TopologyGraph {
    let mut nodes = Vec::new();
    let mut edges = Vec::new();

    // 1. WAN / ISP Node
    let mut wan_details = BTreeMap::new();
    wan_details.insert("NAT总层数".to_string(), format!("{} 层", probe.nat.nat_layers));
    wan_details.insert(
        "CGNAT大内网".to_string(),
        if probe.nat.isp_is_cgnat {
            format!("是 ({})", probe.nat.cgnat_hop_ip.as_deref().unwrap_or("10.x/100.64.x"))
        } else {
            "否 (疑似公网IP)".to_string()
        },
    );
    if let Some(ref mip) = probe.nat.stun_mapped_ip {
        wan_details.insert("STUN公网映射出口".to_string(), mip.clone());
    }
    wan_details.insert("NAT穿透类型".to_string(), probe.nat.stun_nat_type.clone());
    wan_details.insert(
        "原生IPv6连通".to_string(),
        if probe.ipv6_health.native_v6_reachable { "已打通 (/64双栈)" } else { "不可达" }.to_string(),
    );
    if let Some(p4) = probe.pmtu.ipv4_pmtu {
        wan_details.insert("Path MTU (v4/v6)".to_string(), format!("{} / {} B", p4, probe.pmtu.ipv6_pmtu.unwrap_or(0)));
    }

    let mut wan_metrics = vec![
        format!(
            "IPv4: {} | STUN: {}",
            if probe.nat.isp_is_cgnat { "CGNAT内网" } else { "公网直通" },
            probe.nat.stun_nat_type
        ),
        format!(
            "IPv6: {} | PMTU: {}",
            if probe.ipv6_health.native_v6_reachable { "原生双栈正常" } else { "未就绪" },
            probe
                .pmtu
                .ipv4_pmtu
                .map(|p| format!("{}B", p))
                .unwrap_or_else(|| "未知/禁ICMP".to_string())
        ),
    ];
    if let Some(ref bw) = probe.bandwidth {
        wan_metrics.push(format!(
            "实测下行 {:.1}M (v6 {:.1}M) | 上行 {:.1}M | 评级 {}",
            bw.wan_ipv4_dl_peak_mbps, bw.wan_ipv6_dl_peak_mbps, bw.wan_ul_peak_mbps, bw.bufferbloat_grade
        ));
    }

    nodes.push(TopoNode {
        id: "wan_isp".to_string(),
        zone: "wan".to_string(),
        layer_rank: 0,
        title: "运营商城域网 / 互联网出口".to_string(),
        subtitle: probe.nat.stun_mapped_ip.clone().unwrap_or_else(|| "ISP Broadband".to_string()),
        badge: format!("NAT×{}", probe.nat.nat_layers),
        status: if probe.ipv6_health.has_stale_zombie_prefix || probe.pmtu.has_pmtud_blackhole_risk {
            "warning"
        } else {
            "healthy"
        }
        .to_string(),
        metrics: wan_metrics,
        details: wan_details,
    });

    // 2. Optional Upstream ONT / Modem Hop (if double NAT detected at hop 2 like 192.168.1.1)
    let mut prev_wan_id = "wan_isp".to_string();
    if let Some(ont_hop) = probe.hops.iter().find(|h| h.scope == "Upstream_ONT") {
        let ont_ip = ont_hop
            .ip
            .clone()
            .unwrap_or_else(|| "未知上游IP".to_string());
        let ont_nb = neighbors.iter().find(|n| n.ip == ont_ip);
        let title = ont_nb
            .and_then(|n| n.router_fp.as_ref())
            .map(|f| f.model_name.clone())
            .unwrap_or_else(|| "上级路由 / 入户光猫".to_string());

        let is_confirmed_modem = ont_nb
            .and_then(|n| n.router_fp.as_ref())
            .map(|f| {
                let text = format!("{} {}", f.brand, f.model_name).to_lowercase();
                text.contains("ont")
                    || text.contains("pon")
                    || text.contains("光猫")
                    || text.contains("cmcc")
                    || text.contains("ctcc")
                    || text.contains("cucc")
                    || text.contains("zte")
            })
            .unwrap_or(false)
            || ont_nb.map(|n| n.role == "UpstreamModem").unwrap_or(false);

        let mut det = BTreeMap::new();
        det.insert("管理IP".to_string(), ont_ip.clone());
        det.insert("工作模式".to_string(), "上游路由模式 (产生额外一层NAT)".to_string());
        if let Some(idle) = ont_hop.idle_avg_ms {
            det.insert("空载延迟".to_string(), format!("{:.2} ms", idle));
        }
        if let Some(dl) = ont_hop.load_dl_avg_ms {
            det.insert("满载延迟".to_string(), format!("{:.2} ms", dl));
        }

        let rtt_metric = match (ont_hop.idle_avg_ms, ont_hop.load_dl_avg_ms) {
            (Some(idle), Some(dl)) => format!("RTT: 空载 {:.1}ms / 满载 {:.1}ms", idle, dl),
            (Some(idle), None) => format!("RTT: 空载 {:.1}ms", idle),
            _ => "RTT: 未知 (禁Ping/超时)".to_string(),
        };

        nodes.push(TopoNode {
            id: "upstream_ont".to_string(),
            zone: "gateway".to_string(),
            layer_rank: 1,
            title,
            subtitle: ont_ip.clone(),
            badge: "上级路由".to_string(),
            status: "healthy".to_string(),
            metrics: vec![format!("IP: {} (二次NAT上游)", ont_ip), rtt_metric],
            details: det,
        });

        edges.push(TopoEdge {
            from: "wan_isp".to_string(),
            to: "upstream_ont".to_string(),
            medium: "wan".to_string(),
            label: if is_confirmed_modem {
                "光纤入户 PON".to_string()
            } else {
                "上级路由 / 接入网上联".to_string()
            },
            sublabel: None,
            status: "healthy".to_string(),
        });
        prev_wan_id = "upstream_ont".to_string();
    }

    // 3. Primary Gateway Router
    let default_route = host.routes_v4.iter().find(|r| r.destination == "default");
    let primary_if = default_route.map(|r| r.interface.clone());
    let gw_ip = default_route
        .and_then(|r| r.gateway.clone())
        .unwrap_or_else(|| "未知网关".to_string());
    let gw_nb = neighbors.iter().find(|n| n.ip == gw_ip);
    let gw_title = gw_nb
        .and_then(|n| n.router_fp.as_ref())
        .map(|f| f.model_name.clone())
        .unwrap_or_else(|| "主路由器 (默认网关)".to_string());

    let mut gw_det = BTreeMap::new();
    gw_det.insert("网关IP".to_string(), gw_ip.clone());
    if let Some(nb) = gw_nb {
        if let Some(ref m) = nb.mac {
            gw_det.insert("MAC地址".to_string(), m.clone());
        }
        if let Some(ref fp) = nb.router_fp {
            if let Some(ref rom) = fp.firmware {
                gw_det.insert("固件版本".to_string(), rom.clone());
            }
            gw_det.insert(
                "硬件特性".to_string(),
                format!(
                    "2.5G口:{} | MLO:{} | Mesh:{}",
                    if fp.has_25g_port { "支持" } else { "千兆" },
                    if fp.supports_mlo { "支持" } else { "无" },
                    if fp.is_mesh_capable { "支持" } else { "否" }
                ),
            );
        }
    }
    let gw_hop = probe.hops.iter().find(|h| h.ip.as_deref() == Some(&gw_ip));
    let gw_dns_ms = probe
        .dns_audits
        .iter()
        .find(|d| d.server == gw_ip)
        .and_then(|d| d.avg_ms);

    nodes.push(TopoNode {
        id: "primary_gw".to_string(),
        zone: "gateway".to_string(),
        layer_rank: 2,
        title: gw_title,
        subtitle: gw_ip.clone(),
        badge: "主路由网关".to_string(),
        status: "healthy".to_string(),
        metrics: vec![
            format!(
                "IP: {} | MAC: {}",
                gw_ip,
                gw_nb.and_then(|n| n.mac.as_deref()).unwrap_or("-")
            ),
            format!(
                "RTT: {} | DNS转发: {}",
                gw_hop
                    .and_then(|h| h.idle_avg_ms)
                    .map(|v| format!("{:.1}ms", v))
                    .unwrap_or_else(|| "未知 (禁Ping)".to_string()),
                gw_dns_ms.map(|v| format!("{:.1}ms", v)).unwrap_or_else(|| "-".to_string())
            ),
        ],
        details: gw_det,
    });

    edges.push(TopoEdge {
        from: prev_wan_id,
        to: "primary_gw".to_string(),
        medium: "wired".to_string(),
        label: "WAN 上联有线".to_string(),
        sublabel: None,
        status: "healthy".to_string(),
    });

    // 4. Mesh Sub-Router / Near-end AP (if connected BSSID belongs to a non-gateway neighbor!)
    let mut host_wireless_upstream = "primary_gw".to_string();
    for nb in neighbors.iter().filter(|n| n.role == "MeshSubRouter" && n.ip != gw_ip) {
        let node_id = format!("mesh_{}", nb.ip.replace('.', "_"));
        let ap_title = nb
            .router_fp
            .as_ref()
            .map(|f| f.model_name.clone())
            .or_else(|| nb.custom_label.clone())
            .unwrap_or_else(|| "二层无线 AP / Mesh 子节点".to_string());

        let mut det = BTreeMap::new();
        det.insert("管理IP".to_string(), nb.ip.clone());
        if let Some(ref m) = nb.mac {
            det.insert("有线MAC".to_string(), m.clone());
        }
        if !nb.clustered_bssids.is_empty() {
            det.insert("聚类射频BSSID".to_string(), nb.clustered_bssids.join(" ; "));
        }
        if let Some(ref fp) = nb.router_fp {
            if let Some(ref rom) = fp.firmware {
                det.insert("固件版本".to_string(), rom.clone());
            }
        }

        // Infer wired vs wireless backhaul ONLY when both AP RTT and Gateway min RTT are observed
        let bh_inferred = match (nb.min_rtt_ms, gw_hop.and_then(|h| h.idle_min_ms)) {
            (Some(ap_rtt), Some(gw_min)) => {
                let delta = (gw_min - ap_rtt).max(0.0);
                Some((ap_rtt, delta, delta < 1.3))
            }
            _ => None,
        };
        let bh_100m_risk = probe
            .bandwidth
            .as_ref()
            .map(|b| b.suspected_100m_backhaul_bottleneck)
            .unwrap_or(false);

        let (badge, edge_medium, edge_label, edge_sub, rtt_str) = match bh_inferred {
            Some((ap_rtt, delta, is_wired_bh)) => {
                let b = if is_wired_bh { "有线Mesh(推断)" } else { "无线Mesh(推断)" };
                let med = if is_wired_bh { "wired" } else { "wifi" };
                let lbl = if bh_100m_risk {
                    "⚠️ 回程疑似卡百兆 (100Mbps)".to_string()
                } else if is_wired_bh {
                    "有线 Mesh 回程 (推断)".to_string()
                } else {
                    "无线 Mesh 回程 (推断)".to_string()
                };
                (
                    b.to_string(),
                    med.to_string(),
                    lbl,
                    Some(format!("段间延迟 +{:.2}ms", delta)),
                    format!("{:.2}ms", ap_rtt),
                )
            }
            None => (
                "Mesh/AP 节点".to_string(),
                "wired".to_string(),
                if bh_100m_risk {
                    "⚠️ 回程疑似卡百兆 (100Mbps)".to_string()
                } else {
                    "回程未知 (禁Ping)".to_string()
                },
                nb.min_rtt_ms.map(|r| format!("AP RTT {:.2}ms", r)),
                nb.min_rtt_ms
                    .map(|r| format!("{:.2}ms", r))
                    .unwrap_or_else(|| "未知".to_string()),
            ),
        };

        nodes.push(TopoNode {
            id: node_id.clone(),
            zone: "lan_infra".to_string(),
            layer_rank: 3,
            title: ap_title,
            subtitle: nb.ip.clone(),
            badge,
            status: if bh_100m_risk { "critical" } else { "healthy" }.to_string(),
            metrics: vec![
                format!("IP: {} | RTT: {}", nb.ip, rtt_str),
                format!(
                    "聚合射频: {} 个BSSID",
                    nb.clustered_bssids.len().max(1)
                ),
            ],
            details: det,
        });

        edges.push(TopoEdge {
            from: "primary_gw".to_string(),
            to: node_id.clone(),
            medium: edge_medium,
            label: edge_label,
            sublabel: edge_sub,
            status: if bh_100m_risk { "critical" } else { "healthy" }.to_string(),
        });

        // Check if current host Wi-Fi is associated to this Mesh AP
        if let Some(ref conn) = wifi.connected {
            if let Some(ref m) = nb.mac {
                if crate::platform::oui::are_macs_same_physical_device(m, &conn.bssid) {
                    host_wireless_upstream = node_id.clone();
                }
            }
        }
    }

    // 5. Current Host Node (Self)
    let mut self_det = BTreeMap::new();
    self_det.insert("系统内核".to_string(), format!("{} ({})", host.kernel, host.arch));
    self_det.insert("容器网桥数".to_string(), format!("{} 个", host.container_bridges));
    self_det.insert("上游DNS".to_string(), host.dns_servers.join(", "));
    for iface in &host.interfaces {
        if iface.kind != "Loopback" {
            self_det.insert(
                format!("接口 {}", iface.name),
                format!(
                    "[{}] UP={} IP={} 速率={} CRC错包={}",
                    iface.kind,
                    iface.is_up,
                    iface.ipv4.join(","),
                    iface.speed_mbps.map(|s| format!("{}M", s)).unwrap_or_else(|| "无线/虚拟".to_string()),
                    iface.errors.rx_crc_errors + iface.errors.rx_errors
                ),
            );
        }
    }

    let mut self_metrics = Vec::new();
    for iface in host.interfaces.iter().filter(|i| i.kind == "WiFi" || i.kind == "Ethernet") {
        if !iface.ipv4.is_empty() || iface.is_up {
            self_metrics.push(format!(
                "{} ({}): {}",
                iface.name,
                iface.kind,
                iface.ipv4.first().cloned().unwrap_or_else(|| "无IPv4".to_string())
            ));
        }
    }
    if host.container_bridges > 0 {
        self_metrics.push(format!("Docker 隔离网桥: {} 个 | 代理端口: {:?}", host.container_bridges, host.proxy.local_proxy_ports));
    }

    nodes.push(TopoNode {
        id: "self_host".to_string(),
        zone: "endpoints".to_string(),
        layer_rank: 4,
        title: format!("本机节点 {}", host.hostname),
        subtitle: host.os.clone(),
        badge: "诊断主控".to_string(),
        status: if host.proxy.dual_proxy_conflict || host.ipv6_sysctl.ra_swallowed_risk {
            "warning"
        } else {
            "healthy"
        }
        .to_string(),
        metrics: self_metrics,
        details: self_det,
    });

    if let Some(ref conn) = wifi.connected {
        edges.push(TopoEdge {
            from: host_wireless_upstream.clone(),
            to: "self_host".to_string(),
            medium: "wifi".to_string(),
            label: format!("{} Ch{} ({}MHz)", conn.wifi_gen, conn.channel, conn.width_mhz),
            sublabel: Some(format!(
                "{}dBm | 握手 {:.0}M (理论 {:.0}M)",
                conn.rssi_dbm,
                conn.tx_phy_mbps.or(conn.rx_phy_mbps).unwrap_or(0.0),
                conn.theoretical_goodput_mbps
            )),
            status: if conn.rssi_dbm < -75 {
                "critical"
            } else if conn.band == "2.4GHz" || conn.rssi_dbm < -72 {
                "warning"
            } else {
                "healthy"
            }
            .to_string(),
        });
    } else {
        // Pure wired host (or default route on wired Ethernet): connect primary_gw -> self_host
        let wired_iface = primary_if
            .as_deref()
            .and_then(|ifn| host.interfaces.iter().find(|i| i.name == ifn))
            .or_else(|| host.interfaces.iter().find(|i| i.kind == "Ethernet" && i.is_up));
        let (edge_label, edge_status) = match wired_iface.and_then(|i| i.speed_mbps) {
            Some(100) => ("⚠️ 100Mbps 百兆退化有线".to_string(), "critical"),
            Some(s) => (format!("{}Mbps 有线直连", s), "healthy"),
            None => ("有线直连 (速率未知)".to_string(), "healthy"),
        };
        let gw_sub = gw_hop
            .and_then(|h| h.idle_avg_ms)
            .map(|ms| format!("网关 RTT {:.2}ms", ms));
        edges.push(TopoEdge {
            from: "primary_gw".to_string(),
            to: "self_host".to_string(),
            medium: "wired".to_string(),
            label: edge_label,
            sublabel: gw_sub,
            status: edge_status.to_string(),
        });
    }

    // 6. Secondary Direct Wired Peers (only on a DIFFERENT physical Ethernet interface than primary default route!)
    //    and LAN Client Summary (including large /16 corporate subnets on primary interface)
    let mut lan_clients = Vec::new();
    for nb in neighbors {
        if nb.ip == gw_ip || nb.role == "MeshSubRouter" || nb.role == "UpstreamModem" {
            continue;
        }
        let nb_iface = host.interfaces.iter().find(|i| i.name == nb.interface);
        let is_secondary_wired_link = primary_if
            .as_deref()
            .map(|p| p != nb.interface)
            .unwrap_or(false)
            && nb_iface.map(|i| i.kind == "Ethernet").unwrap_or(false);

        if is_secondary_wired_link {
            let peer_id = format!("wired_peer_{}", nb.ip.replace('.', "_"));
            let mut pdet = BTreeMap::new();
            pdet.insert("对端IP".to_string(), nb.ip.clone());
            pdet.insert("直连接口".to_string(), nb.interface.clone());
            if let Some(ref m) = nb.mac {
                pdet.insert("MAC地址".to_string(), m.clone());
            }
            let speed_opt = nb_iface.and_then(|i| i.speed_mbps);
            let speed_text = speed_opt
                .map(|s| format!("{}Mbps 全双工", s))
                .unwrap_or_else(|| "速率未知".to_string());
            let rtt_text = nb
                .min_rtt_ms
                .map(|r| format!("{:.2}ms", r))
                .unwrap_or_else(|| "未知".to_string());

            nodes.push(TopoNode {
                id: peer_id.clone(),
                zone: "endpoints".to_string(),
                layer_rank: 4,
                title: nb.custom_label.clone().unwrap_or_else(|| format!("有线直连主机 ({})", nb.ip)),
                subtitle: nb.ip.clone(),
                badge: "有线专线".to_string(),
                status: if speed_opt == Some(100) { "critical" } else { "healthy" }.to_string(),
                metrics: vec![
                    format!("接口: {} ({})", nb.interface, speed_text),
                    format!("RTT: {}", rtt_text),
                ],
                details: pdet,
            });
            edges.push(TopoEdge {
                from: "self_host".to_string(),
                to: peer_id,
                medium: "wired".to_string(),
                label: speed_opt
                    .map(|s| format!("{}Mbps 有线直连", s))
                    .unwrap_or_else(|| "有线直连".to_string()),
                sublabel: nb.min_rtt_ms.map(|r| format!("{:.2}ms 专线", r)),
                status: if speed_opt == Some(100) { "critical" } else { "healthy" }.to_string(),
            });
        } else {
            lan_clients.push(nb);
        }
    }

    if !lan_clients.is_empty() {
        let mut cdet = BTreeMap::new();
        for c in &lan_clients {
            let label = c
                .custom_label
                .as_deref()
                .or(c.vendor.as_deref())
                .unwrap_or("终端");
            cdet.insert(
                c.ip.clone(),
                format!("{} | MAC: {} | {}", label, c.mac.as_deref().unwrap_or("-"), c.state),
            );
        }
        let preview: Vec<String> = lan_clients
            .iter()
            .take(3)
            .map(|c| {
                format!(
                    "{} ({})",
                    c.ip,
                    c.custom_label.as_deref().or(c.vendor.as_deref()).unwrap_or("设备")
                )
            })
            .collect();

        let subnet_label = gw_ip
            .rsplit_once('.')
            .map(|(p, _)| format!("{}.x", p))
            .unwrap_or_else(|| primary_if.clone().unwrap_or_else(|| "LAN".to_string()));

        nodes.push(TopoNode {
            id: "lan_clients_pool".to_string(),
            zone: "endpoints".to_string(),
            layer_rank: 4,
            title: format!("局域网活跃终端组 ({} 台)", lan_clients.len()),
            subtitle: subnet_label,
            badge: "活跃设备".to_string(),
            status: "info".to_string(),
            metrics: preview,
            details: cdet,
        });
        edges.push(TopoEdge {
            from: "primary_gw".to_string(),
            to: "lan_clients_pool".to_string(),
            medium: if wifi.connected.is_some() { "wifi" } else { "wired" }.to_string(),
            label: "LAN / Mesh 覆盖".to_string(),
            sublabel: Some(format!("发现 {} 台邻居设备", lan_clients.len())),
            status: "healthy".to_string(),
        });
    }

    // 7. Strong RF Co-Channel / Adjacent Interference Node (if any critical interferer exists)
    if let Some(worst) = wifi.co_channel_conflicts.iter().find(|c| c.severity == "critical") {
        let mut idet = BTreeMap::new();
        for c in &wifi.co_channel_conflicts {
            idet.insert(
                c.interferer_bssid.clone(),
                format!("SSID: {} | Ch{} | {}dBm | {}", c.interferer_ssid, c.channel, c.rssi_dbm, c.conflict_type),
            );
        }
        nodes.push(TopoNode {
            id: "rf_interferer".to_string(),
            zone: "lan_infra".to_string(),
            layer_rank: 3,
            title: format!("强空口干扰源 ({})", if worst.interferer_ssid.is_empty() { "隐藏SSID" } else { &worst.interferer_ssid }),
            subtitle: worst.interferer_bssid.clone(),
            badge: "同频/邻频碰撞".to_string(),
            status: "critical".to_string(),
            metrics: vec![
                format!("Ch{} | 信号高达 {}dBm", worst.channel, worst.rssi_dbm),
                format!("类型: {}", worst.conflict_type),
            ],
            details: idet,
        });
        edges.push(TopoEdge {
            from: "rf_interferer".to_string(),
            to: host_wireless_upstream,
            medium: "interference".to_string(),
            label: format!("⚡ Ch{} 强干扰 ({}dBm)", worst.channel, worst.rssi_dbm),
            sublabel: None,
            status: "critical".to_string(),
        });
    }

    TopologyGraph { nodes, edges }
}
