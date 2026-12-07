use crate::models::{HopMetrics, LanHealthResult, NatAnalysis, NeighborDevice};
use crate::platform::run_cmd;
use std::collections::HashMap;
use std::net::Ipv4Addr;

pub async fn trace_and_analyze_path(
    gateway_ip: Option<&str>,
    neighbors: &mut [NeighborDevice],
) -> (Vec<HopMetrics>, NatAnalysis, LanHealthResult) {
    // 1. Measure fast min_rtt_ms for key LAN neighbors (gateway, mesh APs, direct wired peers)
    for nb in neighbors.iter_mut() {
        if nb.role == "PrimaryGateway"
            || nb.role == "MeshSubRouter"
            || nb.role == "DirectWiredPeer"
            || !gateway_ip
                .and_then(|g| g.rsplit_once('.').map(|(p, _)| nb.ip.starts_with(p)))
                .unwrap_or(true)
        {
            if let Some((min_ms, _, _, _)) = ping_stats(&nb.ip, 5, "0.05").await {
                nb.min_rtt_ms = Some(min_ms);
            }
        }
    }

    // 2. Discover L3 hops toward 223.5.5.5
    let mut raw_hops: Vec<(u8, Option<String>)> = Vec::new();
    if let Some(tr) = discover_route_hops("223.5.5.5", 10).await {
        raw_hops = tr;
    }
    if raw_hops.is_empty() {
        if let Some(gw) = gateway_ip {
            raw_hops.push((1, Some(gw.to_string())));
        }
        raw_hops.push((9, Some("223.5.5.5".to_string())));
    }

    // Insert Layer-2 Mesh Sub-Router as logical Hop 0 if present so Bufferbloat matrix covers AP vs Backhaul!
    let mut hops: Vec<HopMetrics> = Vec::new();
    if let Some(ap) = neighbors
        .iter()
        .find(|n| n.role == "MeshSubRouter" && Some(n.ip.as_str()) != gateway_ip)
    {
        hops.push(HopMetrics {
            hop: 0,
            ip: Some(ap.ip.clone()),
            label: ap
                .router_fp
                .as_ref()
                .map(|f| f.model_name.clone())
                .unwrap_or_else(|| "近端二层 AP / Mesh 节点".to_string()),
            scope: "LAN_AP".to_string(),
            idle_min_ms: None,
            idle_avg_ms: None,
            idle_p95_ms: None,
            load_dl_avg_ms: None,
            load_dl_p95_ms: None,
            load_ul_avg_ms: None,
            load_ul_p95_ms: None,
            loss_pct: 0.0,
            is_icmp_policed_false_loss: false,
        });
    }

    for (ttl, ip_opt) in raw_hops {
        let scope = match ip_opt.as_deref() {
            Some(ip) if Some(ip) == gateway_ip => "LAN_Gateway",
            Some(ip) if is_private_lan_ip(ip) => "Upstream_ONT",
            Some(ip) if is_cgnat_or_isp_private(ip) => "ISP_CGNAT",
            Some(_) => "Public_WAN",
            None => "Silent_Hop",
        }
        .to_string();

        let label = match scope.as_str() {
            "LAN_Gateway" => "主路由网关".to_string(),
            "Upstream_ONT" => "上级光猫 / 二级网关".to_string(),
            "ISP_CGNAT" => "运营商城域大内网 (CGNAT)".to_string(),
            "Public_WAN" => {
                if ip_opt.as_deref() == Some("223.5.5.5") {
                    "公网基准节点 (AliDNS)".to_string()
                } else {
                    "运营商骨干路由".to_string()
                }
            }
            _ => "静默路由跳 (禁ICMP)".to_string(),
        };

        // Keep key diagnostic hops without flooding 10 silent '*' hops
        if ip_opt.is_some() || ttl <= 4 {
            hops.push(HopMetrics {
                hop: ttl,
                ip: ip_opt,
                label,
                scope,
                idle_min_ms: None,
                idle_avg_ms: None,
                idle_p95_ms: None,
                load_dl_avg_ms: None,
                load_dl_p95_ms: None,
                load_ul_avg_ms: None,
                load_ul_p95_ms: None,
                loss_pct: 0.0,
                is_icmp_policed_false_loss: false,
            });
        }
    }

    // Ensure 223.5.5.5 destination is always at the tail
    if !hops.iter().any(|h| h.ip.as_deref() == Some("223.5.5.5")) {
        hops.push(HopMetrics {
            hop: 12,
            ip: Some("223.5.5.5".to_string()),
            label: "公网基准节点 (AliDNS)".to_string(),
            scope: "Public_WAN".to_string(),
            idle_min_ms: None,
            idle_avg_ms: None,
            idle_p95_ms: None,
            load_dl_avg_ms: None,
            load_dl_p95_ms: None,
            load_ul_avg_ms: None,
            load_ul_p95_ms: None,
            loss_pct: 0.0,
            is_icmp_policed_false_loss: false,
        });
    }

    // 3. Measure Idle Baseline RTT concurrently across all active hops
    let mut ping_futs = Vec::new();
    for h in &hops {
        let ip_clone = h.ip.clone();
        ping_futs.push(async move {
            if let Some(ip) = ip_clone {
                ping_stats(&ip, 10, "0.1").await
            } else {
                None
            }
        });
    }
    let results = futures_util::future::join_all(ping_futs).await;
    for (h, res) in hops.iter_mut().zip(results.into_iter()) {
        if let Some((min_v, avg_v, p95_v, loss)) = res {
            h.idle_min_ms = Some(min_v);
            h.idle_avg_ms = Some(avg_v);
            h.idle_p95_ms = Some(p95_v);
            h.loss_pct = loss;
        } else if h.ip.is_some() {
            h.loss_pct = 100.0;
        }
    }

    // Rule #1 Anti-False-Positive: If destination loss == 0%, intermediate hop loss is Control Plane ICMP Policing!
    let dest_loss = hops.last().map(|h| h.loss_pct).unwrap_or(0.0);
    let last_idx = hops.len().saturating_sub(1);
    for (idx, h) in hops.iter_mut().enumerate() {
        if idx < last_idx && h.loss_pct > 0.0 && dest_loss == 0.0 {
            h.is_icmp_policed_false_loss = true;
        }
    }

    // 4. Compute NAT layer count
    let ont_routed = hops.iter().any(|h| h.scope == "Upstream_ONT");
    let cgnat_hop = hops
        .iter()
        .find(|h| h.scope == "ISP_CGNAT")
        .and_then(|h| h.ip.clone());
    let isp_is_cgnat = cgnat_hop.is_some();
    let mut nat_layers = 1u8;
    if ont_routed {
        nat_layers += 1;
    }
    if isp_is_cgnat {
        nat_layers += 1;
    }

    // 5. LAN Duplicate-IP ARP check & high-freq jitter spike check on gateway
    let mut ip_to_macs: HashMap<String, Vec<String>> = HashMap::new();
    for nb in neighbors.iter() {
        if let Some(ref m) = nb.mac {
            let entry = ip_to_macs.entry(nb.ip.clone()).or_default();
            if !entry.contains(m) {
                entry.push(m.clone());
            }
        }
    }
    let duplicate_ip_macs: Vec<(String, Vec<String>)> = ip_to_macs
        .into_iter()
        .filter(|(_, macs)| macs.len() > 1)
        .collect();

    let mut jitter_spike = None;
    let mut awdl_spike = false;
    if let Some(gw) = gateway_ip {
        if let Some((min_v, avg_v, p95_v, _)) = ping_stats(gw, 25, "0.04").await {
            let spike = p95_v - min_v;
            jitter_spike = Some((spike * 10.0).round() / 10.0);
            if cfg!(target_os = "macos") && spike > 35.0 && avg_v < 25.0 {
                awdl_spike = true;
            }
        }
    }

    let nat = NatAnalysis {
        nat_layers,
        ont_is_routed_double_nat: ont_routed,
        isp_is_cgnat,
        cgnat_hop_ip: cgnat_hop,
        stun_mapped_ip: None,
        stun_nat_type: String::new(),
    };

    let lan_health = LanHealthResult {
        duplicate_ip_macs,
        gateway_ping_jitter_spike_ms: jitter_spike,
        periodic_awdl_spike_detected: awdl_spike,
    };

    (hops, nat, lan_health)
}

async fn discover_route_hops(target: &str, max_hops: u8) -> Option<Vec<(u8, Option<String>)>> {
    let mh = max_hops.to_string();
    let out = if cfg!(target_os = "windows") {
        run_cmd("tracert", &["-d", "-h", &mh, "-w", "600", target], 9000).await?
    } else if let Some(tr) = run_cmd("traceroute", &["-n", "-m", &mh, "-q", "1", "-w", "1", "--", target], 9000).await {
        tr
    } else if cfg!(target_os = "linux") {
        // Fallback to iputils tracepath (commonly preinstalled when traceroute is absent)
        run_cmd("tracepath", &["-n", "-m", &mh, target], 9000).await?
    } else {
        return None;
    };

    let mut hops = Vec::new();
    for line in out.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 2 {
            continue;
        }
        let ttl_str = cols[0].trim_end_matches(|c: char| c == ':' || c == '?');
        let Ok(ttl) = ttl_str.parse::<u8>() else { continue };
        let ip = cols
            .iter()
            .skip(1)
            .find(|tok| tok.parse::<Ipv4Addr>().is_ok())
            .map(|s| s.to_string());
        let reached = ip.as_deref() == Some(target);
        hops.push((ttl, ip));
        if reached {
            break;
        }
    }
    Some(hops)
}

pub async fn ping_stats(target: &str, count: u32, interval_sec: &str) -> Option<(f64, f64, f64, f64)> {
    // Reject invalid IPs / leading dashes
    let _ip: std::net::IpAddr = target.parse().ok()?;
    let cnt = count.to_string();
    let req_iv = interval_sec.parse::<f64>().unwrap_or(0.2);

    let out = if cfg!(target_os = "linux") {
        // Non-root Linux iputils-ping requires interval >= 0.2s unless CAP_NET_RAW/root
        let safe_iv = if req_iv < 0.2 { "0.2" } else { interval_sec };
        let ms_per_pkt = (safe_iv.parse::<f64>().unwrap_or(0.2) * 1000.0) as u64 + 120;
        let timeout_ms = (count as u64) * ms_per_pkt + 2500;
        if let Some(res) = run_cmd("ping", &["-c", &cnt, "-i", interval_sec, "-W", "1", "--", target], (count as u64) * 350 + 2500).await {
            res
        } else {
            run_cmd("ping", &["-c", &cnt, "-i", safe_iv, "-W", "1", "--", target], timeout_ms).await?
        }
    } else if cfg!(target_os = "macos") {
        // Non-root macOS ping prohibits interval < 0.1s
        let safe_iv = if req_iv < 0.1 { "0.1" } else { interval_sec };
        let ms_per_pkt = (safe_iv.parse::<f64>().unwrap_or(0.1) * 1000.0) as u64 + 120;
        run_cmd("ping", &["-c", &cnt, "-i", safe_iv, "-W", "800", "--", target], (count as u64) * ms_per_pkt + 2500).await?
    } else {
        // Windows ping sends ~1 packet/sec; scale timeout safely
        let eff_cnt = count.min(10).to_string();
        let eff_num = count.min(10) as u64;
        run_cmd("ping", &["-n", &eff_cnt, "-w", "800", target], eff_num * 1200 + 2500).await?
    };

    parse_ping_output(&out)
}

pub fn parse_ping_output(out: &str) -> Option<(f64, f64, f64, f64)> {
    let mut rtts = Vec::new();
    for line in out.lines() {
        let mut parsed_ms = None;
        for pat in ["time=", "时间="] {
            if let Some(idx) = line.find(pat) {
                let sub = line[idx + pat.len()..].trim_start();
                let num_str = sub
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_end_matches("ms")
                    .trim_end_matches("毫秒");
                if let Ok(v) = num_str.parse::<f64>() {
                    parsed_ms = Some(v);
                    break;
                }
            }
        }
        if parsed_ms.is_none() && (line.contains("time<1ms") || line.contains("时间<1ms")) {
            parsed_ms = Some(0.5);
        }
        if let Some(v) = parsed_ms {
            rtts.push(v);
        }
    }

    let mut loss_pct = 0.0;
    for line in out.lines() {
        if line.contains("packet loss") || line.contains("Lost =") || line.contains("丢失 =") {
            for tok in line.split_whitespace() {
                let clean = tok.trim_matches(|c: char| c == '(' || c == ')' || c == ',' || c == '，');
                if let Some(num) = clean.strip_suffix('%') {
                    if let Ok(v) = num.parse::<f64>() {
                        loss_pct = v;
                    }
                }
            }
        }
    }

    if rtts.is_empty() {
        return None;
    }
    rtts.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let min_v = rtts[0];
    let avg_v = rtts.iter().sum::<f64>() / rtts.len() as f64;
    let p95_idx = ((rtts.len() as f64 * 0.95) as usize).min(rtts.len() - 1);
    let p95_v = rtts[p95_idx];

    Some((
        (min_v * 100.0).round() / 100.0,
        (avg_v * 100.0).round() / 100.0,
        (p95_v * 100.0).round() / 100.0,
        loss_pct,
    ))
}

fn is_private_lan_ip(ip: &str) -> bool {
    let Ok(v4) = ip.parse::<Ipv4Addr>() else { return false };
    let o = v4.octets();
    (o[0] == 192 && o[1] == 168) || (o[0] == 172 && (16..=31).contains(&o[1]))
}

fn is_cgnat_or_isp_private(ip: &str) -> bool {
    let Ok(v4) = ip.parse::<Ipv4Addr>() else { return false };
    let o = v4.octets();
    // 10.0.0.0/8 (widely used by China Mobile CMNET CGNAT) or RFC 6598 100.64.0.0/10
    o[0] == 10 || (o[0] == 100 && (64..=127).contains(&o[1]))
}
