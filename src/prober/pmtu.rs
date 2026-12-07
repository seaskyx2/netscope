use crate::models::{Ipv6HealthResult, Ipv6PrefixCheck, PmtuResult};
use crate::models::InterfaceInfo;
use crate::platform::run_cmd;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;
use tokio::net::TcpSocket;
use tokio::time::{timeout, Duration};

/// Binary search exact Path MTU (1280..=1500) with Don't-Fragment (DF) bit set.
/// Detects PPPoE 1492 or tunnel PMTUD blackholes accurately to 1 byte.
pub async fn discover_path_mtu(v6_available: bool) -> PmtuResult {
    let ipv4_pmtu = binary_search_v4_pmtu("223.5.5.5").await;
    let ipv6_pmtu = if v6_available {
        binary_search_v6_pmtu("2400:3200::1").await
    } else {
        None
    };

    let has_pmtud_blackhole_risk = matches!(ipv4_pmtu, Some(m) if m < 1492)
        || matches!(ipv6_pmtu, Some(m) if m < 1280);

    PmtuResult {
        ipv4_pmtu,
        ipv6_pmtu,
        has_pmtud_blackhole_risk,
    }
}

async fn baseline_loss_ok_v4(target: &str) -> bool {
    let ok_cnt = ping_df_v4_multi(target, 1252, 4).await;
    ok_cnt >= 3
}

async fn baseline_loss_ok_v6(target: &str) -> bool {
    let ok_cnt = ping_df_v6_multi(target, 1232, 4).await;
    ok_cnt >= 3
}

async fn binary_search_v4_pmtu(target: &str) -> Option<u32> {
    // 1. Check baseline 1280-byte reachability & packet loss first;
    //    if weak Wi-Fi / heavy loss (>25% loss on 4 probes), abort honestly instead of fabricating tunnel MTU!
    if !baseline_loss_ok_v4(target).await {
        return None;
    }
    // 2. Fast check standard MTU tiers (1500 Ethernet, 1492 PPPoE) with retry guard
    if ping_df_v4(target, 1472).await {
        return Some(1500);
    }
    if ping_df_v4(target, 1464).await {
        return Some(1492);
    }
    // 3. Binary search [1252..1463] (MTU 1280..1491) for real tunnel/encapsulation caps
    let mut low = 1252u32;
    let mut high = 1463u32;
    while low < high {
        let mid = (low + high + 1) / 2;
        if ping_df_v4(target, mid).await {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    Some(low + 28)
}

pub fn parse_ping_received_count(txt: &str) -> Option<u32> {
    for line in txt.lines() {
        if line.contains("packets transmitted") {
            let parts: Vec<&str> = line.split(',').collect();
            if parts.len() >= 2 {
                if let Some(num) = parts[1].split_whitespace().next().and_then(|s| s.parse::<u32>().ok()) {
                    return Some(num);
                }
            }
        }
        // Windows English: "Packets: Sent = 4, Received = 4, Lost = 0"
        if let Some(idx) = line.find("Received =") {
            let sub = &line[idx + "Received =".len()..];
            if let Some(num) = sub.split(|c: char| !c.is_ascii_digit()).find(|s| !s.is_empty()).and_then(|s| s.parse::<u32>().ok()) {
                return Some(num);
            }
        }
        // Windows Chinese: "数据包: 已发送 = 4，已接收 = 4，丢失 = 0"
        if let Some(idx) = line.find("已接收 =") {
            let sub = &line[idx + "已接收 =".len()..];
            if let Some(num) = sub.split(|c: char| !c.is_ascii_digit()).find(|s| !s.is_empty()).and_then(|s| s.parse::<u32>().ok()) {
                return Some(num);
            }
        }
    }
    // Fallback: count individual reply lines (handles Windows IPv6 ping which lacks TTL=)
    let reply_lines = txt
        .lines()
        .filter(|l| {
            let low = l.to_ascii_lowercase();
            (low.contains("bytes=") || l.contains("字节="))
                && (low.contains("time=") || low.contains("time<") || l.contains("时间=") || l.contains("时间<"))
        })
        .count() as u32;
    if reply_lines > 0 {
        Some(reply_lines)
    } else if txt.contains("1 received") || txt.contains("TTL=") {
        Some(1)
    } else {
        None
    }
}

async fn ping_df_v4_multi(target: &str, payload: u32, count: u32) -> u32 {
    let s = payload.to_string();
    let c = count.to_string();
    let tout = if cfg!(target_os = "windows") { (count as u64) * 1200 + 2000 } else { 2500 };
    let out = if cfg!(target_os = "linux") {
        run_cmd("ping", &["-4", "-c", &c, "-i", "0.2", "-W", "1", "-M", "do", "-s", &s, "--", target], tout).await
    } else if cfg!(target_os = "macos") {
        run_cmd("ping", &["-c", &c, "-i", "0.2", "-W", "900", "-D", "-s", &s, "--", target], tout).await
    } else {
        run_cmd("ping", &["-4", "-n", &c, "-w", "900", "-f", "-l", &s, target], tout).await
    };
    out.and_then(|txt| parse_ping_received_count(&txt)).unwrap_or(0)
}

async fn ping_df_v4(target: &str, payload: u32) -> bool {
    ping_df_v4_multi(target, payload, 2).await >= 1
}

async fn binary_search_v6_pmtu(target: &str) -> Option<u32> {
    // IPv6 header is 40 bytes + 8 bytes ICMPv6 = 48 bytes => 1500 MTU = 1452 payload
    if !baseline_loss_ok_v6(target).await {
        return None;
    }
    if ping_df_v6(target, 1452).await {
        return Some(1500);
    }
    if ping_df_v6(target, 1444).await {
        return Some(1492);
    }
    let mut low = 1232u32;
    let mut high = 1443u32;
    while low < high {
        let mid = (low + high + 1) / 2;
        if ping_df_v6(target, mid).await {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    Some(low + 48)
}

async fn ping_df_v6_multi(target: &str, payload: u32, count: u32) -> u32 {
    let s = payload.to_string();
    let c = count.to_string();
    let tout = if cfg!(target_os = "windows") { (count as u64) * 1200 + 2000 } else { 2500 };
    let out = if cfg!(target_os = "linux") {
        run_cmd("ping", &["-6", "-c", &c, "-i", "0.2", "-W", "1", "-M", "do", "-s", &s, "--", target], tout).await
    } else if cfg!(target_os = "macos") {
        run_cmd("ping6", &["-c", &c, "-i", "0.2", "-s", &s, "--", target], tout).await
    } else {
        run_cmd("ping", &["-6", "-n", &c, "-w", "900", "-l", &s, target], tout).await
    };
    out.and_then(|txt| parse_ping_received_count(&txt)).unwrap_or(0)
}

async fn ping_df_v6(target: &str, payload: u32) -> bool {
    ping_df_v6_multi(target, payload, 2).await >= 1
}

/// Bind explicitly to EVERY Global IPv6 address on host interfaces to catch ISP stale/zombie prefixes
/// that break Happy Eyeballs with 3-second connection stalls!
pub async fn check_ipv6_prefix_health(interfaces: &[InterfaceInfo]) -> Ipv6HealthResult {
    let mut checks = Vec::new();
    let target: SocketAddr = "[2400:3200::1]:53".parse().unwrap();

    for iface in interfaces {
        if !iface.is_up {
            continue;
        }
        for v6 in &iface.ipv6 {
            if v6.scope != "global" {
                continue;
            }
            let Ok(ip) = v6.address.parse::<IpAddr>() else {
                continue;
            };
            let local_bind = SocketAddr::new(ip, 0);
            let t0 = Instant::now();
            let reachable = probe_tcp_from_source(local_bind, target, 1200).await;
            let rtt_ms = if reachable {
                Some((t0.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0)
            } else {
                None
            };
            let is_stale_blackhole = !reachable && !v6.is_deprecated;
            checks.push(Ipv6PrefixCheck {
                address: v6.address.clone(),
                reachable,
                rtt_ms,
                is_stale_blackhole,
            });
        }
    }

    let native_v6_reachable = checks.iter().any(|c| c.reachable);
    let has_stale_zombie_prefix = checks.iter().any(|c| c.is_stale_blackhole);

    Ipv6HealthResult {
        native_v6_reachable,
        prefix_checks: checks,
        has_stale_zombie_prefix,
    }
}

async fn probe_tcp_from_source(local: SocketAddr, remote: SocketAddr, timeout_ms: u64) -> bool {
    let Ok(sock) = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP)) else {
        return false;
    };
    let _ = sock.set_nonblocking(true);
    if sock.bind(&local.into()).is_err() {
        return false;
    }
    let std_stream: std::net::TcpStream = sock.into();
    let tsock = TcpSocket::from_std_stream(std_stream);
    matches!(
        timeout(Duration::from_millis(timeout_ms), tsock.connect(remote)).await,
        Ok(Ok(_))
    )
}
