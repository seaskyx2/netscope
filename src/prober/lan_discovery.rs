use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use tokio::net::UdpSocket;
use tokio::time::{timeout, Duration};

/// Gently discover active LAN hostnames/devices without flooding fragile home ONT conntrack tables:
/// 1. Sends an SSDP M-SEARCH multicast probe (239.255.255.250:1900) to discover routers, NAS, TVs, speakers.
/// 2. Sends an mDNS PTR query (224.0.0.251:5353) for common services to extract human-readable .local hostnames.
/// 3. Performs rate-limited UDP wake-up nudges to common router/infra IPs (.1, .2, .254, etc.) to warm ARP cache.
pub async fn active_gentle_lan_discovery(gateway_ip: Option<&str>) -> HashMap<String, String> {
    let (ssdp_res, mdns_res, _) = tokio::join!(
        probe_ssdp_names(),
        probe_mdns_names(),
        warm_common_infra_arp(gateway_ip)
    );

    let mut names = ssdp_res;
    for (ip, name) in mdns_res {
        names.entry(ip).or_insert(name);
    }
    names
}

async fn warm_common_infra_arp(gateway_ip: Option<&str>) {
    let Some(gw) = gateway_ip else { return };
    let Ok(v4) = gw.parse::<Ipv4Addr>() else { return };
    let o = v4.octets();
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else { return };

    // Nudge common static router / AP / NAS / server slots gently (<= 16 packets total, safe for all ONTs)
    let common_hosts: [u8; 16] = [1, 2, 3, 4, 5, 10, 20, 50, 100, 101, 110, 120, 150, 200, 253, 254];
    for last in common_hosts {
        let target = SocketAddr::from((Ipv4Addr::new(o[0], o[1], o[2], last), 9));
        let _ = sock.send_to(b"", target).await;
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
}

async fn probe_ssdp_names() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
        return map;
    };
    let req = concat!(
        "M-SEARCH * HTTP/1.1\r\n",
        "HOST: 239.255.255.250:1900\r\n",
        "MAN: \"ssdp:discover\"\r\n",
        "MX: 1\r\n",
        "ST: ssdp:all\r\n\r\n"
    );
    let target: SocketAddr = "239.255.255.250:1900".parse().unwrap();
    let _ = sock.send_to(req.as_bytes(), target).await;

    let deadline = tokio::time::Instant::now() + Duration::from_millis(800);
    let mut buf = [0u8; 2048];
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match timeout(rem, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, addr))) => {
                let text = String::from_utf8_lossy(&buf[..n]);
                let mut server_hint = None;
                for line in text.lines() {
                    if let Some(rest) = line.strip_prefix("SERVER:").or_else(|| line.strip_prefix("Server:")) {
                        let s = rest.trim();
                        if !s.is_empty() {
                            server_hint = Some(s.split('/').next().unwrap_or(s).trim().to_string());
                        }
                    }
                }
                if let Some(hint) = server_hint {
                    map.entry(addr.ip().to_string()).or_insert(hint);
                }
            }
            _ => break,
        }
    }
    map
}

async fn probe_mdns_names() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
        return map;
    };
    let target: SocketAddr = "224.0.0.251:5353".parse().unwrap();
    let queries = [
        crate::prober::dns_audit::build_dns_query_packet(0, "_services._dns-sd._udp.local", 12),
        crate::prober::dns_audit::build_dns_query_packet(0, "_companion-link._tcp.local", 12),
        crate::prober::dns_audit::build_dns_query_packet(0, "_hap._tcp.local", 12),
    ];
    for q in &queries {
        let _ = sock.send_to(q, target).await;
    }

    let deadline = tokio::time::Instant::now() + Duration::from_millis(700);
    let mut buf = [0u8; 2048];
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match timeout(rem, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, addr))) => {
                if let Some(name) = extract_mdns_readable_hint(&buf[..n]) {
                    map.entry(addr.ip().to_string()).or_insert(name);
                }
            }
            _ => break,
        }
    }
    map
}

/// Extract the first readable DNS label/instance token from an mDNS packet (excluding protocol tags).
pub fn extract_mdns_readable_hint(pkt: &[u8]) -> Option<String> {
    if pkt.len() < 16 {
        return None;
    }
    let mut cur = String::new();
    let mut candidates = Vec::new();
    for &b in &pkt[12..] {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
            cur.push(b as char);
        } else {
            if cur.len() >= 3 && !cur.starts_with('_') {
                let low = cur.to_lowercase();
                if !matches!(low.as_str(), "local" | "tcp" | "udp" | "arpa" | "in-addr" | "dns-sd") {
                    candidates.push(cur.clone());
                }
            }
            cur.clear();
        }
    }
    if cur.len() >= 3 && !cur.starts_with('_') {
        let low = cur.to_lowercase();
        if !matches!(low.as_str(), "local" | "tcp" | "udp" | "arpa" | "in-addr" | "dns-sd") {
            candidates.push(cur);
        }
    }
    candidates.into_iter().next()
}
