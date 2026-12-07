use crate::models::DnsServerAudit;
use rand::Rng;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Instant;
use tokio::net::UdpSocket;
use tokio::time::{timeout, Duration};

/// Pure-Rust asynchronous UDP DNS resolver benchmark & hijack/FakeIP/timeout auditor.
pub async fn audit_dns_servers(configured: &[String]) -> Vec<DnsServerAudit> {
    let mut targets: Vec<(String, String)> = configured
        .iter()
        .filter(|s| !s.starts_with("fe80:"))
        .map(|s| (s.clone(), "SystemConfigured".to_string()))
        .collect();

    for pub_ip in ["223.5.5.5", "119.29.29.29"] {
        if !targets.iter().any(|(s, _)| s == pub_ip) {
            targets.push((pub_ip.to_string(), "PublicReference".to_string()));
        }
    }

    let mut futs = Vec::new();
    for (srv, source) in targets {
        futs.push(audit_single_server(srv, source));
    }
    futures_util::future::join_all(futs).await
}

async fn audit_single_server(server: String, source: String) -> DnsServerAudit {
    let domains = ["taobao.com", "qq.com", "apple.com", "github.com"];
    let mut rtts = Vec::new();
    let mut timeouts = 0usize;
    let mut fake_ip = false;
    let mut sample_ips = Vec::new();

    let sock_addr: Option<SocketAddr> = if server.contains(':') {
        format!("[{}]:53", server).parse().ok()
    } else {
        format!("{}:53", server).parse().ok()
    };

    let Some(target) = sock_addr else {
        return DnsServerAudit {
            server,
            source,
            reachable: false,
            avg_ms: None,
            max_ms: None,
            timeout_count: domains.len(),
            total_queries: domains.len(),
            returns_fake_ip: false,
            aaaa_ok: false,
            resolved_sample_ips: Vec::new(),
        };
    };

    for domain in domains {
        match send_dns_query(target, domain, 1).await {
            Some((ms, ips)) => {
                rtts.push(ms);
                for ip in ips {
                    if is_fake_or_bogus_ip(&ip) {
                        fake_ip = true;
                    }
                    if sample_ips.len() < 4 && !sample_ips.contains(&ip) {
                        sample_ips.push(ip);
                    }
                }
            }
            None => {
                timeouts += 1;
            }
        }
    }

    // Check IPv6 AAAA query handling (QTYPE = 28)
    let aaaa_ok = if timeouts < domains.len() {
        send_dns_query(target, "qq.com", 28).await.is_some()
    } else {
        false
    };

    let reachable = !rtts.is_empty();
    let avg_ms = if reachable {
        Some((rtts.iter().sum::<f64>() / rtts.len() as f64 * 10.0).round() / 10.0)
    } else {
        None
    };
    let max_ms = rtts.into_iter().reduce(f64::max).map(|v| (v * 10.0).round() / 10.0);

    DnsServerAudit {
        server,
        source,
        reachable,
        avg_ms,
        max_ms,
        timeout_count: timeouts,
        total_queries: domains.len(),
        returns_fake_ip: fake_ip,
        aaaa_ok,
        resolved_sample_ips: sample_ips,
    }
}

fn is_fake_or_bogus_ip(ip_str: &str) -> bool {
    if let Ok(v4) = ip_str.parse::<Ipv4Addr>() {
        let o = v4.octets();
        // RFC 2544 benchmark block 198.18.0.0/15 widely used by Clash/sing-box FakeIP
        if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
            return true;
        }
        if o[0] == 127 || o[0] == 0 {
            return true;
        }
    }
    false
}

pub fn build_dns_query_packet(tx_id: u16, domain: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    for label in domain.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    pkt
}

async fn send_dns_query(target: SocketAddr, domain: &str, qtype: u16) -> Option<(f64, Vec<String>)> {
    let bind_addr = if target.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let sock = UdpSocket::bind(bind_addr).await.ok()?;
    let tx_id: u16 = rand::thread_rng().gen();
    let pkt = build_dns_query_packet(tx_id, domain, qtype);

    let t0 = Instant::now();
    sock.send_to(&pkt, target).await.ok()?;
    let mut buf = [0u8; 512];
    let (n, src_addr) = timeout(Duration::from_millis(1400), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    if src_addr != target || n < 12 || u16::from_be_bytes([buf[0], buf[1]]) != tx_id {
        return None;
    }
    // Check QR=1 (response) and RCODE=0 (NOERROR)
    let flags_qr = (buf[2] & 0x80) != 0;
    let rcode = buf[3] & 0x0F;
    if !flags_qr || rcode != 0 {
        return None;
    }
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let ips = parse_dns_a_records(&buf[..n], ancount);
    Some((elapsed_ms, ips))
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut safety = 0usize;
    while pos < pkt.len() && safety < 128 {
        safety += 1;
        let b = pkt[pos];
        if b == 0 {
            return Some(pos + 1);
        }
        if (b & 0xC0) == 0xC0 {
            if pos + 2 <= pkt.len() {
                return Some(pos + 2);
            }
            return None;
        }
        pos += 1 + (b as usize);
    }
    None
}

pub fn parse_dns_a_records(pkt: &[u8], ancount: usize) -> Vec<String> {
    let mut ips = Vec::new();
    let Some(mut pos) = skip_dns_name(pkt, 12) else {
        return ips;
    };
    if pos + 4 > pkt.len() {
        return ips;
    }
    pos += 4; // QTYPE(2) + QCLASS(2)

    for _ in 0..ancount {
        let Some(next_pos) = skip_dns_name(pkt, pos) else {
            break;
        };
        pos = next_pos;
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(pkt[pos], pkt[pos + 1], pkt[pos + 2], pkt[pos + 3]);
            ips.push(ip.to_string());
        }
        pos += rdlen;
    }
    ips
}
