use rand::RngCore;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::net::UdpSocket;
use tokio::time::{timeout, Duration};

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;

/// Pure-Rust RFC 5389 / RFC 5780 NAT Mapping Behavior detector using a single local UDP socket
/// probing two distinct public STUN servers to compare external mapped (IP, port) tuples.
pub async fn probe_stun_nat_behavior() -> (Option<String>, String) {
    let stun_hosts = [
        "stun.miwifi.com:3478",
        "stun.qq.com:3478",
        "stun.syncthing.net:3478",
        "stun.cloudflare.com:3478",
    ];

    let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
        return (None, "Blocked/Timeout (UDP受限/未测出)".to_string());
    };

    let mut mapped_results: Vec<(SocketAddr, SocketAddr)> = Vec::new();
    for host in stun_hosts {
        let Ok(mut addrs) = tokio::net::lookup_host(host).await else {
            continue;
        };
        let Some(server_addr) = addrs.find(|a| a.is_ipv4()) else {
            continue;
        };
        // Ensure distinct STUN server IPs for true RFC 5780 Endpoint-Independent vs Symmetric comparison
        if mapped_results.iter().any(|(srv, _)| srv.ip() == server_addr.ip()) {
            continue;
        }
        if let Some(mapped) = query_stun_once(&sock, server_addr).await {
            mapped_results.push((server_addr, mapped));
            if mapped_results.len() >= 2 {
                break;
            }
        }
    }

    match mapped_results.as_slice() {
        [] => (None, "Blocked/Timeout (UDP 3478 阻断或超时)".to_string()),
        [(_, m1)] => (
            Some(format!("{}:{}", m1.ip(), m1.port())),
            "Cone / Active (单点可达)".to_string(),
        ),
        [(_, m1), (_, m2), ..] => {
            let ext_str = format!("{}:{}", m1.ip(), m1.port());
            let nat_type = if m1.port() == m2.port() && m1.ip() == m2.ip() {
                "Endpoint-Independent (NAT1-3 锥形, P2P打洞友好)".to_string()
            } else {
                "Symmetric NAT / Address-Port-Dependent (NAT4 对称型, P2P直连受限)".to_string()
            };
            (Some(ext_str), nat_type)
        }
    }
}

async fn query_stun_once(sock: &UdpSocket, target: SocketAddr) -> Option<SocketAddr> {
    let mut req = [0u8; 20];
    // Binding Request = 0x0001, Message Length = 0x0000
    req[0] = 0x00;
    req[1] = 0x01;
    req[2] = 0x00;
    req[3] = 0x00;
    req[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    let mut tx_id = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut tx_id);
    req[8..20].copy_from_slice(&tx_id);

    sock.send_to(&req, target).await.ok()?;
    let mut buf = [0u8; 512];
    let (n, _) = timeout(Duration::from_millis(900), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    parse_stun_binding_response(&buf[..n], &tx_id)
}

pub fn parse_stun_binding_response(pkt: &[u8], expected_tx: &[u8; 12]) -> Option<SocketAddr> {
    if pkt.len() < 20 || pkt[0] != 0x01 || pkt[1] != 0x01 {
        return None;
    }
    if &pkt[8..20] != expected_tx {
        return None;
    }
    let msg_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let end = (20 + msg_len).min(pkt.len());
    let mut pos = 20;
    let mut fallback_mapped: Option<SocketAddr> = None;

    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let attr_len = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]) as usize;
        pos += 4;
        if pos + attr_len > end {
            break;
        }
        let val = &pkt[pos..pos + attr_len];
        // XOR-MAPPED-ADDRESS (0x0020)
        if attr_type == 0x0020 && attr_len >= 8 && val[1] == 0x01 {
            let xport = u16::from_be_bytes([val[2], val[3]]);
            let port = xport ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
            let ip = Ipv4Addr::new(
                val[4] ^ cookie_bytes[0],
                val[5] ^ cookie_bytes[1],
                val[6] ^ cookie_bytes[2],
                val[7] ^ cookie_bytes[3],
            );
            return Some(SocketAddr::new(IpAddr::V4(ip), port));
        }
        // MAPPED-ADDRESS (0x0001)
        if attr_type == 0x0001 && attr_len >= 8 && val[1] == 0x01 {
            let port = u16::from_be_bytes([val[2], val[3]]);
            let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
            fallback_mapped = Some(SocketAddr::new(IpAddr::V4(ip), port));
        }
        // 4-byte boundary padding
        let padded = (attr_len + 3) & !3;
        pos += padded;
    }
    fallback_mapped
}
