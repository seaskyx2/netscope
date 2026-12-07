pub mod bandwidth;
pub mod dns_audit;
pub mod lan_discovery;
pub mod pmtu;
pub mod stun;
pub mod traceroute;

use crate::models::{ActiveProbeReport, HostStackInfo, NeighborDevice};
use crate::topology::fingerprints::probe_router_fingerprint;

pub async fn run_active_probes(
    host: &HostStackInfo,
    neighbors: &mut Vec<NeighborDevice>,
    deep_mode: bool,
) -> ActiveProbeReport {
    let gw_ip = host
        .routes_v4
        .iter()
        .find(|r| r.destination == "default")
        .and_then(|r| r.gateway.clone());

    // 1. Gentle active SSDP/mDNS/ARP discovery + Path Traceroute concurrently
    let (discovered_names, (mut hops, mut nat, lan_health)) = tokio::join!(
        lan_discovery::active_gentle_lan_discovery(gw_ip.as_deref()),
        traceroute::trace_and_analyze_path(gw_ip.as_deref(), neighbors)
    );

    for nb in neighbors.iter_mut() {
        if nb.hostname.is_none() {
            if let Some(name) = discovered_names.get(&nb.ip) {
                nb.hostname = Some(name.clone());
            }
        }
    }

    // Ensure Upstream ONT hop (like 192.168.1.1) is added to neighbors for fingerprinting if discovered
    for h in &hops {
        if h.scope == "Upstream_ONT" {
            if let Some(ref ip) = h.ip {
                if !neighbors.iter().any(|n| &n.ip == ip) {
                    neighbors.push(NeighborDevice {
                        ip: ip.clone(),
                        mac: None,
                        vendor: None,
                        hostname: None,
                        custom_label: None,
                        interface: "WAN".to_string(),
                        state: "REACHABLE".to_string(),
                        min_rtt_ms: h.idle_min_ms,
                        role: "UpstreamModem".to_string(),
                        router_fp: None,
                        clustered_bssids: Vec::new(),
                    });
                }
            }
        }
    }

    // 2. Concurrently fingerprint routers/gateways/ONTs + STUN NAT Behavior + IPv6 Prefix Health + DNS Audit
    let fp_targets: Vec<(usize, String)> = neighbors
        .iter()
        .enumerate()
        .filter(|(_, n)| {
            n.role == "PrimaryGateway" || n.role == "MeshSubRouter" || n.role == "UpstreamModem"
        })
        .map(|(i, n)| (i, n.ip.clone()))
        .collect();

    let fp_fut = async {
        let futs = fp_targets.iter().map(|(idx, ip)| async move {
            (*idx, probe_router_fingerprint(ip).await)
        });
        futures_util::future::join_all(futs).await
    };

    let stun_fut = stun::probe_stun_nat_behavior();
    let ipv6_fut = pmtu::check_ipv6_prefix_health(&host.interfaces);
    let dns_fut = dns_audit::audit_dns_servers(&host.dns_servers);

    let (fp_results, (stun_ip, stun_type), ipv6_health, dns_audits) =
        tokio::join!(fp_fut, stun_fut, ipv6_fut, dns_fut);

    for (idx, fp) in fp_results {
        if let Some(nb) = neighbors.get_mut(idx) {
            nb.router_fp = fp;
        }
    }
    nat.stun_mapped_ip = stun_ip;
    nat.stun_nat_type = stun_type;

    // 3. Exact Binary-Search Path MTU Discovery
    let pmtu = pmtu::discover_path_mtu(ipv6_health.native_v6_reachable).await;

    // 4. Optional Deep Saturation Bandwidth + 5Hz Hop-by-Hop Bufferbloat Matrix
    let bandwidth = if deep_mode {
        bandwidth::run_deep_bandwidth_and_bufferbloat(host, &mut hops, ipv6_health.native_v6_reachable).await
    } else {
        None
    };

    ActiveProbeReport {
        hops,
        nat,
        pmtu,
        ipv6_health,
        dns_audits,
        lan_health,
        bandwidth,
    }
}
