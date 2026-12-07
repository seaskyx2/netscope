use crate::models::*;
use crate::platform::{classify_interface_kind, oui, run_cmd};
use std::collections::HashMap;

pub async fn collect() -> (HostStackInfo, WifiEnvironment, Vec<NeighborDevice>) {
    let hostname = run_cmd("scutil", &["--get", "LocalHostName"], 1500)
        .await
        .or_else(|| None)
        .unwrap_or_else(|| "mac-host".to_string())
        .trim()
        .to_string();
    let kernel = run_cmd("uname", &["-sr"], 1500)
        .await
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "Darwin".to_string());

    let mut stats_map: HashMap<String, (u64, u64, NicErrors)> = HashMap::new();
    if let Some(ns) = run_cmd("netstat", &["-ibn"], 2000).await {
        stats_map = parse_macos_netstat_stats(&ns);
    }

    let wifi_if_name = detect_macos_wifi_if().await;
    let mut interfaces = Vec::new();
    let mut awdl_active = false;
    if let Some(ifc) = run_cmd("ifconfig", &[], 2000).await {
        interfaces = parse_macos_ifconfig(&ifc, &stats_map, &mut awdl_active);
    }
    if let Some(ref wname) = wifi_if_name {
        for iface in &mut interfaces {
            if &iface.name == wname {
                iface.kind = "WiFi".to_string();
            }
        }
    }

    let routes_v4 = parse_macos_routes(run_cmd("netstat", &["-rn", "-f", "inet"], 2000).await.as_deref());
    let routes_v6 = parse_macos_routes(run_cmd("netstat", &["-rn", "-f", "inet6"], 2000).await.as_deref());
    let dns_servers = parse_macos_dns(run_cmd("scutil", &["--dns"], 2000).await.as_deref());
    let proxy = detect_macos_proxy(&interfaces, &routes_v4).await;
    let mut wifi = collect_macos_wifi(wifi_if_name.as_deref()).await;
    wifi.awdl_active = awdl_active;
    let neighbors = collect_macos_neighbors(&routes_v4).await;

    let host = HostStackInfo {
        hostname,
        os: "macOS".to_string(),
        arch: std::env::consts::ARCH.to_string(),
        kernel,
        interfaces,
        routes_v4,
        routes_v6,
        dns_servers,
        proxy,
        ipv6_sysctl: Ipv6SysctlState::default(),
        container_bridges: 0,
    };

    (host, wifi, neighbors)
}

/// Parse `netstat -ibn` safely from the end of each line so interfaces without a MAC Address
/// column (like `lo0` or `utun*`) do not shift `Ibytes` into `rx_errors`.
pub fn parse_macos_netstat_stats(ns: &str) -> HashMap<String, (u64, u64, NicErrors)> {
    let mut stats_map: HashMap<String, (u64, u64, NicErrors)> = HashMap::new();
    for line in ns.lines().skip(1) {
        if !line.contains("<Link#") {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        let n = cols.len();
        // Fixed tail columns: ... Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll
        if n >= 10 {
            let name = cols[0].to_string();
            let obytes = cols[n - 2].parse::<u64>().unwrap_or(0);
            let oerrs = cols[n - 3].parse::<u64>().unwrap_or(0);
            let ibytes = cols[n - 5].parse::<u64>().unwrap_or(0);
            let ierrs = cols[n - 6].parse::<u64>().unwrap_or(0);
            stats_map.insert(
                name,
                (
                    ibytes,
                    obytes,
                    NicErrors {
                        rx_errors: ierrs,
                        tx_errors: oerrs,
                        rx_crc_errors: 0,
                        rx_dropped: 0,
                    },
                ),
            );
        }
    }
    stats_map
}

async fn detect_macos_wifi_if() -> Option<String> {
    let out = run_cmd("networksetup", &["-listallhardwareports"], 2000).await?;
    let mut expect_dev = false;
    for line in out.lines() {
        let t = line.trim();
        if t.contains("Hardware Port: Wi-Fi") || t.contains("Hardware Port: AirPort") {
            expect_dev = true;
        } else if expect_dev {
            if let Some(dev) = t.strip_prefix("Device:") {
                return Some(dev.trim().to_string());
            }
            expect_dev = false;
        }
    }
    None
}

pub fn parse_macos_ifconfig(
    raw: &str,
    stats: &HashMap<String, (u64, u64, NicErrors)>,
    awdl_active: &mut bool,
) -> Vec<InterfaceInfo> {
    let mut list = Vec::new();
    let mut cur: Option<InterfaceInfo> = None;

    for line in raw.lines() {
        if !line.starts_with('\t') && !line.starts_with(' ') && line.contains(": flags=") {
            if let Some(prev) = cur.take() {
                if prev.is_up || prev.kind == "Ethernet" || prev.kind == "WiFi" {
                    list.push(prev);
                }
            }
            let name = line.split(':').next().unwrap_or("").to_string();
            let mtu = line
                .split("mtu ")
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(1500);
            let is_up = line.contains("<UP,") && line.contains("RUNNING");
            let (rx_b, tx_b, errs) = stats.get(&name).cloned().unwrap_or((0, 0, NicErrors::default()));
            cur = Some(InterfaceInfo {
                kind: classify_interface_kind(&name),
                name,
                mac: None,
                vendor: None,
                mtu,
                is_up,
                speed_mbps: None,
                duplex: None,
                eee_enabled: None,
                ipv4: Vec::new(),
                ipv6: Vec::new(),
                rx_bytes: rx_b,
                tx_bytes: tx_b,
                errors: errs,
            });
        } else if let Some(ref mut iface) = cur {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("ether ") {
                iface.mac = oui::normalize_mac(rest.trim());
                iface.vendor = iface.mac.as_deref().and_then(oui::lookup_vendor);
            } else if let Some(rest) = t.strip_prefix("inet ") {
                if let Some(ip) = rest.split_whitespace().next() {
                    iface.ipv4.push(ip.to_string());
                }
            } else if let Some(rest) = t.strip_prefix("inet6 ") {
                if let Some(ip_raw) = rest.split_whitespace().next() {
                    let ip = ip_raw.split('%').next().unwrap_or(ip_raw);
                    let scope = if ip.starts_with("fe80:") {
                        "link"
                    } else if ip.starts_with("fc") || ip.starts_with("fd") {
                        "ula"
                    } else {
                        "global"
                    };
                    iface.ipv6.push(Ipv6AddrInfo {
                        address: ip.to_string(),
                        prefix_len: 64,
                        scope: scope.to_string(),
                        preferred_lft_sec: None,
                        is_deprecated: t.contains("deprecated"),
                    });
                }
            } else if let Some(rest) = t.strip_prefix("status: ") {
                iface.is_up = rest.trim() == "active";
                if iface.name == "awdl0" && iface.is_up {
                    *awdl_active = true;
                }
            } else if t.starts_with("media:") {
                if t.contains("2500base") {
                    iface.speed_mbps = Some(2500);
                } else if t.contains("1000base") {
                    iface.speed_mbps = Some(1000);
                } else if t.contains("100base") {
                    iface.speed_mbps = Some(100);
                }
                if t.contains("full-duplex") {
                    iface.duplex = Some("full".to_string());
                } else if t.contains("half-duplex") {
                    iface.duplex = Some("half".to_string());
                }
                if t.contains("energy-efficient-ethernet") {
                    iface.eee_enabled = Some(true);
                }
            }
        }
    }
    if let Some(prev) = cur {
        if prev.is_up || prev.kind == "Ethernet" || prev.kind == "WiFi" {
            list.push(prev);
        }
    }
    list
}

fn parse_macos_routes(raw: Option<&str>) -> Vec<RouteEntry> {
    let Some(txt) = raw else { return Vec::new() };
    let mut out = Vec::new();
    for line in txt.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 && (cols[0] == "default" || cols[0].contains('/')) {
            out.push(RouteEntry {
                destination: cols[0].to_string(),
                gateway: Some(cols[1].to_string()),
                interface: cols[3].to_string(),
                metric: None,
                protocol: None,
            });
        }
    }
    out
}

fn parse_macos_dns(raw: Option<&str>) -> Vec<String> {
    let Some(txt) = raw else { return Vec::new() };
    let mut list = Vec::new();
    for line in txt.lines() {
        let t = line.trim();
        if t.starts_with("nameserver[") {
            if let Some((_, ip)) = t.split_once(':') {
                let clean = ip.trim().split('%').next().unwrap_or("").to_string();
                if !clean.is_empty() && !list.contains(&clean) {
                    list.push(clean);
                }
            }
        }
    }
    list
}

async fn detect_macos_proxy(interfaces: &[InterfaceInfo], routes: &[RouteEntry]) -> ProxyState {
    let tun_interfaces: Vec<String> = interfaces
        .iter()
        .filter(|i| i.kind == "TunVpn" && !i.ipv4.is_empty())
        .map(|i| i.name.clone())
        .collect();
    let has_tun_hijack = routes
        .iter()
        .any(|r| (r.destination == "default" || r.destination == "0/1" || r.destination == "128.0/1") && tun_interfaces.contains(&r.interface));

    let mut has_http = false;
    let mut endpoint = None;
    if let Some(sp) = run_cmd("scutil", &["--proxy"], 1500).await {
        let mut host = String::new();
        let mut port = String::new();
        for l in sp.lines() {
            let t = l.trim();
            if t == "HTTPEnable : 1" {
                has_http = true;
            } else if let Some(r) = t.strip_prefix("HTTPProxy :") {
                host = r.trim().to_string();
            } else if let Some(r) = t.strip_prefix("HTTPPort :") {
                port = r.trim().to_string();
            }
        }
        if has_http && !host.is_empty() {
            endpoint = Some(format!("{}:{}", host, port));
        }
    }

    ProxyState {
        has_tun_hijack,
        tun_interfaces,
        has_system_http_proxy: has_http,
        dual_proxy_conflict: has_tun_hijack && has_http,
        system_proxy_endpoint: endpoint,
        active_proxy_processes: Vec::new(),
        local_proxy_ports: Vec::new(),
    }
}

async fn collect_macos_wifi(wifi_if: Option<&str>) -> WifiEnvironment {
    let mut env = WifiEnvironment::default();
    let if_name = wifi_if.unwrap_or("en0").to_string();
    if let Some(sp) = run_cmd("system_profiler", &["SPAirPortDataType"], 8000).await {
        if let Some(idx) = sp.find("Current Network Information:") {
            let block = &sp[idx..];
            let mut ssid = "Current Wi-Fi".to_string();
            let mut lines_iter = block.lines();
            let _ = lines_iter.next();
            if let Some(ssid_line) = lines_iter.next() {
                let cleaned = ssid_line.trim().trim_end_matches(':').trim();
                if !cleaned.is_empty() && !cleaned.contains("PHY Mode:") {
                    ssid = cleaned.to_string();
                }
            }
            let mut ch = 0u32;
            let mut width = 80u32;
            let mut band = "5GHz".to_string();
            let mut rssi = -55i32;
            let mut noise = Some(-85i32);
            let mut tx_phy = None;
            let mut security = "WPA2/WPA3".to_string();
            let mut phy_mode = "802.11ax".to_string();

            for l in block.lines().take(20) {
                let t = l.trim();
                if let Some(r) = t.strip_prefix("PHY Mode:") {
                    phy_mode = r.trim().to_string();
                } else if let Some(r) = t.strip_prefix("Channel:") {
                    ch = r.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
                    if r.contains("2GHz") {
                        band = "2.4GHz".to_string();
                    }
                    if r.contains("160MHz") {
                        width = 160;
                    } else if r.contains("80MHz") {
                        width = 80;
                    } else if r.contains("40MHz") {
                        width = 40;
                    } else if r.contains("20MHz") {
                        width = 20;
                    }
                } else if let Some(r) = t.strip_prefix("Security:") {
                    security = r.trim().to_string();
                } else if let Some(r) = t.strip_prefix("Signal / Noise:") {
                    let nums: Vec<i32> = r
                        .split('/')
                        .filter_map(|p| p.trim().split_whitespace().next()?.parse().ok())
                        .collect();
                    if let Some(&s) = nums.first() {
                        rssi = s;
                    }
                    if let Some(&n) = nums.get(1) {
                        noise = Some(n);
                    }
                } else if let Some(r) = t.strip_prefix("Transmit Rate:") {
                    tx_phy = r.trim().parse::<f64>().ok();
                }
            }
            let gen = if phy_mode.contains("be") {
                "Wi-Fi 7"
            } else if phy_mode.contains("ax") {
                "Wi-Fi 6"
            } else {
                "Wi-Fi 5"
            }
            .to_string();
            let is_dfs = oui::is_dfs_affected(&band, ch, width);
            let goodput = oui::estimate_wifi_goodput_mbps(&gen, &band, width, 2, tx_phy);
            env.connected = Some(WifiConnection {
                interface: if_name,
                ssid,
                bssid: String::new(),
                freq_mhz: if band == "2.4GHz" { 2407 + ch * 5 } else { 5000 + ch * 5 },
                band,
                channel: ch,
                width_mhz: width,
                is_dfs_channel: is_dfs,
                rssi_dbm: rssi,
                noise_dbm: noise,
                snr_db: noise.map(|n| rssi - n),
                rx_phy_mbps: tx_phy,
                tx_phy_mbps: tx_phy,
                wifi_gen: gen,
                mcs: None,
                nss: Some(2),
                security,
                theoretical_goodput_mbps: goodput,
            });
        }
    }
    env
}

async fn collect_macos_neighbors(routes: &[RouteEntry]) -> Vec<NeighborDevice> {
    let gw: Vec<String> = routes
        .iter()
        .filter(|r| r.destination == "default")
        .filter_map(|r| r.gateway.clone())
        .collect();
    let mut out = Vec::new();
    if let Some(arp) = run_cmd("arp", &["-an"], 2000).await {
        for line in arp.lines() {
            // ? (192.168.1.1) at 02:00:00:aa:bb:cc on en0 ifscope [ethernet]
            let Some(ip) = line.split('(').nth(1).and_then(|s| s.split(')').next()) else {
                continue;
            };
            if ip.ends_with(".255") || ip.starts_with("224.") {
                continue;
            }
            let mac = line
                .split(" at ")
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .and_then(oui::normalize_mac);
            let dev = line
                .split(" on ")
                .nth(1)
                .and_then(|s| s.split_whitespace().next())
                .unwrap_or("en1")
                .to_string();
            let vendor = mac.as_deref().and_then(oui::lookup_vendor);
            let role = if gw.contains(&ip.to_string()) {
                "PrimaryGateway"
            } else {
                "Client"
            }
            .to_string();
            out.push(NeighborDevice {
                ip: ip.to_string(),
                mac,
                vendor,
                hostname: None,
                custom_label: None,
                interface: dev,
                state: "REACHABLE".to_string(),
                min_rtt_ms: None,
                role,
                router_fp: None,
                clustered_bssids: Vec::new(),
            });
        }
    }
    out
}
