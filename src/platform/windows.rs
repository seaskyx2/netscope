use crate::models::*;
use crate::platform::{classify_interface_kind, oui, run_cmd};
use serde_json::Value;
use std::collections::HashMap;

pub async fn collect() -> (HostStackInfo, WifiEnvironment, Vec<NeighborDevice>) {
    let hostname = run_cmd("hostname", &[], 1500)
        .await
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "win-host".to_string());

    let mut interfaces = Vec::new();
    let mut routes_v4 = Vec::new();
    let mut routes_v6 = Vec::new();
    let mut dns_servers = Vec::new();
    let mut proxy = ProxyState::default();

    // Unified single-shot UTF-8 PowerShell script to collect adapters, IPs, routes, DNS & WinINET proxy
    let ps_all = r#"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$adapters = @(Get-NetAdapter | Select-Object Name,InterfaceDescription,Status,MacAddress,LinkSpeed,ifIndex)
$ips = @(Get-NetIPAddress | Where-Object { $_.IPAddress -ne '127.0.0.1' -and $_.IPAddress -ne '::1' } | Select-Object InterfaceIndex,InterfaceAlias,AddressFamily,IPAddress,PrefixLength,SuffixOrigin,PreferredLifetime)
$routes = @(Get-NetRoute | Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' -or $_.DestinationPrefix -eq '::/0' -or $_.NextHop -ne '::' } | Select-Object AddressFamily,DestinationPrefix,NextHop,InterfaceAlias,RouteMetric)
$dns = @(Get-DnsClientServerAddress | Select-Object InterfaceAlias,ServerAddresses)
$inet = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
[PSCustomObject]@{
  adapters = $adapters
  ips = $ips
  routes = $routes
  dns = $dns
  proxyEnable = [int]($inet.ProxyEnable)
  proxyServer = [string]($inet.ProxyServer)
} | ConvertTo-Json -Depth 4"#;

    let mut ifindex_to_idx: HashMap<u64, usize> = HashMap::new();
    let mut name_to_idx: HashMap<String, usize> = HashMap::new();

    if let Some(raw) = run_cmd("powershell", &["-NoProfile", "-Command", ps_all], 6000).await {
        if let Ok(val) = serde_json::from_str::<Value>(&raw) {
            if let Some(arr) = val["adapters"].as_array() {
                for item in arr {
                    let name = item["Name"].as_str().unwrap_or("").to_string();
                    let desc = item["InterfaceDescription"].as_str().unwrap_or("");
                    let status = item["Status"].as_str().unwrap_or("");
                    let mac = item["MacAddress"].as_str().and_then(oui::normalize_mac);
                    let vendor = mac.as_deref().and_then(oui::lookup_vendor);
                    let ls = item["LinkSpeed"].as_str().unwrap_or("");
                    let speed_mbps = if ls.contains("Gbps") {
                        ls.split_whitespace()
                            .next()
                            .and_then(|n| n.parse::<f64>().ok())
                            .map(|g| (g * 1000.0) as u32)
                    } else if ls.contains("Mbps") {
                        ls.split_whitespace().next().and_then(|n| n.parse::<u32>().ok())
                    } else {
                        None
                    };
                    let mut kind = classify_interface_kind(&name);
                    let desc_low = desc.to_ascii_lowercase();
                    if desc_low.contains("wi-fi") || desc_low.contains("wireless") || desc_low.contains("802.11") {
                        kind = "WiFi".to_string();
                    } else if desc_low.contains("wintun") || desc_low.contains("wireguard") || desc_low.contains("clash") {
                        kind = "TunVpn".to_string();
                    }
                    let idx = interfaces.len();
                    if let Some(ii) = item["ifIndex"].as_u64() {
                        ifindex_to_idx.insert(ii, idx);
                    }
                    name_to_idx.insert(name.clone(), idx);
                    interfaces.push(InterfaceInfo {
                        name,
                        kind,
                        mac,
                        vendor,
                        mtu: 1500,
                        is_up: status.eq_ignore_ascii_case("Up"),
                        speed_mbps,
                        duplex: Some("full".to_string()),
                        eee_enabled: None,
                        ipv4: Vec::new(),
                        ipv6: Vec::new(),
                        rx_bytes: 0,
                        tx_bytes: 0,
                        errors: NicErrors::default(),
                    });
                }
            }

            if let Some(ip_arr) = val["ips"].as_array() {
                for item in ip_arr {
                    let ip = item["IPAddress"].as_str().unwrap_or("").trim();
                    if ip.is_empty() {
                        continue;
                    }
                    let target_idx = item["InterfaceIndex"]
                        .as_u64()
                        .and_then(|ii| ifindex_to_idx.get(&ii).copied())
                        .or_else(|| item["InterfaceAlias"].as_str().and_then(|a| name_to_idx.get(a).copied()));
                    let Some(idx) = target_idx else { continue };
                    let plen = item["PrefixLength"].as_u64().unwrap_or(24) as u8;
                    let fam = item["AddressFamily"].as_u64().unwrap_or(2);
                    if fam == 2 || !ip.contains(':') {
                        interfaces[idx].ipv4.push(format!("{}/{}", ip, plen));
                    } else {
                        let scope = if ip.starts_with("fe80:") {
                            "link"
                        } else if ip.starts_with("fc") || ip.starts_with("fd") {
                            "ula"
                        } else {
                            "global"
                        };
                        interfaces[idx].ipv6.push(Ipv6AddrInfo {
                            address: ip.to_string(),
                            prefix_len: plen,
                            scope: scope.to_string(),
                            preferred_lft_sec: None,
                            is_deprecated: false,
                        });
                    }
                }
            }

            if let Some(rt_arr) = val["routes"].as_array() {
                for r in rt_arr {
                    let dst_raw = r["DestinationPrefix"].as_str().unwrap_or("");
                    let nh = r["NextHop"].as_str().unwrap_or("").trim();
                    let iface = r["InterfaceAlias"].as_str().unwrap_or("").to_string();
                    let metric = r["RouteMetric"].as_u64().map(|v| v as u32);
                    let fam = r["AddressFamily"].as_u64().unwrap_or(2);
                    let is_default = dst_raw == "0.0.0.0/0" || dst_raw == "::/0";
                    let gateway = if nh.is_empty() || nh == "0.0.0.0" || nh == "::" {
                        None
                    } else {
                        Some(nh.to_string())
                    };
                    let entry = RouteEntry {
                        destination: if is_default { "default".to_string() } else { dst_raw.to_string() },
                        gateway,
                        interface: iface,
                        metric,
                        protocol: None,
                    };
                    if fam == 2 || !dst_raw.contains(':') {
                        routes_v4.push(entry);
                    } else {
                        routes_v6.push(entry);
                    }
                }
            }

            if let Some(dns_arr) = val["dns"].as_array() {
                for d in dns_arr {
                    if let Some(addrs) = d["ServerAddresses"].as_array() {
                        for a in addrs {
                            if let Some(s) = a.as_str() {
                                let clean = s.trim().to_string();
                                if !clean.is_empty() && !clean.starts_with("fe80:") && !dns_servers.contains(&clean) {
                                    dns_servers.push(clean);
                                }
                            }
                        }
                    }
                }
            }

            let tun_interfaces: Vec<String> = interfaces
                .iter()
                .filter(|i| i.kind == "TunVpn" && i.is_up)
                .map(|i| i.name.clone())
                .collect();
            let has_tun_hijack = !tun_interfaces.is_empty()
                && routes_v4.iter().any(|r| r.destination == "default" && tun_interfaces.contains(&r.interface));
            let has_http = val["proxyEnable"].as_i64() == Some(1);
            let proxy_srv = val["proxyServer"].as_str().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            proxy = ProxyState {
                has_tun_hijack,
                tun_interfaces,
                has_system_http_proxy: has_http && proxy_srv.is_some(),
                system_proxy_endpoint: if has_http { proxy_srv } else { None },
                dual_proxy_conflict: has_tun_hijack && has_http,
                active_proxy_processes: Vec::new(),
                local_proxy_ports: Vec::new(),
            };
        }
    }

    let wifi = collect_windows_wifi().await;
    let neighbors = collect_windows_neighbors(&routes_v4).await;

    let host = HostStackInfo {
        hostname,
        os: "Windows".to_string(),
        arch: std::env::consts::ARCH.to_string(),
        kernel: "Windows NT".to_string(),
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

async fn collect_windows_wifi() -> WifiEnvironment {
    let mut env = WifiEnvironment::default();
    // Force UTF-8 output via chcp 65001 so Chinese Windows netsh output does not return GBK mojibake
    if let Some(out) = run_cmd("cmd", &["/C", "chcp 65001 >nul && netsh wlan show interfaces"], 2500).await {
        env.connected = parse_netsh_wlan_interface(&out);
    } else if let Some(out) = run_cmd("netsh", &["wlan", "show", "interfaces"], 2500).await {
        env.connected = parse_netsh_wlan_interface(&out);
    }
    env
}

pub fn parse_netsh_wlan_interface(raw: &str) -> Option<WifiConnection> {
    let mut ssid = String::new();
    let mut bssid = String::new();
    let mut ch = 0u32;
    let mut rx_phy = None;
    let mut tx_phy = None;
    let mut sig_pct = 80i32;
    let mut radio = "802.11ax".to_string();
    let mut auth = "WPA2".to_string();

    for line in raw.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        let key = k.trim().to_lowercase();
        let val = v.trim();
        if key == "ssid" {
            ssid = val.to_string();
        } else if key == "bssid" || key == "ap bssid" {
            bssid = oui::normalize_mac(val).unwrap_or_default();
        } else if key == "channel" || key == "信道" {
            ch = val.parse().unwrap_or(0);
        } else if key.starts_with("receive rate") || key.starts_with("接收速率") {
            rx_phy = val.parse::<f64>().ok();
        } else if key.starts_with("transmit rate") || key.starts_with("传输速率") {
            tx_phy = val.parse::<f64>().ok();
        } else if key == "signal" || key == "信号" {
            sig_pct = val.trim_end_matches('%').trim().parse().unwrap_or(80);
        } else if key == "radio type" || key == "无线电类型" {
            radio = val.to_string();
        } else if key == "authentication" || key == "身份验证" {
            auth = val.to_string();
        }
    }
    if ssid.is_empty() {
        return None;
    }
    let band = if ch <= 14 { "2.4GHz" } else { "5GHz" }.to_string();
    let rssi_dbm = (sig_pct / 2) - 100;
    let gen = if radio.contains("be") {
        "Wi-Fi 7"
    } else if radio.contains("ax") {
        "Wi-Fi 6"
    } else {
        "Wi-Fi 5"
    }
    .to_string();
    let width = if band == "5GHz" { 80 } else { 20 };
    let goodput = oui::estimate_wifi_goodput_mbps(&gen, &band, width, 2, tx_phy.or(rx_phy));

    Some(WifiConnection {
        interface: "Wi-Fi".to_string(),
        ssid,
        bssid,
        freq_mhz: if band == "2.4GHz" { 2407 + ch * 5 } else { 5000 + ch * 5 },
        band: band.clone(),
        channel: ch,
        width_mhz: width,
        is_dfs_channel: oui::is_dfs_affected(&band, ch, width),
        rssi_dbm,
        noise_dbm: None,
        snr_db: None,
        rx_phy_mbps: rx_phy,
        tx_phy_mbps: tx_phy,
        wifi_gen: gen,
        mcs: None,
        nss: Some(2),
        security: auth,
        theoretical_goodput_mbps: goodput,
    })
}

async fn collect_windows_neighbors(routes_v4: &[RouteEntry]) -> Vec<NeighborDevice> {
    let mut def_routes: Vec<&RouteEntry> = routes_v4
        .iter()
        .filter(|r| r.destination == "default" && r.gateway.is_some())
        .collect();
    def_routes.sort_by_key(|r| r.metric.unwrap_or(0));
    let primary_gw = def_routes.first().and_then(|r| r.gateway.as_deref());
    let primary_if = def_routes.first().map(|r| r.interface.clone()).unwrap_or_else(|| "LAN".to_string());

    let mut list = Vec::new();
    if let Some(arp) = run_cmd("arp", &["-a"], 2000).await {
        for line in arp.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 3 && cols[0].chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                let ip = cols[0];
                if ip.ends_with(".255") || ip.starts_with("224.") || ip.starts_with("239.") {
                    continue;
                }
                let mac = oui::normalize_mac(cols[1]);
                let vendor = mac.as_deref().and_then(oui::lookup_vendor);
                let is_gw = primary_gw == Some(ip);
                list.push(NeighborDevice {
                    ip: ip.to_string(),
                    mac,
                    vendor,
                    hostname: None,
                    custom_label: None,
                    interface: if is_gw { primary_if.clone() } else { "LAN".to_string() },
                    state: cols[2].to_string(),
                    min_rtt_ms: None,
                    role: if is_gw { "PrimaryGateway" } else { "Client" }.to_string(),
                    router_fp: None,
                    clustered_bssids: Vec::new(),
                });
            }
        }
    }
    list
}
