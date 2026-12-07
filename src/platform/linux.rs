use crate::models::*;
use crate::platform::{classify_interface_kind, oui, run_cmd};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;

pub async fn collect() -> (HostStackInfo, WifiEnvironment, Vec<NeighborDevice>) {
    let hostname = run_cmd("hostname", &[], 1500)
        .await
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "linux-host".to_string());
    let kernel = run_cmd("uname", &["-sr"], 1500)
        .await
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "Linux".to_string());

    let mut interfaces = Vec::new();
    let mut container_bridges = 0usize;

    if let Some(ip_json) = run_cmd("ip", &["-j", "addr"], 3000).await {
        if let Ok(arr) = serde_json::from_str::<Vec<Value>>(&ip_json) {
            for item in arr {
                let name = item["ifname"].as_str().unwrap_or("").to_string();
                if name.is_empty() || name.starts_with("veth") {
                    continue;
                }
                let mut kind = classify_interface_kind(&name);
                if fs::metadata(format!("/sys/class/net/{}/wireless", name)).is_ok() {
                    kind = "WiFi".to_string();
                }
                if kind == "Container" {
                    container_bridges += 1;
                    // Keep docker0 as representative, skip dozens of compose br-* clutter in main list
                    if name.starts_with("br-") {
                        continue;
                    }
                }

                let mac = item["address"]
                    .as_str()
                    .and_then(oui::normalize_mac)
                    .filter(|m| m != "00:00:00:00:00:00");
                let vendor = mac.as_deref().and_then(oui::lookup_vendor);
                let mtu = item["mtu"].as_u64().unwrap_or(1500) as u32;
                let flags: Vec<&str> = item["flags"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                    .unwrap_or_default();
                let oper = item["operstate"].as_str().unwrap_or("");
                let is_up = oper.eq_ignore_ascii_case("UP")
                    || (oper.eq_ignore_ascii_case("UNKNOWN") && flags.contains(&"LOWER_UP"));

                let speed_mbps = read_sys_u64(&format!("/sys/class/net/{}/speed", name))
                    .filter(|&v| v > 0 && v < 1_000_000)
                    .map(|v| v as u32);
                let duplex = fs::read_to_string(format!("/sys/class/net/{}/duplex", name))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty() && s != "unknown");

                let eee_enabled = if kind == "Ethernet" {
                    run_cmd("ethtool", &["--show-eee", &name], 1200)
                        .await
                        .and_then(|out| {
                            if out.contains("EEE status: enabled - active") || out.contains("EEE status: enabled") {
                                Some(true)
                            } else if out.contains("EEE status: disabled") || out.contains("not supported") {
                                Some(false)
                            } else {
                                None
                            }
                        })
                } else {
                    None
                };

                let mut ipv4 = Vec::new();
                let mut ipv6 = Vec::new();
                if let Some(addrs) = item["addr_info"].as_array() {
                    for a in addrs {
                        let fam = a["family"].as_str().unwrap_or("");
                        let local = a["local"].as_str().unwrap_or("");
                        let plen = a["prefixlen"].as_u64().unwrap_or(0) as u8;
                        if fam == "inet" && !local.is_empty() {
                            ipv4.push(format!("{}/{}", local, plen));
                        } else if fam == "inet6" && !local.is_empty() {
                            let scope = if local.starts_with("fe80:") {
                                "link"
                            } else if local.starts_with("fc") || local.starts_with("fd") {
                                "ula"
                            } else if local == "::1" {
                                "host"
                            } else {
                                "global"
                            };
                            let pref_lft = a["preferred_life_time"].as_u64();
                            let is_dep = a["deprecated"].as_bool().unwrap_or(false) || pref_lft == Some(0);
                            ipv6.push(Ipv6AddrInfo {
                                address: local.to_string(),
                                prefix_len: plen,
                                scope: scope.to_string(),
                                preferred_lft_sec: pref_lft,
                                is_deprecated: is_dep,
                            });
                        }
                    }
                }

                let rx_bytes = read_sys_u64(&format!("/sys/class/net/{}/statistics/rx_bytes", name)).unwrap_or(0);
                let tx_bytes = read_sys_u64(&format!("/sys/class/net/{}/statistics/tx_bytes", name)).unwrap_or(0);
                let errors = NicErrors {
                    rx_errors: read_sys_u64(&format!("/sys/class/net/{}/statistics/rx_errors", name)).unwrap_or(0),
                    tx_errors: read_sys_u64(&format!("/sys/class/net/{}/statistics/tx_errors", name)).unwrap_or(0),
                    rx_crc_errors: read_sys_u64(&format!("/sys/class/net/{}/statistics/rx_crc_errors", name)).unwrap_or(0),
                    rx_dropped: read_sys_u64(&format!("/sys/class/net/{}/statistics/rx_dropped", name)).unwrap_or(0),
                };

                interfaces.push(InterfaceInfo {
                    name,
                    kind,
                    mac,
                    vendor,
                    mtu,
                    is_up,
                    speed_mbps,
                    duplex,
                    eee_enabled,
                    ipv4,
                    ipv6,
                    rx_bytes,
                    tx_bytes,
                    errors,
                });
            }
        }
    }

    let routes_v4 = parse_ip_routes(run_cmd("ip", &["-j", "-4", "route"], 2000).await.as_deref());
    let routes_v6 = parse_ip_routes(run_cmd("ip", &["-j", "-6", "route"], 2000).await.as_deref());

    let primary_iface = routes_v4
        .iter()
        .find(|r| r.destination == "default")
        .map(|r| r.interface.clone());

    // IPv6 forwarding + accept_ra check (Docker swallows RA default route if accept_ra == 1 while forwarding == 1)
    let forwarding_enabled = read_sys_u64("/proc/sys/net/ipv6/conf/all/forwarding").unwrap_or(0) == 1;
    let primary_accept_ra = primary_iface
        .as_deref()
        .and_then(|ifn| fs::read_to_string(format!("/proc/sys/net/ipv6/conf/{}/accept_ra", ifn)).ok())
        .and_then(|s| s.trim().parse::<i32>().ok());
    let has_v6_default = routes_v6.iter().any(|r| r.destination == "default");
    let ra_swallowed_risk = forwarding_enabled && primary_accept_ra == Some(1) && !has_v6_default;

    let dns_servers = collect_linux_dns().await;
    let proxy = detect_linux_proxy(&interfaces, &routes_v4).await;
    let wifi = collect_linux_wifi(&interfaces).await;
    let neighbors = collect_linux_neighbors(&routes_v4, &wifi).await;

    let host = HostStackInfo {
        hostname,
        os: "Linux".to_string(),
        arch: std::env::consts::ARCH.to_string(),
        kernel,
        interfaces,
        routes_v4,
        routes_v6,
        dns_servers,
        proxy,
        ipv6_sysctl: Ipv6SysctlState {
            forwarding_enabled,
            primary_accept_ra,
            ra_swallowed_risk,
        },
        container_bridges,
    };

    (host, wifi, neighbors)
}

fn read_sys_u64(path: &str) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse::<u64>().ok()
}

pub fn parse_ip_routes(json_str: Option<&str>) -> Vec<RouteEntry> {
    let Some(raw) = json_str else {
        return Vec::new();
    };
    let Ok(arr) = serde_json::from_str::<Vec<Value>>(raw) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for r in arr {
        let dst = r["dst"].as_str().unwrap_or("").to_string();
        let dev = r["dev"].as_str().unwrap_or("").to_string();
        if dev.starts_with("br-") || dev.starts_with("veth") {
            continue;
        }
        let gateway = r["gateway"].as_str().map(|s| s.to_string());
        let metric = r["metric"].as_u64().map(|v| v as u32);
        let protocol = r["protocol"].as_str().map(|s| s.to_string());
        if !dst.is_empty() {
            out.push(RouteEntry {
                destination: dst,
                gateway,
                interface: dev,
                metric,
                protocol,
            });
        }
    }
    out
}

async fn collect_linux_dns() -> Vec<String> {
    let mut servers = Vec::new();
    // Penetrate systemd-resolved stub (127.0.0.53) to see actual upstream resolvers
    if let Some(out) = run_cmd("resolvectl", &["dns"], 1500).await {
        for line in out.lines() {
            if let Some((left, right)) = line.split_once(':') {
                if left.contains("br-") || left.contains("docker") || left.contains("veth") {
                    continue;
                }
                for tok in right.split_whitespace() {
                    let clean = tok.split('%').next().unwrap_or(tok);
                    if (clean.contains('.') || clean.contains(':')) && !servers.contains(&clean.to_string()) {
                        servers.push(clean.to_string());
                    }
                }
            }
        }
    }
    if servers.is_empty() {
        if let Ok(rc) = fs::read_to_string("/etc/resolv.conf") {
            for line in rc.lines() {
                let t = line.trim();
                if let Some(rest) = t.strip_prefix("nameserver") {
                    let ip = rest.trim();
                    if !ip.is_empty() && ip != "127.0.0.53" && !servers.contains(&ip.to_string()) {
                        servers.push(ip.to_string());
                    }
                }
            }
        }
    }
    servers
}

async fn detect_linux_proxy(interfaces: &[InterfaceInfo], routes: &[RouteEntry]) -> ProxyState {
    let tun_interfaces: Vec<String> = interfaces
        .iter()
        .filter(|i| i.kind == "TunVpn" && i.is_up)
        .map(|i| i.name.clone())
        .collect();
    let has_tun_hijack = routes.iter().any(|r| {
        (r.destination == "0.0.0.0/1" || r.destination == "128.0.0.0/1" || r.destination == "default")
            && tun_interfaces.contains(&r.interface)
    });

    let env_proxy = std::env::var("HTTPS_PROXY")
        .or_else(|_| std::env::var("https_proxy"))
        .or_else(|_| std::env::var("HTTP_PROXY"))
        .or_else(|_| std::env::var("http_proxy"))
        .ok()
        .filter(|s| !s.is_empty());

    let mut active_proxy_processes = Vec::new();
    if let Some(ps) = run_cmd("ps", &["-eo", "comm"], 1500).await {
        for target in ["sing-box", "mihomo", "clash", "xray", "v2ray", "tailscaled", "wireguard"] {
            if ps.lines().any(|l| l.trim() == target) {
                active_proxy_processes.push(target.to_string());
            }
        }
    }

    let mut local_proxy_ports = Vec::new();
    if let Some(ss) = run_cmd("ss", &["-tln"], 1500).await {
        for port in [7890u16, 7891, 1080, 10808, 10809, 2080] {
            if ss.contains(&format!(":{} ", port)) || ss.lines().any(|l| l.ends_with(&format!(":{}", port))) {
                local_proxy_ports.push(port);
            }
        }
    }

    ProxyState {
        has_tun_hijack,
        tun_interfaces,
        has_system_http_proxy: env_proxy.is_some(),
        dual_proxy_conflict: has_tun_hijack && env_proxy.is_some(),
        system_proxy_endpoint: env_proxy,
        active_proxy_processes,
        local_proxy_ports,
    }
}

async fn collect_linux_wifi(interfaces: &[InterfaceInfo]) -> WifiEnvironment {
    let mut env = WifiEnvironment::default();
    let Some(wlan) = interfaces.iter().find(|i| i.kind == "WiFi") else {
        return env;
    };

    // Parse /proc/net/wireless for noise floor if driver reports it
    let mut noise_map: HashMap<String, i32> = HashMap::new();
    if let Ok(pw) = fs::read_to_string("/proc/net/wireless") {
        for line in pw.lines().skip(2) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 5 {
                let ifn = parts[0].trim_end_matches(':');
                let noise_raw: i32 = parts[4].trim_end_matches('.').parse().unwrap_or(-256);
                if noise_raw > -120 && noise_raw < -30 {
                    noise_map.insert(ifn.to_string(), noise_raw);
                }
            }
        }
    }

    let mut width_mhz = 20u32;
    if let Some(dev_out) = run_cmd("iw", &["dev", &wlan.name, "info"], 1500).await {
        for line in dev_out.lines() {
            if let Some(idx) = line.find("width:") {
                let sub = &line[idx + 6..];
                if let Some(num) = sub.split_whitespace().next().and_then(|s| s.parse::<u32>().ok()) {
                    width_mhz = num;
                }
            }
        }
    }

    // Read current link info first so we know if signal is weak / needs active scan refresh
    let link_out_opt = run_cmd("iw", &["dev", &wlan.name, "link"], 1500).await;
    let mut current_rssi = -60i32;
    let mut current_ssid = String::new();
    if let Some(ref lout) = link_out_opt {
        for line in lout.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("SSID:") {
                current_ssid = rest.trim().to_string();
            } else if let Some(rest) = t.strip_prefix("signal:") {
                current_rssi = rest.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(-60);
            }
        }
    }

    // Parse scanned BSS cache gracefully without requiring sudo:
    // 1) try unprivileged `iw dev <if> scan dump`, 2) try `sudo -n iw scan dump`,
    // 3) if empty/weak, trigger active scan or fallback to `nmcli dev wifi list`
    let mut scan_raw = match run_cmd("iw", &["dev", &wlan.name, "scan", "dump"], 2500).await {
        Some(raw) if !raw.trim().is_empty() => raw,
        _ => run_cmd("sudo", &["-n", "iw", "dev", &wlan.name, "scan", "dump"], 2500)
            .await
            .unwrap_or_default(),
    };
    let mut scanned_bss = parse_iw_scan(&scan_raw);
    let same_ssid_cnt = scanned_bss
        .iter()
        .filter(|b| !current_ssid.is_empty() && b.ssid == current_ssid)
        .count();

    if scanned_bss.len() <= 1 || (current_rssi < -70 && same_ssid_cnt <= 1) {
        if let Some(active) = run_cmd("sudo", &["-n", "iw", "dev", &wlan.name, "scan", "ap-force"], 6500).await {
            if !active.trim().is_empty() {
                scan_raw = active;
                scanned_bss = parse_iw_scan(&scan_raw);
            }
        } else {
            tokio::time::sleep(std::time::Duration::from_millis(700)).await;
            let dumped = run_cmd("iw", &["dev", &wlan.name, "scan", "dump"], 2500)
                .await
                .or(run_cmd("sudo", &["-n", "iw", "dev", &wlan.name, "scan", "dump"], 2500).await);
            if let Some(d) = dumped {
                if !d.trim().is_empty() {
                    scanned_bss = parse_iw_scan(&d);
                }
            }
        }
    }
    if scanned_bss.len() <= 1 {
        if let Some(nm) = run_cmd("nmcli", &["-t", "-e", "no", "-f", "BSSID,SSID,FREQ,CHAN,SIGNAL,SECURITY", "dev", "wifi", "list"], 4000).await {
            let nm_list = parse_nmcli_wifi_list(&nm);
            if !nm_list.is_empty() {
                scanned_bss = nm_list;
            }
        }
    }

    let mut conn_security = "WPA2/WPA3".to_string();

    if let Some(link_out) = link_out_opt {
        if link_out.contains("Connected to") {
            let mut bssid = String::new();
            let mut ssid = String::new();
            let mut freq_mhz = 0u32;
            let mut rssi_dbm = -60i32;
            let mut rx_phy = None;
            let mut tx_phy = None;
            let mut wifi_gen = "Wi-Fi 5".to_string();
            let mut mcs = None;
            let mut nss = Some(2u32);

            for line in link_out.lines() {
                let t = line.trim();
                if let Some(rest) = t.strip_prefix("Connected to ") {
                    bssid = rest.split_whitespace().next().and_then(oui::normalize_mac).unwrap_or_default();
                } else if let Some(rest) = t.strip_prefix("SSID:") {
                    ssid = rest.trim().to_string();
                } else if let Some(rest) = t.strip_prefix("freq:") {
                    freq_mhz = rest.trim().parse::<f64>().unwrap_or(0.0) as u32;
                } else if let Some(rest) = t.strip_prefix("signal:") {
                    rssi_dbm = rest.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(-60);
                } else if let Some(rest) = t.strip_prefix("rx bitrate:") {
                    rx_phy = rest.split_whitespace().next().and_then(|s| s.parse::<f64>().ok());
                    parse_mcs_gen(rest, &mut wifi_gen, &mut mcs, &mut nss, &mut width_mhz);
                } else if let Some(rest) = t.strip_prefix("tx bitrate:") {
                    tx_phy = rest.split_whitespace().next().and_then(|s| s.parse::<f64>().ok());
                    parse_mcs_gen(rest, &mut wifi_gen, &mut mcs, &mut nss, &mut width_mhz);
                }
            }

            for b in &mut scanned_bss {
                if !ssid.is_empty() && b.ssid == ssid {
                    b.is_same_network = true;
                }
                if b.bssid == bssid && !b.security.is_empty() {
                    conn_security = b.security.clone();
                }
            }

            let (channel, band) = oui::freq_to_channel(freq_mhz);
            let is_dfs = oui::is_dfs_affected(&band, channel, width_mhz);
            let noise_dbm = noise_map.get(&wlan.name).copied();
            let snr_db = noise_dbm.map(|n| rssi_dbm - n);
            let best_phy = tx_phy.or(rx_phy);
            let goodput = oui::estimate_wifi_goodput_mbps(
                &wifi_gen,
                &band,
                width_mhz,
                nss.unwrap_or(2),
                best_phy,
            );

            let conflicts = oui::analyze_rf_conflicts(
                &bssid,
                &ssid,
                channel,
                width_mhz,
                &band,
                &scanned_bss,
            );

            env.connected = Some(WifiConnection {
                interface: wlan.name.clone(),
                ssid,
                bssid,
                freq_mhz,
                band,
                channel,
                width_mhz,
                is_dfs_channel: is_dfs,
                rssi_dbm,
                noise_dbm,
                snr_db,
                rx_phy_mbps: rx_phy,
                tx_phy_mbps: tx_phy,
                wifi_gen,
                mcs,
                nss,
                security: conn_security,
                theoretical_goodput_mbps: goodput,
            });
            env.co_channel_conflicts = conflicts;
        }
    }

    env.scanned_bss = scanned_bss;
    env
}

fn parse_mcs_gen(
    line: &str,
    wifi_gen: &mut String,
    mcs: &mut Option<u32>,
    nss: &mut Option<u32>,
    width_mhz: &mut u32,
) {
    if line.contains("EHT-MCS") {
        *wifi_gen = "Wi-Fi 7".to_string();
    } else if line.contains("HE-MCS") {
        *wifi_gen = "Wi-Fi 6".to_string();
    } else if line.contains("VHT-MCS") {
        *wifi_gen = "Wi-Fi 5".to_string();
    } else if line.contains("MCS") && *wifi_gen == "Wi-Fi 5" {
        *wifi_gen = "Wi-Fi 4".to_string();
    }

    let tokens: Vec<&str> = line.split_whitespace().collect();
    for (idx, tok) in tokens.iter().enumerate() {
        if tok.ends_with("MCS") && idx + 1 < tokens.len() {
            if let Ok(v) = tokens[idx + 1].parse::<u32>() {
                *mcs = Some(v);
            }
        }
        if tok.ends_with("NSS") && idx + 1 < tokens.len() {
            if let Ok(v) = tokens[idx + 1].parse::<u32>() {
                *nss = Some(v);
            }
        }
        if tok.ends_with("MHz") {
            if let Ok(w) = tok.trim_end_matches("MHz").parse::<u32>() {
                *width_mhz = w;
            }
        }
    }
}

pub fn parse_iw_scan(raw: &str) -> Vec<ScannedBss> {
    let mut list = Vec::new();
    for block in raw.split("\nBSS ").enumerate().map(|(i, s)| {
        if i == 0 {
            s.strip_prefix("BSS ").unwrap_or("")
        } else {
            s
        }
    }) {
        if block.is_empty() {
            continue;
        }
        let first_line = block.lines().next().unwrap_or("");
        let Some(bssid) = first_line
            .split(|c: char| c == '(' || c.is_whitespace())
            .next()
            .and_then(oui::normalize_mac)
        else {
            continue;
        };
        let mut ssid = String::new();
        let mut freq_mhz = 0u32;
        let mut rssi_dbm = -90i32;
        let mut width_mhz = 20u32;
        let mut has_sae = false;
        let mut has_psk = false;

        for line in block.lines() {
            let t = line.trim();
            if let Some(r) = t.strip_prefix("freq:") {
                freq_mhz = r.trim().parse::<f64>().unwrap_or(0.0) as u32;
            } else if let Some(r) = t.strip_prefix("signal:") {
                rssi_dbm = r
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<f64>().ok())
                    .unwrap_or(-90.0) as i32;
            } else if let Some(r) = t.strip_prefix("SSID:") {
                let s = r.trim();
                if !s.contains("\\x00") {
                    ssid = s.to_string();
                }
            } else if t.contains("* channel width: 1 (80 MHz)") {
                width_mhz = width_mhz.max(80);
            } else if t.contains("160 MHz") {
                width_mhz = width_mhz.max(160);
            } else if t.contains("HT40") || t.contains("width: 40") {
                width_mhz = width_mhz.max(40);
            } else if t.starts_with("* Authentication suites:") {
                if t.contains("SAE") {
                    has_sae = true;
                }
                if t.contains("PSK") {
                    has_psk = true;
                }
            }
        }
        let security = match (has_psk, has_sae) {
            (true, true) => "WPA2/WPA3 Mixed",
            (false, true) => "WPA3-SAE",
            (true, false) => "WPA2-PSK",
            _ => "Open / Other",
        }
        .to_string();
        let (channel, _) = oui::freq_to_channel(freq_mhz);
        let vendor = oui::lookup_vendor(&bssid);

        list.push(ScannedBss {
            bssid,
            ssid,
            vendor,
            freq_mhz,
            channel,
            width_mhz,
            rssi_dbm,
            security,
            is_same_network: false,
        });
    }
    list.sort_by_key(|b| -b.rssi_dbm);
    list
}

fn parse_nmcli_wifi_list(raw: &str) -> Vec<ScannedBss> {
    let mut list = Vec::new();
    for line in raw.lines() {
        // BSSID contains ':' (e.g. 02\:00\:00\:10\:00\:01 or 02:00:00:10:00:01), so split from the right
        let parts: Vec<&str> = line.rsplitn(6, ':').collect();
        if parts.len() != 6 {
            continue;
        }
        let bssid_raw = parts[5].replace("\\:", ":");
        let Some(bssid) = oui::normalize_mac(&bssid_raw) else { continue };
        let ssid = parts[4].replace("\\:", ":");
        let freq_mhz = parts[3].split_whitespace().next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
        let channel = parts[2].trim().parse::<u32>().unwrap_or(0);
        let sig_pct = parts[1].trim().parse::<i32>().unwrap_or(50);
        let rssi_dbm = (sig_pct / 2) - 100;
        let security = parts[0].trim().to_string();
        let vendor = oui::lookup_vendor(&bssid);
        list.push(ScannedBss {
            bssid,
            ssid,
            vendor,
            freq_mhz,
            channel,
            width_mhz: 20,
            rssi_dbm,
            security,
            is_same_network: false,
        });
    }
    list.sort_by_key(|b| -b.rssi_dbm);
    list
}

fn load_known_labels() -> HashMap<String, String> {
    let mut map = HashMap::new();
    // Optional read when user explicitly configures NETSCOPE_KNOWN_TOML
    if let Ok(path) = std::env::var("NETSCOPE_KNOWN_TOML") {
        if let Ok(txt) = fs::read_to_string(path) {
            if let Ok(val) = txt.parse::<toml::Value>() {
                if let Some(devs) = val.get("device").and_then(|d| d.as_array()) {
                    for d in devs {
                        let label = d.get("label").and_then(|v| v.as_str()).unwrap_or("");
                        if let Some(mac) = d
                            .get("mac")
                            .and_then(|v| v.as_str())
                            .and_then(oui::normalize_mac)
                        {
                            if !label.is_empty() {
                                map.insert(mac, label.to_string());
                            }
                        }
                        if let Some(ip) = d.get("ip").and_then(|v| v.as_str()) {
                            if !label.is_empty() {
                                map.insert(ip.to_string(), label.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    map
}

async fn collect_linux_neighbors(
    routes: &[RouteEntry],
    wifi: &WifiEnvironment,
) -> Vec<NeighborDevice> {
    let known = load_known_labels();
    let mut default_routes: Vec<&RouteEntry> = routes
        .iter()
        .filter(|r| r.destination == "default" && r.gateway.is_some())
        .collect();
    default_routes.sort_by_key(|r| r.metric.unwrap_or(0));
    let primary_gw_ip = default_routes
        .first()
        .and_then(|r| r.gateway.clone());
    let primary_if = default_routes
        .first()
        .map(|r| r.interface.clone());
    let conn_bssid = wifi.connected.as_ref().map(|c| c.bssid.clone());

    let mut neighbors = Vec::new();
    if let Some(raw) = run_cmd("ip", &["-j", "-4", "neigh"], 2000).await {
        if let Ok(arr) = serde_json::from_str::<Vec<Value>>(&raw) {
            for item in arr {
                let ip = item["dst"].as_str().unwrap_or("").to_string();
                let dev = item["dev"].as_str().unwrap_or("").to_string();
                if ip.is_empty() || dev.starts_with("br-") || dev.starts_with("docker") || dev.starts_with("veth") {
                    continue;
                }
                let state = item["state"]
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
                    .unwrap_or("UNKNOWN")
                    .to_string();
                if state == "FAILED" {
                    continue;
                }
                let mac = item["lladdr"].as_str().and_then(oui::normalize_mac);
                let vendor = mac.as_deref().and_then(oui::lookup_vendor);
                let custom_label = mac
                    .as_deref()
                    .and_then(|m| known.get(m))
                    .or_else(|| known.get(&ip))
                    .cloned();

                // Cluster wireless BSSIDs belonging to this physical neighbor MAC!
                let mut clustered_bssids = Vec::new();
                if let Some(ref m) = mac {
                    for b in &wifi.scanned_bss {
                        if oui::are_macs_same_physical_device(m, &b.bssid) {
                            clustered_bssids.push(format!(
                                "{} ({} Ch{} {}dBm)",
                                b.bssid, b.ssid, b.channel, b.rssi_dbm
                            ));
                        }
                    }
                }

                let is_connected_ap = match (&mac, &conn_bssid) {
                    (Some(m), Some(cb)) => oui::are_macs_same_physical_device(m, cb),
                    _ => false,
                };

                let is_primary_if = primary_if.as_deref().map(|p| p == dev).unwrap_or(true);
                let role = if primary_gw_ip.as_deref() == Some(ip.as_str()) {
                    "PrimaryGateway"
                } else if !is_primary_if {
                    "DirectWiredPeer"
                } else if is_connected_ap || !clustered_bssids.is_empty() {
                    "MeshSubRouter"
                } else {
                    "Client"
                }
                .to_string();

                neighbors.push(NeighborDevice {
                    ip,
                    mac,
                    vendor,
                    hostname: None,
                    custom_label,
                    interface: dev,
                    state,
                    min_rtt_ms: None,
                    role,
                    router_fp: None,
                    clustered_bssids,
                });
            }
        }
    }
    neighbors
}
