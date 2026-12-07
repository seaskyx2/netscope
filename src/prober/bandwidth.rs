use crate::models::{BandwidthBenchmark, HopMetrics, HostStackInfo};
use crate::prober::traceroute::ping_stats;
use futures_util::StreamExt;
use std::fs;
use std::time::{Duration, Instant};

pub async fn run_deep_bandwidth_and_bufferbloat(
    host: &HostStackInfo,
    hops: &mut [HopMetrics],
    v6_ok: bool,
) -> Option<BandwidthBenchmark> {
    let primary_if = host
        .routes_v4
        .iter()
        .find(|r| r.destination == "default")
        .map(|r| r.interface.clone())
        .or_else(|| host.interfaces.iter().find(|i| i.is_up && i.kind != "Loopback").map(|i| i.name.clone()))?;

    let lan_client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(6))
        .build()
        .ok()?;

    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(safe_wan_redirect_policy())
        .local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
        .timeout(Duration::from_secs(9))
        .build()
        .ok()?;

    // 1. Targetless Internal Segment Comparison (Near-end Mesh AP vs Primary Gateway HTTP throughput)
    let gw_ip = hops
        .iter()
        .find(|h| h.scope == "LAN_Gateway")
        .and_then(|h| h.ip.clone());
    let ap_ip = hops
        .iter()
        .find(|h| h.scope == "LAN_AP")
        .and_then(|h| h.ip.clone());

    let near_ap_mbps = if let Some(ref ap) = ap_ip {
        measure_router_static_throughput(&lan_client, ap, &primary_if).await
    } else {
        None
    };
    let gw_internal_mbps = if let Some(ref gw) = gw_ip {
        measure_router_static_throughput(&lan_client, gw, &primary_if).await
    } else {
        None
    };

    let suspected_100m_backhaul = match (near_ap_mbps, gw_internal_mbps) {
        (Some(ap_m), Some(gw_m)) => ap_m > 150.0 && (75.0..=99.5).contains(&gw_m),
        (None, Some(gw_m)) => (85.0..=96.5).contains(&gw_m),
        _ => false,
    };

    // 2. WAN IPv4 Download Saturation (6s, 10 streams) + Simultaneous 5Hz Hop-by-Hop Latency Matrix!
    let v4_pool = [
        ("腾讯 CDN", "https://dldir1.qq.com/weixin/Windows/WeChatSetup.exe"),
        ("阿里云镜像", "https://mirrors.aliyun.com/ubuntu/ls-lR.gz"),
        ("Cloudflare Global", "https://speed.cloudflare.com/__down?bytes=50000000"),
    ];
    let (v4_name, v4_url, c4_opt) = select_fastest_for_family(&v4_pool, false)
        .await
        .map(|(n, u, c)| (n, u, Some(c)))
        .unwrap_or_else(|| (v4_pool[0].0.to_string(), v4_pool[0].1.to_string(), None));

    let hop_ips: Vec<(usize, String)> = hops
        .iter()
        .enumerate()
        .filter_map(|(i, h)| h.ip.as_ref().map(|ip| (i, ip.clone())))
        .filter(|(_, ip)| !ip.starts_with("10.")) // skip rate-limited ISP core during load
        .collect();

    let ping_fut_dl = monitor_hops_under_load(&hop_ips, 20, "0.2");
    let c4 = c4_opt.unwrap_or_else(|| client.clone());
    let dl_v4_fut = saturate_http_download(&c4, &v4_url, &primary_if, 10, 5);
    let (dl_pings, (v4_peak, v4_avg, v4_curve)) = tokio::join!(ping_fut_dl, dl_v4_fut);

    for (idx, avg_ms, p95_ms) in dl_pings {
        if let Some(h) = hops.get_mut(idx) {
            h.load_dl_avg_ms = Some(avg_ms);
            h.load_dl_p95_ms = Some(p95_ms);
        }
    }

    // 3. WAN Native IPv6 Download Saturation (5s, 10 streams via family-pinned IPv6 client)
    let mut v6_name = "未启用".to_string();
    let (v6_peak, v6_avg, v6_curve) = if v6_ok {
        let v6_pool = [
            ("Cloudflare IPv6", "https://speed.cloudflare.com/__down?bytes=50000000"),
            ("阿里云镜像 IPv6", "https://mirrors.aliyun.com/ubuntu/ls-lR.gz"),
            ("中科大 IPv6", "https://mirrors.ustc.edu.cn/ubuntu/ls-lR.gz"),
        ];
        if let Some((chosen_name, chosen_url, c6)) = select_fastest_for_family(&v6_pool, true).await {
            v6_name = chosen_name;
            saturate_http_download(&c6, &chosen_url, &primary_if, 10, 5).await
        } else {
            (0.0, 0.0, Vec::new())
        }
    } else {
        (0.0, 0.0, Vec::new())
    };

    // 4. WAN Upload Saturation (4s, 6 streams via adaptive upload pool) + 5Hz Hop Latency
    let ul_url = if client.post("https://test.ustc.edu.cn/backend/empty.php").body("0").send().await.map(|r| r.status().is_success()).unwrap_or(false) {
        "https://test.ustc.edu.cn/backend/empty.php"
    } else {
        "https://speed.cloudflare.com/__up"
    };
    let ping_fut_ul = monitor_hops_under_load(&hop_ips, 15, "0.2");
    let ul_fut = saturate_http_upload(&c4, ul_url, &primary_if, 6, 4);
    let (ul_pings, ul_peak) = tokio::join!(ping_fut_ul, ul_fut);

    for (idx, avg_ms, p95_ms) in ul_pings {
        if let Some(h) = hops.get_mut(idx) {
            h.load_ul_avg_ms = Some(avg_ms);
            h.load_ul_p95_ms = Some(p95_ms);
        }
    }

    // Detect ISP 3-second Token Bucket Burst throttling
    let best_curve = if v6_peak > v4_peak { &v6_curve } else { &v4_curve };
    let token_bucket_drop = if best_curve.len() >= 5 {
        let early = best_curve[1].max(best_curve[2]);
        let tail = *best_curve.last().unwrap_or(&early);
        early > 150.0 && tail < early * 0.45
    } else {
        false
    };

    // 5. Compute Bufferbloat Grade, RPM, and Pinpoint Bottleneck Hop Segment
    let dest_hop = hops.last();
    let idle_base = dest_hop.and_then(|h| h.idle_avg_ms).unwrap_or(10.0);
    let loaded_avg = dest_hop
        .and_then(|h| h.load_dl_avg_ms)
        .unwrap_or(idle_base)
        .max(dest_hop.and_then(|h| h.load_ul_avg_ms).unwrap_or(idle_base));
    let delta_ms = ((loaded_avg - idle_base).max(0.0) * 10.0).round() / 10.0;

    let grade = if delta_ms < 6.0 {
        "A+"
    } else if delta_ms < 18.0 {
        "A"
    } else if delta_ms < 40.0 {
        "B"
    } else if delta_ms < 90.0 {
        "C"
    } else if delta_ms < 180.0 {
        "D"
    } else {
        "F"
    }
    .to_string();

    let estimated_rpm = (60_000.0 / loaded_avg.max(5.0)).round() as u32;
    let bottleneck_segment = pinpoint_bloat_segment(hops);

    let best_dl = v4_peak.max(v6_peak);
    let final_100m_flag = suspected_100m_backhaul || ((86.0..=99.2).contains(&best_dl) && (86.0..=99.9).contains(&ul_peak));

    Some(BandwidthBenchmark {
        primary_interface: primary_if,
        selected_v4_source: v4_name,
        selected_v6_source: v6_name,
        wan_ipv4_dl_peak_mbps: v4_peak,
        wan_ipv4_dl_sustained_mbps: v4_avg,
        wan_ipv4_per_sec: v4_curve,
        wan_ipv6_dl_peak_mbps: v6_peak,
        wan_ipv6_dl_sustained_mbps: v6_avg,
        wan_ipv6_per_sec: v6_curve,
        wan_ul_peak_mbps: ul_peak,
        token_bucket_drop_detected: token_bucket_drop,
        gateway_internal_http_mbps: gw_internal_mbps,
        near_ap_internal_http_mbps: near_ap_mbps,
        suspected_100m_backhaul_bottleneck: final_100m_flag,
        bufferbloat_delta_ms: delta_ms,
        bufferbloat_grade: grade,
        bottleneck_segment,
        estimated_rpm,
    })
}

fn pinpoint_bloat_segment(hops: &[HopMetrics]) -> Option<String> {
    let mut prev_label = "本机网卡".to_string();
    let mut prev_delta = 0.0f64;

    for h in hops {
        let Some(idle) = h.idle_p95_ms else { continue };
        let load = h
            .load_dl_p95_ms
            .unwrap_or(idle)
            .max(h.load_ul_p95_ms.unwrap_or(idle));
        let cur_delta = (load - idle).max(0.0);
        let step_jump = cur_delta - prev_delta;
        let cur_name = format!("{}({})", h.label, h.ip.as_deref().unwrap_or("*"));
        if step_jump > 15.0 {
            return Some(format!("{} ↔ {} (+{:.1}ms)", prev_label, cur_name, step_jump));
        }
        prev_label = cur_name;
        prev_delta = cur_delta;
    }
    None
}

async fn monitor_hops_under_load(
    hop_ips: &[(usize, String)],
    count: u32,
    interval: &str,
) -> Vec<(usize, f64, f64)> {
    let mut futs = Vec::new();
    for (idx, ip) in hop_ips {
        let i = *idx;
        let target = ip.clone();
        let iv = interval.to_string();
        futs.push(async move {
            ping_stats(&target, count, &iv)
                .await
                .map(|(_, avg, p95, _)| (i, avg, p95))
        });
    }
    futures_util::future::join_all(futs)
        .await
        .into_iter()
        .flatten()
        .collect()
}

fn read_iface_bytes(iface: &str, tx: bool) -> Option<u64> {
    if cfg!(target_os = "linux") {
        let file = if tx { "tx_bytes" } else { "rx_bytes" };
        let path = format!("/sys/class/net/{}/statistics/{}", iface, file);
        fs::read_to_string(path).ok()?.trim().parse::<u64>().ok()
    } else {
        None
    }
}

fn safe_wan_redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 3 {
            return attempt.stop();
        }
        if let Some(host) = attempt.url().host_str() {
            if host.eq_ignore_ascii_case("localhost") || host == "::1" {
                return attempt.stop();
            }
            if let Ok(ip) = host.trim_matches(|c| c == '[' || c == ']').parse::<std::net::IpAddr>() {
                let is_private_or_loopback = match ip {
                    std::net::IpAddr::V4(v4) => {
                        v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
                    }
                    std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
                };
                if is_private_or_loopback {
                    return attempt.stop();
                }
            }
        }
        attempt.follow()
    })
}

async fn measure_router_static_throughput(
    client: &reqwest::Client,
    ip: &str,
    iface: &str,
) -> Option<f64> {
    // Dynamically probe any router's largest static JS/CSS asset instead of hardcoding vendor path
    let test_url = crate::topology::fingerprints::discover_largest_static_asset(client, ip).await?;

    let b0 = read_iface_bytes(iface, false);
    let t0 = Instant::now();
    let deadline = t0 + Duration::from_millis(2200);

    let mut handles = Vec::new();
    for _ in 0..8 {
        let c = client.clone();
        let u = test_url.clone();
        handles.push(tokio::spawn(async move {
            let mut bytes = 0u64;
            while Instant::now() < deadline {
                if let Ok(r) = c.get(&u).send().await {
                    if !r.status().is_success() {
                        break;
                    }
                    let mut stream = r.bytes_stream();
                    while Instant::now() < deadline {
                        match tokio::time::timeout(Duration::from_millis(600), stream.next()).await {
                            Ok(Some(Ok(chunk))) => {
                                bytes += chunk.len() as u64;
                            }
                            _ => break,
                        }
                    }
                } else {
                    break;
                }
            }
            bytes
        }));
    }

    let mut app_bytes = 0u64;
    for h in handles {
        app_bytes += h.await.unwrap_or(0);
    }
    let elapsed = t0.elapsed().as_secs_f64().max(0.1);
    let total_bytes = match (b0, read_iface_bytes(iface, false)) {
        (Some(s), Some(e)) if e > s => e - s,
        _ => app_bytes,
    };
    Some(((total_bytes as f64 * 8.0 / elapsed / 1e6) * 10.0).round() / 10.0)
}

async fn select_fastest_for_family(
    pool: &[(&str, &str)],
    prefer_v6: bool,
) -> Option<(String, String, reqwest::Client)> {
    let mut futs = Vec::new();
    for &(name, url) in pool {
        futs.push(async move {
            let host = url.split("://").nth(1)?.split('/').next()?;
            let addrs = tokio::time::timeout(
                Duration::from_millis(1200),
                tokio::net::lookup_host(format!("{}:443", host)),
            )
            .await
            .ok()?
            .ok()?;
            let sock_addr = addrs
                .filter(|a| if prefer_v6 { a.is_ipv6() } else { a.is_ipv4() })
                .next()?;

            let mut b = reqwest::Client::builder()
                .no_proxy()
                .redirect(safe_wan_redirect_policy())
                .resolve(host, sock_addr)
                .timeout(Duration::from_secs(8));
            if prefer_v6 {
                b = b.local_address(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED));
            } else {
                b = b.local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
            }
            let c = b.build().ok()?;
            let t0 = Instant::now();
            let resp = tokio::time::timeout(Duration::from_millis(2500), c.get(url).send())
                .await
                .ok()?
                .ok()?;
            if resp.status().is_success() {
                Some((t0.elapsed().as_millis(), name.to_string(), url.to_string(), c))
            } else {
                None
            }
        });
    }
    let mut ok_list: Vec<_> = futures_util::future::join_all(futs)
        .await
        .into_iter()
        .flatten()
        .collect();
    ok_list.sort_by_key(|(ms, _, _, _)| *ms);
    ok_list.into_iter().next().map(|(_, n, u, c)| (n, u, c))
}

async fn saturate_http_download(
    client: &reqwest::Client,
    chosen: &str,
    iface: &str,
    streams: usize,
    seconds: u64,
) -> (f64, f64, Vec<f64>) {
    let chosen = chosen.to_string();

    let deadline = Instant::now() + Duration::from_secs(seconds);
    let shared_counter = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));

    let mut tasks = Vec::new();
    for _ in 0..streams {
        let c = client.clone();
        let u = chosen.clone();
        let cnt = shared_counter.clone();
        tasks.push(tokio::spawn(async move {
            while Instant::now() < deadline {
                if let Ok(resp) = c.get(&u).send().await {
                    let mut stream = resp.bytes_stream();
                    while Instant::now() < deadline {
                        match tokio::time::timeout(Duration::from_millis(1200), stream.next()).await {
                            Ok(Some(Ok(chunk))) => {
                                cnt.fetch_add(chunk.len() as u64, std::sync::atomic::Ordering::Relaxed);
                            }
                            _ => break,
                        }
                    }
                } else {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                }
            }
        }));
    }

    let mut per_sec = Vec::new();
    let mut prev_hw = read_iface_bytes(iface, false);
    let mut prev_sw = 0u64;
    let mut prev_t = Instant::now();

    for _ in 0..seconds {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let now = Instant::now();
        let dt = (now - prev_t).as_secs_f64().max(0.1);
        let cur_hw = read_iface_bytes(iface, false);
        let cur_sw = shared_counter.load(std::sync::atomic::Ordering::Relaxed);
        let delta = match (prev_hw, cur_hw) {
            (Some(p), Some(c)) if c >= p => c - p,
            _ => cur_sw.saturating_sub(prev_sw),
        };
        let mbps = ((delta as f64 * 8.0 / dt / 1e6) * 10.0).round() / 10.0;
        per_sec.push(mbps);
        prev_hw = cur_hw;
        prev_sw = cur_sw;
        prev_t = now;
    }

    for t in tasks {
        t.abort();
    }

    let peak = per_sec.iter().copied().reduce(f64::max).unwrap_or(0.0);
    let avg = if per_sec.is_empty() {
        0.0
    } else {
        ((per_sec.iter().sum::<f64>() / per_sec.len() as f64) * 10.0).round() / 10.0
    };
    (peak, avg, per_sec)
}

async fn saturate_http_upload(
    client: &reqwest::Client,
    url: &str,
    iface: &str,
    streams: usize,
    seconds: u64,
) -> f64 {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let payload = bytes::Bytes::from(vec![0x5Au8; 256 * 1024]);
    let shared_counter = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));

    let b0 = read_iface_bytes(iface, true);
    let t0 = Instant::now();

    let mut tasks = Vec::new();
    for _ in 0..streams {
        let c = client.clone();
        let u = url.to_string();
        let body = payload.clone();
        let cnt = shared_counter.clone();
        tasks.push(tokio::spawn(async move {
            while Instant::now() < deadline {
                let len = body.len() as u64;
                match tokio::time::timeout(Duration::from_millis(2500), c.post(&u).body(body.clone()).send()).await {
                    Ok(Ok(resp)) if resp.status().is_success() => {
                        cnt.fetch_add(len, std::sync::atomic::Ordering::Relaxed);
                    }
                    _ => {
                        tokio::time::sleep(Duration::from_millis(80)).await;
                    }
                }
            }
        }));
    }

    tokio::time::sleep(Duration::from_secs(seconds)).await;
    for t in tasks {
        t.abort();
    }

    let elapsed = t0.elapsed().as_secs_f64().max(0.1);
    let sw = shared_counter.load(std::sync::atomic::Ordering::Relaxed);
    let total = match (b0, read_iface_bytes(iface, true)) {
        (Some(s), Some(e)) if e > s => e - s,
        _ => sw,
    };
    ((total as f64 * 8.0 / elapsed / 1e6) * 10.0).round() / 10.0
}
