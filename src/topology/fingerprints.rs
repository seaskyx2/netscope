use crate::models::RouterFingerprint;
use futures_util::StreamExt;
use serde_json::Value;
use std::time::Duration;

async fn read_body_limited(resp: reqwest::Response, max_bytes: usize) -> Option<Vec<u8>> {
    let mut stream = resp.bytes_stream();
    let mut buf = Vec::with_capacity(max_bytes.min(32 * 1024));
    while let Some(chunk) = stream.next().await {
        let Ok(c) = chunk else { break };
        if buf.len() >= max_bytes {
            break;
        }
        let remain = max_bytes - buf.len();
        buf.extend_from_slice(&c[..c.len().min(remain)]);
    }
    Some(buf)
}

/// Universal unauthenticated router/ONT/NAS HTTP fingerprinting covering 12+ mainstream vendors.
pub async fn probe_router_fingerprint(ip: &str) -> Option<RouterFingerprint> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_millis(1400))
        .build()
        .ok()?;

    // 1. Xiaomi / Redmi unauthenticated init_info endpoint
    let mi_url = format!("http://{}/cgi-bin/luci/api/xqsystem/init_info", ip);
    if let Ok(resp) = client.get(&mi_url).send().await {
        if resp.status().is_success() {
            if let Some(bytes) = read_body_limited(resp, 64 * 1024).await {
                if let Ok(json) = serde_json::from_slice::<Value>(&bytes) {
                    if json["code"].as_i64() == Some(0) {
                        let display = json["displayName"]
                            .as_str()
                            .or_else(|| json["model"].as_str())
                            .unwrap_or("Xiaomi/Redmi Router")
                            .to_string();
                        let hw = json["hardware"].as_str().map(|s| s.to_string());
                        let rom = json["romversion"].as_str().map(|s| s.to_string());
                        let has_25g = json["features"]["netmode"]["net2.5G"].as_str() == Some("1");
                        let mlo = json["features"]["wifi"]["mlo"].as_str() == Some("1");
                        let mesh = json["isSupportMesh"].as_i64() == Some(1);
                        return Some(RouterFingerprint {
                            brand: "Xiaomi / Redmi".to_string(),
                            model_name: display,
                            hardware_code: hw,
                            firmware: rom,
                            has_25g_port: has_25g,
                            supports_mlo: mlo,
                            is_mesh_capable: mesh,
                        });
                    }
                }
            }
        }
    }

    // 2. Generic HTTP landing page / header fingerprinting (works across brands)
    let root_url = format!("http://{}/", ip);
    if let Ok(resp) = client.get(&root_url).send().await {
        let server_hdr = resp
            .headers()
            .get("server")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let bytes = read_body_limited(resp, 256 * 1024).await.unwrap_or_default();
        let body = String::from_utf8_lossy(&bytes);
        return classify_http_fingerprint(&server_hdr, &body);
    }
    None
}

/// Pure function for unit-testable multi-vendor router/ONT/NAS classification.
pub fn classify_http_fingerprint(server_hdr: &str, body: &str) -> Option<RouterFingerprint> {
    let lower = body.to_lowercase();
    let title = extract_html_title(body);

    let mk = |brand: &str, model: &str, mesh: bool| RouterFingerprint {
        brand: brand.to_string(),
        model_name: model.to_string(),
        hardware_code: None,
        firmware: None,
        has_25g_port: lower.contains("2.5g") || lower.contains("2500m"),
        supports_mlo: lower.contains("wi-fi 7") || lower.contains("mlo"),
        is_mesh_capable: mesh,
    };

    if body.contains("中国移动") || lower.contains("cmcc") {
        return Some(mk("China Mobile (CMCC)", "中国移动智能光猫 (ONT)", false));
    }
    if body.contains("天翼网关") || body.contains("中国电信") {
        return Some(mk("China Telecom", "中国电信天翼光猫 (ONT)", false));
    }
    if body.contains("中国联通") || lower.contains("cucc") {
        return Some(mk("China Unicom", "中国联通光猫 (ONT)", false));
    }
    if lower.contains("huawei") || lower.contains("hilink") || body.contains("华为路由") {
        return Some(mk("Huawei / Honor", title.as_deref().unwrap_or("华为 / 荣耀路由器"), true));
    }
    if lower.contains("zte") || body.contains("中兴") || lower.contains("f7607") || lower.contains("f7015") {
        return Some(mk("ZTE", title.as_deref().unwrap_or("中兴光猫 / FTTR 路由"), true));
    }
    if lower.contains("ikuai") || body.contains("爱快") {
        return Some(mk("iKuai", "爱快 (iKuai) 软路由", false));
    }
    if lower.contains("istoreos") || lower.contains("luci") || lower.contains("openwrt") || server_hdr.contains("uhttpd") {
        return Some(mk("OpenWrt", title.as_deref().unwrap_or("OpenWrt / 软路由网关"), false));
    }
    if lower.contains("asuswrt") || lower.contains("router.asus.com") || lower.contains("aimesh") {
        return Some(mk("ASUS", title.as_deref().unwrap_or("华硕 ASUS 路由器"), true));
    }
    if lower.contains("tp-link") || lower.contains("tplogin") || lower.contains("mercury") {
        return Some(mk("TP-Link", title.as_deref().unwrap_or("TP-Link 路由器"), true));
    }
    if lower.contains("unifi") || lower.contains("ubiquiti") {
        return Some(mk("Ubiquiti", "Ubiquiti UniFi 网关", true));
    }
    if lower.contains("mikrotik") || lower.contains("routeros") {
        return Some(mk("MikroTik", "MikroTik RouterOS", false));
    }
    if lower.contains("netgear") || lower.contains("orbi") {
        return Some(mk("NETGEAR", title.as_deref().unwrap_or("NETGEAR 路由器"), true));
    }
    if lower.contains("synology") || lower.contains("diskstation") {
        return Some(mk("Synology", "群晖 Synology NAS", false));
    }
    if let Some(t) = title {
        if t.len() >= 2 && t.len() <= 40 {
            return Some(mk("Generic Web Device", &t, false));
        }
    }
    None
}

/// Dynamically discover the largest static JS/CSS asset referenced by ANY router's landing page
/// so targetless internal segment benchmarking works across ASUS / TP-Link / Huawei / OpenWrt / Xiaomi!
pub async fn discover_largest_static_asset(client: &reqwest::Client, ip: &str) -> Option<String> {
    let base = format!("http://{}", ip);
    let resp = client.get(&format!("{}/", base)).send().await.ok()?;
    let html_bytes = read_body_limited(resp, 256 * 1024).await?;
    let html = String::from_utf8_lossy(&html_bytes).into_owned();
    let mut candidates = Vec::new();
    for marker in ["src=\"", "href=\"", "src='", "href='"] {
        let mut rest = html.as_str();
        while let Some(idx) = rest.find(marker) {
            let after = &rest[idx + marker.len()..];
            let quote = marker.chars().last().unwrap();
            if let Some(end) = after.find(quote) {
                let path = &after[..end];
                if (path.ends_with(".js") || path.ends_with(".css"))
                    && !path.starts_with("http")
                    && !path.starts_with("//")
                {
                    let full = if path.starts_with('/') {
                        format!("{}{}", base, path)
                    } else {
                        format!("{}/{}", base, path)
                    };
                    if !candidates.contains(&full) {
                        candidates.push(full);
                    }
                }
                rest = &after[end + 1..];
            } else {
                break;
            }
        }
    }
    let mi_css = format!("{}/xiaoqiang/web/css/bc.css", base);
    if !candidates.contains(&mi_css) {
        candidates.push(mi_css);
    }

    let mut best: Option<(usize, String)> = None;
    for url in candidates.into_iter().take(6) {
        if let Ok(r) = client.get(&url).send().await {
            if r.status().is_success() {
                if let Some(b) = read_body_limited(r, 4 * 1024 * 1024).await {
                    if b.len() >= 4096 && best.as_ref().map(|(sz, _)| b.len() > *sz).unwrap_or(true) {
                        best = Some((b.len(), url));
                    }
                }
            }
        }
    }
    best.map(|(_, u)| u)
}

pub fn extract_html_title(html: &str) -> Option<String> {
    // Use to_ascii_lowercase() so UTF-8 byte offsets stay 1:1 aligned with `html` (safe for non-ASCII like İ U+0130)
    let low = html.to_ascii_lowercase();
    let s = low.find("<title")?;
    let gt = low[s..].find('>')? + s + 1;
    let e = low[gt..].find("</title>")? + gt;
    let t = html.get(gt..e)?.trim();
    if t.is_empty() { None } else { Some(t.to_string()) }
}
