use crate::diagnostics::compute_before_after_diff;
use crate::models::{FullSnapshot, RoomSpeedRecord, SnapshotHistoryItem};
use crate::run_full_pipeline;
use axum::{
    body::Body,
    extract::{ConnectInfo, Query, Request, State},
    http::{HeaderMap, Method, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use bytes::Bytes;
use chrono::Local;
use futures_util::StreamExt;
use serde::Deserialize;
use std::{
    fs,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::{Mutex, RwLock};
use tokio::time::Instant;

const INDEX_HTML: &str = include_str!("index.html");
static ZERO_CHUNK_64K: [u8; 65536] = [0x4Eu8; 65536];
const MAX_UPLOAD_BYTES: usize = 128 * 1024 * 1024;

#[derive(Clone)]
pub struct AppState {
    pub latest: Arc<RwLock<Option<FullSnapshot>>>,
    pub rooms: Arc<RwLock<Vec<RoomSpeedRecord>>>,
    pub history: Arc<RwLock<Vec<SnapshotHistoryItem>>>,
    pub scan_lock: Arc<Mutex<()>>,
    pub persist_lock: Arc<Mutex<()>>,
    pub last_deep_at: Arc<RwLock<Option<Instant>>>,
    pub data_dir: PathBuf,
}

#[derive(Deserialize)]
pub struct ScanQuery {
    pub mode: Option<String>,
}

#[derive(Deserialize)]
pub struct DownQuery {
    pub mb: Option<usize>,
}

#[derive(Deserialize)]
pub struct RoomSubmit {
    pub room_name: String,
    pub user_agent_hint: String,
    pub dl_mbps: f64,
    pub ul_mbps: f64,
    pub bidir_dl_mbps: f64,
    pub bidir_ul_mbps: f64,
    pub bidir_symmetry_ratio: f64,
    pub ping_avg_ms: f64,
    pub ping_jitter_ms: f64,
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/api/snapshot", get(get_snapshot))
        .route("/api/scan", post(post_scan))
        .route("/api/history", get(get_history))
        .route("/api/export/json", get(export_json))
        .route("/api/lan-bench/ping", get(lan_ping))
        .route("/api/lan-bench/down", get(lan_down))
        .route("/api/lan-bench/up", post(lan_up))
        .route("/api/rooms", get(get_rooms).post(post_room))
        .layer(middleware::from_fn(security_guard_middleware))
        .with_state(state)
}

fn extract_host_without_port(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        if let Some(end) = trimmed.find(']') {
            return &trimmed[1..end];
        }
    }
    if let Some((h, port)) = trimmed.rsplit_once(':') {
        if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            return h;
        }
    }
    trimmed
}

fn is_allowed_host(host_hdr: &str) -> bool {
    let h = extract_host_without_port(host_hdr);
    if h.eq_ignore_ascii_case("localhost")
        || h.to_ascii_lowercase().ends_with(".local")
        || h.to_ascii_lowercase().ends_with(".lan")
    {
        return true;
    }
    // Allow literal loopback or RFC1918/link-local LAN IPs; block external DNS Rebinding domains!
    if let Ok(ip) = h.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
            IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
        };
    }
    false
}

/// Block DNS Rebinding via strict Host allowlist and block browser CSRF via Sec-Fetch-Site / Origin checks.
async fn security_guard_middleware(req: Request, next: Next) -> Response {
    let headers = req.headers();
    if let Some(host_val) = headers.get("host").and_then(|v| v.to_str().ok()) {
        if !is_allowed_host(host_val) {
            return (StatusCode::FORBIDDEN, "Forbidden host (DNS Rebinding blocked)").into_response();
        }
    }

    if *req.method() == Method::POST {
        if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
            if !sfs.eq_ignore_ascii_case("same-origin") && !sfs.eq_ignore_ascii_case("none") {
                return (StatusCode::FORBIDDEN, "Cross-site POST blocked").into_response();
            }
        }
        if let (Some(origin), Some(host_val)) = (
            headers.get("origin").and_then(|v| v.to_str().ok()),
            headers.get("host").and_then(|v| v.to_str().ok()),
        ) {
            let origin_host_port = origin
                .split("://")
                .nth(1)
                .unwrap_or(origin)
                .split('/')
                .next()
                .unwrap_or("");
            if !extract_host_without_port(origin_host_port)
                .eq_ignore_ascii_case(extract_host_without_port(host_val))
            {
                return (StatusCode::FORBIDDEN, "Origin mismatch").into_response();
            }
        }
    }

    next.run(req).await
}

async fn serve_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn get_snapshot(State(st): State<AppState>) -> impl IntoResponse {
    if let Some(ref snap) = *st.latest.read().await {
        let mut out = snap.clone();
        out.room_records = st.rooms.read().await.clone();
        out.history = st.history.read().await.clone();
        return (StatusCode::OK, Json(out)).into_response();
    }
    let _lock = st.scan_lock.lock().await;
    // Double-checked locking: reuse snapshot if a concurrent request populated it while waiting
    if let Some(ref snap) = *st.latest.read().await {
        let mut out = snap.clone();
        out.room_records = st.rooms.read().await.clone();
        out.history = st.history.read().await.clone();
        return (StatusCode::OK, Json(out)).into_response();
    }
    let snap = run_full_pipeline(false).await;
    let out = commit_new_snapshot(&st, snap).await;
    (StatusCode::OK, Json(out)).into_response()
}

async fn post_scan(
    State(st): State<AppState>,
    Query(q): Query<ScanQuery>,
) -> impl IntoResponse {
    let deep = q.mode.as_deref() == Some("deep");
    let Ok(_lock) = st.scan_lock.try_lock() else {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": "另一项网络扫描正在进行中，请稍候片刻重试" })),
        )
            .into_response();
    };
    let snap = run_full_pipeline(deep).await;
    let out = commit_new_snapshot(&st, snap).await;
    (StatusCode::OK, Json(out)).into_response()
}

async fn get_history(State(st): State<AppState>) -> impl IntoResponse {
    Json(st.history.read().await.clone())
}

async fn export_json(State(st): State<AppState>) -> impl IntoResponse {
    let guard = st.latest.read().await;
    let payload = if let Some(ref snap) = *guard {
        serde_json::to_string_pretty(snap).unwrap_or_else(|_| "{}".to_string())
    } else {
        "{}".to_string()
    };
    (
        [
            ("Content-Type", "application/json; charset=utf-8"),
            ("Content-Disposition", "attachment; filename=\"netscope-report.json\""),
        ],
        payload,
    )
}

pub async fn commit_new_snapshot(st: &AppState, mut snap: FullSnapshot) -> FullSnapshot {
    let prev_opt = st.latest.read().await.clone();
    if let Some(ref prev) = prev_opt {
        snap.previous_comparison = Some(compute_before_after_diff(prev, &snap));
    }
    if snap.mode == "deep" {
        *st.last_deep_at.write().await = Some(Instant::now());
    }

    let issue_count = snap
        .findings
        .iter()
        .filter(|f| f.severity == "critical" || f.severity == "warning")
        .count();
    let best_dl = snap
        .active_probe
        .bandwidth
        .as_ref()
        .map(|b| b.wan_ipv4_dl_peak_mbps.max(b.wan_ipv6_dl_peak_mbps));
    let ul = snap.active_probe.bandwidth.as_ref().map(|b| b.wan_ul_peak_mbps);
    let bloat = snap.active_probe.bandwidth.as_ref().map(|b| b.bufferbloat_delta_ms);

    let item = SnapshotHistoryItem {
        timestamp: snap.timestamp.clone(),
        mode: snap.mode.clone(),
        health_score: snap.health_score,
        best_dl_mbps: best_dl,
        ul_mbps: ul,
        bloat_delta_ms: bloat,
        issue_count,
    };

    {
        let mut hist = st.history.write().await;
        hist.insert(0, item);
        hist.truncate(30);
        snap.history = hist.clone();
    }
    snap.room_records = st.rooms.read().await.clone();
    *st.latest.write().await = Some(snap.clone());
    persist_state(st).await;
    snap
}

async fn lan_ping() -> &'static str {
    "pong"
}

/// Zero-copy static chunk stream capable of saturating 1G / 2.5G / 10G LAN from any mobile/desktop browser.
async fn lan_down(Query(q): Query<DownQuery>) -> impl IntoResponse {
    let mb = q.mb.unwrap_or(32).clamp(1, 128);
    let chunks = mb * 16; // 16 * 64KB = 1MB
    let stream = futures_util::stream::iter((0..chunks).map(|_| {
        Ok::<Bytes, std::convert::Infallible>(Bytes::from_static(&ZERO_CHUNK_64K))
    }));
    (
        [
            ("Content-Type", "application/octet-stream"),
            ("Cache-Control", "no-store"),
        ],
        Body::from_stream(stream),
    )
}

async fn lan_up(body: Body) -> impl IntoResponse {
    let mut stream = body.into_data_stream();
    let mut received = 0usize;
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(5), stream.next()).await {
            Ok(Some(Ok(chunk))) => {
                received = received.saturating_add(chunk.len());
                if received >= MAX_UPLOAD_BYTES {
                    break;
                }
            }
            _ => break,
        }
    }
    Json(serde_json::json!({ "received_bytes": received }))
}

async fn get_rooms(State(st): State<AppState>) -> impl IntoResponse {
    Json(st.rooms.read().await.clone())
}

async fn post_room(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<RoomSubmit>,
) -> impl IntoResponse {
    let clean_room: String = req.room_name.trim().chars().take(64).collect();
    let clean_ua: String = req.user_agent_hint.trim().chars().take(128).collect();
    let nums = [
        req.dl_mbps,
        req.ul_mbps,
        req.bidir_dl_mbps,
        req.bidir_ul_mbps,
        req.bidir_symmetry_ratio,
        req.ping_avg_ms,
        req.ping_jitter_ms,
    ];
    if clean_room.is_empty() || nums.iter().any(|v| !v.is_finite() || *v < 0.0 || *v > 100_000.0) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid room speedtest metrics" })),
        )
            .into_response();
    }

    // Only trust X-Real-IP / X-Forwarded-For when received via a local loopback reverse proxy
    let real_ip = if addr.ip().is_loopback() {
        headers
            .get("x-real-ip")
            .or_else(|| headers.get("x-forwarded-for"))
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(|s| s.trim().chars().take(64).collect())
            .unwrap_or_else(|| addr.ip().to_string())
    } else {
        addr.ip().to_string()
    };

    let record = RoomSpeedRecord {
        id: format!("{}", Local::now().timestamp_millis()),
        timestamp: Local::now().format("%m-%d %H:%M:%S").to_string(),
        room_name: clean_room,
        client_ip: real_ip,
        user_agent_hint: clean_ua,
        dl_mbps: req.dl_mbps,
        ul_mbps: req.ul_mbps,
        bidir_dl_mbps: req.bidir_dl_mbps,
        bidir_ul_mbps: req.bidir_ul_mbps,
        bidir_symmetry_ratio: req.bidir_symmetry_ratio,
        ping_avg_ms: req.ping_avg_ms,
        ping_jitter_ms: req.ping_jitter_ms,
    };

    {
        let mut rooms = st.rooms.write().await;
        rooms.insert(0, record);
        rooms.truncate(50);
    }
    persist_state(&st).await;
    (StatusCode::OK, Json(st.rooms.read().await.clone())).into_response()
}

fn atomic_write_json(path: &Path, content: &str) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, content)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

pub async fn persist_state(st: &AppState) {
    let _guard = st.persist_lock.lock().await;
    // Clone memory state and release RwLock read guards BEFORE blocking disk I/O
    let snap_json = st
        .latest
        .read()
        .await
        .as_ref()
        .and_then(|s| serde_json::to_string_pretty(s).ok());
    let rooms_json = serde_json::to_string_pretty(&*st.rooms.read().await).ok();
    let hist_json = serde_json::to_string_pretty(&*st.history.read().await).ok();
    let dir = st.data_dir.clone();

    let _ = tokio::task::spawn_blocking(move || {
        let _ = fs::create_dir_all(&dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        if let Some(js) = snap_json {
            let _ = atomic_write_json(&dir.join("latest_snapshot.json"), &js);
        }
        if let Some(js) = rooms_json {
            let _ = atomic_write_json(&dir.join("room_records.json"), &js);
        }
        if let Some(js) = hist_json {
            let _ = atomic_write_json(&dir.join("history.json"), &js);
        }
    })
    .await;
}

pub fn load_persisted_rooms(data_dir: &PathBuf) -> Vec<RoomSpeedRecord> {
    let p = data_dir.join("room_records.json");
    match fs::read_to_string(&p) {
        Ok(s) => serde_json::from_str(&s).unwrap_or_else(|e| {
            tracing::warn!("Failed to parse {}: {}", p.display(), e);
            Vec::new()
        }),
        Err(_) => Vec::new(),
    }
}

pub fn load_persisted_snapshot(data_dir: &PathBuf) -> Option<FullSnapshot> {
    let p = data_dir.join("latest_snapshot.json");
    match fs::read_to_string(&p) {
        Ok(s) => match serde_json::from_str(&s) {
            Ok(v) => Some(v),
            Err(e) => {
                tracing::warn!("Failed to parse {}: {}", p.display(), e);
                None
            }
        },
        Err(_) => None,
    }
}

pub fn load_persisted_history(data_dir: &PathBuf) -> Vec<SnapshotHistoryItem> {
    let p = data_dir.join("history.json");
    match fs::read_to_string(&p) {
        Ok(s) => serde_json::from_str(&s).unwrap_or_else(|e| {
            tracing::warn!("Failed to parse {}: {}", p.display(), e);
            Vec::new()
        }),
        Err(_) => Vec::new(),
    }
}
