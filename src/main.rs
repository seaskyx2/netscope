pub mod diagnostics;
pub mod models;
pub mod platform;
pub mod prober;
pub mod simulator;
pub mod topology;
pub mod web;

use chrono::Local;
use clap::{Parser, Subcommand};
use models::FullSnapshot;
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::sync::{Mutex, RwLock};
use tracing::info;

#[derive(Parser)]
#[command(name = "netscope", version, about = "Cross-platform L1-L7 network topology & quality diagnostic engine")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Run a single diagnostic pass in CLI mode and exit
    #[arg(long)]
    once: bool,

    /// Run deep saturation bandwidth & 5Hz Bufferbloat benchmark
    #[arg(long)]
    deep: bool,

    /// Output raw JSON in CLI mode
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Run one-shot CLI topology & health scan
    Scan {
        #[arg(long)]
        deep: bool,
        #[arg(long)]
        json: bool,
    },
    /// Start persistent Web / PWA dashboard & LAN dual-end speedtest daemon
    Serve {
        #[arg(long, default_value = "127.0.0.1:8097")]
        bind: SocketAddr,
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
    },
    /// Run built-in unfamiliar/extreme network simulation scenarios to validate inference logic
    Simulate {
        /// Optional scenario id filter (e.g. rental-disaster, wired-nas-bridge)
        #[arg(long)]
        scenario: Option<String>,
        /// Output raw JSON snapshots instead of readable text summary
        #[arg(long)]
        json: bool,
    },
}

pub async fn run_full_pipeline(deep: bool) -> FullSnapshot {
    let (host, wifi, mut neighbors) = platform::collect_all_platform_state().await;
    let active_probe = prober::run_active_probes(&host, &mut neighbors, deep).await;
    let topology = topology::build_topology_graph(&host, &wifi, &neighbors, &active_probe);
    let (health_score, health_grade, findings) =
        diagnostics::evaluate_diagnostics(&host, &wifi, &neighbors, &active_probe);
    let (headline_verdict, scenes) =
        diagnostics::build_user_friendly_summary(health_score, &host, &wifi, &active_probe, &findings);

    FullSnapshot {
        timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        mode: if deep { "deep" } else { "quick" }.to_string(),
        health_score,
        health_grade,
        headline_verdict,
        scenes,
        previous_comparison: None,
        history: Vec::new(),
        host,
        wifi,
        neighbors,
        topology,
        active_probe,
        findings,
        room_records: Vec::new(),
    }
}

fn print_cli_summary(snap: &FullSnapshot) {
    println!("==================================================================");
    println!(
        " 🛰️  NetScope 全栈网络拓扑与诊断报告  [{} | 评分: {} · {}]",
        snap.timestamp, snap.health_score, snap.health_grade
    );
    println!("==================================================================");
    println!(
        "• 主机环境: {} ({} / {}) | 容器网桥: {} 个",
        snap.host.hostname, snap.host.os, snap.host.kernel, snap.host.container_bridges
    );
    if let Some(ref w) = snap.wifi.connected {
        println!(
            "• 无线物理层: {} ({}) | Ch{} ({}MHz, DFS={}) | {}dBm | 握手 {:?}Mbps (理论有效上限 {:.1}Mbps)",
            w.ssid, w.wifi_gen, w.channel, w.width_mhz, w.is_dfs_channel, w.rssi_dbm, w.tx_phy_mbps, w.theoretical_goodput_mbps
        );
    }
    println!(
        "• 外网与NAT: {} 层 NAT | STUN: {} ({:?}) | PMTU v4={:?}B v6={:?}B | 原生IPv6={}",
        snap.active_probe.nat.nat_layers,
        snap.active_probe.nat.stun_nat_type,
        snap.active_probe.nat.stun_mapped_ip,
        snap.active_probe.pmtu.ipv4_pmtu,
        snap.active_probe.pmtu.ipv6_pmtu,
        snap.active_probe.ipv6_health.native_v6_reachable
    );
    if let Some(ref bw) = snap.active_probe.bandwidth {
        println!(
            "• 深度压测: IPv4下行 {:.1}M | IPv6下行 {:.1}M | 上行 {:.1}M | Bufferbloat: {} (+{:.1}ms, {} RPM)",
            bw.wan_ipv4_dl_peak_mbps,
            bw.wan_ipv6_dl_peak_mbps,
            bw.wan_ul_peak_mbps,
            bw.bufferbloat_grade,
            bw.bufferbloat_delta_ms,
            bw.estimated_rpm
        );
    }
    println!("\n--- 自动还原拓扑节点 ({} 个) ---", snap.topology.nodes.len());
    for n in &snap.topology.nodes {
        println!("  [{}] {} ({}) -> {:?}", n.badge, n.title, n.subtitle, n.metrics);
    }
    println!("\n--- L1~L7 诊断结论 ({} 项) ---", snap.findings.len());
    for f in &snap.findings {
        println!("  [{}][{}] {} | 证据: {}", f.severity.to_uppercase(), f.id, f.title, f.evidence);
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "netscope=info".into()),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Some(Commands::Scan { deep, json }) => {
            let snap = run_full_pipeline(deep).await;
            if json {
                println!("{}", serde_json::to_string_pretty(&snap).unwrap());
            } else {
                print_cli_summary(&snap);
            }
        }
        Some(Commands::Serve { bind, data_dir }) => {
            start_server(bind, data_dir).await;
        }
        Some(Commands::Simulate { scenario, json }) => {
            let outputs = simulator::run_scenarios(scenario.as_deref());
            if json {
                println!("{}", serde_json::to_string_pretty(&outputs).unwrap());
            } else {
                simulator::print_simulation_report(&outputs);
            }
        }
        None => {
            if cli.once {
                let snap = run_full_pipeline(cli.deep).await;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&snap).unwrap());
                } else {
                    print_cli_summary(&snap);
                }
            } else {
                start_server("127.0.0.1:8097".parse().unwrap(), PathBuf::from("./data")).await;
            }
        }
    }
}

async fn start_server(bind: SocketAddr, data_dir: PathBuf) {
    let rooms = web::load_persisted_rooms(&data_dir);
    let latest_saved = web::load_persisted_snapshot(&data_dir);
    let history_saved = web::load_persisted_history(&data_dir);
    let state = web::AppState {
        latest: Arc::new(RwLock::new(latest_saved)),
        rooms: Arc::new(RwLock::new(rooms)),
        history: Arc::new(RwLock::new(history_saved)),
        scan_lock: Arc::new(Mutex::new(())),
        persist_lock: Arc::new(Mutex::new(())),
        last_deep_at: Arc::new(RwLock::new(None)),
        data_dir,
    };

    // Periodic background quick snapshot every 5 minutes (keeps latest comparison baseline updated,
    // but skips overwriting a user's recent 'deep' bandwidth report for 30 minutes using monotonic Instant)
    let bg_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(300));
        interval.tick().await; // skip immediate duplicate tick at t=0
        loop {
            interval.tick().await;
            let Ok(_guard) = bg_state.scan_lock.try_lock() else {
                continue;
            };
            let skip_recent_deep = bg_state
                .last_deep_at
                .read()
                .await
                .map(|t| t.elapsed() < Duration::from_secs(1800))
                .unwrap_or(false);
            if skip_recent_deep {
                info!("Skipping background quick scan to preserve recent deep bandwidth report");
                continue;
            }
            let snap = run_full_pipeline(false).await;
            web::commit_new_snapshot(&bg_state, snap).await;
            info!("Periodic quick topology & health snapshot updated");
        }
    });

    let app = web::build_router(state);
    let listener = match tokio::net::TcpListener::bind(bind).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("❌ 无法绑定监听地址 {} ({})。请检查端口是否已被占用，或通过 `--bind 127.0.0.1:8098` 指定其他端口。", bind, e);
            std::process::exit(1);
        }
    };
    info!("NetScope listening on http://{}", bind);
    if let Err(e) = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    {
        eprintln!("❌ NetScope Web 服务异常退出: {}", e);
        std::process::exit(1);
    }
}
