pub mod linux;
pub mod macos;
pub mod oui;
pub mod windows;

use crate::models::{HostStackInfo, NeighborDevice, WifiEnvironment};
use std::process::Stdio;
use tokio::process::Command;
use tokio::time::{timeout, Duration};

pub async fn run_cmd(prog: &str, args: &[&str], timeout_ms: u64) -> Option<String> {
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let fut = cmd.output();
    match timeout(Duration::from_millis(timeout_ms), fut).await {
        Ok(Ok(out)) if out.status.success() || !out.stdout.is_empty() => {
            Some(String::from_utf8_lossy(&out.stdout).to_string())
        }
        _ => None,
    }
}

pub fn classify_interface_kind(name: &str) -> String {
    let n = name.to_lowercase();
    if n == "lo" || n == "lo0" || n.contains("loopback") {
        "Loopback".to_string()
    } else if n == "awdl0" || n == "llw0" {
        "Awdl".to_string()
    } else if n.starts_with("docker") || n.starts_with("br-") || n.starts_with("veth") || n.starts_with("cni") {
        "Container".to_string()
    } else if n.starts_with("utun")
        || n.starts_with("tun")
        || n.starts_with("wg")
        || n.starts_with("tailscale")
        || n.contains("wintun")
    {
        "TunVpn".to_string()
    } else if n.starts_with("bridge") || n == "br0" {
        "Bridge".to_string()
    } else if n.starts_with("wl") || n.starts_with("wlan") || n.contains("wi-fi") {
        "WiFi".to_string()
    } else if n.starts_with("en") || n.starts_with("eth") {
        "Ethernet".to_string()
    } else {
        "Other".to_string()
    }
}

/// Unified cross-platform entry point that dispatches to Linux / macOS / Windows collectors.
pub async fn collect_all_platform_state() -> (HostStackInfo, WifiEnvironment, Vec<NeighborDevice>) {
    if cfg!(target_os = "linux") {
        linux::collect().await
    } else if cfg!(target_os = "macos") {
        macos::collect().await
    } else if cfg!(target_os = "windows") {
        windows::collect().await
    } else {
        linux::collect().await
    }
}
