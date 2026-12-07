use crate::models::{RfConflict, ScannedBss};

/// Parse a MAC string ("aa:bb:cc:dd:ee:ff" or "aa-bb-...") into 6 bytes.
pub fn parse_mac(mac: &str) -> Option<[u8; 6]> {
    let cleaned: Vec<&str> = mac.trim().split(|c| c == ':' || c == '-').collect();
    if cleaned.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, part) in cleaned.iter().enumerate() {
        out[i] = u8::from_str_radix(part, 16).ok()?;
    }
    Some(out)
}

pub fn normalize_mac(mac: &str) -> Option<String> {
    let b = parse_mac(mac)?;
    Some(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    ))
}

/// Determine whether two MAC addresses belong to the same physical multi-radio AP/router.
/// Handles:
/// 1. Identical OUI/ middle bytes with sequential last-byte offsets (<= 8)
/// 2. IEEE 802 locally-administered bit flips on virtual/backhaul BSSIDs (e.g. a4:a9:30 <-> a6:a9:30, 44:f7:70 <-> 4a/4e:f7:70)
pub fn are_macs_same_physical_device(m1: &str, m2: &str) -> bool {
    let (Some(a), Some(b)) = (parse_mac(m1), parse_mac(m2)) else {
        return false;
    };
    if a == b {
        return true;
    }
    // Bytes 1..=4 (middle 4 bytes) must match for standard multi-BSSID allocation on consumer/enterprise APs
    if a[1] == b[1] && a[2] == b[2] && a[3] == b[3] && a[4] == b[4] {
        // First byte either matches or differs only in locally-administered / virtual BSSID upper/lower nibble bits
        let first_ok = a[0] == b[0] || (a[0] & 0xf0) == (b[0] & 0xf0);
        let last_diff = (a[5] as i16 - b[5] as i16).abs();
        if first_ok && last_diff <= 12 {
            return true;
        }
    }
    false
}

/// Built-in high-frequency OUI vendor lookup table for home/office networking & IoT hardware.
pub fn lookup_vendor(mac: &str) -> Option<String> {
    let b = parse_mac(mac)?;
    // If locally administered bit (bit 1 of byte 0) is set and not a known router virtual BSSID OUI, mark randomized
    let prefix = format!("{:02X}:{:02X}:{:02X}", b[0], b[1], b[2]);
    let vendor = match prefix.as_str() {
        "44:F7:70" | "A4:A9:30" | "64:64:4A" | "8C:DE:F9" | "28:D1:27" | "50:FE:39"
        | "F0:B4:29" | "78:11:DC" | "D4:35:38" | "5C:02:14" => "Xiaomi / Redmi",
        "C8:5C:CC" | "D4:F0:EA" | "04:CF:8C" | "54:48:E6" => "Xiaomi Ecosystem (Yeelight/Mijia)",
        "D0:11:E5" | "F0:18:98" | "AC:BC:32" | "BC:D0:74" | "3C:22:FB" | "70:56:81" => "Apple",
        "D0:C6:37" | "1C:69:7A" | "DC:FB:48" | "A8:A1:59" | "00:1B:21" | "8C:8D:28" => "Intel",
        "24:5A:4C" | "74:AC:B9" | "F0:9F:C2" | "78:8A:20" | "E0:63:DA" => "Ubiquiti",
        "04:D9:F5" | "2C:FD:A1" | "FC:34:97" | "B0:6E:BF" | "38:D5:47" => "ASUS",
        "9C:A6:15" | "F4:84:8D" | "50:C7:BF" | "B0:95:75" | "E8:48:B8" => "TP-Link",
        "48:8E:EF" | "88:CE:FA" | "E0:24:7F" | "00:E0:FC" | "C8:D1:5E" => "Huawei / Honor",
        "00:11:32" | "90:09:D0" => "Synology",
        "BC:04:35" => "Midea IoT",
        "24:FB:E3" => "HP / OMEN",
        "80:9F:9B" | "80:91:33" | "70:26:05" => "Smart Home / IoT Module",
        _ => {
            if (b[0] & 0x02) != 0 {
                return Some("Randomized / Locally-Administered MAC".to_string());
            }
            return None;
        }
    };
    Some(vendor.to_string())
}

pub fn freq_to_channel(freq_mhz: u32) -> (u32, String) {
    match freq_mhz {
        2412..=2472 => (((freq_mhz - 2407) / 5), "2.4GHz".to_string()),
        2484 => (14, "2.4GHz".to_string()),
        5170..=5835 => (((freq_mhz - 5000) / 5), "5GHz".to_string()),
        5955..=7115 => (((freq_mhz - 5950) / 5), "6GHz".to_string()),
        _ => (0, "Unknown".to_string()),
    }
}

/// Determine whether a 5GHz channel + width overlaps DFS radar channels (Ch 52..=144).
pub fn is_dfs_affected(band: &str, primary_ch: u32, width_mhz: u32) -> bool {
    if band != "5GHz" {
        return false;
    }
    if (52..=144).contains(&primary_ch) {
        return true;
    }
    // 160MHz on UNII-1 (Ch 36..=48) spans Ch 36..=64, crossing into UNII-2A DFS (Ch 52..=64)!
    if (36..=48).contains(&primary_ch) && width_mhz >= 160 {
        return true;
    }
    false
}

/// Estimate realistic single-hop TCP Goodput ceiling (Mbps) from PHY handshake or RF parameters.
pub fn estimate_wifi_goodput_mbps(
    wifi_gen: &str,
    band: &str,
    width_mhz: u32,
    nss: u32,
    phy_mbps: Option<f64>,
) -> f64 {
    let efficiency = match wifi_gen {
        "Wi-Fi 7" => 0.68,
        "Wi-Fi 6" | "Wi-Fi 6E" => 0.65,
        "Wi-Fi 5" => 0.56,
        _ => 0.48,
    };
    let base_phy = phy_mbps.unwrap_or_else(|| {
        let streams = nss.max(1) as f64;
        if band == "2.4GHz" {
            if width_mhz >= 40 { 150.0 * streams } else { 72.0 * streams }
        } else {
            match width_mhz {
                320 => 1440.0 * streams,
                160 => 866.0 * streams,
                80 => 433.0 * streams,
                40 => 200.0 * streams,
                _ => 86.0 * streams,
            }
        }
    });
    (base_phy * efficiency * 10.0).round() / 10.0
}

/// Analyze RF co-channel (CCI) and non-orthogonal adjacent-channel (ACI) interference.
pub fn analyze_rf_conflicts(
    connected_bssid: &str,
    connected_ssid: &str,
    connected_ch: u32,
    connected_width: u32,
    band: &str,
    scanned: &[ScannedBss],
) -> Vec<RfConflict> {
    let mut conflicts = Vec::new();
    for bss in scanned {
        if bss.bssid.eq_ignore_ascii_case(connected_bssid) {
            continue;
        }
        // Skip sibling virtual BSSIDs on the exact same physical AP or same Mesh SSID
        if are_macs_same_physical_device(connected_bssid, &bss.bssid)
            || (!connected_ssid.is_empty() && bss.ssid == connected_ssid)
        {
            continue;
        }
        if bss.rssi_dbm < -75 {
            continue; // Weak distant neighbor, negligible contention
        }

        if band == "2.4GHz" && (1..=14).contains(&bss.channel) {
            let diff = (bss.channel as i32 - connected_ch as i32).abs();
            if diff == 0 {
                conflicts.push(RfConflict {
                    interferer_bssid: bss.bssid.clone(),
                    interferer_ssid: bss.ssid.clone(),
                    channel: bss.channel,
                    rssi_dbm: bss.rssi_dbm,
                    conflict_type: "CCI_CoChannel".to_string(),
                    severity: if bss.rssi_dbm >= -50 { "critical" } else { "warning" }.to_string(),
                });
            } else if diff < 5 {
                // Worst kind of 2.4GHz interference: non-orthogonal overlapping channels!
                conflicts.push(RfConflict {
                    interferer_bssid: bss.bssid.clone(),
                    interferer_ssid: bss.ssid.clone(),
                    channel: bss.channel,
                    rssi_dbm: bss.rssi_dbm,
                    conflict_type: "ACI_AdjacentOverlap".to_string(),
                    severity: if bss.rssi_dbm >= -60 { "critical" } else { "warning" }.to_string(),
                });
            }
        } else if band == "5GHz" && bss.channel >= 36 {
            let same_block = if connected_width >= 160 && (36..=64).contains(&connected_ch) {
                (36..=64).contains(&bss.channel)
            } else if connected_width >= 80 {
                (bss.channel / 16) == (connected_ch / 16)
            } else {
                bss.channel == connected_ch
            };
            if same_block {
                conflicts.push(RfConflict {
                    interferer_bssid: bss.bssid.clone(),
                    interferer_ssid: bss.ssid.clone(),
                    channel: bss.channel,
                    rssi_dbm: bss.rssi_dbm,
                    conflict_type: if bss.channel == connected_ch {
                        "CCI_CoChannel".to_string()
                    } else {
                        "OBSS_WidebandOverlap".to_string()
                    },
                    severity: if bss.rssi_dbm >= -50 { "critical" } else { "warning" }.to_string(),
                });
            }
        }
    }
    conflicts.sort_by_key(|c| -c.rssi_dbm);
    conflicts
}
