use crate::models::*;

fn is_symmetric_nat(nat_type: &str) -> bool {
    nat_type.contains("Symmetric")
        || nat_type.contains("Address/Port-Dependent")
        || nat_type.contains("Address-Port-Dependent")
        || nat_type.contains("NAT4")
}

fn is_stun_blocked(nat_type: &str) -> bool {
    nat_type.contains("Blocked")
        || nat_type.contains("Timeout")
        || nat_type.contains("阻断")
        || nat_type.contains("超时")
        || nat_type.contains("受限")
}

pub fn evaluate_diagnostics(
    host: &HostStackInfo,
    wifi: &WifiEnvironment,
    neighbors: &[NeighborDevice],
    probe: &ActiveProbeReport,
) -> (u8, String, Vec<DiagnosticFinding>) {
    let mut findings = Vec::new();
    let mut score: i32 = 100;

    // --- L1-01: 100BASE-T Degraded Cable / Backhaul ---
    for iface in &host.interfaces {
        if iface.kind == "Ethernet" && iface.is_up && iface.speed_mbps == Some(100) {
            score -= 25;
            findings.push(DiagnosticFinding {
                id: "L1-01A".to_string(),
                layer: "L1".to_string(),
                severity: "critical".to_string(),
                title: format!("有线网卡 {} 协商降速至 100Mbps 百兆模式", iface.name),
                plain_title: format!("网口 {} 的网线降速成百兆了（网速最多只有 94M）", iface.name),
                evidence: format!("接口 {} 当前物理链路速率为 100Mbps（正常应为 1000Mbps 或 2500Mbps）", iface.name),
                mechanism: "千兆以太网需 8 芯双绞线全通；一旦 4/5/7/8 任意一芯断路、水晶头氧化虚接或插在光猫百兆口，物理层自动退回 4 芯 100BASE-TX，有效网速封顶 ~94Mbps。".to_string(),
                recommendation: "重新拔插两端网线水晶头、按紧墙面网口模块，或更换成品超五类/六类 8 芯网线。".to_string(),
                plain_steps: vec![
                    "用力拔下并重新插紧网线两头的水晶头（听到咔哒声）。".to_string(),
                    "如果还没恢复千兆，换一根超五类或六类成品网线再点一次复测。".to_string(),
                ],
            });
        }
    }
    if let Some(ref bw) = probe.bandwidth {
        if bw.suspected_100m_backhaul_bottleneck {
            score -= 28;
            findings.push(DiagnosticFinding {
                id: "L1-01B".to_string(),
                layer: "L1".to_string(),
                severity: "critical".to_string(),
                title: "跨路由器有线回程 / 上联链路疑似卡在 100Mbps 百兆瓶颈".to_string(),
                plain_title: "路由器之间的网线接触不良，网速被死死卡在 100M 以内".to_string(),
                evidence: format!(
                    "近端节点吞吐 {:?} Mbps，主路由回程吞吐 {:?} Mbps，外网峰值 {:.1}/{:.1} Mbps（精准封顶于 90~99Mbps 区间）",
                    bw.near_ap_internal_http_mbps, bw.gateway_internal_http_mbps, bw.wan_ipv4_dl_peak_mbps, bw.wan_ul_peak_mbps
                ),
                mechanism: "子路由与主路由之间（或主路由与光猫之间）的网线接触不良退回 100BASE-TX，形成全网百兆卡脖子点。".to_string(),
                recommendation: "检查子路由及主路由 WAN/LAN 口网线水晶头，重新拔插或更换六类跳线以恢复 1000M/2.5G 握手。".to_string(),
                plain_steps: vec![
                    "找到连接「主路由器」和「子路由器 / 光猫」的那根网线，拔下来再插紧。".to_string(),
                    "确认网线没有插到光猫标有「百兆口/iTV」的接口上，并尽量换用 8 芯六类网线。".to_string(),
                    "插好后点击下方「我已处理完 ➔ 立刻复测对比效果」。".to_string(),
                ],
            });
        }
    }

    // --- L1-02: Physical CRC / Frame Errors ---
    for iface in &host.interfaces {
        let total_err = iface.errors.rx_crc_errors + iface.errors.rx_errors + iface.errors.tx_errors;
        if iface.is_up && total_err > 10 {
            score -= 15;
            findings.push(DiagnosticFinding {
                id: "L1-02".to_string(),
                layer: "L1".to_string(),
                severity: "warning".to_string(),
                title: format!("网卡 {} 检测到物理层帧校验/收发错误 ({} 次)", iface.name, total_err),
                plain_title: format!("网口 {} 存在物理丢包错包，可能导致偶尔卡顿掉速", iface.name),
                evidence: format!(
                    "rx_crc_errors={}, rx_errors={}, tx_errors={}",
                    iface.errors.rx_crc_errors, iface.errors.rx_errors, iface.errors.tx_errors
                ),
                mechanism: "强弱电同管电磁干扰、劣质扁平网线或水晶头虚焊会导致以太网帧 FCS 校验失败，虽不断连但引发 TCP 拥塞窗口频繁腰斩。".to_string(),
                recommendation: "更换带屏蔽或无氧铜圆线，排查网口灰尘与强电干扰源。".to_string(),
                plain_steps: vec![
                    "尽量不要使用超薄扁平网线，换成正规圆线（六类无氧铜）。".to_string(),
                    "让网线远离大功率电源线或插线板。".to_string(),
                ],
            });
        }
    }

    // --- L1-03: EEE (802.3az) Link Flap Notice ---
    for iface in &host.interfaces {
        if iface.kind == "Ethernet" && iface.is_up && iface.eee_enabled == Some(true) && iface.speed_mbps.unwrap_or(0) >= 2500 {
            findings.push(DiagnosticFinding {
                id: "L1-03".to_string(),
                layer: "L1".to_string(),
                severity: "info".to_string(),
                title: format!("2.5G+ 有线口 {} 开启了 EEE 节能以太网", iface.name),
                plain_title: format!("2.5G 网口 {} 开启了省电模式（仅偶发断流时需关注）", iface.name),
                evidence: "ethtool/media 显示 IEEE 802.3az Energy-Efficient Ethernet 处于激活状态".to_string(),
                mechanism: "部分 2.5G 网卡（如 Intel I225-V / RTL8125）在开启 EEE 时与部分交换机低功耗唤醒失步，可能引起偶发 2 秒断流。".to_string(),
                recommendation: "若未出现闪断可忽略；若偶发断流可执行 `ethtool --set-eee <iface> eee off` 关闭节能。".to_string(),
                plain_steps: vec![
                    "平时没有遇到 2 秒断网的话不用管它。".to_string(),
                    "如果经常莫名断网 2 秒又恢复，在网卡驱动/系统里关闭「环保节能以太网 (EEE)」。".to_string(),
                ],
            });
        }
    }

    // --- L1-04 / L1-05 / L1-06 / Sticky Client / Server Wi-Fi ---
    if let Some(ref conn) = wifi.connected {
        for c in &wifi.co_channel_conflicts {
            if c.severity == "critical" {
                score -= 14;
                findings.push(DiagnosticFinding {
                    id: "L1-04".to_string(),
                    layer: "L1".to_string(),
                    severity: "critical".to_string(),
                    title: format!("检测到近场强无线干扰源: {} (Ch{}, {}dBm)", c.interferer_ssid, c.channel, c.rssi_dbm),
                    plain_title: format!("旁边有另一台路由器「{}」正贴脸抢信号，造成无线严重卡顿", if c.interferer_ssid.is_empty() { "隐藏Wi-Fi" } else { &c.interferer_ssid }),
                    evidence: format!(
                        "异网 BSSID {} 在信道 {} 信号高达 {}dBm，干扰类型: {}",
                        c.interferer_bssid, c.channel, c.rssi_dbm, c.conflict_type
                    ),
                    mechanism: "近距离异网 AP 同频竞争会吞噬一半空口时间；若为 2.4GHz 非正交邻频重叠（如 Ch9 与 Ch10），更会直接撞碎数据包引发数千次 TCP 重传。".to_string(),
                    recommendation: "关闭多余孤岛路由器的 Wi-Fi 广播，或将两台独立路由器错开至不重叠信道（2.4G 仅用 1/6/11，5G 错开 36-48 与 149-161）。".to_string(),
                    plain_steps: vec![
                        "如果家里有闲置或测试用的多余路由器插着电，直接拔掉或关掉它的 Wi-Fi 开关。".to_string(),
                        "如果是邻居信号太强，登录主路由后台把 5G 信道换到 149 或 157，2.4G 固定选 1 / 6 / 11 中的一个。".to_string(),
                    ],
                });
                break;
            }
        }

        if conn.band == "2.4GHz" {
            score -= 18;
            findings.push(DiagnosticFinding {
                id: "L1-05A".to_string(),
                layer: "L1".to_string(),
                severity: "warning".to_string(),
                title: format!("主无线接口 {} 当前跌落在慢速 2.4GHz 频段", conn.interface),
                plain_title: "当前连上了老慢的 2.4G Wi-Fi，网速会掉到几十兆".to_string(),
                evidence: format!("已关联 {} (Ch{}, {}MHz)，理论有效网速仅 {:.0} Mbps", conn.ssid, conn.channel, conn.width_mhz, conn.theoretical_goodput_mbps),
                mechanism: "路由器重启时 5GHz DFS 信道需静默扫描雷达 60 秒，终端易趁机连上秒开的 2.4GHz 并因信号强而长期粘滞在百兆内。".to_string(),
                recommendation: "手动切换至 5GHz SSID，并在终端系统中关闭 2.4GHz SSID 的“自动加入”选项。".to_string(),
                plain_steps: vec![
                    "打开电脑或手机 Wi-Fi 列表，手动点回你的 5G Wi-Fi（或开启双频合一）。".to_string(),
                    "在不需要的 2.4G Wi-Fi 设置里关闭「自动加入」，防止路由器重启后偷偷连回去。".to_string(),
                ],
            });
        } else if conn.is_dfs_channel {
            findings.push(DiagnosticFinding {
                id: "L1-05B".to_string(),
                layer: "L1".to_string(),
                severity: "info".to_string(),
                title: format!("当前 5GHz 160MHz 频宽横跨 DFS 雷达信道 (Ch{})", conn.channel),
                plain_title: "5G 高速频宽覆盖了雷达探测频段（路由器重启后需等 1 分钟才有 5G 信号）".to_string(),
                evidence: format!("信道 {} ({}MHz) 覆盖 52~64 UNII-2A 雷达监测频段", conn.channel, conn.width_mhz),
                mechanism: "160MHz 大频宽能翻倍提升物理握手速率，但路由器重启后需等待 60 秒 CAC 雷达扫描才发射 5G 信号，遇雷达波会自动退避至 80MHz。".to_string(),
                recommendation: "请确保电脑/主力手机已关闭同名或备选 2.4GHz 网络的“自动连接”，防止路由器重启时掉入 2.4G 粘滞。".to_string(),
                plain_steps: vec![
                    "这是正常的高带宽工作状态，平时速度极快，不用改动。".to_string(),
                    "只需确保手机/电脑没有保存备用 2.4G Wi-Fi 自动连接，避免重启那 1 分钟误切过去。".to_string(),
                ],
            });
        }

        if let Some(noise) = conn.noise_dbm {
            if noise > -78 {
                score -= 10;
                findings.push(DiagnosticFinding {
                    id: "L1-06".to_string(),
                    layer: "L1".to_string(),
                    severity: "warning".to_string(),
                    title: format!("本机无线底噪异常偏高 ({} dBm)，疑似近场电磁干扰", noise),
                    plain_title: "设备旁边电磁干扰太强（常见于 USB 3.0 硬盘或劣质扩展坞）".to_string(),
                    evidence: format!("当前信号 {} dBm / 底噪 {} dBm (SNR 仅 {:?} dB)", conn.rssi_dbm, noise, conn.snr_db),
                    mechanism: "未屏蔽良好的 USB 3.0 扩展坞、外接移动硬盘线或 HDMI 线会在 2.4~2.5GHz 辐射宽频白噪声，严重恶化信噪比。".to_string(),
                    recommendation: "将 USB 3.0 外接硬盘/扩展坞远离机器天线位置至少 30cm。".to_string(),
                    plain_steps: vec![
                        "把电脑旁边的 USB 3.0 移动硬盘或 Type-C 扩展坞往旁边挪远 30 厘米。".to_string(),
                    ],
                });
            }
        }

        if conn.rssi_dbm < -75 {
            score -= 12;
            findings.push(DiagnosticFinding {
                id: "L1-06B".to_string(),
                layer: "L1".to_string(),
                severity: "warning".to_string(),
                title: format!("当前无线信号过弱 ({} dBm)，速率与稳定性将显著衰减", conn.rssi_dbm),
                plain_title: "当前距离路由器太远或隔墙太多，Wi-Fi 信号非常微弱".to_string(),
                evidence: format!(
                    "已连接 {} (Ch{} {}) 接收信号仅 {} dBm（低于 -75dBm 可靠通信门槛）",
                    conn.ssid, conn.channel, conn.band, conn.rssi_dbm
                ),
                mechanism: "无线信号低于 -75dBm 后误码率与重传率激增，路由器会自动降阶 MCS 调制，实际有效吞吐大跌且语音/视频极易卡顿断流。".to_string(),
                recommendation: "调整设备/路由器位置减少承重墙遮挡，在远端房间增设 Mesh 有线子节点，或改连穿墙能力更强的频段（若无同频严重干扰）。".to_string(),
                plain_steps: vec![
                    "当前位置隔墙太多，走近一点或在走廊/客厅中间加一台有线 Mesh 子路由效果最好。".to_string(),
                    "如果在卧室打游戏或开视频会议频繁掉线，建议拉根网线或换支持 Mesh 组网的路由。".to_string(),
                ],
            });
        }

        if let Some(better) = wifi
            .scanned_bss
            .iter()
            .find(|b| b.is_same_network && b.bssid != conn.bssid && b.rssi_dbm >= conn.rssi_dbm + 15)
        {
            score -= 12;
            findings.push(DiagnosticFinding {
                id: "L2-05".to_string(),
                layer: "L2".to_string(),
                severity: "warning".to_string(),
                title: "检测到无线漫游粘滞 (Sticky Client)".to_string(),
                plain_title: "身边明明有更近的子路由器，设备却死死连着远处的老路由器不放".to_string(),
                evidence: format!(
                    "当前连接 {} ({}dBm)，但同网络近端节点 {} 信号高达 {}dBm（强出 {}dB）",
                    conn.bssid, conn.rssi_dbm, better.bssid, better.rssi_dbm, better.rssi_dbm - conn.rssi_dbm
                ),
                mechanism: "终端漫游阈值过于保守，未主动切换至身边更近的 Mesh 子节点，导致隔墙低速率通信。".to_string(),
                recommendation: "重连一次 Wi-Fi 即可切至近端 AP；长期可在路由器开启 802.11k/v 漫游引导或适当调低主路由发射功率。".to_string(),
                plain_steps: vec![
                    "在当前房间开关一次设备的 Wi-Fi，立刻就能自动切换到身边的强信号路由器。".to_string(),
                    "在路由器设置里开启「K/V 漫游优化」，或者把主路由信号强度从「穿墙」调回「标准」。".to_string(),
                ],
            });
        }

        let primary_is_wifi = host
            .routes_v4
            .iter()
            .find(|r| r.destination == "default")
            .map(|r| r.interface == conn.interface)
            .unwrap_or(false);
        if host.container_bridges >= 5 && primary_is_wifi && conn.wifi_gen == "Wi-Fi 5" {
            score -= 5;
            findings.push(DiagnosticFinding {
                id: "L2-04".to_string(),
                layer: "L2".to_string(),
                severity: "info".to_string(),
                title: format!("服务器承载 {} 个容器网络，主出口使用 Wi-Fi 5 半双工无线网卡", host.container_bridges),
                plain_title: "家庭服务器当前靠老款 Wi-Fi 5 无线连接（大流量传文件建议走网线）".to_string(),
                evidence: format!("主路由接口 {} 为 {} (无 OFDMA)，物理握手 {:.0} Mbps", conn.interface, conn.wifi_gen, conn.tx_phy_mbps.unwrap_or(0.0)),
                mechanism: "Wi-Fi 5 (802.11ac) 缺乏上行 OFDMA 多用户调度，多并发双向收发时易受空口半双工争抢影响产生尾延迟抖动。".to_string(),
                recommendation: "如有条件接千兆有线可获 0.3ms 全双工零抖动；若继续使用无线，建议大流量主机互访走有线直连口。".to_string(),
                plain_steps: vec![
                    "如果这台服务器平时只跑后台服务、且已有直连网线传大文件，维持现状即可。".to_string(),
                    "如果它经常同时给多台设备看 4K 视频，最好拉一根网线直插路由器 LAN 口。".to_string(),
                ],
            });
        }
    }

    // --- L2-01: Duplicate IP / ARP Conflict ---
    for (ip, macs) in &probe.lan_health.duplicate_ip_macs {
        score -= 25;
        findings.push(DiagnosticFinding {
            id: "L2-01".to_string(),
            layer: "L2".to_string(),
            severity: "critical".to_string(),
            title: format!("严重二层冲突：局域网 IP {} 对应多个 MAC 地址", ip),
            plain_title: format!("家里有两台设备抢同一个局域网地址 ({})，会造成反复断网", ip),
            evidence: format!("冲突 MAC 列表: {}", macs.join(", ")),
            mechanism: "两台设备配置了相同的静态 IP 或存在 ARP 欺骗/私接路由冲突，会导致全网或该主机间歇性断网。".to_string(),
            recommendation: "根据 MAC OUI 定位冲突设备，改为 DHCP 分配或调整静态 IP 避开 DHCP 地址池。".to_string(),
            plain_steps: vec![
                "检查最近是不是新接了路由器、NAS 或虚拟机，设置了固定的内网 IP。".to_string(),
                "把冲突设备的网络改为「自动获取 IP (DHCP)」。".to_string(),
            ],
        });
    }

    // --- L2-06: macOS awdl0 Periodic Spike ---
    if probe.lan_health.periodic_awdl_spike_detected && wifi.awdl_active {
        score -= 8;
        findings.push(DiagnosticFinding {
            id: "L2-06".to_string(),
            layer: "L2".to_string(),
            severity: "warning".to_string(),
            title: "检测到 macOS awdl0 (隔空投送) 周期性切信道延迟毛刺".to_string(),
            plain_title: "Mac 的「隔空投送」每隔几秒会导致游戏或云串流卡顿一下".to_string(),
            evidence: format!(
                "awdl0 处于 active 状态，近端网关高频 Ping P95-Min 尖峰达 {:?} ms",
                probe.lan_health.gateway_ping_jitter_spike_ms
            ),
            mechanism: "macOS 单无线射频芯片周期性切往 Ch149 监听 AirDrop/Handoff 广播，切频瞬间主信道暂停收发 50~120ms，影响云游戏与实时串流。".to_string(),
            recommendation: "进行低延迟串流/游戏时可临时关闭隔空投送或改用有线网卡连接。".to_string(),
            plain_steps: vec![
                "打竞技游戏或用串流软件时，把 Mac 的隔空投送暂时设为「接收关闭」，或直接插网线。".to_string(),
            ],
        });
    }

    // --- L3-01: PMTUD Blackhole Risk ---
    if probe.pmtu.has_pmtud_blackhole_risk {
        score -= 18;
        findings.push(DiagnosticFinding {
            id: "L3-01".to_string(),
            layer: "L3".to_string(),
            severity: "warning".to_string(),
            title: "路径 MTU 受限，存在大包卡死 (PMTUD 黑洞) 风险".to_string(),
            plain_title: "数据包长度受限：可能出现「QQ微信能发文字，但网页图片打不开」的情况".to_string(),
            evidence: format!("实测 IPv4 PMTU={:?} B, IPv6 PMTU={:?} B (小于标准 1492/1500)", probe.pmtu.ipv4_pmtu, probe.pmtu.ipv6_pmtu),
            mechanism: "多层隧道或 PPPoE 缩减了路径最大包长，若网关未开启 TCP MSS Clamping 且中间丢弃了 ICMP 分片通知，会导致 Ping 通但网页白屏。".to_string(),
            recommendation: "在主路由或隧道网关开启 `TCP MSS Clamping (clamp-mss-to-pmtu)`。".to_string(),
            plain_steps: vec![
                "登录主路由器后台，把 WAN 口设置里的 MTU 改小一点（例如从 1500 改为 1480 或 1452）。".to_string(),
            ],
        });
    }

    // --- L3-02: IPv6 Stale Zombie Prefix ---
    if probe.ipv6_health.has_stale_zombie_prefix {
        score -= 20;
        let bad: Vec<String> = probe
            .ipv6_health
            .prefix_checks
            .iter()
            .filter(|c| c.is_stale_blackhole)
            .map(|c| c.address.clone())
            .collect();
        findings.push(DiagnosticFinding {
            id: "L3-02".to_string(),
            layer: "L3".to_string(),
            severity: "critical".to_string(),
            title: "检测到失效的 IPv6“幽灵前缀”，将导致网页加载前卡顿 2~3 秒".to_string(),
            plain_title: "光猫换了新的 IPv6 地址，但旧的失效地址没清理，打开网页必卡 2~3 秒".to_string(),
            evidence: format!("以下非 deprecated 公网 IPv6 源地址出站 100% 黑洞超时: {}", bad.join(", ")),
            mechanism: "光猫/主路由重拨更换了新 IPv6 前缀但未广播 preferred_lft=0 清理旧前缀，导致浏览器优先用死前缀连接，苦等 Happy Eyeballs 超时才回退 IPv4。".to_string(),
            recommendation: "重连网卡刷新地址；并在主路由调短 RA 通告租期或将光猫改为桥接由主路由管理 PD 前缀生命周期。".to_string(),
            plain_steps: vec![
                "立即开关一次电脑或手机 Wi-Fi，清除残留的失效 IPv6 地址。".to_string(),
                "若经常发生，在路由器关闭 IPv6 或联系运营商把光猫改为桥接模式。".to_string(),
            ],
        });
    }

    // --- L3-03: Linux Docker IPv6 RA Swallowed ---
    if host.ipv6_sysctl.ra_swallowed_risk {
        score -= 15;
        findings.push(DiagnosticFinding {
            id: "L3-03".to_string(),
            layer: "L3".to_string(),
            severity: "warning".to_string(),
            title: "Linux 开启 IPv6 转发后 accept_ra=1 导致默认 IPv6 路由丢失".to_string(),
            plain_title: "Linux 宿主机因 Docker 转发规则导致 IPv6 上网失效".to_string(),
            evidence: "net.ipv6.conf.all.forwarding=1 且主网卡 accept_ra=1，当前无 IPv6 default 路由".to_string(),
            mechanism: "安装 Docker 开启内核转发后，Linux 默认把自己视作路由器而忽略上游 RA 通告。".to_string(),
            recommendation: "在 sysctl 中为主物理网卡设置 `net.ipv6.conf.<iface>.accept_ra=2`。".to_string(),
            plain_steps: vec![
                "执行 `sudo sysctl -w net.ipv6.conf.<主网卡>.accept_ra=2` 并写入 `/etc/sysctl.conf` 持久化。".to_string(),
            ],
        });
    }

    // --- L3-05: Multi-NAT, Symmetric NAT4 & Strict Firewall ---
    if probe.nat.nat_layers >= 3 {
        score -= 4;
        let rec = if probe.ipv6_health.native_v6_reachable {
            "当前原生公网 IPv6 已正常打通，P2P/直连服务优先使用 IPv6 即可绕开 CGNAT；若有条件也可将上游光猫/路由改桥接减少一层本地 NAT。".to_string()
        } else {
            "当前网络无可用公网 IPv6，建议将入户光猫或前端二级路由改为桥接模式以减少 NAT 层数，必要时联系运营商开通 IPv6 或申请公网 IPv4。".to_string()
        };
        let plain_title = if probe.ipv6_health.native_v6_reachable {
            format!("家里经过了 {} 层网络地址转换（日常上网无感，联机打洞可优先用 IPv6）", probe.nat.nat_layers)
        } else {
            format!("网络经过了 {} 层地址转换且无 IPv6，P2P 联机与远程直连容易受限", probe.nat.nat_layers)
        };
        findings.push(DiagnosticFinding {
            id: "L3-05".to_string(),
            layer: "L3".to_string(),
            severity: "info".to_string(),
            title: format!("当前 IPv4 处于 {} 重 NAT 结构 (STUN: {})", probe.nat.nat_layers, probe.nat.stun_nat_type),
            plain_title,
            evidence: format!(
                "前端二次NAT={} | 运营商CGNAT={} ({:?}) | 原生IPv6={}",
                probe.nat.ont_is_routed_double_nat,
                probe.nat.isp_is_cgnat,
                probe.nat.cgnat_hop_ip,
                probe.ipv6_health.native_v6_reachable
            ),
            mechanism: "前端路由二次 NAT 与运营商 CGNAT 叠加成多层 NAT，会阻碍 IPv4 UPnP 端口映射与部分主机游戏联机。".to_string(),
            recommendation: rec,
            plain_steps: vec![
                "如果只是看视频刷网页，完全不用管；Switch/PS5 等游戏机或 NAS 远程如遇 NAT 类型严格，可尝试把上游光猫改成「桥接模式」。".to_string(),
            ],
        });
    }

    if is_symmetric_nat(&probe.nat.stun_nat_type) {
        score -= 10;
        let sym_rec = if probe.ipv6_health.native_v6_reachable {
            "P2P/联机/远程桌面应优先走原生 IPv6 直连以绕开对称型 NAT4 端口随机化；若仅能用 IPv4，需开启主路由 UPnP/DMZ 或联系运营商调整拨号 NAT 策略。".to_string()
        } else {
            "当前为对称型 NAT4 且无公网 IPv6，外网直连或 P2P 打洞极易失败（退回中继服务器高延迟模式）。建议确认路由器未叠加双层 NAT，并向运营商申请公网 IPv4 或开通 IPv6。".to_string()
        };
        findings.push(DiagnosticFinding {
            id: "L3-05B".to_string(),
            layer: "L3".to_string(),
            severity: "warning".to_string(),
            title: format!("检测到对称型 NAT (NAT4): {}，P2P 穿透成功率极低", probe.nat.stun_nat_type),
            plain_title: "当前网络是对称型 NAT4，游戏联机与 NAS 远程直连很难直接打通".to_string(),
            evidence: format!(
                "STUN 端口映射呈现 Symmetric NAT4 特征 | NAT层数={} | 原生IPv6={}",
                probe.nat.nat_layers, probe.ipv6_health.native_v6_reachable
            ),
            mechanism: "对称型 NAT 对同一内网端口访问不同外网目标会分配不同外网端口，导致标准 UDP/ICE 打洞失效，只能走高延迟中转。".to_string(),
            recommendation: sym_rec,
            plain_steps: vec![
                "登录路由器后台开启「Full Cone NAT / 全锥形 NAT」或为游戏机/NAS 开启 UPnP（部分光猫路由模式会强制变成对称 NAT，改桥接通常能改善）。".to_string(),
            ],
        });
    }

    let severe_wifi_drop = wifi
        .connected
        .as_ref()
        .map(|w| w.rssi_dbm < -80 || w.theoretical_goodput_mbps < 50.0)
        .unwrap_or(false);
    let all_hops_blocked = !probe.hops.is_empty() && probe.hops.iter().all(|h| h.idle_avg_ms.is_none());
    let stun_blocked = is_stun_blocked(&probe.nat.stun_nat_type);
    if stun_blocked || (all_hops_blocked && !severe_wifi_drop) {
        findings.push(DiagnosticFinding {
            id: "L3-05C".to_string(),
            layer: "L3".to_string(),
            severity: "info".to_string(),
            title: "检测到严苛防火墙策略（屏蔽 ICMP / UDP 探测），部分路径指标已诚实降级".to_string(),
            plain_title: "当前企业或校园防火墙拦截了常规网络测距，未知项不会猜数伪造".to_string(),
            evidence: format!(
                "全跳点ICMP不可达={} | STUN状态={} | PMTU={:?}",
                all_hops_blocked, probe.nat.stun_nat_type, probe.pmtu.ipv4_pmtu
            ),
            mechanism: "企业/校园边界防火墙丢弃 ICMP Echo/TTL Exceeded 或出站 UDP 3478，导致延迟、PMTU 与 NAT 类型探测无法取样。".to_string(),
            recommendation: "当前拓扑与报告仅展示物理层/ARP/DNS 等可实证指标；如需全链路压测需在放行测试网段执行。".to_string(),
            plain_steps: vec![
                "在公司/学校内网这属于正常安全策略，看 Wi-Fi 信号、本地网口速率与 DNS 状态即可。".to_string(),
            ],
        });
    }

    // --- L4-01 & L4-02: Bufferbloat & Token Bucket ---
    if let Some(ref bw) = probe.bandwidth {
        let best_dl = bw.wan_ipv4_dl_peak_mbps.max(bw.wan_ipv6_dl_peak_mbps);
        if best_dl <= 1.0 {
            score -= 10;
            findings.push(DiagnosticFinding {
                id: "L4-00".to_string(),
                layer: "L4".to_string(),
                severity: "warning".to_string(),
                title: "外网带宽压测未取得有效吞吐数据（测速源全部超时或被拦截）".to_string(),
                plain_title: "没能连上公网测速节点（可能当前处于离线、强代理拦截或内网隔离环境）".to_string(),
                evidence: format!(
                    "v4峰值={:.1}M ({}) / v6峰值={:.1}M ({})",
                    bw.wan_ipv4_dl_peak_mbps, bw.selected_v4_source, bw.wan_ipv6_dl_peak_mbps, bw.selected_v6_source
                ),
                mechanism: "所有外网 HTTP 测速源均未返回有效字节流，无法评估真实广域网带宽与 Bufferbloat 表现。".to_string(),
                recommendation: "检查外网连通性、企业代理白名单或防火墙出站限制后重试。".to_string(),
                plain_steps: vec!["确认电脑确实能正常打开网页，且代理软件没有全部拦截测速链接。".to_string()],
            });
        } else if bw.bufferbloat_delta_ms > 30.0 {
            score -= 15;
            findings.push(DiagnosticFinding {
                id: "L4-01".to_string(),
                layer: "L4".to_string(),
                severity: "warning".to_string(),
                title: format!("满载抗卡顿评级 {}：高负载下排队延迟增加 +{:.1} ms", bw.bufferbloat_grade, bw.bufferbloat_delta_ms),
                plain_title: format!("网络满速下载时，打游戏或开视频会议会明显卡顿 (+{:.0}ms)", bw.bufferbloat_delta_ms),
                evidence: format!(
                    "预估响应度 {} RPM，主要拥塞跳段: {}",
                    bw.estimated_rpm,
                    bw.bottleneck_segment.as_deref().unwrap_or("出口瓶颈队列")
                ),
                mechanism: "满速下载/上传塞满了瓶颈节点的 FIFO 缓冲区（Bufferbloat），拖慢实时语音、会议与游戏交互包。".to_string(),
                recommendation: "在主路由开启智能限速 QoS / SQM (fq_codel/CAKE)，将上下行阈值设为实测峰值的 92%。".to_string(),
                plain_steps: vec![
                    "打开主路由器管理后台，开启「智能限速 / QoS / 游戏优先」功能。".to_string(),
                    "把上传和下载上限填为刚刚实测峰值速度的 90% 左右，留一点余量给游戏和语音包插队。".to_string(),
                ],
            });
        } else if best_dl < 80.0 && !bw.suspected_100m_backhaul_bottleneck {
            score -= 8;
            findings.push(DiagnosticFinding {
                id: "L4-01B".to_string(),
                layer: "L4".to_string(),
                severity: "warning".to_string(),
                title: format!("满载排队延迟控制良好 (+{:.1}ms)，但外网下行吞吐偏低 ({:.1} Mbps)", bw.bufferbloat_delta_ms, best_dl),
                plain_title: format!("外网实测速度偏慢（仅 {:.1} Mbps），请排查限速、隧道或签约带宽", best_dl),
                evidence: format!(
                    "下行峰值 v4 {:.1}M ({}) / v6 {:.1}M ({})，上行 {:.1}M",
                    bw.wan_ipv4_dl_peak_mbps, bw.selected_v4_source, bw.wan_ipv6_dl_peak_mbps, bw.selected_v6_source, bw.wan_ul_peak_mbps
                ),
                mechanism: "尽管未产生严重缓冲膨胀，但外网吞吐显著低于主流百兆/千兆宽带，可能受限于小带宽套餐、VPN/代理隧道单线程限速或国际出口拥塞。".to_string(),
                recommendation: "核对真实宽带签约速率；若开启了代理/VPN 隧道，请关闭后重新直连复测对比。".to_string(),
                plain_steps: vec!["如果开着 VPN/代理，关掉后再点一次测速，看是否是代理节点拖慢了外网速度。".to_string()],
            });
        } else {
            findings.push(DiagnosticFinding {
                id: "L4-PASS".to_string(),
                layer: "L4".to_string(),
                severity: "pass".to_string(),
                title: format!("满载抗卡顿表现优异 (评级 {}，延迟仅 +{:.1}ms)", bw.bufferbloat_grade, bw.bufferbloat_delta_ms),
                plain_title: format!("抗拥堵能力一流 ({} 级)：就算满速下载，游戏和会议依然很跟手", bw.bufferbloat_grade),
                evidence: format!(
                    "下行峰值 v4 {:.1}M ({}) / v6 {:.1}M ({})，上行 {:.1}M，预估响应度 {} RPM",
                    bw.wan_ipv4_dl_peak_mbps, bw.selected_v4_source, bw.wan_ipv6_dl_peak_mbps, bw.selected_v6_source, bw.wan_ul_peak_mbps, bw.estimated_rpm
                ),
                mechanism: "全链路回程与网关转发余量充裕，高吞吐下未发生明显队列积压。".to_string(),
                recommendation: "当前吞吐与满载排队控制良好，保持现有接入与队列配置即可。".to_string(),
                plain_steps: vec!["无需改动，继续放心使用。".to_string()],
            });
        }

        if bw.token_bucket_drop_detected {
            score -= 8;
            findings.push(DiagnosticFinding {
                id: "L4-02".to_string(),
                layer: "L4".to_string(),
                severity: "info".to_string(),
                title: "检测到前高后低的突发限速特征 (Token Bucket Burst)".to_string(),
                plain_title: "运营商前 3 秒放行超高速，之后会回落到真实持续速率".to_string(),
                evidence: format!("逐秒速率曲线: {:?} Mbps", bw.wan_ipv4_per_sec),
                mechanism: "运营商或上游策略在前 2~3 秒释放令牌桶突发带宽，随后回落至真实持续签约速率。".to_string(),
                recommendation: "评估真实带宽与配置 QoS 时请以第 5 秒后的持续速率为准。".to_string(),
                plain_steps: vec!["看下载大文件第 5 秒以后的稳定速度才是宽带的真实持久能力。".to_string()],
            });
        }
    }

    // --- L7-01: Dead Primary DNS / High Timeout ---
    for (idx, d) in probe.dns_audits.iter().filter(|d| d.source == "SystemConfigured").enumerate() {
        if !d.reachable || d.timeout_count > 0 {
            score -= if idx == 0 { 22 } else { 10 };
            findings.push(DiagnosticFinding {
                id: "L7-01".to_string(),
                layer: "L7".to_string(),
                severity: if idx == 0 { "critical" } else { "warning" }.to_string(),
                title: format!("系统第 {} 顺位 DNS 服务器 ({}) 响应超时或不可达", idx + 1, d.server),
                plain_title: format!("DNS 解析地址 ({}) 已经失效，打开网页经常会先愣住 2 秒", d.server),
                evidence: format!(
                    "测试 {} 次查询超时 {} 次 (可达={})",
                    d.total_queries, d.timeout_count, d.reachable
                ),
                mechanism: "首选 DNS 若指向已下线的本地 AdGuard/Pi-hole 静默黑洞，每次解析都会白白阻塞 1~2 秒等待超时才降级到备用 DNS。".to_string(),
                recommendation: format!("立即从网络设置中移除失效的 DNS 地址 `{}`，仅保留健康的网关或公共 DNS。", d.server),
                plain_steps: vec![
                    format!("打开本机网络设置 ➔ DNS，把失效的 {} 删掉。", d.server),
                    "留空使用路由器默认分配，或填写健康公共 DNS（国内如 `223.5.5.5`，海外如 `1.1.1.1` / `8.8.8.8`）。".to_string(),
                ],
            });
        }
        if d.returns_fake_ip {
            findings.push(DiagnosticFinding {
                id: "L7-02A".to_string(),
                layer: "L7".to_string(),
                severity: "info".to_string(),
                title: format!("DNS ({}) 返回了 198.18.0.0/15 代理 FakeIP 地址", d.server),
                plain_title: "当前网络代理开启了 FakeIP 域名映射模式".to_string(),
                evidence: format!("样本解析结果: {:?}", d.resolved_sample_ips),
                mechanism: "透明代理/TUN 正在使用 FakeIP 模式劫持域名映射；注意若异常退出代理需刷新本机 DNS 缓存以防断网。".to_string(),
                recommendation: "测速物理宽带时请使用绕过 FakeIP 的真实解析地址。".to_string(),
                plain_steps: vec!["如果某天关掉代理软件后突然打不开网页，重连一次 Wi-Fi 或刷新 DNS 缓存即可恢复。".to_string()],
            });
        }
    }

    // --- L7-02: Dual System Proxy + TUN Conflict ---
    if host.proxy.dual_proxy_conflict {
        score -= 15;
        findings.push(DiagnosticFinding {
            id: "L7-02B".to_string(),
            layer: "L7".to_string(),
            severity: "warning".to_string(),
            title: "检测到「系统 HTTP 代理」与「TUN 虚拟网卡」双重叠加冲突".to_string(),
            plain_title: "代理软件同时开了两个开关（系统代理 + TUN 模式），会拖慢网速并导致国内服务走偏".to_string(),
            evidence: format!(
                "系统代理 {:?} 与 TUN 接口 {:?} 同时激活",
                host.proxy.system_proxy_endpoint, host.proxy.tun_interfaces
            ),
            mechanism: "同时开启系统代理和 TUN 会导致分流规则两套引擎打架、二次封装损耗，甚至把国内 CDN 误导流至海外节点。".to_string(),
            recommendation: "使用 TUN 模式时请将代理客户端设为“清除系统代理”，并确保国内大厂与 Apple CDN 走 Direct 直连。".to_string(),
            plain_steps: vec![
                "打开代理软件（如 v2rayN / Clash），既然已经开启了 TUN 模式，把底部的系统代理设为「清除系统代理」。".to_string(),
                "确认 App Store / 苹果更新等国内 CDN 在分流规则里走「直连 (Direct)」。".to_string(),
            ],
        });
    }

    if !findings.iter().any(|f| f.severity == "critical" || f.severity == "warning") {
        findings.insert(
            0,
            DiagnosticFinding {
                id: "ALL-HEALTHY".to_string(),
                layer: "ALL".to_string(),
                severity: "pass".to_string(),
                title: "全栈 L1–L7 核心指标均健康达标".to_string(),
                plain_title: "全屋网络基础通道非常健康，没有发现拖后腿的故障！".to_string(),
                evidence: format!(
                    "已发现 {} 台局域网邻居，DNS 均速正常，原生 IPv6 连通={}",
                    neighbors.len(),
                    probe.ipv6_health.native_v6_reachable
                ),
                mechanism: "物理网口零错包、无同频强干扰、无死链 DNS、无僵尸 IPv6 前缀。".to_string(),
                recommendation: "可定期使用深度压测或手机多房间测速跟踪全屋无线覆盖状态。".to_string(),
                plain_steps: vec!["如果想顺便排查卧室/客厅有没有死角，点开「手机多房间走位测速」拿手机走两步测一下即可。".to_string()],
            },
        );
    }

    let final_score = score.clamp(20, 100) as u8;
    let grade = match final_score {
        92..=100 => "S (极佳)",
        82..=91 => "A (良好)",
        68..=81 => "B (亚健康)",
        50..=67 => "C (存在瓶颈)",
        _ => "D (急需修复)",
    }
    .to_string();

    (final_score, grade, findings)
}

/// Generate a plain-language one-line verdict & 4 lifestyle scenario cards for the One-Click Mode.
pub fn build_user_friendly_summary(
    score: u8,
    host: &HostStackInfo,
    wifi: &WifiEnvironment,
    probe: &ActiveProbeReport,
    findings: &[DiagnosticFinding],
) -> (String, Vec<SceneSummary>) {
    let critical_cnt = findings.iter().filter(|f| f.severity == "critical").count();
    let warning_cnt = findings.iter().filter(|f| f.severity == "warning").count();

    let headline = if critical_cnt > 0 {
        let first = findings.iter().find(|f| f.severity == "critical").unwrap();
        format!("发现 {} 个严重卡脖子问题：{}", critical_cnt, first.plain_title)
    } else if warning_cnt > 0 {
        let first = findings.iter().find(|f| f.severity == "warning").unwrap();
        format!("整体可用，但有 {} 项值得优化：{}", warning_cnt, first.plain_title)
    } else if score >= 90 {
        if probe.ipv6_health.native_v6_reachable {
            "网络状态极佳！主干链路、IPv4/IPv6 双栈与核心通道均健康畅通。".to_string()
        } else {
            "网络状态极佳！当前可测链路与核心指标均处于健康状态。".to_string()
        }
    } else {
        "基础网络运行平稳，仅有少量进阶调优提示可供参考。".to_string()
    };

    // Scene 1: 4K Streaming & Downloads
    let has_100m_eth = host
        .interfaces
        .iter()
        .any(|i| i.kind == "Ethernet" && i.is_up && i.speed_mbps == Some(100));
    let primary_if_name = host
        .routes_v4
        .iter()
        .find(|r| r.destination == "default")
        .map(|r| r.interface.as_str());
    let active_eth_speed = primary_if_name
        .and_then(|n| host.interfaces.iter().find(|i| i.name == n && i.kind == "Ethernet"))
        .or_else(|| host.interfaces.iter().find(|i| i.kind == "Ethernet" && i.is_up))
        .and_then(|i| i.speed_mbps);

    let (s1_st, s1_sum, s1_badge) = if let Some(ref bw) = probe.bandwidth {
        let best_dl = bw.wan_ipv4_dl_peak_mbps.max(bw.wan_ipv6_dl_peak_mbps);
        if best_dl <= 1.0 {
            ("warn", "未能获取有效外网测速结果（可能离线或测速源被拦截）", "测速受限".to_string())
        } else if bw.suspected_100m_backhaul_bottleneck || has_100m_eth {
            ("bad", "物理网口或回程网线降速至百兆，4K 加载与大文件下载均受限", format!("峰值 {:.0} Mbps", best_dl))
        } else if best_dl >= 100.0 {
            ("good", "外网带宽充裕，4K 观影与大文件下载流畅无压力", format!("峰值 {:.0} Mbps", best_dl))
        } else if best_dl >= 50.0 {
            ("good", "可流畅观看 4K 流媒体与日常高速下载", format!("峰值 {:.0} Mbps", best_dl))
        } else {
            ("warn", "外网下载速率偏低，建议核对签约带宽或排查无线/代理瓶颈", format!("峰值 {:.0} Mbps", best_dl))
        }
    } else if has_100m_eth && wifi.connected.is_none() {
        ("bad", "有线网口物理降速至百兆，大文件下载与高码率观影被卡死在 94M 内", "100Mbps 退化".to_string())
    } else if let Some(ref w) = wifi.connected {
        if w.rssi_dbm < -75 || w.theoretical_goodput_mbps < 50.0 {
            ("bad", "当前无线信号过弱或物理握手极低，观影与下载将严重卡顿", format!("空口上限 {:.0}M", w.theoretical_goodput_mbps))
        } else if w.band == "2.4GHz" || w.theoretical_goodput_mbps < 150.0 {
            ("warn", "当前无线速率偏低（处于 2.4G 或弱信号区间），看 4K 容易缓冲", format!("理论 ~{:.0}M", w.theoretical_goodput_mbps))
        } else {
            ("good", "基础通道畅通（点「全能测速体检」可测出真实宽带兆数）", format!("空口上限 {:.0}M", w.theoretical_goodput_mbps))
        }
    } else if let Some(sp) = active_eth_speed {
        ("good", "有线通道畅通（点「全能测速体检」测外网峰值）", format!("{}Mbps 有线", sp))
    } else {
        ("good", "有线通道畅通（点「全能测速体检」测外网峰值）", "有线直连".to_string())
    };

    // Scene 2: Gaming & Video Meetings
    let severe_wifi_drop = wifi
        .connected
        .as_ref()
        .map(|w| w.rssi_dbm < -80 || w.theoretical_goodput_mbps < 50.0)
        .unwrap_or(false);
    let gw_idle_opt = probe.hops.first().and_then(|h| h.idle_avg_ms);
    let has_dns_bad = probe.dns_audits.iter().any(|d| d.source == "SystemConfigured" && (!d.reachable || d.timeout_count > 0));
    let (s2_st, s2_sum, s2_badge) = if has_dns_bad || probe.ipv6_health.has_stale_zombie_prefix {
        ("bad", "DNS 或 IPv6 前缀异常，打开网页与入会前易先卡 2~3 秒", "首包卡顿风险".to_string())
    } else if let Some(ref bw) = probe.bandwidth {
        let best_dl = bw.wan_ipv4_dl_peak_mbps.max(bw.wan_ipv6_dl_peak_mbps);
        if best_dl <= 1.0 {
            ("warn", "外网测速受阻，无法验证满载排队抖动表现", "待验证".to_string())
        } else if bw.bufferbloat_delta_ms <= 30.0 {
            ("good", "就算满速下载，打游戏与视频会议依然顺滑不卡", format!("{} 级 (+{:.0}ms)", bw.bufferbloat_grade, bw.bufferbloat_delta_ms))
        } else {
            ("warn", "满速下载时游戏延迟会明显跳高，建议开路由 QoS", format!("{} 级 (+{:.0}ms)", bw.bufferbloat_grade, bw.bufferbloat_delta_ms))
        }
    } else if probe.lan_health.periodic_awdl_spike_detected {
        ("warn", "检测到隔空投送定期切频，云游戏偶有微小跳帧", "隔空投送毛刺".to_string())
    } else if let Some(gw_idle) = gw_idle_opt {
        ("good", "内网跳点低延迟零丢包，实时语音会议很稳", format!("内网 {:.1}ms", gw_idle))
    } else if severe_wifi_drop {
        ("bad", "Wi-Fi 信号过弱引发严重丢包，网关延迟已无法稳定测出，游戏与会议必卡顿", "无线严重丢包".to_string())
    } else if probe.hops.iter().any(|h| h.idle_avg_ms.is_some()) {
        ("warn", "本地网关未响应 ICMP 探测，无法测出首跳延迟", "网关未回Ping".to_string())
    } else {
        ("warn", "防火墙屏蔽了 ICMP Ping，无法实测内网基础跳点延迟", "ICMP 已屏蔽".to_string())
    };

    // Scene 3: Whole-Home Wi-Fi Signal
    let (s3_st, s3_sum, s3_badge) = if let Some(ref w) = wifi.connected {
        let has_cci = wifi.co_channel_conflicts.iter().any(|c| c.severity == "critical");
        if has_cci {
            ("bad", "旁边有强信号路由同频对撞，正在大量浪费无线带宽", format!("Ch{} 强冲突", w.channel))
        } else if w.rssi_dbm < -75 {
            ("bad", "当前位置无线信号过弱（<-75dBm），极易降速断流，建议靠近路由或加 Mesh", format!("{} · {}dBm", w.band, w.rssi_dbm))
        } else if w.band == "2.4GHz" || w.rssi_dbm < -72 {
            ("warn", "当前处于 2.4G 或弱信号边缘，建议连 5G 或使用走位测速", format!("{} · {}dBm", w.band, w.rssi_dbm))
        } else {
            ("good", "当前位置信号饱满、无强同频干扰（支持手机走位测死角）", format!("{} · {}dBm", w.wifi_gen, w.rssi_dbm))
        }
    } else {
        ("good", "当前主机走有线连接（拿手机打开本页可测全屋各房间 Wi-Fi）", "有线主用".to_string())
    };

    // Scene 4: Privacy, Proxy & NAT Traversal
    let is_symmetric = is_symmetric_nat(&probe.nat.stun_nat_type);
    let is_stun_blocked = is_stun_blocked(&probe.nat.stun_nat_type);
    let (s4_st, s4_sum, s4_badge) = if host.proxy.dual_proxy_conflict {
        ("warn", "代理软件系统代理与 TUN 双重叠加，容易分流冲突", "代理双开冲突".to_string())
    } else if probe.pmtu.has_pmtud_blackhole_risk {
        ("warn", "Path MTU 偏小，部分加密网站或 VPN 长连接可能断流", format!("MTU {}", probe.pmtu.ipv4_pmtu.unwrap_or(0)))
    } else if is_symmetric {
        if probe.ipv6_health.native_v6_reachable {
            ("warn", "IPv4 为对称型 NAT4 穿透受阻，但原生 IPv6 已通可用于直连", "NAT4 + IPv6".to_string())
        } else {
            ("bad", "对称型 NAT4 且无公网 IPv6，游戏联机与 NAS 远程直连受阻", "对称型 NAT4".to_string())
        }
    } else if is_stun_blocked {
        ("warn", "防火墙拦截 UDP 穿透探测，P2P 联机与端口映射可能受限", "STUN 被屏蔽".to_string())
    } else if probe.ipv6_health.native_v6_reachable {
        let cone_confirmed = probe.nat.stun_nat_type.contains("Endpoint-Independent")
            || probe.nat.stun_nat_type.contains("Full Cone")
            || probe.nat.stun_nat_type.contains("Restricted");
        if cone_confirmed {
            ("good", "原生 IPv6 已通且支持锥形穿透，NAS 远程与联机很友好", format!("NAT×{} + IPv6", probe.nat.nat_layers))
        } else {
            ("good", "原生 IPv6 已打通，远程访问与直连优先走 IPv6 即可", format!("NAT×{} + IPv6", probe.nat.nat_layers))
        }
    } else if !probe.nat.isp_is_cgnat && probe.nat.nat_layers <= 1 {
        ("good", "单层公网 IPv4 直通，游戏联机与端口映射极佳", "公网单层 NAT".to_string())
    } else {
        ("warn", "仅 IPv4 出口且存在多层/CGNAT 转换，联机受阻可排查光猫改桥接", format!("NAT×{}", probe.nat.nat_layers))
    };

    let scenes = vec![
        SceneSummary {
            id: "streaming".to_string(),
            icon: "🎬".to_string(),
            title: "4K 观影与高速下载".to_string(),
            status: s1_st.to_string(),
            summary: s1_sum.to_string(),
            metric_badge: s1_badge,
        },
        SceneSummary {
            id: "gaming".to_string(),
            icon: "🎮".to_string(),
            title: "游戏与视频会议".to_string(),
            status: s2_st.to_string(),
            summary: s2_sum.to_string(),
            metric_badge: s2_badge,
        },
        SceneSummary {
            id: "wifi".to_string(),
            icon: "📶".to_string(),
            title: "Wi-Fi 信号与抗干扰".to_string(),
            status: s3_st.to_string(),
            summary: s3_sum.to_string(),
            metric_badge: s3_badge,
        },
        SceneSummary {
            id: "security".to_string(),
            icon: "🛡️".to_string(),
            title: "分流健康与远程联机".to_string(),
            status: s4_st.to_string(),
            summary: s4_sum.to_string(),
            metric_badge: s4_badge,
        },
    ];

    (headline, scenes)
}

/// Compare previous snapshot with current snapshot for Before/After closed-loop feedback!
pub fn compute_before_after_diff(prev: &FullSnapshot, curr: &FullSnapshot) -> BeforeAfterDiff {
    let best_dl = |s: &FullSnapshot| -> Option<f64> {
        s.active_probe
            .bandwidth
            .as_ref()
            .map(|b| b.wan_ipv4_dl_peak_mbps.max(b.wan_ipv6_dl_peak_mbps))
    };
    let bloat = |s: &FullSnapshot| -> Option<f64> {
        s.active_probe.bandwidth.as_ref().map(|b| b.bufferbloat_delta_ms)
    };

    let cross_mode_skip_l4 = prev.mode == "deep" && curr.mode == "quick";
    let prev_issues: Vec<String> = prev
        .findings
        .iter()
        .filter(|f| f.severity == "critical" || f.severity == "warning")
        .filter(|f| !(cross_mode_skip_l4 && (f.layer == "L4" || f.id == "L1-01B")))
        .map(|f| f.plain_title.clone())
        .collect();
    let curr_issues: Vec<String> = curr
        .findings
        .iter()
        .filter(|f| f.severity == "critical" || f.severity == "warning")
        .map(|f| f.plain_title.clone())
        .collect();

    let resolved_titles = prev_issues
        .iter()
        .filter(|t| !curr_issues.contains(t))
        .cloned()
        .collect();
    let new_titles = curr_issues
        .iter()
        .filter(|t| !prev_issues.contains(t))
        .cloned()
        .collect();

    BeforeAfterDiff {
        prev_timestamp: prev.timestamp.clone(),
        score_delta: curr.health_score as i32 - prev.health_score as i32,
        dl_before_mbps: best_dl(prev),
        dl_after_mbps: best_dl(curr),
        bloat_before_ms: bloat(prev),
        bloat_after_ms: bloat(curr),
        resolved_titles,
        new_titles,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::oui::*;
    use crate::platform::windows::parse_netsh_wlan_interface;
    use crate::prober::dns_audit::build_dns_query_packet;
    use crate::prober::lan_discovery::extract_mdns_readable_hint;
    use crate::prober::stun::parse_stun_binding_response;
    use crate::topology::fingerprints::classify_http_fingerprint;

    #[test]
    fn test_mac_physical_clustering_across_virtual_bssids() {
        assert!(are_macs_same_physical_device("02:11:22:33:44:5c", "02:11:22:33:44:5f"));
        assert!(are_macs_same_physical_device("02:11:22:33:44:5c", "06:11:22:33:44:5e"));
        assert!(are_macs_same_physical_device("02:aa:bb:cc:dd:18", "0e:aa:bb:cc:dd:1a"));
        assert!(!are_macs_same_physical_device("02:11:22:33:44:5c", "02:11:22:99:88:7c"));
    }

    #[test]
    fn test_dfs_detection_for_160mhz_unii1() {
        assert!(is_dfs_affected("5GHz", 40, 160));
        assert!(!is_dfs_affected("5GHz", 40, 80));
        assert!(!is_dfs_affected("5GHz", 149, 80));
    }

    #[test]
    fn test_stun_xor_mapped_address_decoder() {
        let tx = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let cookie = 0x2112_A442u32.to_be_bytes();
        let xport = (50000u16 ^ 0x2112).to_be_bytes();
        let xip = [1 ^ cookie[0], 2 ^ cookie[1], 3 ^ cookie[2], 4 ^ cookie[3]];
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&[0x01, 0x01, 0x00, 0x0c]);
        pkt.extend_from_slice(&cookie);
        pkt.extend_from_slice(&tx);
        pkt.extend_from_slice(&[0x00, 0x20, 0x00, 0x08, 0x00, 0x01]);
        pkt.extend_from_slice(&xport);
        pkt.extend_from_slice(&xip);

        let parsed = parse_stun_binding_response(&pkt, &tx).expect("valid STUN response");
        assert_eq!(parsed.to_string(), "1.2.3.4:50000");
    }

    #[test]
    fn test_dns_packet_builder_and_english_windows_parser() {
        let pkt = build_dns_query_packet(0x1234, "qq.com", 1);
        assert_eq!(&pkt[0..2], &[0x12, 0x34]);
        assert_eq!(pkt.len(), 24);

        let sample_win = "    SSID                   : Office_5G\n    BSSID                  : 02:11:22:33:44:5f\n    Radio type             : 802.11ax\n    Authentication         : WPA3-Personal\n    Channel                : 40\n    Receive rate (Mbps)    : 2402\n    Transmit rate (Mbps)   : 2402\n    Signal                 : 92%\n";
        let conn = parse_netsh_wlan_interface(sample_win).expect("parsed en win wlan");
        assert_eq!(conn.ssid, "Office_5G");
        assert_eq!(conn.wifi_gen, "Wi-Fi 6");
        assert_eq!(conn.channel, 40);
    }

    #[test]
    fn test_chinese_windows_netsh_wlan_parser() {
        let sample_cn = "    名称                   : WLAN\n    SSID                   : Home_5G\n    AP BSSID               : 02:aa:bb:cc:dd:18\n    无线电类型             : 802.11ax\n    身份验证               : WPA2-个人\n    信道                   : 149\n    接收速率(Mbps)         : 1201\n    传输速率 (Mbps)        : 1201\n    信号                   : 88%\n";
        let conn = parse_netsh_wlan_interface(sample_cn).expect("parsed cn win wlan");
        assert_eq!(conn.ssid, "Home_5G");
        assert_eq!(conn.bssid, "02:aa:bb:cc:dd:18");
        assert_eq!(conn.channel, 149);
        assert_eq!(conn.rx_phy_mbps, Some(1201.0));
        assert_eq!(conn.tx_phy_mbps, Some(1201.0));
        assert_eq!(conn.rssi_dbm, -56);
    }

    #[test]
    fn test_multi_vendor_http_fingerprints() {
        let huawei = classify_http_fingerprint("nginx", "<title>华为路由器AX3 Pro</title>hilink").unwrap();
        assert_eq!(huawei.brand, "Huawei / Honor");

        let asus = classify_http_fingerprint("httpd", "<title>ASUS Wireless Router</title>aimesh").unwrap();
        assert_eq!(asus.brand, "ASUS");

        let openwrt = classify_http_fingerprint("uhttpd", "<title>LuCI - OpenWrt</title>").unwrap();
        assert_eq!(openwrt.brand, "OpenWrt");

        let syno = classify_http_fingerprint("nginx", "<title>Synology DiskStation</title>").unwrap();
        assert_eq!(syno.brand, "Synology");

        let ct = classify_http_fingerprint("", "<html><title>天翼网关</title></html>").unwrap();
        assert_eq!(ct.brand, "China Telecom");
    }

    #[test]
    fn test_mdns_hint_extractor() {
        let mut fake_pkt = vec![0u8; 12];
        fake_pkt.extend_from_slice(b"\x13Example-Workstation\x05local\x00");
        let hint = extract_mdns_readable_hint(&fake_pkt).expect("should extract hostname");
        assert_eq!(hint, "Example-Workstation");
    }

    #[test]
    fn test_before_after_diff_and_scene_summary() {
        let host = HostStackInfo {
            hostname: "test".into(),
            os: "Linux".into(),
            arch: "x86_64".into(),
            kernel: "6.8".into(),
            interfaces: vec![],
            routes_v4: vec![],
            routes_v6: vec![],
            dns_servers: vec![],
            proxy: ProxyState::default(),
            ipv6_sysctl: Ipv6SysctlState::default(),
            container_bridges: 0,
        };
        let wifi = WifiEnvironment::default();
        let probe = ActiveProbeReport::default();

        let (headline, scenes) = build_user_friendly_summary(95, &host, &wifi, &probe, &[]);
        assert_eq!(scenes.len(), 4);
        assert!(headline.contains("极佳"));

        let base = FullSnapshot {
            timestamp: "t1".into(),
            mode: "deep".into(),
            health_score: 65,
            health_grade: "C".into(),
            headline_verdict: "".into(),
            scenes: vec![],
            previous_comparison: None,
            history: vec![],
            host: host.clone(),
            wifi: wifi.clone(),
            neighbors: vec![],
            topology: TopologyGraph::default(),
            active_probe: probe.clone(),
            findings: vec![DiagnosticFinding {
                id: "L1-01B".into(),
                layer: "L1".into(),
                severity: "critical".into(),
                title: "t".into(),
                plain_title: "网线卡百兆".into(),
                evidence: "".into(),
                mechanism: "".into(),
                recommendation: "".into(),
                plain_steps: vec![],
            }],
            room_records: vec![],
        };
        let mut after = base.clone();
        after.timestamp = "t2".into();
        after.health_score = 94;
        after.findings.clear();

        let diff = compute_before_after_diff(&base, &after);
        assert_eq!(diff.score_delta, 29);
        assert_eq!(diff.resolved_titles, vec!["网线卡百兆".to_string()]);
        assert!(diff.new_titles.is_empty());
    }

    #[test]
    fn test_extract_html_title_multibyte_unicode_no_panic() {
        use crate::topology::fingerprints::extract_html_title;
        // U+0130 'İ' expands from 2 bytes to 3 bytes under to_lowercase(); must not panic!
        let html = "<html><head><!-- İİİİİ --><TITLE>Router İ Panel</TITLE></head></html>";
        let title = extract_html_title(html).expect("should safely extract title");
        assert_eq!(title, "Router İ Panel");
    }

    #[test]
    fn test_windows_ping_and_pmtu_parsers() {
        use crate::prober::pmtu::parse_ping_received_count;
        use crate::prober::traceroute::parse_ping_output;

        let win_en = "\r\nPinging 223.5.5.5 with 32 bytes of data:\r\nReply from 223.5.5.5: bytes=32 time=14ms TTL=56\r\nReply from 223.5.5.5: bytes=32 time<1ms TTL=56\r\nPackets: Sent = 2, Received = 2, Lost = 0 (0% loss),\r\n";
        let (min_v, avg_v, _, loss) = parse_ping_output(win_en).expect("en win ping");
        assert_eq!(min_v, 0.5);
        assert_eq!(avg_v, 7.25);
        assert_eq!(loss, 0.0);
        assert_eq!(parse_ping_received_count(win_en), Some(2));

        let win_cn = "\r\n正在 Ping 223.5.5.5 具有 32 字节的数据:\r\n来自 223.5.5.5 的回复: 字节=32 时间=12ms TTL=56\r\n来自 223.5.5.5 的回复: 字节=32 时间=16ms TTL=56\r\n数据包: 已发送 = 2，已接收 = 2，丢失 = 0 (0% 丢失)，\r\n";
        let (min_cn, avg_cn, _, loss_cn) = parse_ping_output(win_cn).expect("cn win ping");
        assert_eq!(min_cn, 12.0);
        assert_eq!(avg_cn, 14.0);
        assert_eq!(loss_cn, 0.0);
        assert_eq!(parse_ping_received_count(win_cn), Some(2));
    }

    #[test]
    fn test_macos_netstat_no_mac_column_alignment() {
        use crate::platform::macos::parse_macos_netstat_stats;
        let sample = "Name  Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll\nutun0 1380  <Link#18>                          100     0     524288       80     0     123456     0\nen0   1500  <Link#6>    02:00:00:11:22:33      500     2    1048576      400     1     654321     0\n";
        let map = parse_macos_netstat_stats(sample);
        let (ib, ob, errs) = map.get("utun0").unwrap();
        assert_eq!(*ib, 524288);
        assert_eq!(*ob, 123456);
        assert_eq!(errs.rx_errors, 0);
        assert_eq!(errs.tx_errors, 0);
        let (_, _, en0_errs) = map.get("en0").unwrap();
        assert_eq!(en0_errs.rx_errors, 2);
        assert_eq!(en0_errs.tx_errors, 1);
    }

    #[test]
    fn test_stun_diagnostics_contract_real_strings() {
        let host = HostStackInfo {
            hostname: "h".into(), os: "Linux".into(), arch: "x86_64".into(), kernel: "6.8".into(),
            interfaces: vec![], routes_v4: vec![], routes_v6: vec![], dns_servers: vec![],
            proxy: ProxyState::default(), ipv6_sysctl: Ipv6SysctlState::default(), container_bridges: 0,
        };
        let wifi = WifiEnvironment::default();
        let mut probe = ActiveProbeReport::default();
        probe.nat.stun_nat_type = "Address/Port-Dependent (NAT4 对称型, P2P直连受限)".to_string();
        let (_, _, f1) = evaluate_diagnostics(&host, &wifi, &[], &probe);
        assert!(f1.iter().any(|f| f.id == "L3-05B"));

        probe.nat.stun_nat_type = "UDP 3478 阻断或超时".to_string();
        let (_, _, f2) = evaluate_diagnostics(&host, &wifi, &[], &probe);
        assert!(f2.iter().any(|f| f.id == "L3-05C"));
    }

    #[test]
    fn test_dns_mixed_compression_pointer_and_rcode() {
        use crate::prober::dns_audit::parse_dns_a_records;
        // DNS Header (12B) + QNAME (2 a 0) + QTYPE(1) + QCLASS(1) + Answer NAME (label \x01x + ptr \xc0\x0c) + A 1.2.3.4
        let mut pkt = vec![0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0];
        pkt.extend_from_slice(&[1, b'a', 0, 0, 1, 0, 1]); // query
        pkt.extend_from_slice(&[1, b'x', 0xC0, 0x0C]); // mixed label + pointer!
        pkt.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        let ips = parse_dns_a_records(&pkt, 1);
        assert_eq!(ips, vec!["1.2.3.4".to_string()]);
    }
}
