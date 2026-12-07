# 🛰️ NetScope

**跨三平台全栈（L1–L7）网络自动拓扑测绘与质量诊断工具**

[![CI (Linux / macOS / Windows)](https://github.com/seaskyx2/netscope/actions/workflows/ci.yml/badge.svg)](https://github.com/seaskyx2/netscope/actions/workflows/ci.yml)
[![Latest Release](https://img.shields.io/github/v/release/seaskyx2/netscope)](https://github.com/seaskyx2/netscope/releases/latest)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-blue)](#%E4%B8%89%E6%80%8E%E4%B9%88%E7%94%A8%E4%B8%89%E5%B9%B3%E5%8F%B0%E4%BF%9D%E5%A7%86%E7%BA%A7%E4%B8%8A%E6%89%8B%E6%8C%87%E5%8D%97)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **不止给你一个“网速数字”**：普通测速软件只告诉你“下载 92 Mbps”，但 **NetScope** 会自动画清你当前的网络物理拓扑，从网线物理层（L1）、无线空口/漫游（L1–L2）、路由/NAT/IPv6（L3）、排队拥塞 Bufferbloat（L4）到 DNS/代理（L7）逐层排查，直接指出**到底是哪一根网线、哪一台路由器、哪条配置卡住了脖子**。

---

## 一、适用什么环境？（适用 / 降级 / 不适用边界）

### ✅ 强烈适用场景
1. **家庭宽带与多路由 Mesh 排障**：
   - 千兆宽带莫名卡在 90–99 Mbps（抓网线 8 芯断芯降百兆 / 光猫插错百兆口）；
   - 一级主路由 + 二级子路由/AP 环境（区分有线/无线 Mesh 回程、同品牌多 BSSID 自动聚类、识别“近在眼前却连着远处路由”的漫游粘滞）；
   - 全屋多房间 Wi-Fi 死角定位（配合手机浏览器零安装走位测速）。
2. **极客与复杂网络环境**：
   - 双栈 IPv4/IPv6（抓取光猫重拨后遗留“幽灵失效 IPv6 前缀”导致的网页先卡 2~3 秒问题）；
   - 系统代理 + TUN 虚拟网卡双开冲突、FakeIP（`198.18.0.0/15`）识别、WireGuard/隧道导致的 Path MTU 黑洞探测；
   - Docker 宿主机开启 `forwarding=1` 后 `accept_ra` 吞掉默认 IPv6 路由；
   - P2P / NAS 远程访问 / 主机游戏联机（RFC 5780 双源 STUN 鉴定 NAT1~NAT4 对称型穿透障碍）。
3. **HomeLab / NAS / 轻服务器常驻健康面板**：
   - 二进制体积仅约 **3~6 MB**、常驻内存仅约 **6~15 MB RSS**，可直接常驻在 Linux 小主机或 NAS 上作为家庭网络医生。
4. **合租房 / 宿舍 / 酒店 Wi-Fi 排雷**：
   - 快速查清是否被上级二级路由限速、2.4GHz 邻频严重撞包、首选 DNS 死链阻塞、或前端存在多层 CGNAT。

### ⚠️ 受限环境下的诚实降级
- **企业网 / 校园网严苛防火墙（全禁 ICMP Ping、禁 UDP 3478 STUN）**：
  - NetScope 遵循 **“绝不编造猜测数值”** 原则：被防火墙拦截的路径延迟、PMTU、NAT 类型会明确标注 `未知 / 禁Ping / 受限`，并提示防火墙降级说明；本地网口协商速率、ARP/IP 冲突、Wi-Fi 信号强度与同频干扰、DNS 健康度等依然可准确检测。
- **手机 / 平板（iOS / Android）**：
  - 受限于手机浏览器沙盒权限，手机端本身无法读取底层 Wi-Fi BSSID 与原始 ICMP，**需配合同一局域网下运行 NetScope 的电脑/Linux/NAS 主控端**：用手机浏览器打开主控端页面，即可直接完成「全屋多房间走位内网测速」与查看完整诊断报告。

### ❌ 不适用场景（工具红线）
- **不做跨公网扫描或入侵渗透**：仅剖析本机路由可达的局域网基础设施与出口路径，不扫描他人公网资产。
- **不会自动篡改你的系统或路由器配置**：全部探测与诊断均为只读、无破坏性；修复方案会以清晰步骤展示，由你自己决定并动手调整，改完可一键复测对比效果。

---

## 二、操作系统支持与权限矩阵

| 平台 | 运行要求 | 可采能力 | 备注 / 可选增强 |
| :--- | :--- | :--- | :--- |
| **Windows 10 / 11** (64位) | 下载即用，无需管理员权限 | 网卡速率/IP、路由表、中英文 `netsh` Wi-Fi、中英文 `ping`/PMTU、`tracert`、DNS/STUN/HTTP 测速 | 中文与英文系统输出均已适配 UTF-8 解析 |
| **macOS** (Apple Silicon & Intel) | 下载即用，无需 `sudo` | `ifconfig`/`netstat`/代理与 `awdl0` 切频毛刺、Wi-Fi 参数、DNS/STUN/HTTP 测速 | 首次运行如遇未签名提示需移除隔离属性；系统「定位服务」授权后可读取 Wi-Fi BSSID |
| **Linux** (Ubuntu / Debian / CentOS / NAS) | 下载即用，普通用户即可运行 | 完整 `sysfs`/`ip`/`ethtool`、ARP/NDP、`tracepath`/`traceroute`、免 `sudo` Wi-Fi 缓存/`nmcli` | 若需要强触发周围 Wi-Fi 主动重扫或测超低间隔 ICMP，可用 root 或配置非交互 `iw` 权限 |
| **iOS / Android 手机** | 无需安装 App | 浏览器访问局域网 NetScope 页面做 **全屋走位内网测速** + 查看 **一键诊断/专业报告** | 需与运行 NetScope 的电脑/NAS 连在同一个路由器/局域网下 |

---

## 三、怎么用？（三平台保姆级上手指南）

### 第 1 步：下载对应平台安装包（零依赖，解压即用）

前往 **[GitHub Latest Release](https://github.com/seaskyx2/netscope/releases/latest)** 下载：
* **Windows (64位)**：`netscope-<版本>-windows-x86_64.zip`（已静态链接 CRT，无需装 VC++ 运行库）
* **macOS (M1/M2/M3/M4 芯片)**：`netscope-v*-macos-arm64.tar.gz`
* **macOS (Intel 芯片)**：`netscope-v*-macos-x86_64.tar.gz`
* **Linux (x86_64)**：`netscope-v*-linux-x86_64.tar.gz`（`musl` 纯静态链接，不挑发行版或 glibc 版本）

---

### 第 2 步：启动方式

#### 🪟 Windows
解压 `.zip` 后，在文件夹地址栏输入 `powershell`（或 `cmd`）回车打开终端：
```powershell
# 启动「一键诊断 + 专业模式」网页控制台（推荐）
.\netscope.exe serve

# 或者直接在终端跑一次诊断（quick ~3秒 / deep ~18秒含网速与抗卡顿测试）
.\netscope.exe scan
.\netscope.exe scan --deep
```

#### 🍎 macOS
解压 `.tar.gz` 后打开「终端」进入解压目录：
```bash
# 首次运行如提示“无法验证开发者”，先解除隔离属性：
xattr -d com.apple.quarantine ./netscope

# 启动网页控制台（默认 http://127.0.0.1:8097）
./netscope serve
```

#### 🐧 Linux / NAS
```bash
tar -xzf netscope-*.tar.gz && cd netscope-*
./netscope serve
```

---

### 第 3 步：打开浏览器（`http://127.0.0.1:8097`）怎么看？

#### 模式 A：✨ 一键诊断（面向所有家庭与办公用户）
1. 打开页面默认进入 **一键诊断**：自动跑一次 **⚡ 3 秒快速体检**（不占宽带），给出 **0~100 健康分** 和 **一句大白话总结论**。
2. 点击 **🚀 一键全能测速体检（18 秒）**：实测 **IPv4/IPv6 下载峰值、上传峰值、逐秒稳定性曲线、近端 AP 与主路由内网分段对比**，以及最重要的 **满载抗卡顿评级（Bufferbloat `A+`~`F`）**。
3. 看懂 **4 大生活场景卡**（4K 观影与下载 / 游戏与视频会议 / Wi-Fi 信号与抗干扰 / 分流健康与远程联机）和下方 **照做即可的维修步骤**（纯科普参考会自动折叠不打扰）。
4. 拔插完网线或调好路由器后，点击 **「✅ 我已处理完 ➔ 立刻复测对比效果」**，自动生成 **Before / After 对比战报**（显示涨了多少分、网速涨了多少、消除了哪些故障）。

#### 模式 B：🔬 专业模式（面向网工、NAS 玩家与极客）
右上角一键切换至 **🔬 专业模式**：
1. **首屏 OSI 五层健康灯带（L1 / L2 / L3 / L4 / L7）+ 核心异常横幅**：不用切页，第一眼就能看穿哪一层亮红灯或黄灯；点击任一灯带直接跳转对应底层台账。
2. **全参数交互拓扑图**：按 WAN ➔ 上级光猫/路由 ➔ 主路由 ➔ Mesh 子节点 ➔ 本机 ➔ 有线直连/终端分组自动分层绘制，**点击任意节点（如「局域网活跃终端组」）可在下方展开完整设备表格与参数**，支持导出高清 SVG 拓扑图与完整 JSON。
3. **底层全量数据台账（7 大按需折叠抽屉）**：逐跳 5Hz 满载矩阵、全部 ARP 邻居台账、网卡 MTU/累计流量/IPv6 逐源探活、无线 MCS/NSS/全量 BSSID 频谱、IPv4&IPv6 路由表、DNS 审计、STUN/代理进程/内核态审计。

#### 📱 手机全屋多房间走位测速（排查“哪个房间网慢”）
默认情况下服务只监听本机回环 `127.0.0.1:8097` 保证安全。需要用手机测各个房间 Wi-Fi 时，加上 `--bind` 参数开放局域网监听：
```bash
# 让同局域网设备都能访问控制面板
./netscope serve --bind 0.0.0.0:8097 --data-dir ./data
```
1. 启动后在电脑端界面点击 **「📋 复制地址到手机浏览器测死角」**（或手机浏览器直接访问 `http://<运行NetScope的电脑局域网IP>:8097`）。
2. 拿着手机走到 **客厅、主卧、次卧、卫生间**，选好标签点击 **「🚀 开始当前点位内网压测」**，约 9 秒测出该房间与主机之间的真实下行、上行、双向全双工并发对称度与空口抖动，自动生成全屋覆盖排行榜。

---

## 四、进阶用法（CLI 参数与 Linux 常驻部署）

### 常用命令行参数
| 命令 | 作用 |
| :--- | :--- |
| `netscope serve` | 启动常驻 Web / PWA 服务（默认监听 `127.0.0.1:8097`，每 5 分钟静默更新一次快速基线；手动跑完深度测速后自动保护 30 分钟不被静默巡检覆盖） |
| `netscope serve --bind 0.0.0.0:8097 --data-dir /var/lib/netscope` | 指定监听地址与持久化目录（保存历史趋势、最新快照与房间测速记录） |
| `netscope scan` | 命令行执行一次快速扫描并打印文本报告 |
| `netscope scan --deep` | 命令行执行一次完整压测（含带宽曲线与逐跳满载延迟矩阵） |
| `netscope scan --deep --json` | 输出完整结构化 JSON，方便对接监控脚本 |
| `netscope simulate` | 运行内置 7 大陌生复杂网络环境仿真器与反编造一致性审计 |

### 可选：挂载已知设备名称映射表
如果你希望拓扑图和设备表里把某些 MAC/IP 显示成自定义中文名字（如“客厅电视”“NAS”），可新建一个 `known.toml`：
```toml
[[device]]
ip = "192.168.1.50"
mac = "02:00:00:00:00:10"
label = "客厅电视"
```
启动时带上环境变量即可生效：`NETSCOPE_KNOWN_TOML=./known.toml ./netscope serve`

### 可选：Linux 部署为 `systemd` 常驻后台服务
```ini
[Unit]
Description=NetScope L1-L7 Network Topology & Quality Diagnostic Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/var/lib/netscope
ExecStart=/usr/local/bin/netscope serve --bind 127.0.0.1:8097 --data-dir /var/lib/netscope
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```
> 若局域网有反向代理（如 Nginx 挂载 HTTPS TLS），可保持监听 `127.0.0.1:8097` 并由反代对外暴露局域网 HTTPS。

---

## 五、常见问题（FAQ）

* **Q1：为什么默认监听 `127.0.0.1:8097`，而不是直接 `0.0.0.0`？**
  * 安全默认原则。Web 服务暴露了本机所有网卡、内网设备和当前公网出口信息，默认只限本机访问，需要手机走位测速时再显式 `--bind` 开启局域网访问。同时引擎已内置 **Host 头白名单校验（防 DNS Rebinding）**、**CSRF 防护（`Sec-Fetch-Site` + `Origin`）** 以及 **上传流量/输入边界保护**。
* **Q2：我的 Mac 运行后看不到周边路由器 SSID / BSSID，怎么回事？**
  * 现代 macOS 系统隐私策略要求获取 Wi-Fi SSID/BSSID 必须先开启「系统设置 ➔ 隐私与安全性 ➔ 定位服务」对终端应用的授权。未授权时 NetScope 仍可正常工作，仅部分 Wi-Fi 射频字段显示为默认/空。
* **Q3：运行过程会往任何云端服务器上传我的家庭网络数据吗？**
  * **绝不上传**。没有任何遥测或账号系统；历史快照与房间测速数据全部以 `0700` 权限目录保存在本地 `--data-dir`。唯一出外网的流量仅是向公共 STUN/DNS/CDN 节点做测速与路径探测。
* **Q4：企业网里很多跳点显示 `未知` / `禁Ping` 是 Bug 吗？**
  * 不是 Bug，是刻意设计。当防火墙丢弃 ICMP 或拦截 UDP 3478 时，NetScope 拒绝猜数或填假默认值，以免误导排障决策。

---

## 六、从源码自行构建与更多文档

```bash
git clone https://github.com/seaskyx2/netscope.git
cd netscope
cargo test
cargo build --release
```

* 产品规格说明书：[docs/PRODUCT_SPEC.md](docs/PRODUCT_SPEC.md)
* 发布前多视角安全与代码审计报告：[docs/AUDIT_REPORT_v1.0.0.md](docs/AUDIT_REPORT_v1.0.0.md)
* 开源协议：[MIT License](LICENSE)
