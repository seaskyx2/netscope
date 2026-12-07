# NetScope — 跨三平台全栈 L1–L7 网络拓扑发现与质量诊断中心

基于 **Rust** 构建的零外部运行时依赖、跨三平台（**Linux / macOS / Windows**）单二进制网络拓扑发现、无线空口分析与全栈质量诊断引擎，自带一体化 **Web / 手机 PWA 控制台**（「✨ 一键诊断」与「🔬 专业模式」双视图）。

---

## 三平台下载即运行（Releases）

前往本仓库的 **[GitHub Releases](https://github.com/seaskyx2/netscope/releases)** 下载对应系统压缩包，解压即可直接运行，**无需安装 Rust、Python、Node.js 或任何动态库**：

| 平台 | 压缩包资产 | 架构与封装特性 |
| :--- | :--- | :--- |
| **macOS (Apple Silicon)** | `netscope-<version>-macos-arm64.tar.gz` | M1/M2/M3/M4 原生二进制 |
| **macOS (Intel)** | `netscope-<version>-macos-x86_64.tar.gz` | x86_64 原生二进制 |
| **Linux (通用 x86_64)** | `netscope-<version>-linux-x86_64.tar.gz` | `musl` 全静态链接 + `rustls`，零 glibc 依赖，Ubuntu/Debian/CentOS/NAS 直接运行 |
| **Windows (64位)** | `netscope-<version>-windows-x86_64.zip` | `+crt-static` 静态 CRT 编译，零 VC++ 运行库 DLL 依赖 |

> **macOS 首次运行提示**：未签名命令行工具如遇 Gatekeeper 拦截，可在解压目录执行 `xattr -d com.apple.quarantine ./netscope` 后运行；如需读取 Wi-Fi BSSID，请允许终端或系统定位权限。

---

## 快速上手

### 1. 启动 Web / 手机 PWA 双模式控制台（推荐）
```bash
# 默认仅监听本地回环（安全默认，防局域网未授权访问）
./netscope serve

# 如需手机扫码同局域网进行「全屋多房间走位测速」，可显式绑定到局域网 IP 或 0.0.0.0：
./netscope serve --bind 0.0.0.0:8097 --data-dir ./data
```
启动后浏览器打开 `http://127.0.0.1:8097`：
- **✨ 一键诊断模式**：0~100 健康评分、一句话白话总结论、4 张生活场景卡（4K 观影/游戏会议/Wi-Fi 信号/分流联机）、照做即可的维修步骤、改完一键复测 Before/After 对比。
- **🔬 专业模式**：OSI 五层健康雷达灯带、全参数交互 SVG 拓扑图（点击节点展开全部明细）、L1–L7 规则证据链、7 大底层全量数据折叠台账（逐跳 5Hz 满载矩阵 / 全邻居台账 / 网卡 MTU 流量 / 无线高级参数与全 BSSID 频谱 / IPv4&IPv6 路由表 / DNS 审计 / NAT&代理&内核栈审计）。

### 2. 命令行无头扫描 / 导出 / 仿真校验
```bash
# 快速无感体检（~3-5秒，不占宽带）
./netscope scan

# 全能深度体检（~18秒：含内外网分段对比、IPv4/IPv6 下载上传饱和压测、5Hz 逐跳 Bufferbloat）
./netscope scan --deep

# 导出完整结构化 JSON（便于监控脚本或自动化集成）
./netscope scan --deep --json

# 运行内置 7 大陌生复杂网络环境仿真器与一致性审计
./netscope simulate
```

---

## 核心能力（OSI L1–L7）

1. **无凭证自动拓扑还原**：跨品牌路由器/光猫 HTTP 指纹识别（小米/Redmi、华硕、TP-Link、华为、中兴、OpenWrt、爱快、Synology、运营商光猫等）、OUI + IEEE 本地管理位多 BSSID 物理聚类、Mesh 有线/无线回程推断。
2. **21+ 类顽疾精准定位与防误报**：
   - **L1 物理/射频**：百兆网线/端口退化识别、CRC/FCS 物理错包、2.5G EEE 提醒、同频 CCI / 2.4G 非正交邻频 ACI 干扰、弱信号告警、USB 3.0 近场底噪异常。
   - **L2 链路/漫游**：ARP IP 冲突、Wi-Fi 漫游粘滞（Sticky Client）、macOS `awdl0` 周期切频毛刺捕捉。
   - **L3 路由/双栈**：抗无线丢包防假阳性的 1 字节精度二分 **Path MTU** 探测、**IPv6 逐源前缀出站探活**（捕捉“幽灵失效前缀”）、Linux Docker `accept_ra` 路由丢失检测、**RFC 5780 双源 STUN NAT1~NAT4** 鉴权。
   - **L4/L7 传输与应用**：5Hz 逐跳同步采样 Bufferbloat 差分矩阵、逐秒下载速率曲线（识别突发令牌桶掉速）、原生 UDP DNS 超时/RCODE/FakeIP/AAAA 审计、系统代理 + TUN 双开冲突检测。
3. **数据诚实铁律**：所有缺失或被防火墙阻断的探测项一律显示 `未知 / 禁Ping / 受限`，绝不填充伪造默认值。

---

## 从源码自行构建

```bash
cargo test
cargo build --release
```

可选环境变量：
- `NETSCOPE_KNOWN_TOML=/path/to/known.toml`：可选挂载静态设备名称映射表（格式 `[[device]]` 含 `ip`/`mac`/`label`）。

---

## 安全与架构文档
- 产品规格说明书：[docs/PRODUCT_SPEC.md](docs/PRODUCT_SPEC.md)
- 发布前多视角安全与代码审计报告：[docs/AUDIT_REPORT_v1.0.0.md](docs/AUDIT_REPORT_v1.0.0.md)

## License
[MIT](LICENSE)
