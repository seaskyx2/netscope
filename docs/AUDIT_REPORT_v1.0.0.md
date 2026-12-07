# NetScope v1.0.0 发布前代码与安全审计报告（Full Code Audit）

- **审计模式**：三视角并行只读审计（`whitebox-security-scan` + `adversarial-review` + `review-agent`）+ 全量缺陷清零 + 回归测试验证
- **覆盖范围**：全部 Rust 源码（`Cargo.toml`、`src/**/*.rs`）、Web 前端（`src/web/index.html`）与产品文档（`docs/PRODUCT_SPEC.md`、`README.md`）
- **最终发版裁决**：**✅ SHIP**（全部阻断级问题已修复，已补充 5 项回归单元测试与 7 场景仿真校验并全部通过）

---

## 一、核心阻断问题定位与修复矩阵

| 严重度 | 发现来源 | 问题定位 | 根因与危害 | 已实施修复 |
| :--- | :--- | :--- | :--- | :--- |
| **P0 / High** | 白盒安全 | `simulator.rs`, `diagnostics/mod.rs`, `linux.rs`, `macos.rs`, `PRODUCT_SPEC.md` | 仓库中残留个人家用 BSSID/MAC、公网 IP、SSID、主机名与本地路径 | 全部替换为 RFC 5737 / IEEE 文档保留段；移除硬编码私有设备映射路径，改为仅读取环境变量 `NETSCOPE_KNOWN_TOML` |
| **P0 / Critical** | 对抗 + 缺陷 | `platform/windows.rs`, `traceroute.rs`, `pmtu.rs` | Windows 仅采集适配器列表而路由/IP/DNS/代理为空，中文 `netsh` 无 UTF-8 转换，`ping` 无法解析 `time=14ms`/`time<1ms`/`时间=14ms` 与 `Received =`/`已接收 =`，导致 Windows 全链路失效 | 通过 UTF-8 PowerShell 统一采集 IP/Route/DNS/代理并标识主网关；`netsh` 前执行 `chcp 65001`；重写 `parse_ping_output` 与 `parse_ping_received_count` 兼容中英文 Windows |
| **P0 / Critical** | 对抗 + 缺陷 | `prober/bandwidth.rs` (`saturate_http_upload`) | 仅检查 `timeout(...).is_ok()` 而不校验 HTTP 2xx 响应，非 Linux 断网/4xx 快速失败时会狂刷软件计数器输出数万 Mbps 假上行速度 | 严格要求 `Ok(Ok(resp)) if resp.status().is_success()` 才计数，错误分支退避 80ms |
| **P0 / Critical** | 对抗 + 缺陷 | `prober/stun.rs` vs `diagnostics/mod.rs` | STUN 返回 `"Address/Port-Dependent (NAT4...)"` 与 `"UDP 3478 阻断或超时"`，而规则引擎仅匹配 `"Symmetric"` / `"Blocked"`，导致核心规则在真实网络下不触发 | 统一 STUN 返回文案关键标识并抽出 `is_symmetric_nat` / `is_stun_blocked` 契约函数，补充真实返回字符串回归测试 |
| **P0 / Medium** | 三视角共识 | `topology/fingerprints.rs` (`extract_html_title`) | 使用 `html.to_lowercase()` 的字节索引切片原字符串 `html[gt..e]`，遇到小写变长字符（如 `İ` U+0130）直接触发 UTF-8 越界 Panic | 改用 `html.to_ascii_lowercase()` 并配合 `.get(gt..e)`；客户端禁用重定向且对首页 HTML (256KB) 与静态资源 (4MB) 实行流式限额读取防止 OOM |
| **P1 / High** | 白盒安全 | `web/mod.rs`, `web/index.html` | 本地监听服务无 `Host` 校验（易被 DNS Rebinding 窃密）与 `POST` CSRF 防护（恶意网页可静默触发深度压测）；`esc()` 漏转义单引号 | 新增 `security_guard_middleware`（`Host` 防重绑定白名单 + `Sec-Fetch-Site` / `Origin` 校验）；`esc()` 补全 `&#39;` |
| **P1 / High** | 对抗 + 缺陷 | `traceroute.rs`, `pmtu.rs`, `platform/linux.rs` | 非 root 用户执行 `ping -i < 0.2` 与 `sudo -n iw` 静默失败；无 `traceroute` 时无法追踪跳点 | Linux/macOS 自动钳位安全 `ping` 间隔（`0.2s`/`0.1s`）并带入 `--` 参数终止符；无 `traceroute` 回退 `tracepath`；Linux Wi-Fi 按无 sudo `iw` ➔ `nmcli` ➔ `sudo` 优雅降级 |
| **P1 / High** | 对抗 + 白盒 | `web/mod.rs`, `main.rs`, `platform/mod.rs` | JSON 持久化非原子写与并发写竞态；`get_snapshot` 缺双检锁；`post_scan` 缺 `try_lock`；`run_cmd` 超时未杀子进程；`lan_up` 无流限额 | `persist_state` 持 `persist_lock` 原子写入 `.tmp` + `rename`；`run_cmd` 启用 `.kill_on_drop(true)`；`lan_up` 限 128MB/15s；`post_room` 限长度与数值范围 |
| **P2 / Medium** | 对抗 + 缺陷 | `platform/macos.rs`, `prober/dns_audit.rs`, `prober/bandwidth.rs` | macOS `netstat -ibn` 无 MAC 列左移把 `utun` 字节误报错包；Wi-Fi 接口硬编码 `en1`；DNS 漏判 `RCODE` 与混合指针；公网测速关闭 TLS 校验证书且仅 IPv4 绑定 `.resolve` | macOS 反向列解析 + `networksetup` 动态识别 Wi-Fi；DNS 校验 `QR=1 && RCODE=0` 与混合指针；移除公网测速 `danger_accept_invalid_certs(true)` 并配置防内网 SSRF 重定向策略 |

---

## 二、验证覆盖

* **单元测试 & 回归测试**：全部新增回归测试覆盖 Unicode Title Panic 防护、Windows 中英文 `ping`/PMTU 解析、macOS 无 MAC `netstat` 列对齐、STUN 真实返回值契约、DNS 混合压缩指针与 `RCODE` 解析。
* **7 大陌生复杂环境仿真审计**：`netscope simulate` 全部通过一致性与反编造审计（0 异常）。
* **跨三平台自动 CI/Release**：已配置 `.github/workflows/ci.yml` 与 `.github/workflows/release.yml` 在每次提交与发版时自动于 `ubuntu`、`macos`、`windows` 三平台编译验证并打包无外部运行时依赖的二进制包。
