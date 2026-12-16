# nezha-agent-zig

[哪吒监控](https://github.com/nezhahq/nezha) agent 的 Zig 重写版（纯 Zig 0.16，静态链接，无 libc 依赖）。
协议行为对齐官方 Go agent（v2.3.5+），可连接 nezha dashboard v2 完成注册、状态上报、
监控/命令任务、Web 终端、NAT 穿透、文件管理、MCP 与配置热重载。

## 特性

### 协议与连接

- **gRPC over HTTP/2**：手写 HTTP/2 帧层（流多路复用、流控、PING/GOAWAY/CONTINUATION）、
  HPACK 编解码（静态/动态表 + 霍夫曼）、protobuf wire format 编解码；连接与流带引用计数，
  单流发送串行化，接收窗口按消费补偿，流槽位随 `Call` 释放复用。
- **TLS**：`--tls` 校验证书（加载系统 CA，支持 DNS 名与 IP SAN），`--insecure-tls` 跳过
  证书与主机名校验；内置 vendored std TLS 客户端并补充 ALPN `h2`（gRPC over TLS 必需）。
- **核心 RPC**：`ReportSystemInfo2`（一元）、`RequestTask`（常驻任务流）、
  `ReportSystemState`（双向状态流）、`ReportGeoIP`、`IOStream`（终端/NAT/FM 数据桥接）。
  认证元数据：`client-uuid` / `client-secret`。
- **DNS 解析**：IP 字面量直连；域名按 `/etc/hosts` → `config.dns`（内置 UDP 解析器，
  A + AAAA 并发查询、压缩指针、多服务器回退、2s 超时）→ 系统解析器（`resolv.conf`）
  顺序解析，TCP 连接逐个地址尝试。

### 采集与上报

- **系统状态**（/proc 直读）：CPU 占用、内存/swap、磁盘总量与用量、网络流量与速率、
  负载、TCP/UDP 连接数、进程数、uptime、内核版本、CPU 型号、虚拟化检测（DMI）。
- **磁盘与网卡**：按真实文件系统分区汇总（fstype 过滤、kubelet 挂载点跳过、设备去重、
  `hard_drive_partition_allowlist` 覆盖）；默认排除 lo/tun/docker/veth/br-/vmbr/vnet/
  kube/Meta/tailscale/fw/tap，支持 `nic_allowlist`；platform/platform_version 读取
  `/etc/os-release`；每 10 分钟重报 Host 静态信息。
- **温度**（`temperature: true`）：`/sys/class/hwmon` 回退 `/sys/class/thermal`，按名称排序。
- **GPU**（`gpu: true`）：`nvidia-smi -q -x` 与 `rocm-smi -u --json`，上报利用率/显存/型号。
- **GeoIP**：Cloudflare `/cdn-cgi/trace`（4 个备选）获取 v4/v6 出口 IP；支持
  `custom_ip_api`、`use_ipv6_country_code`，IP 未变化跳过上报，失败退避后 fallback 连接 IP。

### 任务能力

- **命令任务**（type=4）：`/bin/sh -c` 独立会话/进程组，2 小时超时 kill 整组，
  输出上限 64KB，非零退出/超时回执对齐 Go agent。
- **监控任务**：type=1 HTTP-GET（仅 http/https，默认校验证书，HTTPS 成功上报
  证书 Issuer CN 与 NotAfter，2xx/3xx 判成功）、type=2 ICMP-Ping（5 次平均 RTT，
  支持 IPv4/IPv6，datagram socket 优先、raw 回退，整体 20s 超时）、
  type=3 TCP-Ping（`host:port` / `[v6]:port`，10s 连接超时）。
- **Web 终端**（type=8）：IOStream 双向流桥接 Linux PTY（fork/setsid/TIOCSCTTY +
  TIOCSWINSZ resize），30s keepalive，attach/输入/resize 帧对齐 Go agent。
- **NAT 穿透**（type=9）：`TaskNAT{StreamID, Host}` → IOStream → 桥接本地 TCP，
  半关闭排空（30s）与 30s keepalive。
- **FM 文件管理器**（type=11）：v2 带帧协议（NZHI 协商、NZL2 分页列表、NZDC/NZDE 下载）
  并兼容旧协议（NZFN/NZTD/NERR/NZUP），1MiB 整片下载、上传失败先排空剩余 body。
- **FsTransfer**（type=20）：NZTD/NZTU/NZTC/NZTO/NZTE 分块传输，1MiB 分块、100MiB 上限、
  sha256 校验、if_match 前置、临时文件原子落盘。
- **MCP 文件/执行**（type=15–19）：exec（独立进程组、环境变量白名单、300s/1MiB 上限）、
  fs.list/read/write/delete（绝对路径与根目录校验、FIFO/符号链接拒绝、原子写入并保留原权限、
  if_match_sha256 前置校验、Lstat 语义与 link_target）。
- **任务门禁**：`disable_command_execute` 拒绝终端/exec/fs/FM/FsTransfer；
  `disable_send_query` 拒绝 HTTP/ICMP/TCP 监控；`disable_nat` 拒绝 NAT 任务。
- **重连**：连接断开/面板重启后 10s 自动重连并重新注册；任务流空闲不再超时断开，
  任务在独立线程执行不阻塞收流，连接关闭前统一取消并等待所有长会话线程。

### 配置与更新

- **配置**：YAML（`config.yml`，可执行文件同目录或 `-c/--config` 指定）与 `NZ_*`
  环境变量（优先级更高）；支持行内/块列表、flow map、引号转义、注释、CRLF、YAML 布尔；
  首次运行自动生成 UUID 并写回；保存使用 0600 权限 + fsync。
- **配置热重载**：`ReportConfig`（12）/ `ApplyConfig`（13）/ `ServerTransferApply`（14）。
  远程推送 10s 延迟生效、后到取代先到、save-first 崩溃安全；远程配置强制校验连接三要素
  （server/client_secret/uuid），普通 ApplyConfig 拒绝轮换 secret 且不打断 transfer；
  transfer 要求 32 位 base62 secret 且强制 TLS。
- **自更新**：面板强制更新（type=6）与自动更新循环（`disable_auto_update` 默认开启，
  周期 `self_update_period` 或随机 1440–2880 分钟）。更新源为
  **本仓库 GitHub Releases**（`zoutern/nezha-zig-agent`），按架构下载
  `nezha-agent-zig-linux-{amd64,arm64,armv7}`，用同 release 的 `SHA256SUMS` 校验
  sha256 并检查 ELF 魔数后原子替换自身（`/tmp` stat 文件协调多实例并发更新）。
- **CLI**：`-c/--config`、`-s/--server`、`-p/--password`、`--uuid`、`--tls`、
  `--insecure-tls`、`--report-delay`、`--debug`、`-v/--version`、`-h/--help`；
  子命令 `service <install/uninstall/start/stop/restart>`（自动识别 systemd/OpenRC）
  与 `edit`（交互式修改网卡/分区白名单、DNS、UUID、GPU/温度）。

## 性能

| 指标 | Go agent 2.3.5 | nezha-agent-zig |
| --- | ---: | ---: |
| linux-amd64 二进制（ReleaseSmall） | ~8.5 MB | **~857 KB** |
| 常驻 RSS | ~17 MB | **~1–3 MB** |
| 线程数 | 9 | 3–6 |

## 构建与运行

需要 Zig **0.16.0**。

```sh
zig build -Doptimize=ReleaseSmall -Dversion=0.2.0 -Dcpu=baseline
zig build test
```

> 指定 `-Dtarget` 时必须加 `-Dcpu=baseline`，否则会沿用本机 CPU 特性，在旧 CPU 上触发
> `Illegal instruction`（SIGILL）。

### 运行

```sh
# 方式一：命令行参数
./zig-out/bin/nezha-agent-zig -s <dashboard地址:端口> -p <agent_secret_key> --uuid <服务器uuid>

# 方式二：config.yml（默认读取可执行文件同目录，或 -c 指定）
./zig-out/bin/nezha-agent-zig -c /etc/nezha/config.yml

# 子命令
./zig-out/bin/nezha-agent-zig service install     # systemd / OpenRC 自动识别
./zig-out/bin/nezha-agent-zig edit                # 交互式配置
```

### 配置示例

```yaml
server: nezha.example.com:443
client_secret: "your-agent-secret"
uuid: 550e8400-e29b-41d4-a716-446655440000
tls: true
insecure_tls: false
debug: false
report_delay: 3
gpu: false
temperature: false
dns: ["1.1.1.1", "8.8.8.8:53"]
custom_ip_api: ["https://api.ip.sb/ip"]
nic_allowlist: {eth0: true}
hard_drive_partition_allowlist:
  - /dev/sda1
disable_command_execute: false
disable_nat: false
disable_send_query: false
disable_auto_update: false
self_update_period: 0
ip_report_period: 1800
```

环境变量（优先级高于配置文件）：`NZ_SERVER`、`NZ_CLIENT_SECRET`、`NZ_UUID`、
`NZ_TLS`、`NZ_INSECURE_TLS` 及 `NZ_<配置字段大写>`（如 `NZ_DNS`、`NZ_NIC_ALLOWLIST`）。

### 交叉编译

```sh
for t in "x86_64-linux-musl:amd64" "aarch64-linux-musl:arm64" "arm-linux-musleabihf:armv7"; do
  zig build -Doptimize=ReleaseSmall -Dversion=0.2.0 -Dtarget="${t%%:*}" -Dcpu=baseline
  cp zig-out/bin/nezha-agent-zig dist/nezha-agent-zig-linux-"${t##*:}"
done
(cd dist && sha256sum nezha-agent-zig-linux-* > SHA256SUMS)
```

## 发布流程（GitHub Actions）

工作流：`.github/workflows/release.yml`

- **触发**：推送 `v*` tag，或手动 `workflow_dispatch`（填写 tag，如 `v0.2.0`）。
- **构建矩阵**：`x86_64-linux-musl` / `aarch64-linux-musl` / `arm-linux-musleabihf`，
  均使用 `-Doptimize=ReleaseSmall -Dcpu=baseline`，Zig 0.16.0 官方 tarball 做 sha256 校验后安装。
- **产物**：`nezha-agent-zig-linux-amd64`、`nezha-agent-zig-linux-arm64`、
  `nezha-agent-zig-linux-armv7`、`SHA256SUMS`。
- **Release**：自动创建或更新对应 tag 的 GitHub Release（已存在时 `--clobber` 覆盖资产），
  发布后的资产即为 agent 自更新源。

发版步骤：

```sh
git tag v0.2.1
git push origin v0.2.1
```

## 代码结构

| 文件 | 内容 |
| --- | --- |
| `src/main.zig` | 入口、CLI 解析、配置加载与覆盖 |
| `src/agent.zig` | 会话编排（注册、状态/任务流、命令执行、重连、热重载、自更新调度） |
| `src/config.zig` | 配置模型、YAML/JSON 解析与序列化、校验、保存 |
| `src/compat.zig` | Zig 0.16 适配层：Threaded Io、Mutex/Condition（futex）、socket/文件 syscall、hosts/DNS/TCP |
| `src/dns.zig` | 内置 UDP DNS 解析器（A/AAAA、压缩指针、多服务器、超时、无锁快照） |
| `src/h2.zig` | HTTP/2 客户端连接（读线程 + 互斥写 + 流控） |
| `src/grpc.zig` | gRPC 消息帧与调用封装 |
| `src/hpack.zig` + `src/hpack_tables.zig` | HPACK 编解码与静态表 |
| `src/pb.zig` | protobuf wire format 读写 |
| `src/proto.zig` | nezha 协议消息定义 |
| `src/tls_client.zig` | vendored std TLS 客户端（增加 ALPN `h2`） |
| `src/monitor.zig` | /proc 系统采集与分区/网卡处理 |
| `src/sensors.zig` | 温度与 GPU 采集 |
| `src/ping.zig` | ICMP/ICMPv6 ping（datagram 优先、raw 回退、总体超时） |
| `src/http.zig` | 极简 HTTP/1.1 客户端（明文 + TLS，用于 GeoIP/HTTP-GET/更新） |
| `src/geoip.zig` | 出口 IP 探测与 GeoIP 上报辅助 |
| `src/pty.zig` | Linux PTY（fork/setsid/TIOCSCTTY/ioctl） |
| `src/nat.zig` | NAT 穿透会话 |
| `src/fm.zig` | 网页文件管理器协议 |
| `src/mcp.zig` | MCP exec/fs.* 与 FsTransfer |
| `src/update.zig` | 自更新（GitHub Releases、SHA256SUMS 校验、原子替换、stat 协调） |
| `src/commands.zig` | `service` 与 `edit` 子命令 |
| `src/log.zig` | 日志输出 |

## 已知差异与限制

- 仅支持 Linux（采集层依赖 `/proc`、`/sys`）。
- `config.dns` 为空时回退系统解析器，而 Go agent 使用内置公共 DNS 列表；需要固定
  DNS 时在配置中显式填写 `dns`。
- `edit` 子命令为简化版逐项输入（Go 为 survey 交互式多选）。
- 自更新只使用本仓库 GitHub Releases；`use_gitee_to_upgrade` / `use_atomgit_to_upgrade`
  仅为兼容 Go 配置字段保留，不再影响更新源。
- `disable_auto_update` 默认 `false`（与 Go agent 一致）；如需关闭自动更新请显式设为 `true`。
- 面板按 `Host.Version >= v2.1.0` 判断 agent 是否支持 MCP；Zig 版上报
  `2.1.0-zig-<真实版本>` 以通过能力门槛，自更新仍按真实版本与 Release 比较。

## 验证记录

已在真实 nezha dashboard（v2.3.x，TLS 443）与容器测试机上验证：

- 注册、Host/State 上报、GeoIP 上报（国家码识别）与在线会话持续更新。
- TLS 证书校验连接、10s 断线重连。
- Web 终端（xterm 真实 bash 交互）、NAT 穿透回路、HTTP-GET/ICMP/TCP 监控任务。
- 配置解析（列表/map/引号/注释/环境变量覆盖）与热重载。
- 自更新端到端：v0.1.0 二进制从 GitHub Release v0.2.0 下载、SHA256SUMS 校验并
  成功替换自身，替换后 sha256 与 Release 资产一致。
- 2026-12 修复批次后回归：本地 dashboard v2.12.1 上验证注册/状态/GeoIP/Web 终端/FM v2+旧协议/
  ReportConfig/ApplyConfig 热重载；生产面板 `nezha.wir.kdns.fr:443` 上两台容器测试机
  （Debian 13 / Alpine）TLS 校验连接、在线会话与状态上报持续正常。
- `zig build test`：78 项通过、1 项按环境跳过（本地无 dashboard 或未设置
  `NZ_TEST_SECRET`/`NZ_TEST_UUID` 时集成测试跳过）。
