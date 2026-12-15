# nezha-agent-zig

nezha 监控面板（[nezhahq/nezha](https://github.com/nezhahq/nezha)）agent 的 Zig 重写版（MVP）。
对照官方 Go agent v2.3.5 的协议行为实现，可连上 nezha dashboard v2 完成注册、
状态上报与任务交互。

## 当前状态

已实现（Linux x86_64，纯 Zig 0.16，无 libc 依赖）：

- **gRPC over HTTP/2 客户端**（h2c 明文）：手写帧协议、流多路复用、流控、
  PING/GOAWAY/CONTINUATION、HPACK 完整解码（静态/动态表 + 霍夫曼）与
  从不索引字面量编码。协议消息 protobuf 编解码手写。
- **三个核心 RPC + IOStream**：`ReportSystemInfo2`（一元）、`RequestTask`（常驻客户端流，接收任务）、
  `ReportSystemState`（每秒双向流上报）、`IOStream`（终端数据桥接）。
  认证走 `client-uuid`/`client-secret` 元数据头。
- **TLS（--tls / --insecure-tls）**：vendor 了 std TLS 客户端并打补丁加入 ALPN "h2"
  （gRPC over TLS 必需，std 原生不支持）。验证模式加载系统 CA，insecure 模式跳过校验。
- **域名解析**：IP 字面量直接连接；域名优先查 /etc/hosts；配置了 `dns` 时使用
  内置 UDP 解析器（A + AAAA 并发查询、多服务器回退、2s 超时），否则回退
  `std.Io.net.HostName.lookup`（系统 resolv.conf）。TCP 连接按解析结果逐个尝试。
- **Web 终端**：type=8 (terminal_grpc) 任务 → IOStream 双向流桥接 PTY；
  自实现 Linux PTY（fork/setsid/TIOCSCTTY + TIOCSWINSZ resize），30s keepalive 空帧，
  attach 帧与输入/resize 帧协议与 Go agent 一致。
- **系统采集**（/proc 直读，栈缓冲热路径）：CPU 占用、内存/swap、磁盘总量/用量、
  网络流量与速率、负载、TCP/UDP 连接数、进程数、uptime、内核版本、CPU 型号、
  虚拟化检测（DMI）。
- **任务执行**：type=4 命令任务（/bin/sh -c，捕获 stdout+stderr 上限 64KB）；
  keepalive 心跳回应；其余类型回复不支持。
- **监控任务**：type=1 HTTP-GET（状态码 2xx/3xx 判定成功 + 总耗时）、
  type=2 ICMP-Ping（5 次取平均 RTT；优先非 root 的 ICMP datagram socket——需
  sysctl `net.ipv4.ping_group_range` 覆盖进程组，回退 raw socket 需 root/CAP_NET_RAW）、
  type=3 TCP-Ping（连接耗时）。
- **GeoIP**：Cloudflare /cdn-cgi/trace 端点（4 个备选）获取 v4/v6 出口 IP，
  ReportGeoIP 上报，双栈失败回退空 IP（面板使用连接地址）。
- **温度采集**（config temperature: true）：/sys/class/hwmon（tempN_input+label）
  回退 /sys/class/thermal，按名称排序，State.temperatures 上报。
- **GPU 采集**（config gpu: true）：nvidia-smi -q -x XML（利用率+显存+型号）与
  rocm-smi -u --json（利用率+型号）；State.gpu/State_GPUs 与 Host.gpu 型号列表。
- **NAT 内网穿透**（type=9）：TaskNAT{StreamID, Host} → IOStream attach → 桥接本地
  TCP 服务，支持半关闭排空（30s）与 30s keepalive。
- **FM 网页文件管理器**（type=11）：NZFN/NZTD/NERR/NZUP 二进制帧协议——列目录
  （不可读回退 $HOME）、下载（NZTD 头 + 原始分块）、上传（收满 size 回 NZUP）。
- **FsTransfer**（type=20）：NZTD/NZTU/NZTC/NZTO/NZTE 帧协议分块上传/下载（1MiB
  分块、100MiB 上限、sha256 校验、if_match 前置、临时文件原子落盘）。
- **MCP 文件/执行**：type=15 exec（argv/env/cwd/stdin/超时/输出截断，进程组 kill）、
  type=16 fs.list（隐藏项/5000 上限）、type=17 fs.read（offset/length/base64/sha256）、
  type=18 fs.write（base64/utf8、mode、create_dirs、if_match_sha256 前置校验）、
  type=19 fs.delete（递归计数、根路径拒绝）。
- **重连**：连接断开/面板重启后 10s 自动重连并重新注册。
- **配置热重载**：TaskTypeReportConfig（12）/ ApplyConfig（13）/ ServerTransferApply（14）——
  面板可读取当前配置 JSON、推送变更（10s 延迟生效、后到取代先到、save-first 崩溃安全）；
  服务器转移流程支持 32 位 base62 client_secret 轮换（强制 TLS 明文拒绝）。
- **自更新**：TaskTypeUpgrade（6，面板强制更新）+ 自动更新循环（GitHub / Gitee / AtomGit，
  国家码 cn 随机走镜像；semver 比对 → 下载 nezha-agent_{os}_{arch}.zip → 解压原子替换自身 →
  exit(1) 由服务管理器重启；/tmp stat 文件协调多实例并发更新）。
- **命令任务强化**：sh -c 独立会话（进程组），2 小时超时 kill 整组（对齐 Go agent），
  非零退出回执附 exit status，超时回执附任务执行超时。
- **HTTP-GET 强化**：仅支持 http/https；HTTPS 成功时回执上报证书签发者 CN 与到期时间
  （Issuer.CommonName|NotAfter，与 Go agent 一致）；下载类请求跟随 302 跳转。
- **GeoIP 强化**：custom_ip_api 自定义端点、use_ipv6_country_code、IP 未变化跳过上报、
  失败退避（多次失败后 fallback 连接 IP）。
- **监控强化**：磁盘按真实文件系统分区汇总（fstype 过滤 + kubelet 挂载点跳过 + 设备去重，
  allowlist 覆盖）；网卡默认排除列表（lo/tun/docker/veth/br-/vmbr/vnet/kube/Meta/
  tailscale/fw/tap）+ nic_allowlist；platform/platform_version 读 /etc/os-release；
  每 10 分钟重报一次 Host 静态信息（GPU/磁盘刷新）。
- **CLI**：`-c/--config` 指定配置路径；`service <install/uninstall/start/stop/restart>`
  自动识别 systemd / OpenRC 并安装启停；`edit` 交互式修改网卡/分区白名单、DNS、UUID。
- **交叉编译就绪**：`zig build -Dtarget=aarch64-linux-musl` 等即可产出其他架构静态二进制。

## 性能

| 指标 | Go agent 2.3.5 | nezha-agent-zig |
| --- | ---: | ---: |
| linux-amd64 二进制（ReleaseSmall） | ~8.5 MB | **~845 KB** |
| 常驻 RSS | ~17 MB | **~1-3 MB** |
| 线程数 | 9 | 3 |

## 构建 / 运行

```sh
zig build -Doptimize=ReleaseSmall -Dversion=0.2.0
zig build test   # 60+ 单元测试

# 方式一：命令行参数
./zig-out/bin/nezha-agent-zig -s <dashboard地址:端口> -p <agent_secret_key> --uuid <服务器uuid>

# 方式二：config.yml（可执行文件同目录，首次运行自动生成 uuid 并写回；
#         -c/--config 可指定其他路径）
#   server / client_secret / uuid / tls / insecure_tls / gpu / temperature /
#   report_delay / disable_command_execute / disable_nat / disable_send_query /
#   ip_report_period / custom_ip_api / nic_allowlist / hard_drive_partition_allowlist /
#   dns / skip_connection_count / skip_procs_count / disable_auto_update /
#   disable_force_update / use_ipv6_country_code / use_gitee_to_upgrade /
#   use_atomgit_to_upgrade / self_update_period ...
# 环境变量（NZ_* 前缀，优先级高于配置文件）：NZ_SERVER / NZ_CLIENT_SECRET /
#   NZ_UUID / NZ_TLS / NZ_INSECURE_TLS

# 子命令（Go agent 同款）：
#   nezha-agent-zig service <install/uninstall/start/stop/restart>
#   nezha-agent-zig edit
```

交叉编译（静态二进制，产物在 dist/，附 SHA256SUMS）。注意 amd64 必须
`-Dcpu=baseline`——Zig 指定 target 时默认沿用本机 CPU 特性，直接编译出的
二进制在老 CPU 上会 SIGILL（实测 exit 132）：

```sh
for t in "x86_64-linux-musl:amd64" "aarch64-linux-musl:arm64" "arm-linux-musleabihf:armv7"; do
  zig build -Doptimize=ReleaseSmall -Dversion=0.2.0 -Dtarget="${t%%:*}" -Dcpu=baseline
  cp zig-out/bin/nezha-agent-zig dist/nezha-agent-zig-linux-"${t##*:}"
done
```

服务化：`./nezha-agent-zig service install`（自动识别 systemd/OpenRC，写入服务单元
并启用；`service start/stop/restart/uninstall` 控制启停与卸载）。也可手动用
`ExecStart=/opt/nezha/nezha`（config.yml 同目录自动读取）；Alpine/OpenRC 已实测
在 Alpine 容器（OpenRC PODMAN 变体）中常驻运行。

## 代码结构

| 文件 | 内容 |
| --- | --- |
| `src/compat.zig` | Zig 0.16 适配层：Threaded Io 实例、Mutex/带超时 Condition（futex）、linux socket/文件 syscall 封装、hosts/DNS 解析与 TCP 连接 |
| `src/dns.zig` | 内置 UDP DNS 解析器（A/AAAA、压缩指针、多服务器、超时） |
| `src/pb.zig` | protobuf wire format 读写 |
| `src/proto.zig` | nezha 协议消息（proto/nezha.proto 对应） |
| `src/hpack.zig` + `src/hpack_tables.zig` | HPACK 编解码（表数据由 python-hpack 生成，RFC 测试向量校验） |
| `src/h2.zig` | 最小 HTTP/2 客户端连接（读线程 + 互斥写） |
| `src/grpc.zig` | gRPC 消息封装与调用抽象 |
| `src/monitor.zig` | /proc 采集 |
| `src/agent.zig` | 会话编排（注册、上报流、任务流、命令执行、重连、配置热重载、自更新调度） |
| `src/update.zig` | 自更新（GitHub/Gitee/AtomGit 发版检索、zip 解压、原子替换、stat 文件协调） |
| `src/commands.zig` | `service`（systemd/OpenRC）与 `edit` 子命令 |

## 尚未实现（对照 Go agent）

- Windows/macOS/BSD 支持（当前为 Linux 专用；采集层深度依赖 /proc、/sys）
- 配置 `dns` 为空时 Go agent 使用内置公共 DNS 列表，本版回退系统解析器
  （需要固定公共 DNS 时在 config.yml 的 `dns` 中显式配置）
- `edit` 子命令为简化版（Go 用 survey 交互式多选，本版为逐项输入）
- `disable_auto_update` 默认值与 Go 相反（Go 默认开启自动更新）。本版默认关闭：
  zig 版版本号（0.2.0）与官方发版（v2.3.5+）独立序列，开启后会用官方 Go 二进制
  替换自身。确需对齐面板"自动更新"语义时在 config.yml 显式设置
  `disable_auto_update: false` 即可（更新源为 nezhahq/agent 官方发版）。

## 已知坑

- Go 的任务类型枚举以 `_ = iota` 开头，值从 1 开始——对齐面板时踩过 off-by-one。
- IOStream 上所有消息必须包成 `IOStreamData{data}` protobuf，裸帧会被面板以
  grpc-status 13 拒绝。
- std 的 packed struct 若字段名与类型同名（如 `O.ACCMODE`），匿名初始化会报
  "no field named"，需用 `@bitCast` 绕过。

## 验证方式

本地 nezha dashboard v2.3.12（单端口 8008，h2c）实测：

1. agent 注册成功，面板 API 可见服务器与完整 Host 信息
2. 每秒 State 流正常上报（CPU/内存/网络/负载等实时数据）
3. 面板下发的任务（终端探测 type=7）正确往返
4. 面板下发任务（type=8 terminal_grpc 带 StreamID）正确推送到 agent
5. 杀掉面板后 agent 按 10s 周期重试，面板恢复后自动重新注册
6. 2 分钟以上 soak：RSS 稳定在 ~1.1MB，无泄漏增长
7. **浏览器实测 Web SSH**：/dashboard/terminal 打开 xterm 终端，显示真实 bash 提示符，
   执行 `echo hello-from-zig-agent && uname -r && date` 输出正确回传
8. **TLS 实测**：dashboard 开 8443 HTTPS（自签证书），agent 以
   `-s localhost:8443 --insecure-tls` 连接成功（DNS 解析 + ALPN h2 握手 + 注册上报）
9. **服务监控实测**：面板下发 HTTP-GET/ICMP/TCP 三类任务，全部执行成功并以
   UP 状态入库（HTTP 2.19ms / ICMP 0.034ms / TCP 0.095ms）
10. **GeoIP 实测**：agent 上报出口 IP 45.202.199.109，面板解析国家码 hk
11. **NAT 实测**：面板 NAT 配置（zig-nat.local → 127.0.0.1:9999），curl 带 Host 访问
    8008 端口，请求经面板→agent 桥接至目标服务并返回 NAT-RELAY-OK，完整回路验证
12. **config.yml 实测**：可执行目录无 config.yml 时以旗标启动正常；配置解析含列表
    字段；NZ_* 环境变量覆盖优先
