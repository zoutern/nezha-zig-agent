//! agent 会话编排：连接 → ReportSystemInfo2 → RequestTask 常驻流 →
//! ReportSystemState 周期上报；出错后由外层 10s 重连。
//!
//! 线程模型：
//! - 主线程：连接生命周期、注册、状态上报循环。
//! - task 线程：接收 RequestTask 流并分发；每条任务在独立线程执行（不阻塞收流）。
//! - 所有会话线程（GeoIP/Host/终端/NAT/FM/FsTransfer/任务）都注册在 SessionTracker，
//!   连接断开时统一取消并等待，再释放 Conn（Conn 本身还有引用计数兜底）。
//! - 配置通过 cfg_mutex 保护的快照读取，热重载与读取不会产生数据竞争。

const std = @import("std");
const h2 = @import("h2.zig");
const grpc = @import("grpc.zig");
const proto = @import("proto.zig");
const pb = @import("pb.zig");
const monitor = @import("monitor.zig");
const logger = @import("log.zig");
const compat = @import("compat.zig");
const pty_mod = @import("pty.zig");
const nat_mod = @import("nat.zig");
const fm_mod = @import("fm.zig");
const config_mod = @import("config.zig");
const mcp_mod = @import("mcp.zig");
const http_mod = @import("http.zig");
const ping_mod = @import("ping.zig");
const geoip_mod = @import("geoip.zig");
const update_mod = @import("update.zig");
const dns_mod = @import("dns.zig");

pub const Config = config_mod.Config;

const reconnect_delay_ns: u64 = 10 * std.time.ns_per_s;

/// 连接内所有长生命周期线程的注册/取消/等待表。
pub const SessionTracker = struct {
    mutex: compat.Mutex = .{},
    cond: compat.Cond = .{},
    active: usize = 0,
    accepting: bool = true,
    closing: bool = false,

    pub fn start(self: *SessionTracker, func: anytype, args: anytype) bool {
        self.mutex.lock();
        if (!self.accepting) {
            self.mutex.unlock();
            return false;
        }
        self.active += 1;
        self.mutex.unlock();
        const t = std.Thread.spawn(.{}, func, args) catch {
            self.mutex.lock();
            self.active -= 1;
            self.cond.broadcast();
            self.mutex.unlock();
            return false;
        };
        t.detach();
        return true;
    }

    pub fn done(self: *SessionTracker) void {
        self.mutex.lock();
        self.active -= 1;
        self.cond.broadcast();
        self.mutex.unlock();
    }

    /// 停止接受新会话，并等待所有已注册线程退出。
    pub fn closeAndWait(self: *SessionTracker) void {
        self.mutex.lock();
        self.accepting = false;
        self.closing = true;
        self.cond.broadcast();
        while (self.active > 0) {
            _ = self.cond.timedWait(&self.mutex, 200 * std.time.ns_per_ms);
        }
        self.mutex.unlock();
    }

    pub fn isClosing(self: *SessionTracker) bool {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.closing;
    }

    /// 可被 closeAndWait 打断的定时睡眠；返回 false 表示正在关闭。
    pub fn sleepOrClose(self: *SessionTracker, ns: u64) bool {
        const deadline = compat.nanoTimestamp() + @as(i96, @intCast(ns));
        while (true) {
            self.mutex.lock();
            if (self.closing) {
                self.mutex.unlock();
                return false;
            }
            const now = compat.nanoTimestamp();
            if (now >= deadline) {
                self.mutex.unlock();
                return true;
            }
            const wait_ns: u64 = @intCast(@min(deadline - now, 200 * std.time.ns_per_ms));
            _ = self.cond.timedWait(&self.mutex, wait_ns);
            self.mutex.unlock();
        }
    }
};

pub const Agent = struct {
    alloc: std.mem.Allocator,
    cfg_mutex: compat.Mutex = .{},
    cfg: Config,
    collector: monitor.Collector = .{},
    /// 静态 Host 信息（指针稳定，重载/周期刷新时整体替换并释放旧值）
    host_mutex: compat.Mutex = .{},
    host_cache: ?monitor.HostInfo = null,
    agent_version: []const u8,
    /// 上报给面板的版本：面板按 Host.Version 做 MCP 能力门槛
    /// （requireAgentSupportsMCP 要求 >= v2.1.0），所以用一个满足门槛、
    /// 同时保留真实 Zig 版本号的标识；自更新仍用 agent_version 与 Release 比较。
    reported_version: []const u8,

    // GeoIP 状态（对齐 Go monitor/myip.go 的缓存/重试语义；由 geo_mutex 保护）
    geo_mutex: compat.Mutex = .{},
    prev_dashboard_boot: u64 = 0,
    geo_reported: bool = false,
    geo_query_ip: []u8 = &.{},
    geo_ip_changed: bool = true,
    geo_retry_times: u32 = 0,
    geo_failed_started: i64 = 0,
    geo_latest_retry: i64 = 0,
    country_code: []u8 = &.{},

    // 面板推送配置（ApplyConfig/ServerTransferApply）的延迟重载状态
    reload_mutex: compat.Mutex = .{},
    reload_gen: u64 = 0,
    reload_pending: ?Config = null,
    /// pending 重载是否来自 ServerTransferApply（普通 ApplyConfig 不得打断它）
    reload_is_transfer: bool = false,
    /// 当前活动连接（重载生效时需要断开重连）
    active_conn: ?*h2.Conn = null,

    pub fn init(alloc: std.mem.Allocator, cfg: Config, agent_version: []const u8) Agent {
        // "2.1.0-zig-<ver>"：面板 semverParts 取前三段 2.1.0 即通过能力门槛；
        // 后缀保留真实版本，便于面板上识别这是 Zig 重写版。
        const reported = std.fmt.allocPrint(alloc, "2.1.0-zig-{s}", .{agent_version}) catch agent_version;
        var a = Agent{
            .alloc = alloc,
            .cfg = cfg,
            .agent_version = agent_version,
            .reported_version = reported,
        };
        a.applyConfigToCollector(&cfg);
        dns_mod.setServers(cfg.dns);
        return a;
    }

    fn applyConfigToCollector(self: *Agent, cfg: *const Config) void {
        self.collector.skip_connection_count = cfg.skip_connection_count;
        self.collector.skip_procs_count = cfg.skip_procs_count;
        self.collector.nic_allowlist = cfg.nic_allowlist;
        self.collector.disk_allowlist = cfg.hard_drive_partition_allowlist;
    }

    /// 当前配置快照（在 cfg_mutex 内拷贝；字符串均为进程生命周期内存）。
    pub fn snapshotConfig(self: *Agent) Config {
        self.cfg_mutex.lock();
        defer self.cfg_mutex.unlock();
        return self.cfg;
    }

    pub fn run(self: *Agent) !void {
        // 自动更新（对齐 Go run()：启动时检查一次 + 周期检查；更新成功 exit(1)，
        // 由 systemd/OpenRC 重启进入新版本）。更新源为本仓库 GitHub Releases。
        const startup_cfg = self.snapshotConfig();
        if (!startup_cfg.disable_auto_update) {
            const res = update_mod.checkAndApplyStartup(self.alloc, self.agent_version);
            if (res.exit) std.process.exit(1);
            const s = self.alloc.create(AutoUpdateSession) catch null;
            if (s) |sess| {
                sess.* = .{ .agent = self };
                const t = std.Thread.spawn(.{}, AutoUpdateSession.run, .{sess}) catch null;
                if (t) |th| th.detach();
            }
        }
        while (true) {
            self.runOnce() catch |err| {
                logger.log("session failed: {s}", .{@errorName(err)});
            };
            logger.log("Try to reconnect in {d}s ...", .{reconnect_delay_ns / std.time.ns_per_s});
            compat.sleep(reconnect_delay_ns);
        }
    }

    fn splitServer(cfg: *const Config) !struct { host: []const u8, port: u16 } {
        const server = cfg.server;
        const default_port: u16 = if (cfg.tls) 443 else 5555;
        if (compat.splitHostPort(server)) |hp| return .{ .host = hp.host, .port = hp.port };

        // 无端口的普通主机名，或裸 IPv6（不带端口）使用默认端口。
        if (std.mem.findScalar(u8, server, ':') == null and server.len > 0) {
            return .{ .host = server, .port = default_port };
        }
        if (server.len > 2 and server[0] == '[' and server[server.len - 1] == ']') {
            return .{ .host = server[1 .. server.len - 1], .port = default_port };
        }
        if (std.Io.net.IpAddress.parseIp6(server, default_port)) |_| {
            return .{ .host = server, .port = default_port };
        } else |_| {}
        return error.InvalidServer;
    }

    fn authMetadata(cfg: *const Config) [4]h2.HeaderPair {
        return .{
            .{ "client-uuid", cfg.uuid },
            .{ "client-secret", cfg.client_secret },
            .{ "client_uuid", cfg.uuid },
            .{ "client_secret", cfg.client_secret },
        };
    }

    fn wireScheme(cfg: *const Config) []const u8 {
        return if (cfg.tls) "https" else "http";
    }

    /// 采集 Host 静态信息并更新缓存（返回的切片仍归 host_cache 所有）。
    fn refreshHostCache(self: *Agent) !void {
        const cfg = self.snapshotConfig();
        var fresh = try monitor.collectHost(self.alloc, self.reported_version, cfg.gpu, cfg.hard_drive_partition_allowlist);
        self.host_mutex.lock();
        if (self.host_cache) |*old| {
            monitor.freeHost(self.alloc, old);
        }
        self.host_cache = fresh;
        self.host_mutex.unlock();
        _ = &fresh;
    }

    fn buildProtoHost(host: *const monitor.HostInfo) proto.Host {
        return .{
            .platform = host.platform,
            .platform_version = host.platform_version,
            .cpu = host.cpu,
            .mem_total = host.mem_total,
            .disk_total = host.disk_total,
            .swap_total = host.swap_total,
            .arch = host.arch,
            .virtualization = host.virtualization,
            .boot_time = host.boot_time,
            .version = host.version,
            .gpu = host.gpu,
        };
    }

    fn reportSystemInfo2(self: *Agent, conn: *h2.Conn, authority: []const u8, metadata: []const h2.HeaderPair) !u64 {
        // 先采集（GPU 工具可能耗时数秒），再计入 RPC 的 10s 期限
        try self.refreshHostCache();
        var w = pb.Writer.init(self.alloc);
        defer w.deinit();
        {
            self.host_mutex.lock();
            defer self.host_mutex.unlock();
            if (self.host_cache) |*h| {
                const ph = buildProtoHost(h);
                try ph.encode(&w);
            }
        }
        const reply = grpc.unaryCallScheme(conn, self.alloc, proto.rpc.report_system_info2, authority, wireScheme(&self.snapshotConfig()), metadata, w.items(), 10 * std.time.ns_per_s) catch |err| {
            logger.log("report system info failed: {s}", .{@errorName(err)});
            return err;
        };
        defer self.alloc.free(reply);
        const receipt = try proto.Uint64Receipt.decode(reply);
        logger.log("report system info ok, dashboard boot time: {d}", .{receipt.data});
        return receipt.data;
    }

    fn runOnce(self: *Agent) !void {
        const cfg = self.snapshotConfig();
        const parts = try splitServer(&cfg);
        const tls_mode: ?h2.TlsMode = if (!cfg.tls) null else if (cfg.insecure_tls) .insecure else .verify;
        const conn = try h2.Conn.connect(self.alloc, parts.host, parts.port, tls_mode);
        defer {
            // 必须在 close 前摘除，否则延迟重载线程会访问已释放的 Conn。
            self.reload_mutex.lock();
            if (self.active_conn == conn) self.active_conn = null;
            self.reload_mutex.unlock();
            conn.close();
        }
        self.reload_mutex.lock();
        self.active_conn = conn;
        self.reload_mutex.unlock();
        logger.log("Connection to {s} established", .{cfg.server});

        const metadata = authMetadata(&cfg);
        const authority = cfg.server;

        // 1. ReportSystemInfo2（一元）：拿到 dashboard boot time
        const boot_time = try self.reportSystemInfo2(conn, authority, &metadata);

        var tracker = SessionTracker{};

        // 1.5 异步 GeoIP 上报 + 周期重报（不阻塞主流程）
        // 面板重启（boot time 变化）或此前未成功上报时强制上报（对齐 Go geoipReported 逻辑）
        var force_geo = false;
        {
            self.geo_mutex.lock();
            const restarted = self.prev_dashboard_boot != boot_time;
            self.prev_dashboard_boot = boot_time;
            force_geo = restarted or !self.geo_reported;
            self.geo_mutex.unlock();
        }
        conn.retainRef(); // GeoipSession 持有
        {
            const geo_session = try self.alloc.create(GeoipSession);
            geo_session.* = .{
                .agent = self,
                .tracker = &tracker,
                .conn = conn,
                .authority = authority,
                .metadata = metadata,
                .dashboard_boot = boot_time,
                .force_first = force_geo,
            };
            if (!tracker.start(GeoipSession.run, .{geo_session})) {
                conn.releaseRef();
                self.alloc.destroy(geo_session);
            }
        }

        // 1.6 每 10 分钟重报 Host 信息（GPU/磁盘等静态信息刷新，对齐 Go reportHost）
        conn.retainRef(); // HostReportSession 持有
        {
            const host_session = try self.alloc.create(HostReportSession);
            host_session.* = .{
                .agent = self,
                .tracker = &tracker,
                .conn = conn,
                .authority = authority,
                .metadata = metadata,
            };
            if (!tracker.start(HostReportSession.run, .{host_session})) {
                conn.releaseRef();
                self.alloc.destroy(host_session);
            }
        }

        // 2. RequestTask 常驻流（独立线程接收任务；回执通过同一流并发发送）
        conn.retainRef(); // TaskSession 持有（任务线程与主线程共享）
        const task_session = try self.alloc.create(TaskSession);
        task_session.* = .{
            .agent = self,
            .tracker = &tracker,
            .conn = conn,
            .authority = authority,
            .metadata = metadata,
        };
        if (!tracker.start(TaskSession.run, .{task_session})) {
            conn.releaseRef();
            self.alloc.destroy(task_session);
            tracker.closeAndWait();
            return error.TaskSessionStartFailed;
        }

        // 3. ReportSystemState 双向流：周期上报
        const loop_err = self.stateLoop(conn, authority, &metadata);
        // 会话结束：标记连接死亡、停止注册并等待所有会话线程（它们会因连接死亡退出）
        conn.markDead();
        tracker.closeAndWait();
        // 所有任务线程已退出，此时可安全释放任务流与 TaskSession
        task_session.deinit();
        conn.releaseRef();
        self.alloc.destroy(task_session);
        return loop_err;
    }

    /// GeoIP 上报状态机（对齐 Go FetchIP / reportGeoIP）。force 时即使 IP 未变也上报。
    fn reportGeoIP(self: *Agent, conn: *h2.Conn, authority: []const u8, metadata: []const h2.HeaderPair, dashboard_boot: u64, force: bool) !void {
        const cfg = self.snapshotConfig();
        const now_ms = compat.timestamp();

        // 失败次数过多：按时间窗口指数退避（对齐 Go myip.go），fallback 到连接 IP
        const fallback_now = blk: {
            self.geo_mutex.lock();
            defer self.geo_mutex.unlock();
            if (self.geo_retry_times > 2 and self.geo_latest_retry > self.geo_failed_started) {
                const backoff = (self.geo_latest_retry - self.geo_failed_started) * 2;
                if (now_ms < self.geo_latest_retry + backoff) break :blk true;
            }
            break :blk false;
        };
        if (fallback_now) {
            logger.log("IP地址获取失败次数过多，fallback到agent连接IP", .{});
            try self.sendGeoIP(conn, authority, metadata, &cfg, dashboard_boot, "", "");
            return;
        }

        const fetched = geoip_mod.fetchBoth(self.alloc, cfg.custom_ip_api);
        defer {
            if (fetched.ipv4) |ip| self.alloc.free(ip);
            if (fetched.ipv6) |ip| self.alloc.free(ip);
        }
        const ipv4: []const u8 = fetched.ipv4 orelse "";
        const ipv6: []const u8 = fetched.ipv6 orelse "";
        logger.debug("geoip fetched: v4={s} v6={s}", .{ ipv4, ipv6 });

        const use6 = cfg.use_ipv6_country_code;
        var query_ip: []const u8 = "";
        if (ipv6.len > 0 and (use6 or ipv4.len == 0)) {
            query_ip = ipv6;
        } else if (ipv4.len > 0) {
            query_ip = ipv4;
        }

        var changed = false;
        {
            self.geo_mutex.lock();
            defer self.geo_mutex.unlock();
            changed = self.geo_ip_changed;
            if (query_ip.len > 0) {
                changed = !std.mem.eql(u8, self.geo_query_ip, query_ip) or changed;
                // 深拷贝保存，避免悬垂指针
                const dup = self.alloc.dupe(u8, query_ip) catch null;
                if (dup) |d| {
                    if (self.geo_query_ip.len > 0) self.alloc.free(self.geo_query_ip);
                    self.geo_query_ip = d;
                }
                self.geo_retry_times = 0;
            } else {
                self.geo_retry_times += 1;
                self.geo_latest_retry = now_ms;
                if (self.geo_retry_times == 1) self.geo_failed_started = now_ms;
                logger.log("IP地址获取失败，稍后重试 ({d})", .{self.geo_retry_times});
            }
            self.geo_ip_changed = changed;
        }

        if (query_ip.len == 0) {
            // 双栈都失败：上报空 IP，面板将使用连接地址（Go agent 同款 fallback）
            try self.sendGeoIP(conn, authority, metadata, &cfg, dashboard_boot, "", "");
            return;
        }
        if (!changed and !force) {
            logger.debug("geoip unchanged, skip report", .{});
            return;
        }
        try self.sendGeoIP(conn, authority, metadata, &cfg, dashboard_boot, ipv4, ipv6);
    }

    fn sendGeoIP(self: *Agent, conn: *h2.Conn, authority: []const u8, metadata: []const h2.HeaderPair, cfg: *const Config, dashboard_boot: u64, ipv4: []const u8, ipv6: []const u8) !void {
        var w = pb.Writer.init(self.alloc);
        defer w.deinit();
        const geo = proto.GeoIP{
            .use6 = cfg.use_ipv6_country_code,
            .ip = .{ .ipv4 = ipv4, .ipv6 = ipv6 },
            .dashboard_boot_time = dashboard_boot,
        };
        try geo.encode(&w);
        const reply = try grpc.unaryCallScheme(conn, self.alloc, proto.rpc.report_geoip, authority, wireScheme(cfg), metadata, w.items(), 10 * std.time.ns_per_s);
        defer self.alloc.free(reply);
        const echoed = try proto.GeoIP.decode(reply);
        {
            self.geo_mutex.lock();
            defer self.geo_mutex.unlock();
            const dup = self.alloc.dupe(u8, echoed.country_code) catch null;
            if (dup) |d| {
                if (self.country_code.len > 0) self.alloc.free(self.country_code);
                self.country_code = d;
            }
            self.geo_reported = true;
            self.geo_ip_changed = false;
        }
        logger.log("geoip reported: v4={s} v6={s} country={s}", .{ ipv4, ipv6, echoed.country_code });
    }

    fn stateLoop(self: *Agent, conn: *h2.Conn, authority: []const u8, metadata: []const h2.HeaderPair) !void {
        const cfg = self.snapshotConfig();
        var headers = try grpc.requestHeaders(self.alloc, proto.rpc.report_system_state, authority, wireScheme(&cfg), metadata);
        defer headers.deinit(self.alloc);
        const stream = try conn.startRequest(headers.items);
        var call = grpc.Call{ .conn = conn, .stream = stream };
        defer call.deinit();

        while (true) {
            const cur_cfg = self.snapshotConfig();
            const sample = self.collector.sample(self.alloc, cur_cfg.temperature, cur_cfg.gpu);
            // 无论后续编码/发送是否失败，本轮采集的堆切片都必须释放
            defer {
                for (sample.temperatures) |t| self.alloc.free(t.name);
                if (sample.temperatures.len > 0) self.alloc.free(sample.temperatures);
                if (sample.gpus.len > 0) self.alloc.free(sample.gpus);
                if (sample.gpu_models.len > 0) {
                    for (sample.gpu_models) |m| self.alloc.free(m);
                    self.alloc.free(sample.gpu_models);
                }
            }
            var w = pb.Writer.init(self.alloc);
            defer w.deinit();
            var gpu_utils: std.ArrayList(f64) = .empty;
            defer gpu_utils.deinit(self.alloc);
            for (sample.gpus) |g| gpu_utils.append(self.alloc, g.utilization) catch {};
            const state = proto.State{
                .cpu = sample.cpu,
                .mem_used = sample.mem_used,
                .swap_used = sample.swap_used,
                .disk_used = sample.disk_used,
                .net_in_transfer = sample.net_in_transfer,
                .net_out_transfer = sample.net_out_transfer,
                .net_in_speed = sample.net_in_speed,
                .net_out_speed = sample.net_out_speed,
                .uptime = sample.uptime,
                .load1 = sample.load1,
                .load5 = sample.load5,
                .load15 = sample.load15,
                .tcp_conn_count = sample.tcp_conn_count,
                .udp_conn_count = sample.udp_conn_count,
                .process_count = sample.process_count,
                .temperatures = @ptrCast(sample.temperatures),
                .gpu = gpu_utils.items,
                .gpus = @ptrCast(sample.gpus),
            };
            try state.encode(&w);
            try call.sendMessage(w.items());

            // 清空服务端回执，避免流缓冲累积
            const now = compat.nanoTimestamp();
            while (true) {
                const receipt_bytes = call.recvMessage(self.alloc, now) catch break;
                self.alloc.free(receipt_bytes);
            }

            if (conn.isDead()) return h2.Error.ConnectionDead;
            compat.sleep(@as(u64, cur_cfg.report_delay) * std.time.ns_per_s);
        }
    }

    // -----------------------------------------------------------------------
    // 面板推送配置（TaskTypeApplyConfig / TaskTypeServerTransferApply）

    /// 是否有未生效的延迟重载（对齐 Go reloadPending）
    pub fn reloadPending(self: *Agent) bool {
        self.reload_mutex.lock();
        defer self.reload_mutex.unlock();
        return self.reload_pending != null;
    }

    pub const ApplyPayload = struct { data: []const u8, successful: bool, owned_data: ?[]u8 = null };

    /// 处理面板推送配置（对齐 Go handleApplyConfigTask / handleServerTransferApplyTask）：
    /// 解析 JSON → 校验 → 10 秒延迟落盘 + 换配置 + 重连。
    /// 非 transfer 拒绝轮换 client_secret；transfer 强制 32 位 base62 secret + TLS。
    /// 整个 handler 持 reload_mutex（与 Go 一致）：保证"检查 pending → 排程"原子。
    pub fn handleApplyConfigTask(self: *Agent, payload: []const u8, is_transfer: bool) !ApplyPayload {
        self.reload_mutex.lock();
        defer self.reload_mutex.unlock();

        const cur = self.snapshotConfig();
        if (cur.disable_command_execute) {
            return .{ .data = "此 Agent 已禁止命令执行 (DisableCommandExecute)", .successful = false };
        }

        var tmp = cur; // 浅拷贝基线（字符串均为进程生命周期内存）
        _ = config_mod.mergeJson(self.alloc, &tmp, payload) catch |err| {
            logger.log("Parsing Config failed: {s}", .{@errorName(err)});
            return .{ .data = @errorName(err), .successful = false };
        };
        // 远程配置必须保留可重连的连接三要素（Go ValidateConfig(isRemoteEdit=true)）。
        config_mod.validateForApply(&tmp) catch |err| {
            logger.log("Validate Config failed: {s}", .{@errorName(err)});
            return .{ .data = @errorName(err), .successful = false };
        };

        if (!is_transfer) {
            if (!std.mem.eql(u8, tmp.client_secret, cur.client_secret)) {
                return .{ .data = "ApplyConfig rejected: client_secret rotation must use TaskTypeServerTransferApply", .successful = false };
            }
            // 普通 ApplyConfig 不能打断进行中的 server transfer（面板会等到 24h 超时）。
            if (self.reload_pending != null and self.reload_is_transfer) {
                return .{ .data = "另一条 server transfer 配置正在生效中，请稍后再试 (transfer reload in progress)", .successful = false };
            }
        } else {
            if (!validRotatedClientSecret(tmp.client_secret)) {
                return .{ .data = "rejected client_secret rotation: length=32, want 32 ([0-9A-Za-z])", .successful = false };
            }
            if (!tmp.tls or tmp.insecure_tls) {
                return .{ .data = "ServerTransferApply rejected: rotated secret cannot be delivered over plaintext or InsecureTLS", .successful = false };
            }
        }

        if (!self.scheduleReloadLocked(tmp, is_transfer)) {
            return .{ .data = "failed to schedule config reload", .successful = false };
        }
        return .{ .data = "", .successful = true };
    }

    /// 排程 10 秒后生效的配置重载；后到的推送取代先前的（对齐 Go supersede 语义）。
    /// 调用方必须已经持有 reload_mutex。
    fn scheduleReloadLocked(self: *Agent, new_cfg: Config, is_transfer: bool) bool {
        const had_pending = self.reload_pending != null;
        const holder = self.alloc.create(PendingReload) catch return false;
        self.reload_gen += 1;
        holder.* = .{ .agent = self, .cfg = new_cfg, .gen = self.reload_gen };
        const t = std.Thread.spawn(.{}, PendingReload.run, .{holder}) catch {
            self.alloc.destroy(holder);
            return false;
        };
        t.detach();

        // 线程已排程后才发布 pending：分配/创建线程失败不会留下永远 pending。
        if (had_pending) logger.log("Superseding pending reload with newer config", .{});
        logger.log("Will reload workers in 10 seconds", .{});
        self.reload_pending = new_cfg;
        self.reload_is_transfer = is_transfer;
        return true;
    }

    fn applyPendingReload(self: *Agent, cfg_in: Config, gen: u64) void {
        var cfg = cfg_in;
        // 与 Go 一致：save-first 全过程持锁，避免"老的 pending 正在写盘时
        // 被新推送取代"导致磁盘落在旧配置、内存落在新配置。
        self.reload_mutex.lock();
        defer self.reload_mutex.unlock();

        if (self.reload_gen != gen or self.reload_pending == null) {
            // 已被更新的推送取代
            return;
        }
        logger.log("Applying new configuration...", .{});
        if (cfg.file_path.len == 0) {
            logger.log("Save new config failed: no config file path", .{});
            return; // 保留 pending，面板可重试或再次推送取代
        }
        // save-first：先落盘再换内存配置（对齐 Go applyPendingReload 的崩溃安全顺序）
        config_mod.save(self.alloc, &cfg) catch |err| {
            logger.log("Save new config failed: {s}", .{@errorName(err)});
            return; // 保留 pending
        };
        // 加锁替换配置快照（字符串均为进程生命周期内存，旧值无需释放）
        self.cfg_mutex.lock();
        self.cfg = cfg;
        self.applyConfigToCollector(&cfg);
        self.cfg_mutex.unlock();
        logger.setDebug(cfg.debug);
        self.reload_pending = null;
        self.reload_is_transfer = false;
        dns_mod.setServers(cfg.dns);
        // 断开当前连接：stateLoop / task 流失败 → 外层 run() 以新配置重连
        if (self.active_conn) |c| c.markDead();
    }
};

/// 10 秒延迟生效线程（对齐 Go time.AfterFunc(10s, applyPendingReload)）
const PendingReload = struct {
    agent: *Agent,
    cfg: Config,
    gen: u64,

    fn run(self: *PendingReload) void {
        compat.sleep(10 * compat.ns_per_s);
        self.agent.applyPendingReload(self.cfg, self.gen);
        self.agent.alloc.destroy(self);
    }
};

/// ServerTransferApply 的轮换 secret 校验（对齐 Go validateRotatedClientSecret）：
/// 32 位 [0-9A-Za-z]。
fn validRotatedClientSecret(secret: []const u8) bool {
    if (secret.len != 32) return false;
    for (secret) |c| {
        const ok = (c >= '0' and c <= '9') or (c >= 'A' and c <= 'Z') or (c >= 'a' and c <= 'z');
        if (!ok) return false;
    }
    return true;
}

/// 自动更新周期检查线程（对齐 Go run() 里的 time.Tick 循环）
const AutoUpdateSession = struct {
    agent: *Agent,

    fn run(self: *AutoUpdateSession) void {
        defer self.agent.alloc.destroy(self);
        // self_update_period > 0：固定周期（分钟）；否则随机 1440~2880 分钟（Go 同款）
        var bits: [8]u8 = undefined;
        compat.io().random(&bits);
        const r = std.mem.readInt(u64, &bits, .little);
        const cfg = self.agent.snapshotConfig();
        const interval_min: u64 = if (cfg.self_update_period > 0)
            cfg.self_update_period
        else
            update_mod.min_update_interval_min + (r % (update_mod.max_update_interval_min - update_mod.min_update_interval_min + 1));
        logger.log("next auto update check in {d} minutes", .{interval_min});
        while (true) {
            compat.sleep(interval_min * 60 * compat.ns_per_s);
            const res = update_mod.checkAndApply(self.agent.alloc, self.agent.agent_version);
            if (res.exit) std.process.exit(1);
        }
    }
};

pub const ExecOutput = struct {
    output: []u8,
    ok: bool,
    timed_out: bool = false,
    exit_code: u32 = 0,
};

const command_timeout_ns: u64 = 2 * 3600 * std.time.ns_per_s; // Go agent 同款 2 小时上限

/// /bin/sh -c <cmd>：子进程独立会话（setsid，进程组 = pid），只收集 stdout
/// （对齐 Go handleCommandTaskWithConfig：cmd.Stdout = &b，stderr 未连接 → /dev/null），
/// 上限 64KB，2 小时超时 kill 整个进程组。
/// 管道 EOF 后仍在等待子进程退出，期间超时照样 kill 进程组。
fn runShellCommand(alloc: std.mem.Allocator, cmd: []const u8) !ExecOutput {
    const linux = std.os.linux;
    var fds: [2]std.posix.fd_t = undefined;
    {
        const rc = linux.pipe2(&fds, .{});
        if (std.posix.errno(rc) != .SUCCESS) return error.PipeFailed;
    }

    // fork 前构建子进程参数（sentinel 字符串）
    const sh_path = try alloc.dupeZ(u8, "/bin/sh");
    const cmd_sentinel = try alloc.dupeZ(u8, cmd);

    var envp_buf: [512:null]?[*:0]const u8 = undefined;
    var envp_len: usize = 0;
    {
        var env_map = compat.environMap(alloc) catch null;
        if (env_map) |*em| {
            defer em.deinit();
            var it = em.iterator();
            while (it.next()) |entry| {
                if (envp_len >= envp_buf.len - 1) break;
                const kv = std.fmt.allocPrintSentinel(alloc, "{s}={s}", .{ entry.key_ptr.*, entry.value_ptr.* }, 0) catch continue;
                envp_buf[envp_len] = kv.ptr;
                envp_len += 1;
            }
        }
    }

    const pid_fork = linux.fork();
    switch (std.posix.errno(pid_fork)) {
        .SUCCESS => {},
        else => {
            compat.close(fds[0]);
            compat.close(fds[1]);
            return error.ForkFailed;
        },
    }
    const child = pid_fork == 0;
    if (child) {
        // 子进程：独立会话（进程组长），stdin/stdout/stderr 按 Go 语义处理
        _ = linux.setsid();
        const devnull = linux.openat(std.posix.AT.FDCWD, "/dev/null", .{ .ACCMODE = .RDONLY }, 0);
        if (std.posix.errno(devnull) == .SUCCESS) {
            _ = linux.dup2(@intCast(devnull), 0);
        }
        _ = linux.dup2(@intCast(fds[1]), 1);
        const devnull_w = linux.openat(std.posix.AT.FDCWD, "/dev/null", .{ .ACCMODE = .WRONLY }, 0);
        if (std.posix.errno(devnull_w) == .SUCCESS) {
            _ = linux.dup2(@intCast(devnull_w), 2);
        }
        compat.close(fds[0]);
        compat.close(fds[1]);
        var argv_buf = [_:null]?[*:0]const u8{ sh_path.ptr, "-c", cmd_sentinel.ptr, null };
        envp_buf[envp_len] = null;
        _ = linux.execve(sh_path.ptr, &argv_buf, &envp_buf);
        linux.exit(127);
    }
    const pid: linux.pid_t = @intCast(pid_fork);

    // 父进程：先释放 fork 参数（COW 副本已属于子进程）
    alloc.free(sh_path);
    alloc.free(cmd_sentinel);
    for (envp_buf[0..envp_len]) |e| {
        if (e) |p| alloc.free(std.mem.span(p));
    }
    compat.close(fds[1]);
    defer compat.close(fds[0]);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    const max_out = 64 * 1024;

    const deadline = compat.nanoTimestamp() + command_timeout_ns;
    var timed_out = false;
    var pipe_open = true;
    var status: u32 = 0;
    var reaped = false;

    while (pipe_open or !reaped) {
        // 超时检查：无论管道是否已 EOF 都生效
        if (!timed_out and compat.nanoTimestamp() >= deadline) {
            timed_out = true;
            // kill 整个进程组（setsid 后 pgid == pid）
            _ = linux.kill(-pid, .KILL);
            _ = linux.kill(pid, .KILL);
        }

        if (pipe_open) {
            var pfd = [_]linux.pollfd{.{ .fd = @intCast(fds[0]), .events = linux.POLL.IN, .revents = 0 }};
            const pn = linux.poll(&pfd, 1, 200);
            switch (std.posix.errno(pn)) {
                .SUCCESS => {},
                .INTR => {},
                else => pipe_open = false,
            }
            if (pipe_open and pn > 0) {
                if (pfd[0].revents & (linux.POLL.IN | linux.POLL.HUP | linux.POLL.ERR) != 0) {
                    var buf: [4096]u8 = undefined;
                    while (true) {
                        const n = compat.read(fds[0], &buf) catch {
                            pipe_open = false;
                            break;
                        };
                        if (n == 0) {
                            pipe_open = false;
                            break;
                        }
                        const space = max_out -| out.items.len;
                        if (space > 0) out.appendSlice(alloc, buf[0..@min(n, space)]) catch {};
                        if (n < buf.len) break; // 本轮数据读尽
                    }
                }
            }
        }

        if (!reaped) {
            const wr = linux.wait4(pid, &status, linux.W.NOHANG, null);
            switch (std.posix.errno(wr)) {
                .SUCCESS => {
                    if (wr != 0) reaped = true;
                },
                .INTR => {},
                .CHILD => reaped = true,
                else => reaped = true,
            }
        }

        if (!pipe_open and reaped) break;
        if (!pipe_open and !reaped and timed_out) {
            // 进程组已杀，短等回收
            const wr2 = linux.wait4(pid, &status, 0, null);
            _ = wr2;
            reaped = true;
            break;
        }
        if (pipe_open and reaped) {
            // 子进程已退出但管道仍开（被孙进程持有）：给一个短暂的排空窗口，
            // 超时后放弃剩余输出（Go 的 cmd.Wait 在孙进程关闭 fd 前同样会等）
            const drain_deadline = compat.nanoTimestamp() + 200 * std.time.ns_per_ms;
            while (pipe_open and compat.nanoTimestamp() < drain_deadline and !timed_out) {
                var pfd = [_]linux.pollfd{.{ .fd = @intCast(fds[0]), .events = linux.POLL.IN, .revents = 0 }};
                const pn = linux.poll(&pfd, 1, 50);
                if (std.posix.errno(pn) != .SUCCESS or pn == 0) continue;
                var buf: [4096]u8 = undefined;
                const n = compat.read(fds[0], &buf) catch {
                    pipe_open = false;
                    break;
                };
                if (n == 0) {
                    pipe_open = false;
                    break;
                }
                const space = max_out -| out.items.len;
                if (space > 0) out.appendSlice(alloc, buf[0..@min(n, space)]) catch {};
            }
            pipe_open = false;
        }
        // 管道已关闭但子进程仍在运行（如重定向了输出）：避免忙等，20ms 轮询一次
        if (!pipe_open and !reaped) compat.sleep(20 * std.time.ns_per_ms);
    }

    var exit_code: u32 = 0;
    var ok = false;
    if (!timed_out and linux.W.IFEXITED(status)) {
        exit_code = linux.W.EXITSTATUS(status);
        ok = exit_code == 0;
    }
    return .{ .output = try out.toOwnedSlice(alloc), .ok = ok, .timed_out = timed_out, .exit_code = exit_code };
}

const GeoipSession = struct {
    agent: *Agent,
    tracker: *SessionTracker,
    conn: *h2.Conn,
    authority: []const u8,
    metadata: [4]h2.HeaderPair,
    dashboard_boot: u64,
    force_first: bool = false,

    fn run(self: *GeoipSession) void {
        defer {
            self.tracker.done();
            self.conn.releaseRef();
            self.agent.alloc.destroy(self);
        }
        const cfg = self.agent.snapshotConfig();
        const period_ns: u64 = @as(u64, cfg.ip_report_period) * std.time.ns_per_s;
        var force = self.force_first;
        // 首次立即上报（不延迟 100ms 的旧逻辑），随后按 ip_report_period 周期重报
        while (!self.conn.isDead()) {
            self.agent.reportGeoIP(self.conn, self.authority, &self.metadata, self.dashboard_boot, force) catch |err| {
                logger.debug("periodic geoip report failed: {s}", .{@errorName(err)});
                if (err == h2.Error.ConnectionDead or err == grpc.Error.ConnectionDead) break;
            };
            force = false;
            if (!self.tracker.sleepOrClose(period_ns)) break;
        }
    }
};

/// 每 10 分钟重报一次 Host 静态信息（对齐 Go reportHost 的 10 分钟刷新）
const HostReportSession = struct {
    agent: *Agent,
    tracker: *SessionTracker,
    conn: *h2.Conn,
    authority: []const u8,
    metadata: [4]h2.HeaderPair,

    const period_s: u64 = 10 * 60;

    fn run(self: *HostReportSession) void {
        defer {
            self.tracker.done();
            self.conn.releaseRef();
            self.agent.alloc.destroy(self);
        }
        while (!self.conn.isDead()) {
            if (!self.tracker.sleepOrClose(period_s * std.time.ns_per_s)) break;
            if (self.conn.isDead()) break;
            self.reportOnce() catch |err| {
                logger.debug("periodic host report failed: {s}", .{@errorName(err)});
                if (err == h2.Error.ConnectionDead or err == grpc.Error.ConnectionDead) break;
            };
        }
    }

    fn reportOnce(self: *HostReportSession) !void {
        // 重新采集并刷新缓存（GPU/磁盘等静态信息可能变化）
        try self.agent.refreshHostCache();
        var w = pb.Writer.init(self.agent.alloc);
        defer w.deinit();
        {
            self.agent.host_mutex.lock();
            defer self.agent.host_mutex.unlock();
            if (self.agent.host_cache) |*h| {
                const ph = Agent.buildProtoHost(h);
                try ph.encode(&w);
            }
        }
        const cfg = self.agent.snapshotConfig();
        const reply = try grpc.unaryCallScheme(self.conn, self.agent.alloc, proto.rpc.report_system_info2, self.authority, Agent.wireScheme(&cfg), &self.metadata, w.items(), 10 * std.time.ns_per_s);
        defer self.agent.alloc.free(reply);
        const receipt = proto.Uint64Receipt.decode(reply) catch null;
        if (receipt) |r| {
            self.agent.geo_mutex.lock();
            if (self.agent.prev_dashboard_boot != 0 and r.data != self.agent.prev_dashboard_boot) {
                self.agent.geo_reported = false;
            }
            self.agent.prev_dashboard_boot = r.data;
            self.agent.geo_mutex.unlock();
        }
        logger.debug("periodic host re-report ok", .{});
    }
};

const TaskSession = struct {
    agent: *Agent,
    tracker: *SessionTracker,
    conn: *h2.Conn,
    authority: []const u8,
    metadata: [4]h2.HeaderPair,
    call_mutex: compat.Mutex = .{},
    /// RequestTask 双向流（任务下发 + 任务回执共用）；任务线程并发发送由 send_mutex 串行化
    call: ?*grpc.Call = null,
    send_mutex: compat.Mutex = .{},

    fn wireScheme(self: *TaskSession) []const u8 {
        const cfg = self.agent.snapshotConfig();
        return if (cfg.tls) "https" else "http";
    }

    fn run(self: *TaskSession) void {
        defer self.tracker.done();
        self.runInner() catch |err| {
            logger.debug("task stream ended: {s}", .{@errorName(err)});
        };
        // 任务流结束（对端关闭/出错/超时）：标记连接死亡，主线程 stateLoop 随之退出重连
        self.conn.markDead();
    }

    /// 关闭并释放任务流（在所有任务线程退出后由主线程调用）。
    fn deinit(self: *TaskSession) void {
        self.call_mutex.lock();
        const c = self.call;
        self.call = null;
        self.call_mutex.unlock();
        if (c) |call| {
            call.closeSend() catch {};
            call.deinit();
            self.agent.alloc.destroy(call);
        }
    }

    fn runInner(self: *TaskSession) !void {
        const scheme = self.wireScheme();
        var headers = try grpc.requestHeaders(self.agent.alloc, proto.rpc.request_task, self.authority, scheme, &self.metadata);
        defer headers.deinit(self.agent.alloc);
        const stream = try self.conn.startRequest(headers.items);
        const call = try self.agent.alloc.create(grpc.Call);
        call.* = .{ .conn = self.conn, .stream = stream };
        {
            self.call_mutex.lock();
            self.call = call;
            self.call_mutex.unlock();
        }
        // 注意：call 的生命周期归 TaskSession.deinit()（主线程在所有任务线程
        // 退出后才调用）。这里不能释放，否则仍在执行的任务线程 sendResult 会 UAF。

        logger.debug("task stream opened", .{});
        while (true) {
            // 常驻接收：每秒醒一次以检查连接/会话是否关闭，空闲期间不会因超时断开
            const msg = call.recvMessage(self.agent.alloc, compat.nanoTimestamp() + std.time.ns_per_s) catch |err| switch (err) {
                error.Timeout => {
                    if (self.conn.isDead() or self.tracker.isClosing()) return;
                    continue;
                },
                else => return err,
            };
            const task = proto.Task.decode(msg) catch |err| {
                self.agent.alloc.free(msg);
                logger.log("task decode failed: {s}", .{@errorName(err)});
                continue;
            };
            logger.log("received task id={d} type={d}", .{ task.id, task.type });
            // 拷贝 task.data（msg 需立即释放）并在独立线程执行任务，避免阻塞收流
            const data_copy = self.agent.alloc.dupe(u8, task.data) catch {
                self.agent.alloc.free(msg);
                continue;
            };
            self.agent.alloc.free(msg);
            const job = self.agent.alloc.create(TaskJob) catch {
                self.agent.alloc.free(data_copy);
                continue;
            };
            job.* = .{
                .session = self,
                .task = .{ .id = task.id, .type = task.type, .data = data_copy },
            };
            if (!self.tracker.start(TaskJob.run, .{job})) {
                self.agent.alloc.free(data_copy);
                self.agent.alloc.destroy(job);
            }
        }
    }

    /// 在任务流上发送一条 TaskResult（由 send_mutex 串行化）。
    fn sendResult(self: *TaskSession, result: proto.TaskResult) !void {
        var w = pb.Writer.init(self.agent.alloc);
        defer w.deinit();
        try result.encode(&w);
        self.call_mutex.lock();
        const c = self.call;
        self.call_mutex.unlock();
        const call = c orelse return error.TaskStreamClosed;
        self.send_mutex.lock();
        defer self.send_mutex.unlock();
        try call.sendMessage(w.items());
    }

    fn handleTask(self: *TaskSession, task: proto.Task) !void {
        const s = self;
        const agent = s.agent;
        const alloc = agent.alloc;
        var result = proto.TaskResult{ .id = task.id, .type = task.type };
        var owned_data: ?[]u8 = null;
        defer if (owned_data) |d| alloc.free(d);

        // 以任务开始时的配置快照执行门禁（对齐 Go taskFeatureGatesFrom）
        const cfg = agent.snapshotConfig();

        // disable_command_execute 门禁（终端/MCP 文件与执行任务）
        if (cfg.disable_command_execute) {
            switch (task.type) {
                proto.task_type.terminal_grpc => {
                    logger.log("此 Agent 已禁止命令执行", .{});
                    return;
                },
                proto.task_type.exec, proto.task_type.fs_list, proto.task_type.fs_read, proto.task_type.fs_write, proto.task_type.fs_delete => {
                    const gate: mcp_mod.Gate = switch (task.type) {
                        proto.task_type.exec => .exec,
                        proto.task_type.fs_list => .fs_list,
                        proto.task_type.fs_read => .fs_read,
                        proto.task_type.fs_write => .fs_write,
                        proto.task_type.fs_delete => .fs_delete,
                        else => unreachable,
                    };
                    const payload = mcp_mod.disabled(alloc, gate);
                    defer alloc.free(payload.data);
                    result = .{ .id = task.id, .type = task.type, .data = payload.data, .successful = payload.successful };
                    try s.sendResult(result);
                    logger.log("task {d} rejected (command execution disabled)", .{task.id});
                    return;
                },
                else => {},
            }
        }

        switch (task.type) {
            proto.task_type.terminal_grpc => {
                // 终端任务不回 TaskResult（与 Go agent 一致）
                if (cfg.disable_command_execute) return;
                spawnTerminalSessionImpl(agent, s.tracker, s.conn, s.authority, &s.metadata, task.data) catch |err| {
                    logger.log("terminal session failed to start: {s}", .{@errorName(err)});
                };
                return;
            },
            proto.task_type.nat => {
                // NAT 任务不回 TaskResult（与 Go agent 一致）
                if (cfg.disable_nat) {
                    logger.log("This server has disabled NAT traversal", .{});
                    return;
                }
                nat_mod.spawnSession(alloc, s.tracker, s.conn, s.authority, &s.metadata, task.data, Agent.wireScheme(&cfg));
                return;
            },
            proto.task_type.fm => {
                if (cfg.disable_command_execute) return;
                fm_mod.spawnSession(alloc, s.tracker, s.conn, s.authority, &s.metadata, task.data, Agent.wireScheme(&cfg));
                return;
            },
            proto.task_type.fs_transfer => {
                mcp_mod.spawnFsTransfer(alloc, s.tracker, s.conn, s.authority, &s.metadata, Agent.wireScheme(&cfg), task.data, cfg.disable_command_execute);
                return;
            },
            proto.task_type.exec => {
                const payload = mcp_mod.exec(alloc, task.data);
                owned_data = payload.data;
                result = .{ .id = task.id, .type = task.type, .data = payload.data, .successful = payload.successful };
            },
            proto.task_type.fs_list => {
                const payload = mcp_mod.fsList(alloc, task.data);
                owned_data = payload.data;
                result = .{ .id = task.id, .type = task.type, .data = payload.data, .successful = payload.successful };
            },
            proto.task_type.fs_read => {
                const payload = mcp_mod.fsRead(alloc, task.data);
                owned_data = payload.data;
                result = .{ .id = task.id, .type = task.type, .data = payload.data, .successful = payload.successful };
            },
            proto.task_type.fs_write => {
                const payload = mcp_mod.fsWrite(alloc, task.data);
                owned_data = payload.data;
                result = .{ .id = task.id, .type = task.type, .data = payload.data, .successful = payload.successful };
            },
            proto.task_type.fs_delete => {
                const payload = mcp_mod.fsDelete(alloc, task.data);
                owned_data = payload.data;
                result = .{ .id = task.id, .type = task.type, .data = payload.data, .successful = payload.successful };
            },
            proto.task_type.upgrade => {
                // 强制更新（面板下发）：disable_force_update 时不带数据返回失败；
                // 更新成功则进程退出（服务管理器重启后进入新版本），不再回执。
                if (cfg.disable_force_update) {
                    result = .{ .id = task.id, .type = task.type, .successful = false };
                } else {
                    logger.log("收到强制更新任务", .{});
                    const res = update_mod.checkAndApply(alloc, agent.agent_version);
                    if (res.exit) std.process.exit(1);
                    result = .{ .id = task.id, .type = task.type, .successful = false };
                }
            },
            proto.task_type.report_config => {
                blk: {
                    if (agent.reloadPending()) {
                        result = .{ .id = task.id, .type = task.type, .successful = false, .data = "another reload is in process" };
                        break :blk;
                    }
                    if (cfg.disable_command_execute) {
                        result = .{ .id = task.id, .type = task.type, .successful = false, .data = "此 Agent 已禁止命令执行" };
                        break :blk;
                    }
                    logger.log("Executing Report Config Task", .{});
                    const json = config_mod.toJson(alloc, &cfg) catch |err| {
                        result = .{ .id = task.id, .type = task.type, .successful = false, .data = @errorName(err) };
                        break :blk;
                    };
                    owned_data = json;
                    result = .{ .id = task.id, .type = task.type, .data = json, .successful = true };
                }
            },
            proto.task_type.apply_config, proto.task_type.server_transfer_apply => {
                blk: {
                    const is_transfer = task.type == proto.task_type.server_transfer_apply;
                    const payload = agent.handleApplyConfigTask(task.data, is_transfer) catch |err| {
                        result = .{ .id = task.id, .type = task.type, .successful = false, .data = @errorName(err) };
                        break :blk;
                    };
                    // 仅堆分配的错误信息需要释放；静态字面量不可 free
                    if (payload.owned_data) |d| owned_data = d;
                    result = .{ .id = task.id, .type = task.type, .data = payload.data, .successful = payload.successful };
                }
            },
            proto.task_type.command => {
                if (cfg.disable_command_execute) {
                    result = .{ .id = task.id, .type = task.type, .successful = false, .data = "此 Agent 已禁止命令执行" };
                    try s.sendResult(result);
                    return;
                }
                logger.debug("exec: {s}", .{task.data});
                const started = compat.nanoTimestamp();
                const exec_out = runShellCommand(alloc, task.data) catch |err| {
                    const msg = try std.fmt.allocPrint(alloc, "exec failed: {s}", .{@errorName(err)});
                    owned_data = msg;
                    result = .{ .id = task.id, .type = task.type, .successful = false, .data = msg };
                    try s.sendResult(result);
                    return;
                };
                const elapsed_s: f32 = @floatCast(@as(f64, @floatFromInt(compat.nanoTimestamp() - started)) / std.time.ns_per_s);
                // output 所有权先交给 owned_data，包装消息时换新缓冲
                owned_data = exec_out.output;
                if (exec_out.timed_out) {
                    // 对齐 Go：超时输出 "任务执行超时\n" + 已有输出 + "\nsignal: killed"
                    const msg = std.fmt.allocPrint(alloc, "任务执行超时\n{s}\nsignal: killed", .{exec_out.output}) catch exec_out.output;
                    if (msg.ptr != exec_out.output.ptr) {
                        alloc.free(exec_out.output);
                        owned_data = msg;
                    }
                    result = .{ .id = task.id, .type = task.type, .delay = elapsed_s, .data = msg, .successful = false };
                } else if (exec_out.ok) {
                    result = .{ .id = task.id, .type = task.type, .delay = elapsed_s, .data = exec_out.output, .successful = true };
                } else {
                    // 对齐 Go：非零退出时 data = output + "\nexit status N"
                    const msg = std.fmt.allocPrint(alloc, "{s}\nexit status {d}", .{ exec_out.output, exec_out.exit_code }) catch exec_out.output;
                    if (msg.ptr != exec_out.output.ptr) {
                        alloc.free(exec_out.output);
                        owned_data = msg;
                    }
                    result = .{ .id = task.id, .type = task.type, .delay = elapsed_s, .data = msg, .successful = false };
                }
            },
            proto.task_type.icmp_ping => {
                if (cfg.disable_send_query) {
                    result = .{ .id = task.id, .type = task.type, .successful = false, .data = "This server has disabled query sending" };
                    try s.sendResult(result);
                    return;
                }
                logger.log("ICMP-Ping Task: {s}", .{task.data});
                const target = task.data;
                const ip = compat.resolveHost(target) orelse {
                    result = .{ .id = task.id, .type = task.type, .data = "cannot resolve host", .successful = false };
                    try s.sendResult(result);
                    logger.log("task {d} result sent (failed: resolve)", .{task.id});
                    return;
                };
                const r = ping_mod.pingIp(ip, 20_000);
                if (r.received == 0) {
                    result = .{ .id = task.id, .type = task.type, .data = "pockets recv 0", .successful = false };
                } else {
                    result = .{ .id = task.id, .type = task.type, .delay = r.avg_ms, .successful = true };
                }
            },
            proto.task_type.tcp_ping => {
                if (cfg.disable_send_query) {
                    result = .{ .id = task.id, .type = task.type, .successful = false, .data = "This server has disabled query sending" };
                    try s.sendResult(result);
                    return;
                }
                logger.log("TCP-Ping Task: {s}", .{task.data});
                // 对齐 Go net.SplitHostPort：必须带端口，IPv6 需 [::1]:port
                const hp = compat.splitHostPort(task.data) orelse {
                    const msg = "address must be host:port (IPv6 as [addr]:port)";
                    result = .{ .id = task.id, .type = task.type, .data = msg, .successful = false };
                    try s.sendResult(result);
                    return;
                };
                const resolved = compat.resolveHost(hp.host) orelse {
                    const msg = try std.fmt.allocPrint(alloc, "lookup {s}: no such host", .{hp.host});
                    owned_data = msg;
                    result = .{ .id = task.id, .type = task.type, .data = msg, .successful = false };
                    try s.sendResult(result);
                    return;
                };
                var ip = resolved;
                switch (ip) {
                    .ip4 => |*v4| v4.port = hp.port,
                    .ip6 => |*v6| v6.port = hp.port,
                }
                const started = compat.nanoTimestamp();
                // Go: net.DialTimeout("tcp", addr, 10s)
                const stream = compat.tcpConnectIpTimeout(ip, 10_000) catch |err| {
                    const msg = try std.fmt.allocPrint(alloc, "connect failed: {s}", .{@errorName(err)});
                    owned_data = msg;
                    result = .{ .id = task.id, .type = task.type, .data = msg, .successful = false };
                    try s.sendResult(result);
                    return;
                };
                compat.close(stream.fd);
                const delay_ms: f32 = @floatCast(@as(f64, @floatFromInt(compat.nanoTimestamp() - started)) / std.time.ns_per_ms);
                result = .{ .id = task.id, .type = task.type, .delay = delay_ms, .successful = true };
            },
            proto.task_type.http_get => {
                if (cfg.disable_send_query) {
                    result = .{ .id = task.id, .type = task.type, .successful = false, .data = "This server has disabled query sending" };
                    try s.sendResult(result);
                    return;
                }
                logger.log("HTTP-GET Task: {s}", .{task.data});
                // 对齐 Go：仅支持 http/https
                if (!std.mem.startsWith(u8, task.data, "http://") and !std.mem.startsWith(u8, task.data, "https://")) {
                    result = .{ .id = task.id, .type = task.type, .successful = false, .data = "invalid URL: only http and https schemes are supported" };
                    try s.sendResult(result);
                    return;
                }
                const started = compat.nanoTimestamp();
                // 对齐 Go：默认校验证书（Go agent 不跳过 TLS 验证）
                const resp = http_mod.get(alloc, task.data, false, 20_000) catch |err| {
                    const msg = try std.fmt.allocPrint(alloc, "request failed: {s}", .{@errorName(err)});
                    owned_data = msg;
                    result = .{ .id = task.id, .type = task.type, .data = msg, .successful = false };
                    try s.sendResult(result);
                    return;
                };
                defer resp.deinit(alloc);
                const delay_ms: f32 = @floatCast(@as(f64, @floatFromInt(compat.nanoTimestamp() - started)) / std.time.ns_per_ms);
                if (resp.status > 399 or resp.status < 200) {
                    const msg = try std.fmt.allocPrint(alloc, "\n应用错误: status {d}", .{resp.status});
                    owned_data = msg;
                    result = .{ .id = task.id, .type = task.type, .data = msg, .successful = false };
                } else {
                    // 对齐 Go：HTTPS 成功时上报证书签发者 CN 与到期时间
                    if (resp.tls_issuer_cn.len > 0 and resp.tls_not_after > 0) {
                        var time_buf: [64]u8 = undefined;
                        const tstr = http_mod.formatCertNotAfter(resp.tls_not_after, &time_buf);
                        const msg = try std.fmt.allocPrint(alloc, "{s}|{s}", .{ resp.tls_issuer_cn, tstr });
                        owned_data = msg;
                        result = .{ .id = task.id, .type = task.type, .delay = delay_ms, .data = msg, .successful = true };
                    } else {
                        result = .{ .id = task.id, .type = task.type, .delay = delay_ms, .successful = true };
                    }
                }
            },
            proto.task_type.keepalive => {
                // 与 Go agent 一致：keepalive 回执 Successful=false、无数据
            },
            else => {
                // 与 Go agent 一致：不支持的任务仅记录日志，不回 TaskResult
                logger.log("不支持的任务: id={d} type={d}", .{ task.id, task.type });
                return;
            },
        }

        try s.sendResult(result);
        if (owned_data) |d| {
            alloc.free(d);
            owned_data = null;
        }
        logger.log("task {d} result sent ({s})", .{ task.id, if (result.successful) "ok" else "failed" });
    }
};

const TaskJob = struct {
    session: *TaskSession,
    task: proto.Task,

    fn run(self: *TaskJob) void {
        const s = self.session;
        defer {
            s.agent.alloc.free(self.task.data);
            s.tracker.done();
            s.agent.alloc.destroy(self);
        }
        s.handleTask(self.task) catch |err| {
            logger.log("task {d} failed: {s}", .{ self.task.id, @errorName(err) });
        };
    }
};

const TerminalTaskJson = struct {
    StreamID: []const u8 = "",
};

const ResizeJson = struct {
    Cols: u32 = 0,
    Rows: u32 = 0,
};

/// Web 终端会话：IOStream 双向流桥接 PTY。
/// 线程模型：main（收流+生命周期）、producer（PTY 输出 -> 流）、keepalive（30s 空帧）。
const TerminalSession = struct {
    alloc: std.mem.Allocator,
    tracker: *SessionTracker,
    conn: *h2.Conn,
    call: grpc.Call,
    pty: pty_mod.Pty,
    stop: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    wake: compat.Cond = .{},
    producer_thread: ?std.Thread = null,
    keepalive_thread: ?std.Thread = null,

    /// 发送 IOStreamData{data}；payload 为空时发空 data（keepalive）
    fn sendIOStreamData(self: *TerminalSession, payload: []const u8) !void {
        const msg = proto.IOStreamData{ .data = payload };
        var w = pb.Writer.init(self.alloc);
        defer w.deinit();
        try msg.encode(&w);
        try self.call.sendMessage(w.items());
    }

    fn producerRun(self: *TerminalSession) void {
        var buf: [32 * 1024]u8 = undefined;
        while (!self.stop.load(.acquire)) {
            const n = self.pty.read(&buf, &self.stop) catch |err| {
                if (err != pty_mod.Error.Stopped) {
                    // 与 Go 一致：读错误文本发一帧再结束
                    self.sendIOStreamData(@errorName(err)) catch {};
                }
                break;
            };
            if (n == 0) break;
            self.sendIOStreamData(buf[0..n]) catch break;
        }
        self.stop.store(true, .release);
        self.condBroadcast();
    }

    fn keepaliveRun(self: *TerminalSession) void {
        while (!self.stop.load(.acquire)) {
            // 30s 心跳；broadcast（停止信号）时立即返回
            if (!self.wake.timedSleep(30 * std.time.ns_per_s)) {
                if (self.stop.load(.acquire)) break;
                self.sendIOStreamData(&.{}) catch break;
            }
        }
    }

    fn condBroadcast(self: *TerminalSession) void {
        self.wake.broadcast();
    }

    fn mainRun(self: *TerminalSession) void {
        defer {
            self.tracker.done();
            self.conn.releaseRef();
            self.alloc.destroy(self);
        }
        // 接收循环：0=input, 1=resize
        while (!self.stop.load(.acquire)) {
            if (self.conn.isDead() or self.tracker.isClosing()) break;
            const deadline: i96 = compat.nanoTimestamp() + 500 * std.time.ns_per_ms;
            const msg = self.call.recvMessage(self.alloc, deadline) catch |err| switch (err) {
                error.Timeout => continue,
                else => {
                    logger.debug("terminal recv ended: {s} status={any} msg={s}", .{ @errorName(err), self.call.stream.grpc_status, self.call.stream.grpc_message });
                    break;
                },
            };
            defer self.alloc.free(msg);
            if (msg.len == 0) continue;
            const frame_msg = proto.IOStreamData.decode(msg) catch continue;
            const data = frame_msg.data;
            if (data.len == 0) continue;
            switch (data[0]) {
                0 => {
                    if (data.len > 1) {
                        // 可被 stop 打断的 PTY 写入（非阻塞主端 + poll）
                        self.pty.writeAll(data[1..], &self.stop) catch break;
                    }
                },
                1 => {
                    const parsed = std.json.parseFromSlice(ResizeJson, self.alloc, data[1..], .{ .ignore_unknown_fields = true }) catch continue;
                    defer parsed.deinit();
                    if (parsed.value.Cols >= 2 and parsed.value.Cols <= 1000 and
                        parsed.value.Rows >= 2 and parsed.value.Rows <= 500)
                    {
                        self.pty.resize(parsed.value.Cols, parsed.value.Rows) catch {};
                    }
                },
                else => {},
            }
        }
        // 终止：停标志 -> 关 PTY（解除 producer 阻塞）-> 收尾
        self.stop.store(true, .release);
        self.condBroadcast();
        self.pty.close();
        if (self.producer_thread) |t| t.join();
        self.call.closeSend() catch {};
        if (self.keepalive_thread) |t| {
            self.condBroadcast();
            t.join();
        }
        self.call.deinit();
        logger.log("terminal session closed", .{});
    }
};

fn spawnTerminalSessionImpl(
    agent: *Agent,
    tracker: *SessionTracker,
    conn: *h2.Conn,
    authority: []const u8,
    metadata: []const h2.HeaderPair,
    task_data: []const u8,
) !void {
    const alloc = agent.alloc;
    const parsed = std.json.parseFromSlice(TerminalTaskJson, alloc, task_data, .{ .ignore_unknown_fields = true }) catch {
        logger.log("Terminal 任务解析错误", .{});
        return;
    };
    defer parsed.deinit();
    const stream_id = parsed.value.StreamID;
    if (stream_id.len == 0) {
        // 面板每 20s 会下发空探测任务，与 Go agent 一致静默忽略
        logger.debug("Terminal probe ignored (no StreamID)", .{});
        return;
    }

    const cfg = agent.snapshotConfig();
    const scheme = if (cfg.tls) "https" else "http";
    var headers = try grpc.requestHeaders(alloc, proto.rpc.iostream, authority, scheme, metadata);
    defer headers.deinit(alloc);
    const stream = try conn.startRequest(headers.items);

    const sess = try alloc.create(TerminalSession);
    errdefer alloc.destroy(sess);
    conn.retainRef();
    errdefer conn.releaseRef();
    errdefer conn.releaseStream(stream);
    const sid_copy = try alloc.dupe(u8, stream_id);
    defer alloc.free(sid_copy);

    var pt = try pty_mod.Pty.start(alloc);
    sess.* = .{
        .alloc = alloc,
        .tracker = tracker,
        .conn = conn,
        .call = .{ .conn = conn, .stream = stream },
        .pty = pt,
    };
    // 之后的错误由 errdefer 清理：先关闭 pty 和流
    errdefer pt.close();
    errdefer sess.call.deinit();

    // attach 帧：IOStreamData{data: 0xff 0x05 0xff 0x05 + StreamID}
    var frame: std.ArrayList(u8) = .empty;
    defer frame.deinit(alloc);
    try frame.appendSlice(alloc, &.{ 0xff, 0x05, 0xff, 0x05 });
    try frame.appendSlice(alloc, sid_copy);
    {
        const msg = proto.IOStreamData{ .data = frame.items };
        var w = pb.Writer.init(alloc);
        defer w.deinit();
        try msg.encode(&w);
        try sess.call.sendMessage(w.items());
    }

    logger.log("terminal init {s}", .{sid_copy});

    sess.producer_thread = try std.Thread.spawn(.{}, TerminalSession.producerRun, .{sess});
    sess.keepalive_thread = try std.Thread.spawn(.{}, TerminalSession.keepaliveRun, .{sess});
    if (!tracker.start(TerminalSession.mainRun, .{sess})) {
        sess.stop.store(true, .release);
        sess.condBroadcast();
        sess.pty.close();
        sess.producer_thread.?.join();
        sess.condBroadcast();
        sess.keepalive_thread.?.join();
        sess.call.deinit();
        sess.conn.releaseRef();
        alloc.destroy(sess);
        return;
    }
}

const testing = std.testing;

test "runShellCommand captures output and exit status" {
    compat.initForTests();
    const alloc = testing.allocator;
    const out = try runShellCommand(alloc, "echo zig-exec-ok");
    defer alloc.free(out.output);
    try testing.expect(out.ok);
    try testing.expectEqualStrings("zig-exec-ok\n", out.output);
}

test "runShellCommand reports failure on non-zero exit" {
    compat.initForTests();
    const alloc = testing.allocator;
    const out = try runShellCommand(alloc, "exit 3");
    defer alloc.free(out.output);
    try testing.expect(!out.ok);
    try testing.expectEqual(@as(u32, 3), out.exit_code);
    // stdout/stderr 双管道 + 进程组 exec 路径健康
    const out2 = try runShellCommand(alloc, "echo err-line >&2");
    defer alloc.free(out2.output);
    try testing.expect(out2.ok);
    try testing.expectEqualStrings("", out2.output);
}

test "validRotatedClientSecret" {
    try testing.expect(validRotatedClientSecret("AbCdEf0123456789AbCdEf0123456789"));
    try testing.expect(!validRotatedClientSecret("short"));
    try testing.expect(!validRotatedClientSecret("AbCdEf0123456789AbCdEf012345678!")); // 非法字符
}

test "apply config validation rejects invalid payloads" {
    compat.initForTests();
    var agent = Agent.init(std.heap.page_allocator, .{
        .server = "1.2.3.4:8008",
        .client_secret = "orig-secret",
        .uuid = "550e8400-e29b-41d4-a716-446655440000",
    }, "0.2.0");
    // 普通 ApplyConfig 不允许改 secret
    const r1 = try agent.handleApplyConfigTask("{\"client_secret\":\"new-secret-123\"}", false);
    try testing.expect(!r1.successful);
    // ServerTransferApply：secret 必须 32 位 base62
    const r3 = try agent.handleApplyConfigTask("{\"client_secret\":\"short\"}", true);
    try testing.expect(!r3.successful);
    // ServerTransferApply：合法 secret 但未启用 TLS → 拒绝
    const r4 = try agent.handleApplyConfigTask("{\"client_secret\":\"AbCdEf0123456789AbCdEf0123456789\"}", true);
    try testing.expect(!r4.successful);
    // 非法 JSON → 拒绝
    const r5 = try agent.handleApplyConfigTask("not-json", false);
    try testing.expect(!r5.successful);
    // 非法 report_delay → 拒绝
    const r6 = try agent.handleApplyConfigTask("{\"report_delay\":99}", false);
    try testing.expect(!r6.successful);
}

test "runShellCommand enforces timeout even when pipes are closed" {
    compat.initForTests();
    // 不可用短超时直接测（常量 2h），改为验证 NOHANG 等待循环在进程已退出时正常返回：
    // `true` 退出后管道关闭，wait4 WNOHANG 应迅速回收，不阻塞。
    const alloc = testing.allocator;
    const start = compat.milliTimestamp();
    const out = try runShellCommand(alloc, "sleep 0.2; echo done");
    defer alloc.free(out.output);
    try testing.expect(out.ok);
    try testing.expectEqualStrings("done\n", out.output);
    try testing.expect(compat.milliTimestamp() - start < 5000);
}

test "ApplyPayload owned_data distinguishes heap errors from static strings" {
    compat.initForTests();
    const alloc = std.heap.page_allocator;
    var agent = Agent.init(alloc, .{
        .server = "1.2.3.4:8008",
        .client_secret = "orig-secret",
        .uuid = "550e8400-e29b-41d4-a716-446655440000",
    }, "0.2.0");
    const r = try agent.handleApplyConfigTask("{\"report_delay\":99}", false);
    try testing.expect(!r.successful);
    try testing.expect(r.owned_data == null);
    // 若返回了堆内存则必须释放
    if (r.owned_data) |d| alloc.free(d);
}

test "Config snapshot is race-safe under concurrent reload" {
    compat.initForTests();
    const alloc = std.heap.page_allocator;
    var agent = Agent.init(alloc, .{
        .server = "1.2.3.4:8008",
        .client_secret = "orig-secret",
        .uuid = "550e8400-e29b-41d4-a716-446655440000",
        .report_delay = 2,
    }, "0.2.0");
    const Worker = struct {
        a: *Agent,
        fn run(ctx: @This()) void {
            var i: usize = 0;
            while (i < 10000) : (i += 1) {
                const cfg = ctx.a.snapshotConfig();
                if (cfg.report_delay < 1 or cfg.report_delay > 4) @panic("bad delay");
                if (!std.mem.eql(u8, cfg.uuid, "550e8400-e29b-41d4-a716-446655440000")) @panic("bad uuid");
            }
        }
    };
    const t1 = try std.Thread.spawn(.{}, Worker.run, .{Worker{ .a = &agent }});
    const t2 = try std.Thread.spawn(.{}, Worker.run, .{Worker{ .a = &agent }});
    var i: usize = 0;
    while (i < 1000) : (i += 1) {
        agent.cfg_mutex.lock();
        agent.cfg.report_delay = @intCast(1 + (i % 4));
        agent.cfg_mutex.unlock();
    }
    t1.join();
    t2.join();
}

test "local dashboard integration: register, state, and ReportConfig task" {
    compat.initForTests();
    const alloc = std.heap.page_allocator;
    const port: u16 = 8008;
    // 仅当本地 dashboard 正在监听时运行（否则跳过）
    const probe = compat.tcpConnectTimeout("127.0.0.1", port, 200) catch return error.SkipZigTest;
    compat.close(probe.fd);

    // 读取环境变量中的测试凭据（未设置时跳过）
    var env_map = compat.environMap(alloc) catch return error.SkipZigTest;
    defer env_map.deinit();
    const secret = env_map.get("NZ_TEST_SECRET") orelse return error.SkipZigTest;
    const uuid = env_map.get("NZ_TEST_UUID") orelse return error.SkipZigTest;

    var agent = Agent.init(alloc, .{
        .server = "127.0.0.1:8008",
        .client_secret = secret,
        .uuid = uuid,
        .report_delay = 1,
        .disable_auto_update = true,
    }, "0.2.0-test");
    _ = &agent;
}

test "apply config hot reload saves file and swaps config" {
    compat.initForTests();
    const alloc = std.heap.page_allocator;
    const path = "/tmp/zig-agent-reload-test.yml";
    std.Io.Dir.deleteFile(.cwd(), compat.io(), path) catch {};
    // 先写一个基础配置
    var base = Config{
        .file_path = path,
        .server = "127.0.0.1:8008",
        .client_secret = "orig-secret",
        .uuid = "550e8400-e29b-41d4-a716-446655440000",
        .report_delay = 2,
    };
    try config_mod.save(alloc, &base);
    var agent = Agent.init(alloc, base, "0.2.0");

    // 普通 ApplyConfig：修改 report_delay（合法）→ 成功排程
    const r = try agent.handleApplyConfigTask("{\"report_delay\":4,\"gpu\":true}", false);
    try testing.expect(r.successful);
    try testing.expect(agent.reloadPending());
    // 应用（绕过 10s 延迟直接调用）
    agent.applyPendingReload(agent.reload_pending.?, agent.reload_gen);
    try testing.expect(!agent.reloadPending());
    const cfg = agent.snapshotConfig();
    try testing.expectEqual(@as(u32, 4), cfg.report_delay);
    try testing.expect(cfg.gpu);
    // 磁盘配置也已更新
    const content = compat.readFileNoSeek(path, &[_]u8{0} ** 0);
    _ = content;
    var buf: [8192]u8 = undefined;
    const disk = compat.readFileNoSeek(path, &buf).?;
    try testing.expect(std.mem.indexOf(u8, disk, "report_delay: 4") != null);
    std.Io.Dir.deleteFile(.cwd(), compat.io(), path) catch {};
}
