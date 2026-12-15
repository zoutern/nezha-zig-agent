//! agent 会话编排：连接 → ReportSystemInfo2 → RequestTask 常驻流 →
//! ReportSystemState 每秒上报；出错后由外层 10s 重连。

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

pub const Agent = struct {
    alloc: std.mem.Allocator,
    cfg: Config,
    collector: monitor.Collector = .{},
    host_cache: ?monitor.HostInfo = null,
    agent_version: []const u8,

    // GeoIP 状态（对齐 Go monitor/myip.go 的缓存/重试语义）
    prev_dashboard_boot: u64 = 0,
    geo_reported: bool = false,
    geo_query_ip: []const u8 = "",
    geo_ip_changed: bool = true,
    geo_retry_times: u32 = 0,
    geo_failed_started: i64 = 0,
    geo_latest_retry: i64 = 0,
    country_code: []const u8 = "",

    // 面板推送配置（ApplyConfig/ServerTransferApply）的延迟重载状态
    reload_mutex: compat.Mutex = .{},
    reload_gen: u64 = 0,
    reload_pending: ?Config = null,
    /// pending 重载是否来自 ServerTransferApply（普通 ApplyConfig 不得打断它）
    reload_is_transfer: bool = false,
    /// 当前活动连接（重载生效时需要断开重连）
    active_conn: ?*h2.Conn = null,

    pub fn init(alloc: std.mem.Allocator, cfg: Config, agent_version: []const u8) Agent {
        var a = Agent{ .alloc = alloc, .cfg = cfg, .agent_version = agent_version };
        a.collector.skip_connection_count = cfg.skip_connection_count;
        a.collector.skip_procs_count = cfg.skip_procs_count;
        a.collector.nic_allowlist = cfg.nic_allowlist;
        a.collector.disk_allowlist = cfg.hard_drive_partition_allowlist;
        dns_mod.setServers(cfg.dns);
        return a;
    }

    pub fn run(self: *Agent) !void {
        // 自动更新（对齐 Go run()：启动时检查一次 + 周期检查；更新成功 exit(1)，
        // 由 systemd/OpenRC 重启进入新版本）。默认关闭（disable_auto_update），
        // 见 config.zig 注释。
        if (!self.cfg.disable_auto_update) {
            const res = update_mod.checkAndApply(self.alloc, &self.cfg, self.agent_version, self.country_code);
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

    fn splitServer(self: *Agent) !struct { host: []const u8, port: u16 } {
        const server = self.cfg.server;
        const default_port: u16 = if (self.cfg.tls) 443 else 5555;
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

    fn authMetadata(self: *Agent) [4]h2.HeaderPair {
        return .{
            .{ "client-uuid", self.cfg.uuid },
            .{ "client-secret", self.cfg.client_secret },
            .{ "client_uuid", self.cfg.uuid },
            .{ "client_secret", self.cfg.client_secret },
        };
    }

    fn runOnce(self: *Agent) !void {
        const parts = try self.splitServer();
        const tls_mode: ?h2.TlsMode = if (!self.cfg.tls) null else if (self.cfg.insecure_tls) .insecure else .verify;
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
        logger.log("Connection to {s} established", .{self.cfg.server});

        const metadata = self.authMetadata();
        const authority = self.cfg.server;

        // 1. ReportSystemInfo2（一元）：拿到 dashboard boot time
        if (self.host_cache == null) {
            self.host_cache = try monitor.collectHost(self.alloc, self.agent_version, self.cfg.gpu, self.cfg.hard_drive_partition_allowlist);
        }
        const host_info = self.host_cache.?;
        const proto_host = proto.Host{
            .platform = host_info.platform,
            .platform_version = host_info.platform_version,
            .cpu = host_info.cpu,
            .mem_total = host_info.mem_total,
            .disk_total = host_info.disk_total,
            .swap_total = host_info.swap_total,
            .arch = host_info.arch,
            .virtualization = host_info.virtualization,
            .boot_time = host_info.boot_time,
            .version = host_info.version,
            .gpu = host_info.gpu,
        };
        var host_w = pb.Writer.init(self.alloc);
        defer host_w.deinit();
        try proto_host.encode(&host_w);

        const reply = grpc.unaryCall(conn, self.alloc, proto.rpc.report_system_info2, authority, &metadata, host_w.items(), 10 * std.time.ns_per_s) catch |err| {
            logger.log("report system info failed: {s}", .{@errorName(err)});
            return err;
        };
        defer self.alloc.free(reply);
        const receipt = try proto.Uint64Receipt.decode(reply);
        logger.log("report system info ok, dashboard boot time: {d}", .{receipt.data});

        // 1.5 GeoIP 上报（失败不阻塞主流程）；之后按 ip_report_period 周期重报。
        // 面板重启（boot time 变化）时强制上报（对齐 Go geoipReported 逻辑）。
        const dashboard_restarted = self.prev_dashboard_boot != receipt.data;
        self.prev_dashboard_boot = receipt.data;
        const force_geo = dashboard_restarted or !self.geo_reported;
        self.reportGeoIP(conn, authority, &metadata, receipt.data, force_geo) catch |err| {
            logger.log("geoip report failed: {s}", .{@errorName(err)});
        };
        {
            const geo_session = try self.alloc.create(GeoipSession);
            geo_session.* = .{
                .agent = self,
                .conn = conn,
                .authority = authority,
                .metadata = metadata,
                .dashboard_boot = receipt.data,
            };
            const t = std.Thread.spawn(.{}, GeoipSession.run, .{geo_session}) catch null;
            if (t) |th| th.detach();
        }

        // 1.6 每 10 分钟重报 Host 信息（GPU/磁盘等静态信息刷新，对齐 Go reportHost）
        {
            const host_session = try self.alloc.create(HostReportSession);
            host_session.* = .{
                .agent = self,
                .conn = conn,
                .authority = authority,
                .metadata = metadata,
            };
            const t = std.Thread.spawn(.{}, HostReportSession.run, .{host_session}) catch null;
            if (t) |th| th.detach();
        }

        // 2. RequestTask 常驻流（独立线程接收任务）
        var task_session = TaskSession{
            .agent = self,
            .conn = conn,
            .authority = authority,
            .metadata = metadata,
        };
        const task_thread = try std.Thread.spawn(.{}, TaskSession.run, .{&task_session});

        // 3. ReportSystemState 双向流：每秒上报
        self.stateLoop(conn, authority, &metadata) catch |err| {
            conn.markDead();
            task_thread.join();
            return err;
        };
        conn.markDead();
        task_thread.join();
    }

    fn reportGeoIP(self: *Agent, conn: *h2.Conn, authority: []const u8, metadata: []const h2.HeaderPair, dashboard_boot: u64, force: bool) !void {
        // 失败次数过多：按时间窗口指数退避（对齐 Go myip.go），fallback 到连接 IP
        const now_ms = compat.timestamp();
        if (self.geo_retry_times > 2 and self.geo_latest_retry > self.geo_failed_started) {
            const backoff = (self.geo_latest_retry - self.geo_failed_started) * 2;
            if (now_ms < self.geo_latest_retry + backoff) {
                logger.log("IP地址获取失败次数过多，fallback到agent连接IP", .{});
                try self.sendGeoIP(conn, authority, metadata, dashboard_boot, "", "");
                return;
            }
        }

        const fetched = geoip_mod.fetchBoth(self.alloc, self.cfg.custom_ip_api);
        var w = pb.Writer.init(self.alloc);
        defer w.deinit();
        var ipv4: []const u8 = "";
        var ipv6: []const u8 = "";
        // 注意：defer 释放必须挂在函数级作用域，写在 if 块内会在块结束时立即释放
        defer {
            if (fetched.ipv4) |ip| self.alloc.free(ip);
            if (fetched.ipv6) |ip| self.alloc.free(ip);
        }
        if (fetched.ipv4) |ip| ipv4 = ip;
        if (fetched.ipv6) |ip| ipv6 = ip;
        logger.debug("geoip fetched: v4={s} v6={s}", .{ ipv4, ipv6 });

        // 记录本次查询 IP 与变更状态（对齐 Go FetchIP 的 geoIPChanged 语义）
        const use6 = self.cfg.use_ipv6_country_code;
        var query_ip: []const u8 = "";
        if (ipv6.len > 0 and (use6 or ipv4.len == 0)) {
            query_ip = ipv6;
        } else if (ipv4.len > 0) {
            query_ip = ipv4;
        }
        var changed = self.geo_ip_changed;
        if (query_ip.len > 0) {
            changed = !std.mem.eql(u8, self.geo_query_ip, query_ip) or changed;
            self.geo_query_ip = query_ip;
            self.geo_retry_times = 0;
        } else {
            self.geo_retry_times += 1;
            self.geo_latest_retry = now_ms;
            if (self.geo_retry_times == 1) self.geo_failed_started = now_ms;
            logger.log("IP地址获取失败，稍后重试 ({d})", .{self.geo_retry_times});
        }
        self.geo_ip_changed = changed;

        if (query_ip.len == 0) {
            // 双栈都失败：上报空 IP，面板将使用连接地址（Go agent 同款 fallback）
            try self.sendGeoIP(conn, authority, metadata, dashboard_boot, "", "");
            return;
        }
        if (!changed and !force) {
            logger.debug("geoip unchanged, skip report", .{});
            return;
        }
        try self.sendGeoIP(conn, authority, metadata, dashboard_boot, ipv4, ipv6);
    }

    fn sendGeoIP(self: *Agent, conn: *h2.Conn, authority: []const u8, metadata: []const h2.HeaderPair, dashboard_boot: u64, ipv4: []const u8, ipv6: []const u8) !void {
        var w = pb.Writer.init(self.alloc);
        defer w.deinit();
        const geo = proto.GeoIP{
            .use6 = self.cfg.use_ipv6_country_code,
            .ip = .{ .ipv4 = ipv4, .ipv6 = ipv6 },
            .dashboard_boot_time = dashboard_boot,
        };
        try geo.encode(&w);
        const reply = try grpc.unaryCall(conn, self.alloc, proto.rpc.report_geoip, authority, metadata, w.items(), 10 * std.time.ns_per_s);
        defer self.alloc.free(reply);
        const echoed = try proto.GeoIP.decode(reply);
        self.country_code = echoed.country_code;
        self.geo_reported = true;
        self.geo_ip_changed = false;
        logger.log("geoip reported: v4={s} v6={s} country={s}", .{ ipv4, ipv6, echoed.country_code });
    }

    fn stateLoop(self: *Agent, conn: *h2.Conn, authority: []const u8, metadata: []const h2.HeaderPair) !void {
        const scheme: []const u8 = if (self.cfg.tls) "https" else "http";
        var headers = try grpc.requestHeaders(self.alloc, proto.rpc.report_system_state, authority, scheme, metadata);
        defer headers.deinit(self.alloc);
        const stream = try conn.startRequest(headers.items);
        var call = grpc.Call{ .conn = conn, .stream = stream };
        defer call.deinit();

        while (true) {
            const sample = self.collector.sample(self.alloc, self.cfg.temperature, self.cfg.gpu);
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
            // 释放本轮采集的堆切片
            for (sample.temperatures) |t| {
                self.alloc.free(t.name);
            }
            if (sample.temperatures.len > 0) self.alloc.free(sample.temperatures);
            if (sample.gpus.len > 0) self.alloc.free(sample.gpus);
            if (sample.gpu_models.len > 0) {
                for (sample.gpu_models) |m| self.alloc.free(m);
                self.alloc.free(sample.gpu_models);
            }

            // 清空服务端回执，避免流缓冲累积
            const now = compat.nanoTimestamp();
            while (true) {
                const receipt_bytes = call.recvMessage(self.alloc, now) catch break;
                self.alloc.free(receipt_bytes);
            }

            if (conn.isDead()) return h2.Error.ConnectionDead;
            compat.sleep(@as(u64, self.cfg.report_delay) * std.time.ns_per_s);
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

    pub const ApplyPayload = struct { data: []const u8, successful: bool };

    /// 处理面板推送配置（对齐 Go handleApplyConfigTask / handleServerTransferApplyTask）：
    /// 解析 JSON → 校验 → 10 秒延迟落盘 + 换配置 + 重连。
    /// 非 transfer 拒绝轮换 client_secret；transfer 强制 32 位 base62 secret + TLS。
    /// 整个 handler 持 reload_mutex（与 Go 一致）：保证"检查 pending → 排程"原子。
    pub fn handleApplyConfigTask(self: *Agent, payload: []const u8, is_transfer: bool) !ApplyPayload {
        self.reload_mutex.lock();
        defer self.reload_mutex.unlock();

        if (self.cfg.disable_command_execute) {
            return .{ .data = "此 Agent 已禁止命令执行 (DisableCommandExecute)", .successful = false };
        }

        var tmp = self.cfg; // 浅拷贝基线（字符串均为进程生命周期内存）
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
            if (!std.mem.eql(u8, tmp.client_secret, self.cfg.client_secret)) {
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
        // 原地换配置（字符串均为进程生命周期内存，旧值无需释放）
        self.cfg = cfg;
        self.reload_pending = null;
        self.reload_is_transfer = false;
        self.collector.skip_connection_count = cfg.skip_connection_count;
        self.collector.skip_procs_count = cfg.skip_procs_count;
        self.collector.nic_allowlist = cfg.nic_allowlist;
        self.collector.disk_allowlist = cfg.hard_drive_partition_allowlist;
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
        const interval_min: u64 = if (self.agent.cfg.self_update_period > 0)
            self.agent.cfg.self_update_period
        else
            update_mod.min_update_interval_min + (r % (update_mod.max_update_interval_min - update_mod.min_update_interval_min + 1));
        logger.log("next auto update check in {d} minutes", .{interval_min});
        while (true) {
            compat.sleep(interval_min * 60 * compat.ns_per_s);
            const res = update_mod.checkAndApply(self.agent.alloc, &self.agent.cfg, self.agent.agent_version, self.agent.country_code);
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

/// /bin/sh -c <cmd>：子进程独立会话（setsid，进程组 = pid），管道收集
/// stdout+stderr（上限 64KB），2 小时超时 kill 整个进程组。
/// 对齐 Go handleCommandTaskWithConfig（sh -c + Setpgid + 2h timeout + Dispose）。
fn runShellCommand(alloc: std.mem.Allocator, cmd: []const u8) !ExecOutput {
    const linux = std.os.linux;
    var fds: [2]std.posix.fd_t = undefined;
    {
        const rc = linux.pipe2(&fds, .{});
        if (std.posix.errno(rc) != .SUCCESS) return error.PipeFailed;
    }
    var stderr_fds: [2]std.posix.fd_t = undefined;
    {
        const rc = linux.pipe2(&stderr_fds, .{});
        if (std.posix.errno(rc) != .SUCCESS) {
            compat.close(fds[0]);
            compat.close(fds[1]);
            return error.PipeFailed;
        }
    }

    // fork 前构建子进程参数（sentinel 字符串）
    const sh_path = try alloc.dupeZ(u8, "/bin/sh");
    const cmd_sentinel = try alloc.dupeZ(u8, cmd);

    var envp_buf: [512:null]?[*:0]const u8 = undefined;
    var envp_len: usize = 0;
    {
        var env_map = compat.environMap(alloc) catch null;
        if (env_map) |*em| {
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
            compat.close(stderr_fds[0]);
            compat.close(stderr_fds[1]);
            return error.ForkFailed;
        },
    }
    const child = pid_fork == 0;
    if (child) {
        // 子进程：独立会话（进程组长），stdin 接 /dev/null，stdout/stderr 接管道
        _ = linux.setsid();
        const devnull = linux.openat(std.posix.AT.FDCWD, "/dev/null", .{ .ACCMODE = .RDONLY }, 0);
        if (std.posix.errno(devnull) == .SUCCESS) {
            _ = linux.dup2(@intCast(devnull), 0);
        }
        _ = linux.dup2(@intCast(fds[1]), 1);
        _ = linux.dup2(@intCast(stderr_fds[1]), 2);
        compat.close(fds[0]);
        compat.close(fds[1]);
        compat.close(stderr_fds[0]);
        compat.close(stderr_fds[1]);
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
    compat.close(stderr_fds[1]);
    defer {
        compat.close(fds[0]);
        compat.close(stderr_fds[0]);
    }

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    const max_out = 64 * 1024;

    const deadline = compat.nanoTimestamp() + command_timeout_ns;
    var timed_out = false;
    var still_open = [2]bool{ true, true };
    const rfds = [2]std.posix.fd_t{ fds[0], stderr_fds[0] };

    while (still_open[0] or still_open[1]) {
        // poll 阻塞等待（1s 粒度，保证超时及时触发）
        var pollfds: [2]linux.pollfd = undefined;
        var poll_count: usize = 0;
        var poll_idx: [2]usize = .{ 0, 0 };
        for (rfds, 0..) |rfd, idx| {
            if (!still_open[idx]) continue;
            pollfds[poll_count] = .{ .fd = @intCast(rfd), .events = linux.POLL.IN, .revents = 0 };
            poll_idx[poll_count] = idx;
            poll_count += 1;
        }
        if (poll_count == 0) break;
        _ = linux.poll(&pollfds, @intCast(poll_count), 1000);

        if (compat.nanoTimestamp() > deadline and !timed_out) {
            timed_out = true;
            // kill 整个进程组（setsid 后 pgid == pid）
            _ = linux.kill(-pid, .KILL);
        }

        for (pollfds[0..poll_count], 0..) |*pfd, i| {
            const idx = poll_idx[i];
            if (pfd.revents & (linux.POLL.IN | linux.POLL.HUP | linux.POLL.ERR) == 0) continue;
            var buf: [4096]u8 = undefined;
            while (true) {
                const n = compat.read(rfds[idx], &buf) catch {
                    still_open[idx] = false;
                    break;
                };
                if (n == 0) {
                    still_open[idx] = false;
                    break;
                }
                const space = max_out -| out.items.len;
                if (space > 0) out.appendSlice(alloc, buf[0..@min(n, space)]) catch {};
                if (n < buf.len) break; // 本轮数据读尽
            }
        }
    }

    var status: u32 = 0;
    _ = linux.wait4(pid, &status, 0, null);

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
    conn: *h2.Conn,
    authority: []const u8,
    metadata: [4]h2.HeaderPair,
    dashboard_boot: u64,

    fn run(self: *GeoipSession) void {
        const period_ns: u64 = @as(u64, self.agent.cfg.ip_report_period) * std.time.ns_per_s;
        while (true) {
            compat.sleep(period_ns);
            if (self.conn.isDead()) break;
            self.agent.reportGeoIP(self.conn, self.authority, &self.metadata, self.dashboard_boot, false) catch |err| {
                logger.debug("periodic geoip report failed: {s}", .{@errorName(err)});
                break;
            };
        }
        self.agent.alloc.destroy(self);
    }
};

/// 每 10 分钟重报一次 Host 静态信息（对齐 Go reportHost 的 10 分钟刷新）
const HostReportSession = struct {
    agent: *Agent,
    conn: *h2.Conn,
    authority: []const u8,
    metadata: [4]h2.HeaderPair,

    const period_s: u64 = 10 * 60;

    fn run(self: *HostReportSession) void {
        defer self.agent.alloc.destroy(self);
        while (true) {
            compat.sleep(period_s * std.time.ns_per_s);
            if (self.conn.isDead()) break;
            self.reportOnce() catch |err| {
                logger.debug("periodic host report failed: {s}", .{@errorName(err)});
                break;
            };
        }
    }

    fn reportOnce(self: *HostReportSession) !void {
        const host = try monitor.collectHost(self.agent.alloc, self.agent.agent_version, self.agent.cfg.gpu, self.agent.cfg.hard_drive_partition_allowlist);
        defer self.agent.alloc.free(host.platform);
        defer self.agent.alloc.free(host.platform_version);
        defer self.agent.alloc.free(host.arch);
        defer for (host.cpu) |c| self.agent.alloc.free(c);
        defer if (host.cpu.len > 0) self.agent.alloc.free(host.cpu);
        defer if (host.virtualization.len > 0) self.agent.alloc.free(host.virtualization);
        defer for (host.gpu) |g| self.agent.alloc.free(g);
        defer if (host.gpu.len > 0) self.agent.alloc.free(host.gpu);

        const proto_host = proto.Host{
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
        var w = pb.Writer.init(self.agent.alloc);
        defer w.deinit();
        try proto_host.encode(&w);
        const reply = try grpc.unaryCall(self.conn, self.agent.alloc, proto.rpc.report_system_info2, self.authority, &self.metadata, w.items(), 10 * std.time.ns_per_s);
        self.agent.alloc.free(reply);
        logger.debug("periodic host re-report ok", .{});
    }
};

const TaskSession = struct {
    agent: *Agent,
    conn: *h2.Conn,
    authority: []const u8,
    metadata: [4]h2.HeaderPair,

    fn wireScheme(self: *TaskSession) []const u8 {
        return if (self.agent.cfg.tls) "https" else "http";
    }

    fn run(self: *TaskSession) void {
        self.runInner() catch |err| {
            logger.debug("task stream ended: {s}", .{@errorName(err)});
        };
    }

    fn runInner(self: *TaskSession) !void {
        const scheme: []const u8 = if (self.agent.cfg.tls) "https" else "http";
        var headers = try grpc.requestHeaders(self.agent.alloc, proto.rpc.request_task, self.authority, scheme, &self.metadata);
        defer headers.deinit(self.agent.alloc);
        const stream = try self.conn.startRequest(headers.items);
        var call = grpc.Call{ .conn = self.conn, .stream = stream };
        defer call.deinit();

        logger.debug("task stream opened", .{});
        while (true) {
            // 常驻接收；无超时（连接死亡或流重置会返回错误）
            const msg = try call.recvMessage(self.agent.alloc, compat.nanoTimestamp() + 3600 * std.time.ns_per_s);
            defer self.agent.alloc.free(msg);
            const task = try proto.Task.decode(msg);
            logger.log("received task id={d} type={d}", .{ task.id, task.type });
            self.handleTask(&call, task) catch |err| {
                logger.log("task {d} failed: {s}", .{ task.id, @errorName(err) });
            };
        }
    }

    fn handleTask(self: *TaskSession, call: *grpc.Call, task: proto.Task) !void {
        var result = proto.TaskResult{ .id = task.id, .type = task.type };
        // result.data 的堆所有权：发送完成后统一释放（避免 switch 分支块退出即释放）
        var owned_data: ?[]u8 = null;
        defer if (owned_data) |d| self.agent.alloc.free(d);

        // disable_command_execute 门禁（对齐 Go agent：Terminal/MCP 文件与执行任务
        // 都受该开关约束；命中时只回执错误、不执行任何操作）。
        if (self.agent.cfg.disable_command_execute) {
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
                    const payload = mcp_mod.disabled(self.agent.alloc, gate);
                    defer self.agent.alloc.free(payload.data);
                    result = .{ .id = task.id, .type = task.type, .data = payload.data, .successful = payload.successful };
                    var w = pb.Writer.init(self.agent.alloc);
                    defer w.deinit();
                    try result.encode(&w);
                    try call.sendMessage(w.items());
                    logger.log("task {d} rejected (command execution disabled)", .{task.id});
                    return;
                },
                else => {},
            }
        }

        switch (task.type) {
            proto.task_type.terminal_grpc => {
                // 终端任务不回 TaskResult（与 Go agent 一致）
                spawnTerminalSessionImpl(self.agent, self.conn, self.authority, &self.metadata, task.data) catch |err| {
                    logger.log("terminal session failed to start: {s}", .{@errorName(err)});
                };
                return;
            },
            proto.task_type.nat => {
                // NAT 任务不回 TaskResult（与 Go agent 一致）
                if (self.agent.cfg.disable_nat) return;
                nat_mod.spawnSession(self.agent.alloc, self.conn, self.authority, &self.metadata, task.data, self.wireScheme());
                return;
            },
            proto.task_type.fm => {
                if (self.agent.cfg.disable_command_execute) return;
                fm_mod.spawnSession(self.agent.alloc, self.conn, self.authority, &self.metadata, task.data, self.wireScheme());
                return;
            },
            proto.task_type.fs_transfer => {
                if (self.agent.cfg.disable_command_execute) return;
                mcp_mod.spawnFsTransfer(self.agent.alloc, self.conn, self.authority, &self.metadata, self.wireScheme(), task.data);
                return;
            },
            proto.task_type.exec => {
                const payload = mcp_mod.exec(self.agent.alloc, task.data);
                owned_data = payload.data;
                result = .{ .id = task.id, .type = task.type, .data = payload.data, .successful = payload.successful };
            },
            proto.task_type.fs_list => {
                const payload = mcp_mod.fsList(self.agent.alloc, task.data);
                owned_data = payload.data;
                result = .{ .id = task.id, .type = task.type, .data = payload.data, .successful = payload.successful };
            },
            proto.task_type.fs_read => {
                const payload = mcp_mod.fsRead(self.agent.alloc, task.data);
                owned_data = payload.data;
                result = .{ .id = task.id, .type = task.type, .data = payload.data, .successful = payload.successful };
            },
            proto.task_type.fs_write => {
                const payload = mcp_mod.fsWrite(self.agent.alloc, task.data);
                owned_data = payload.data;
                result = .{ .id = task.id, .type = task.type, .data = payload.data, .successful = payload.successful };
            },
            proto.task_type.fs_delete => {
                const payload = mcp_mod.fsDelete(self.agent.alloc, task.data);
                owned_data = payload.data;
                result = .{ .id = task.id, .type = task.type, .data = payload.data, .successful = payload.successful };
            },
            proto.task_type.upgrade => {
                // 强制更新（面板下发）：disable_force_update 时不带数据返回失败；
                // 更新成功则进程退出（服务管理器重启后进入新版本），不再回执。
                if (self.agent.cfg.disable_force_update) return;
                logger.log("收到强制更新任务", .{});
                const res = update_mod.checkAndApply(self.agent.alloc, &self.agent.cfg, self.agent.agent_version, self.agent.country_code);
                if (res.exit) std.process.exit(1);
                // 未更新（已是最新/失败）：与 Go 一致回 Successful=false 空数据
            },
            proto.task_type.report_config => {
                blk: {
                    if (self.agent.reloadPending()) {
                        result = .{ .id = task.id, .type = task.type, .successful = false, .data = "another reload is in process" };
                        break :blk;
                    }
                    if (self.agent.cfg.disable_command_execute) {
                        result = .{ .id = task.id, .type = task.type, .successful = false, .data = "此 Agent 已禁止命令执行" };
                        break :blk;
                    }
                    logger.log("Executing Report Config Task", .{});
                    const json = config_mod.toJson(self.agent.alloc, &self.agent.cfg) catch |err| {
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
                    const payload = self.agent.handleApplyConfigTask(task.data, is_transfer) catch |err| {
                        result = .{ .id = task.id, .type = task.type, .successful = false, .data = @errorName(err) };
                        break :blk;
                    };
                    if (payload.data.len > 0) owned_data = @constCast(payload.data);
                    result = .{ .id = task.id, .type = task.type, .data = payload.data, .successful = payload.successful };
                }
            },
            proto.task_type.command => {
                if (self.agent.cfg.disable_command_execute) {
                    result = .{ .id = task.id, .type = task.type, .successful = false, .data = "此 Agent 已禁止命令执行" };
                    var w2 = pb.Writer.init(self.agent.alloc);
                    defer w2.deinit();
                    try result.encode(&w2);
                    try call.sendMessage(w2.items());
                    return;
                }
                logger.debug("exec: {s}", .{task.data});
                const started = compat.nanoTimestamp();
                const exec_out = runShellCommand(self.agent.alloc, task.data) catch |err| {
                    const msg = try std.fmt.allocPrint(self.agent.alloc, "exec failed: {s}", .{@errorName(err)});
                    owned_data = msg;
                    result = .{ .id = task.id, .type = task.type, .successful = false, .data = msg };
                    var w = pb.Writer.init(self.agent.alloc);
                    defer w.deinit();
                    try result.encode(&w);
                    try call.sendMessage(w.items());
                    return;
                };
                const elapsed_s: f32 = @floatCast(@as(f64, @floatFromInt(compat.nanoTimestamp() - started)) / std.time.ns_per_s);
                // output 所有权先交给 owned_data，包装消息时换新缓冲
                owned_data = exec_out.output;
                if (exec_out.timed_out) {
                    // 对齐 Go：超时输出 "任务执行超时\n" + 已有输出 + "\nsignal: killed"
                    const msg = std.fmt.allocPrint(self.agent.alloc, "任务执行超时\n{s}\nsignal: killed", .{exec_out.output}) catch exec_out.output;
                    if (msg.ptr != exec_out.output.ptr) {
                        self.agent.alloc.free(exec_out.output);
                        owned_data = msg;
                    }
                    result = .{ .id = task.id, .type = task.type, .delay = elapsed_s, .data = msg, .successful = false };
                } else if (exec_out.ok) {
                    result = .{ .id = task.id, .type = task.type, .delay = elapsed_s, .data = exec_out.output, .successful = true };
                } else {
                    // 对齐 Go：非零退出时 data = output + "\nexit status N"
                    const msg = std.fmt.allocPrint(self.agent.alloc, "{s}\nexit status {d}", .{ exec_out.output, exec_out.exit_code }) catch exec_out.output;
                    if (msg.ptr != exec_out.output.ptr) {
                        self.agent.alloc.free(exec_out.output);
                        owned_data = msg;
                    }
                    result = .{ .id = task.id, .type = task.type, .delay = elapsed_s, .data = msg, .successful = false };
                }
            },
            proto.task_type.icmp_ping => {
                if (self.agent.cfg.disable_send_query) {
                    result = .{ .id = task.id, .type = task.type, .successful = false, .data = "This server has disabled query sending" };
                    var w2 = pb.Writer.init(self.agent.alloc);
                    defer w2.deinit();
                    try result.encode(&w2);
                    try call.sendMessage(w2.items());
                    return;
                }
                logger.log("ICMP-Ping Task: {s}", .{task.data});
                const target = task.data;
                const ip = compat.resolveHost(target) orelse {
                    result = .{ .id = task.id, .type = task.type, .data = "cannot resolve host", .successful = false };
                    var w = pb.Writer.init(self.agent.alloc);
                    defer w.deinit();
                    try result.encode(&w);
                    try call.sendMessage(w.items());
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
                if (self.agent.cfg.disable_send_query) {
                    result = .{ .id = task.id, .type = task.type, .successful = false, .data = "This server has disabled query sending" };
                    var w2 = pb.Writer.init(self.agent.alloc);
                    defer w2.deinit();
                    try result.encode(&w2);
                    try call.sendMessage(w2.items());
                    return;
                }
                logger.log("TCP-Ping Task: {s}", .{task.data});
                // 对齐 Go net.SplitHostPort：必须带端口，IPv6 需 [::1]:port
                const hp = compat.splitHostPort(task.data) orelse {
                    const msg = "address must be host:port (IPv6 as [addr]:port)";
                    result = .{ .id = task.id, .type = task.type, .data = msg, .successful = false };
                    var w = pb.Writer.init(self.agent.alloc);
                    defer w.deinit();
                    try result.encode(&w);
                    try call.sendMessage(w.items());
                    return;
                };
                const resolved = compat.resolveHost(hp.host) orelse {
                    const msg = try std.fmt.allocPrint(self.agent.alloc, "lookup {s}: no such host", .{hp.host});
                    owned_data = msg;
                    result = .{ .id = task.id, .type = task.type, .data = msg, .successful = false };
                    var w = pb.Writer.init(self.agent.alloc);
                    defer w.deinit();
                    try result.encode(&w);
                    try call.sendMessage(w.items());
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
                    const msg = try std.fmt.allocPrint(self.agent.alloc, "connect failed: {s}", .{@errorName(err)});
                    owned_data = msg;
                    result = .{ .id = task.id, .type = task.type, .data = msg, .successful = false };
                    var w = pb.Writer.init(self.agent.alloc);
                    defer w.deinit();
                    try result.encode(&w);
                    try call.sendMessage(w.items());
                    return;
                };
                compat.close(stream.fd);
                const delay_ms: f32 = @floatCast(@as(f64, @floatFromInt(compat.nanoTimestamp() - started)) / std.time.ns_per_ms);
                result = .{ .id = task.id, .type = task.type, .delay = delay_ms, .successful = true };
            },
            proto.task_type.http_get => {
                if (self.agent.cfg.disable_send_query) {
                    result = .{ .id = task.id, .type = task.type, .successful = false, .data = "This server has disabled query sending" };
                    var w2 = pb.Writer.init(self.agent.alloc);
                    defer w2.deinit();
                    try result.encode(&w2);
                    try call.sendMessage(w2.items());
                    return;
                }
                logger.log("HTTP-GET Task: {s}", .{task.data});
                // 对齐 Go：仅支持 http/https
                if (!std.mem.startsWith(u8, task.data, "http://") and !std.mem.startsWith(u8, task.data, "https://")) {
                    result = .{ .id = task.id, .type = task.type, .successful = false, .data = "invalid URL: only http and https schemes are supported" };
                    var w = pb.Writer.init(self.agent.alloc);
                    defer w.deinit();
                    try result.encode(&w);
                    try call.sendMessage(w.items());
                    return;
                }
                const started = compat.nanoTimestamp();
                // 对齐 Go：默认校验证书（Go agent 不跳过 TLS 验证）
                const resp = http_mod.get(self.agent.alloc, task.data, false, 20_000) catch |err| {
                    const msg = try std.fmt.allocPrint(self.agent.alloc, "request failed: {s}", .{@errorName(err)});
                    owned_data = msg;
                    result = .{ .id = task.id, .type = task.type, .data = msg, .successful = false };
                    var w = pb.Writer.init(self.agent.alloc);
                    defer w.deinit();
                    try result.encode(&w);
                    try call.sendMessage(w.items());
                    return;
                };
                const delay_ms: f32 = @floatCast(@as(f64, @floatFromInt(compat.nanoTimestamp() - started)) / std.time.ns_per_ms);
                if (resp.status > 399 or resp.status < 200) {
                    const msg = try std.fmt.allocPrint(self.agent.alloc, "\n应用错误: status {d}", .{resp.status});
                    owned_data = msg;
                    result = .{ .id = task.id, .type = task.type, .data = msg, .successful = false };
                } else {
                    // 对齐 Go：HTTPS 成功时上报证书签发者 CN 与到期时间
                    if (resp.tls_issuer_cn.len > 0 and resp.tls_not_after > 0) {
                        var time_buf: [64]u8 = undefined;
                        const tstr = http_mod.formatCertNotAfter(resp.tls_not_after, &time_buf);
                        const msg = try std.fmt.allocPrint(self.agent.alloc, "{s}|{s}", .{ resp.tls_issuer_cn, tstr });
                        owned_data = msg;
                        result = .{ .id = task.id, .type = task.type, .delay = delay_ms, .data = msg, .successful = true };
                    } else {
                        result = .{ .id = task.id, .type = task.type, .delay = delay_ms, .successful = true };
                    }
                }
                resp.deinit(self.agent.alloc);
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

        var w = pb.Writer.init(self.agent.alloc);
        defer w.deinit();
        try result.encode(&w);
        try call.sendMessage(w.items());
        if (owned_data) |d| {
            // 数据已编码进 w 并发送，可以释放
            self.agent.alloc.free(d);
            owned_data = null;
        }
        logger.log("task {d} result sent ({s})", .{ task.id, if (result.successful) "ok" else "failed" });
    }
};

const TerminalTaskJson = struct {
    @"StreamID": []const u8 = "",
};

const ResizeJson = struct {
    Cols: u32 = 0,
    Rows: u32 = 0,
};

/// Web 终端会话：IOStream 双向流桥接 PTY。
/// 线程模型：main（收流+生命周期）、producer（PTY 输出 -> 流）、keepalive（30s 空帧）。
const TerminalSession = struct {
    alloc: std.mem.Allocator,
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
            const n = self.pty.read(&buf) catch break;
            if (n == 0) break;
            if (n > 0) {
                self.sendIOStreamData(buf[0..n]) catch break;
            }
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
        // 接收循环：0=input, 1=resize
        while (!self.stop.load(.acquire)) {
            const deadline: i96 = compat.nanoTimestamp() + 5 * std.time.ns_per_s;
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
                        self.pty.writeAll(data[1..]) catch break;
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
        self.alloc.destroy(self);
        logger.log("terminal session closed", .{});
    }
};

fn spawnTerminalSessionImpl(
    agent: *Agent,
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
    const stream_id = parsed.value.@"StreamID";
    if (stream_id.len == 0) {
        // 面板每 20s 会下发空探测任务，与 Go agent 一致静默忽略
        logger.debug("Terminal probe ignored (no StreamID)", .{});
        return;
    }

    const scheme: []const u8 = if (agent.cfg.tls) "https" else "http";
    var headers = try grpc.requestHeaders(alloc, proto.rpc.iostream, authority, scheme, metadata);
    defer headers.deinit(alloc);
    const stream = try conn.startRequest(headers.items);

    const sess = try alloc.create(TerminalSession);
    errdefer alloc.destroy(sess);
    const sid_copy = try alloc.dupe(u8, stream_id);
    defer alloc.free(sid_copy);

    const pt = try pty_mod.Pty.start(alloc);
    sess.* = .{
        .alloc = alloc,
        .conn = conn,
        .call = .{ .conn = conn, .stream = stream },
        .pty = pt,
    };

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
    const main_thread = try std.Thread.spawn(.{}, TerminalSession.mainRun, .{sess});
    main_thread.detach();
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
    try testing.expectEqualStrings("err-line\n", out2.output);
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
