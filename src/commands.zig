//! CLI 子命令（对齐 Go agent 的 service / edit）：
//! - service <install/uninstall/start/stop/restart>：systemd 与 OpenRC 服务管理
//! - edit：简化版交互式配置编辑（网卡/分区白名单、DNS、UUID、GPU/温度开关）

const std = @import("std");
const compat = @import("compat.zig");
const config_mod = @import("config.zig");
const monitor = @import("monitor.zig");
const logger = @import("log.zig");

fn printOut(msg: []const u8) void {
    var off: usize = 0;
    while (off < msg.len) {
        const n = compat.write(1, msg[off..]) catch return;
        if (n == 0) return;
        off += n;
    }
}

fn printFmt(alloc: std.mem.Allocator, comptime fmt: []const u8, args: anytype) void {
    const s = std.fmt.allocPrint(alloc, fmt, args) catch return;
    defer alloc.free(s);
    printOut(s);
}

/// 运行外部命令（继承 stdout/stderr），返回退出码（执行失败返回 -1）
fn runCmd(alloc: std.mem.Allocator, argv: []const []const u8) i32 {
    var child = std.process.spawn(compat.io(), .{
        .argv = argv,
        .stdin = .ignore,
    }) catch return -1;
    const term = child.wait(compat.io()) catch return -1;
    _ = alloc;
    return switch (term) {
        .exited => |code| @intCast(code),
        else => -1,
    };
}

fn pathExists(path: [*:0]const u8) bool {
    const fd = compat.openRead(path) catch return false;
    compat.close(fd);
    return true;
}

pub const valid_actions = [_][]const u8{ "install", "uninstall", "start", "stop", "restart" };

const InitSystem = enum { systemd, openrc, unknown };

fn detectInitSystem() InitSystem {
    if (pathExists("/run/systemd/system") or pathExists("/bin/systemctl") or pathExists("/usr/bin/systemctl")) return .systemd;
    if (pathExists("/sbin/openrc-run") or pathExists("/usr/sbin/openrc-run")) return .openrc;
    if (pathExists("/etc/init.d")) return .openrc;
    return .unknown;
}

const ServiceInfo = struct {
    name: []const u8,
    exe_path: []const u8,
    config_path: []const u8,
    workdir: []const u8,
};

fn buildServiceInfo(alloc: std.mem.Allocator, config_path_in: []const u8) !ServiceInfo {
    const exe = std.process.executablePathAlloc(compat.io(), alloc) catch return error.NoExecutablePath;
    const name_full = std.fs.path.basename(exe);
    // 未指定 -c 时使用可执行文件同目录的 config.yml（绝对路径，对齐 Go defaultConfigPath）
    var config_path: []const u8 = config_path_in;
    var is_default_path = false;
    if (config_path.len == 0) {
        const dir = std.fs.path.dirname(exe) orelse ".";
        config_path = try std.fs.path.join(alloc, &.{ dir, "config.yml" });
        is_default_path = true;
    } else if (config_mod.resolveAbsolute(alloc, config_path)) |abs| {
        config_path = abs;
    } else |_| {}
    // 自定义配置路径时服务名加后缀（对齐 Go runService 的 MD5 后缀逻辑）
    if (!is_default_path and !std.mem.endsWith(u8, config_path, "config.yml")) {
        var digest: [16]u8 = undefined;
        std.crypto.hash.Md5.hash(config_path, &digest, .{});
        const digits = "0123456789abcdef";
        // Go util.MD5Sum(path)[:7]：完整 hex 的前 7 位
        const nibbles = [7]u8{
            digest[0] >> 4, digest[0] & 0xf, digest[1] >> 4, digest[1] & 0xf,
            digest[2] >> 4, digest[2] & 0xf, digest[3] >> 4,
        };
        var hex: [7]u8 = undefined;
        for (nibbles, 0..) |n, i| hex[i] = digits[n];
        return .{
            .name = try std.fmt.allocPrint(alloc, "{s}-{s}", .{ name_full, hex }),
            .exe_path = exe,
            .config_path = try std.fmt.allocPrint(alloc, "{s}", .{config_path}),
            .workdir = std.fs.path.dirname(exe) orelse "/",
        };
    }
    return .{
        .name = name_full,
        .exe_path = exe,
        .config_path = try std.fmt.allocPrint(alloc, "{s}", .{config_path}),
        .workdir = std.fs.path.dirname(exe) orelse "/",
    };
}

/// service 子命令入口
pub fn runService(alloc: std.mem.Allocator, action: []const u8, config_path: []const u8) !void {
    var valid = false;
    for (valid_actions) |a| {
        if (std.mem.eql(u8, a, action)) valid = true;
    }
    if (!valid) {
        printOut("必须指定一个参数: <install/uninstall/start/stop/restart>\n");
        return error.InvalidAction;
    }

    const svc = try buildServiceInfo(alloc, config_path);
    const init_sys = detectInitSystem();
    printFmt(alloc, "Init system is: {s}\n", .{@tagName(init_sys)});

    switch (init_sys) {
        .systemd => try systemdService(alloc, svc, action),
        .openrc => try openrcService(alloc, svc, action),
        .unknown => {
            printOut("未识别的 init 系统，请手动配置服务。\n");
            return error.UnknownInitSystem;
        },
    }
}

fn writeUnitFile(alloc: std.mem.Allocator, svc: ServiceInfo, path: []const u8) !void {
    const unit = try std.fmt.allocPrint(alloc,
        \\[Unit]
        \\Description=哪吒监控 Agent (nezha-agent-zig)
        \\After=network-online.target
        \\Wants=network-online.target
        \\
        \\[Service]
        \\Type=simple
        \\WorkingDirectory={s}
        \\ExecStart={s} -c {s}
        \\Restart=on-failure
        \\RestartSec=10s
        \\
        \\[Install]
        \\WantedBy=multi-user.target
        \\
    , .{ svc.workdir, svc.exe_path, svc.config_path });
    const f = try std.Io.Dir.createFileAbsolute(compat.io(), path, .{ .truncate = true });
    defer f.close(compat.io());
    f.writePositionalAll(compat.io(), unit, 0) catch return error.WriteFailed;
    try f.setPermissions(compat.io(), std.Io.File.Permissions.fromMode(0o644));
}

fn systemdService(alloc: std.mem.Allocator, svc: ServiceInfo, action: []const u8) !void {
    const unit_path = try std.fmt.allocPrint(alloc, "/etc/systemd/system/{s}.service", .{svc.name});
    if (std.mem.eql(u8, action, "install")) {
        try writeUnitFile(alloc, svc, unit_path);
        _ = runCmd(alloc, &.{ "systemctl", "daemon-reload" });
        _ = runCmd(alloc, &.{ "systemctl", "enable", svc.name });
        printFmt(alloc, "已安装并启用服务 {s}.service（systemctl start {s} 立即启动）\n", .{ svc.name, svc.name });
    } else if (std.mem.eql(u8, action, "uninstall")) {
        _ = runCmd(alloc, &.{ "systemctl", "disable", "--now", svc.name });
        std.Io.Dir.deleteFileAbsolute(compat.io(), unit_path) catch {};
        _ = runCmd(alloc, &.{ "systemctl", "daemon-reload" });
        printFmt(alloc, "已卸载服务 {s}.service\n", .{svc.name});
    } else if (std.mem.eql(u8, action, "start") or std.mem.eql(u8, action, "stop") or std.mem.eql(u8, action, "restart")) {
        const rc = runCmd(alloc, &.{ "systemctl", action, svc.name });
        if (rc != 0) return error.ServiceControlFailed;
        printFmt(alloc, "{s} {s}: OK\n", .{ action, svc.name });
    }
}

fn writeOpenrcScript(alloc: std.mem.Allocator, svc: ServiceInfo, path: []const u8) !void {
    const script = try std.fmt.allocPrint(alloc,
        \\#!/sbin/openrc-run
        \\name="{s}"
        \\description="哪吒监控 Agent (nezha-agent-zig)"
        \\command="{s}"
        \\command_args="-c {s}"
        \\command_background="yes"
        \\pidfile="/run/$RC_SVCNAME.pid"
        \\output_log="/var/log/$RC_SVCNAME.log"
        \\error_log="/var/log/$RC_SVCNAME.log"
        \\
        \\depend() {{
        \\    need net
        \\}}
        \\
    , .{ svc.name, svc.exe_path, svc.config_path });
    const f = try std.Io.Dir.createFileAbsolute(compat.io(), path, .{ .truncate = true });
    defer f.close(compat.io());
    f.writePositionalAll(compat.io(), script, 0) catch return error.WriteFailed;
    try f.setPermissions(compat.io(), std.Io.File.Permissions.fromMode(0o755));
}

fn openrcService(alloc: std.mem.Allocator, svc: ServiceInfo, action: []const u8) !void {
    const script_path = try std.fmt.allocPrint(alloc, "/etc/init.d/{s}", .{svc.name});
    if (std.mem.eql(u8, action, "install")) {
        try writeOpenrcScript(alloc, svc, script_path);
        _ = runCmd(alloc, &.{ "rc-update", "add", svc.name, "default" });
        printFmt(alloc, "已安装并启用服务 {s}（rc-service {s} start 立即启动）\n", .{ svc.name, svc.name });
    } else if (std.mem.eql(u8, action, "uninstall")) {
        _ = runCmd(alloc, &.{ "rc-service", svc.name, "stop" });
        _ = runCmd(alloc, &.{ "rc-update", "del", svc.name });
        std.Io.Dir.deleteFileAbsolute(compat.io(), script_path) catch {};
        printFmt(alloc, "已卸载服务 {s}\n", .{svc.name});
    } else if (std.mem.eql(u8, action, "start") or std.mem.eql(u8, action, "stop") or std.mem.eql(u8, action, "restart")) {
        const rc = runCmd(alloc, &.{ "rc-service", svc.name, action });
        if (rc != 0) return error.ServiceControlFailed;
        printFmt(alloc, "{s} {s}: OK\n", .{ action, svc.name });
    }
}

// ---------------------------------------------------------------------------
// edit 子命令（简化交互式配置）

/// 从 stdin 读取一行（去尾部换行；EOF 返回 null）
fn readLine(alloc: std.mem.Allocator) ?[]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    var buf: [1]u8 = undefined;
    while (true) {
        const n = compat.read(0, &buf) catch return null;
        if (n == 0) {
            if (out.items.len == 0) return null;
            break;
        }
        if (buf[0] == '\n') break;
        out.append(alloc, buf[0]) catch return null;
    }
    return out.toOwnedSlice(alloc) catch null;
}

/// 列出 /proc/net/dev 的网卡名（edit 用）
pub fn listNicNames(alloc: std.mem.Allocator) ![]const []const u8 {
    var buf: [32768]u8 = undefined;
    const data = compat.readFileNoSeek("/proc/net/dev", &buf) orelse return &.{};
    var out: std.ArrayList([]const u8) = .empty;
    errdefer out.deinit(alloc);
    var it = std.mem.splitScalar(u8, data, '\n');
    var line_no: usize = 0;
    while (it.next()) |line| : (line_no += 1) {
        if (line_no < 2) continue;
        const sep = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..sep], " ");
        if (name.len == 0) continue;
        try out.append(alloc, try alloc.dupe(u8, name));
    }
    return out.toOwnedSlice(alloc);
}

/// edit 子命令：逐项询问后写回 config.yml
pub fn editAgentConfig(alloc: std.mem.Allocator, config_path: []const u8) !void {
    if (config_path.len == 0) return error.NoConfigPath;
    var cfg = config_mod.load(alloc, config_path) catch |err| {
        printFmt(alloc, "读取配置失败: {s}\n", .{@errorName(err)});
        return err;
    };
    // 重新读取一次（load 会生成/写回 UUID；这里只需要值）

    // 1. 网卡白名单
    {
        const nics = try listNicNames(alloc);
        printOut("可监控的网卡:\n");
        for (nics, 0..) |n, i| printFmt(alloc, "  {d}. {s}\n", .{ i + 1, n });
        // 简化实现：输入名称列表
        printOut("输入网卡名称（逗号分隔，留空=使用默认排除规则）: ");
        if (readLine(alloc)) |line| {
            defer alloc.free(line);
            const trimmed = std.mem.trim(u8, line, " \t\r");
            if (trimmed.len > 0) {
                var list: std.ArrayList(config_mod.NicEntry) = .empty;
                var it = std.mem.splitScalar(u8, trimmed, ',');
                while (it.next()) |raw| {
                    const name = std.mem.trim(u8, raw, " \t");
                    if (name.len == 0) continue;
                    try list.append(alloc, .{ .name = try alloc.dupe(u8, name), .allow = true });
                }
                cfg.nic_allowlist = try list.toOwnedSlice(alloc);
            }
        }
    }

    // 2. 磁盘分区白名单
    {
        printOut("\n可选的硬盘分区（/proc/self/mounts 中真实文件系统挂载点）:\n");
        var arena_state = std.heap.ArenaAllocator.init(alloc);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const parts = monitor.listPartitions(arena) catch &.{};
        for (parts) |p| {
            if (!std.mem.eql(u8, p.fstype, "swap") and std.mem.startsWith(u8, p.mountpoint, "/")) {
                printFmt(alloc, "  {s}\t{s}\t{s}\n", .{ p.mountpoint, p.fstype, p.device });
            }
        }
        printOut("输入挂载点（逗号分隔，留空=自动统计真实分区）: ");
        if (readLine(alloc)) |line| {
            defer alloc.free(line);
            const trimmed = std.mem.trim(u8, line, " \t\r");
            if (trimmed.len > 0) {
                var list: std.ArrayList([]const u8) = .empty;
                var it = std.mem.splitScalar(u8, trimmed, ',');
                while (it.next()) |raw| {
                    const mp = std.mem.trim(u8, raw, " \t");
                    if (mp.len == 0) continue;
                    try list.append(alloc, try alloc.dupe(u8, mp));
                }
                cfg.hard_drive_partition_allowlist = try list.toOwnedSlice(alloc);
            }
        }
    }

    // 3. DNS（留空 = 清空自定义 DNS，对齐 Go edit）
    {
        printOut("自定义 DNS（逗号分隔如 1.1.1.1:53,1.0.0.1:53，留空清除）: ");
        if (readLine(alloc)) |line| {
            defer alloc.free(line);
            const trimmed = std.mem.trim(u8, line, " \t\r");
            if (trimmed.len > 0) {
                var list: std.ArrayList([]const u8) = .empty;
                var it = std.mem.splitScalar(u8, trimmed, ',');
                while (it.next()) |raw| {
                    const s = std.mem.trim(u8, raw, " \t");
                    if (s.len == 0) continue;
                    try list.append(alloc, try alloc.dupe(u8, s));
                }
                cfg.dns = try list.toOwnedSlice(alloc);
            } else {
                cfg.dns = &.{};
            }
        }
    }

    // 4. UUID
    {
        printFmt(alloc, "Agent UUID [{s}]: ", .{cfg.uuid});
        if (readLine(alloc)) |line| {
            defer alloc.free(line);
            const trimmed = std.mem.trim(u8, line, " \t\r");
            if (trimmed.len > 0) cfg.uuid = try alloc.dupe(u8, trimmed);
        }
    }

    // 5. GPU / 温度
    {
        printOut("是否启用 GPU 监控？[y/N]: ");
        if (readLine(alloc)) |line| {
            defer alloc.free(line);
            cfg.gpu = std.ascii.eqlIgnoreCase(std.mem.trim(u8, line, " \t\r"), "y");
        }
        printOut("是否启用温度监控？[y/N]: ");
        if (readLine(alloc)) |line| {
            defer alloc.free(line);
            cfg.temperature = std.ascii.eqlIgnoreCase(std.mem.trim(u8, line, " \t\r"), "y");
        }
        printOut("是否开启调试模式？[y/N]: ");
        if (readLine(alloc)) |line| {
            defer alloc.free(line);
            cfg.debug = std.ascii.eqlIgnoreCase(std.mem.trim(u8, line, " \t\r"), "y");
        }
    }

    config_mod.validate(&cfg) catch |err| {
        printFmt(alloc, "配置校验失败: {s}\n", .{@errorName(err)});
        return err;
    };
    config_mod.save(alloc, &cfg) catch |err| {
        printFmt(alloc, "写入配置失败: {s}\n", .{@errorName(err)});
        return err;
    };
    printFmt(alloc, "\n配置已写入 {s}\n", .{config_path});
}
