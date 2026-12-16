const std = @import("std");
const buildinfo = @import("buildinfo");
const agent_mod = @import("agent.zig");
const logger = @import("log.zig");
const compat = @import("compat.zig");
const config_mod = @import("config.zig");
const commands = @import("commands.zig");

fn writeOut(fd: std.posix.fd_t, msg: []const u8) void {
    var off: usize = 0;
    while (off < msg.len) {
        const n = @import("compat.zig").write(fd, msg[off..]) catch return;
        if (n == 0) return;
        off += n;
    }
}

fn printUsage(fd: std.posix.fd_t) void {
    writeOut(fd,
        \\nezha-agent-zig - nezha dashboard agent, rewritten in Zig
        \\
        \\Usage:
        \\  nezha-agent-zig -s <host:port> -p <client_secret> --uuid <client_uuid> [flags]
        \\  nezha-agent-zig service <install/uninstall/start/stop/restart> [-c <config-path>]
        \\  nezha-agent-zig edit [-c <config-path>]
        \\
        \\Flags:
        \\  -c, --config         config file path (default: config.yml next to the executable)
        \\  -s, --server          dashboard address (host:port)
        \\  -p, --password        client secret (dashboard agent_secret_key)
        \\      --uuid            client uuid (per-server uuid)
        \\      --tls             use TLS
        \\      --insecure-tls    skip TLS certificate verification
        \\      --report-delay    state report interval in seconds (default 3, range 1-4)
        \\      --debug           verbose logging
        \\  -v, --version         print version
        \\  -h, --help            this help
        \\
        \\Environment:
        \\  NZ_SERVER, NZ_CLIENT_SECRET, NZ_UUID, NZ_TLS, NZ_INSECURE_TLS
        \\
    );
}

pub fn main(init: std.process.Init) !void {
    compat.initStartup(init.minimal.args, init.minimal.environ);
    // 非特权容器里 cwd 往往就是 agent 目录，崩溃产生的 core 文件会把小磁盘撑爆
    std.posix.setrlimit(.CORE, .{ .cur = 0, .max = 0 }) catch {};
    const alloc = init.gpa;
    const argv = try init.minimal.args.toSlice(init.arena.allocator());

    var show_help = false;
    var show_version = false;

    // CLI 旗标先收集（用于覆盖配置文件）
    var flag_config: ?[]const u8 = null;
    var flag_server: ?[]const u8 = null;
    var flag_secret: ?[]const u8 = null;
    var flag_uuid: ?[]const u8 = null;
    var flag_tls: ?bool = null;
    var flag_debug: ?bool = null;
    var flag_report_delay: ?u32 = null;
    var want_insecure_flag = false;

    // 子命令识别（urfave/cli 语义：全局 -c/--config 旗标可出现在子命令前后）
    var subcommand: ?[]const u8 = null;
    var subcommand_idx: ?usize = null;
    var scan_i: usize = 1;
    while (scan_i < argv.len) : (scan_i += 1) {
        const a: []const u8 = argv[scan_i];
        if (std.mem.eql(u8, a, "-c") or std.mem.eql(u8, a, "--config") or
            std.mem.eql(u8, a, "-s") or std.mem.eql(u8, a, "--server") or
            std.mem.eql(u8, a, "-p") or std.mem.eql(u8, a, "--password") or
            std.mem.eql(u8, a, "--uuid") or std.mem.eql(u8, a, "--report-delay"))
        {
            scan_i += 1;
            continue;
        }
        if (std.mem.eql(u8, a, "service") or std.mem.eql(u8, a, "edit")) {
            subcommand = a;
            subcommand_idx = scan_i;
            break;
        }
        if (!std.mem.startsWith(u8, a, "-")) break;
    }

    var i: usize = 1;
    while (i < argv.len) : (i += 1) {
        const arg: []const u8 = argv[i];
        const next: ?[]const u8 = if (i + 1 < argv.len) argv[i + 1] else null;
        if (std.mem.eql(u8, arg, "-c") or std.mem.eql(u8, arg, "--config")) {
            if (next) |v| {
                flag_config = v;
                i += 1;
            }
        } else if (std.mem.eql(u8, arg, "-s") or std.mem.eql(u8, arg, "--server")) {
            if (next) |v| {
                flag_server = v;
                i += 1;
            }
        } else if (std.mem.eql(u8, arg, "-p") or std.mem.eql(u8, arg, "--password")) {
            if (next) |v| {
                flag_secret = v;
                i += 1;
            }
        } else if (std.mem.eql(u8, arg, "--uuid")) {
            if (next) |v| {
                flag_uuid = v;
                i += 1;
            }
        } else if (std.mem.eql(u8, arg, "--tls")) {
            flag_tls = true;
        } else if (std.mem.eql(u8, arg, "--insecure-tls")) {
            flag_tls = true;
            want_insecure_flag = true;
        } else if (std.mem.eql(u8, arg, "--report-delay")) {
            if (next) |v| {
                flag_report_delay = std.fmt.parseInt(u32, v, 10) catch null;
                i += 1;
            }
        } else if (std.mem.eql(u8, arg, "--debug")) {
            flag_debug = true;
        } else if (std.mem.eql(u8, arg, "-v") or std.mem.eql(u8, arg, "--version")) {
            show_version = true;
        } else if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            show_help = true;
        }
    }

    if (show_version) {
        writeOut(1, buildinfo.version ++ "\n");
        return;
    }
    if (show_help) {
        printUsage(1);
        return;
    }

    // 子命令：service <action> / edit（Go agent 同款）
    if (subcommand) |sub| {
        if (std.mem.eql(u8, sub, "service")) {
            // service [flags] <action>：action 是子命令后的第一个非旗标参数
            var action: []const u8 = "";
            var j: usize = (subcommand_idx orelse 1) + 1;
            while (j < argv.len) : (j += 1) {
                const a: []const u8 = argv[j];
                if (std.mem.eql(u8, a, "-c") or std.mem.eql(u8, a, "--config")) {
                    j += 1;
                    continue;
                }
                if (std.mem.startsWith(u8, a, "-")) continue;
                action = a;
                break;
            }
            commands.runService(alloc, action, flag_config orelse "") catch |err| {
                writeOut(2, "service: ");
                writeOut(2, @errorName(err));
                writeOut(2, "\n");
                std.process.exit(1);
            };
            return;
        } else if (std.mem.eql(u8, sub, "edit")) {
            const path = flag_config orelse (config_mod.defaultPath(alloc) orelse "");
            commands.editAgentConfig(alloc, path) catch |err| {
                writeOut(2, "edit: ");
                writeOut(2, @errorName(err));
                writeOut(2, "\n");
                std.process.exit(1);
            };
            return;
        }
    }

    // 加载配置：config.yml（可执行文件同目录或 -c 指定，自动生成 UUID）+ NZ_* 环境变量
    var cfg: agent_mod.Config = undefined;
    if (flag_config) |p| {
        cfg = config_mod.load(alloc, p) catch |err| {
            writeOut(2, "error: load config failed: ");
            writeOut(2, @errorName(err));
            writeOut(2, "\n");
            std.process.exit(1);
        };
    } else if (config_mod.defaultPath(alloc)) |path| {
        cfg = config_mod.load(alloc, path) catch |err| {
            writeOut(2, "error: load config failed: ");
            writeOut(2, @errorName(err));
            writeOut(2, "\n");
            std.process.exit(1);
        };
    } else {
        cfg = .{};
        cfgApplyEnvMap(&cfg, init.environ_map);
    }

    // CLI 覆盖
    if (flag_server) |v| cfg.server = v;
    if (flag_secret) |v| cfg.client_secret = v;
    if (flag_uuid) |v| cfg.uuid = v;
    if (flag_tls) |v| cfg.tls = v;
    if (want_insecure_flag) {
        cfg.insecure_tls = true;
        cfg.tls = true;
    }
    if (flag_report_delay) |v| cfg.report_delay = @intCast(@min(@max(v, 1), 4));

    var debug = cfg.debug;
    if (flag_debug) |v| debug = v;
    logger.setDebug(debug);

    if (cfg.server.len == 0 or cfg.client_secret.len == 0 or cfg.uuid.len == 0) {
        printUsage(2);
        writeOut(2, "\nerror: server / client_secret / uuid are required (flags, config.yml or NZ_* env)\n");
        std.process.exit(1);
    }

    logger.log("nezha-agent-zig {s} starting: server={s} uuid={s}", .{ buildinfo.version, cfg.server, cfg.uuid });

    var agent = agent_mod.Agent.init(alloc, cfg, buildinfo.version);
    try agent.run();
}

/// 无配置文件路径时：从 init 提供的环境表应用 NZ_*
fn cfgApplyEnvMap(cfg: *agent_mod.Config, env: *std.process.Environ.Map) void {
    if (env.get("NZ_SERVER")) |v| cfg.server = v;
    if (env.get("NZ_CLIENT_SECRET")) |v| cfg.client_secret = v;
    if (env.get("NZ_UUID")) |v| cfg.uuid = v;
    if (env.get("NZ_TLS")) |v| cfg.tls = boolish(v);
    if (env.get("NZ_INSECURE_TLS")) |v| {
        if (boolish(v)) {
            cfg.insecure_tls = true;
            cfg.tls = true;
        }
    }
}

fn boolish(v: []const u8) bool {
    return std.ascii.eqlIgnoreCase(std.mem.trim(u8, v, " \t\n"), "true") or std.mem.eql(u8, v, "1");
}

test {
    std.testing.refAllDecls(@This());
    _ = @import("pb.zig");
    _ = @import("proto.zig");
    _ = @import("hpack.zig");
    _ = @import("h2.zig");
    _ = @import("monitor.zig");
    _ = @import("pty.zig");
    _ = @import("http.zig");
    _ = @import("ping.zig");
    _ = @import("dns.zig");
    _ = @import("geoip.zig");
    _ = @import("nat.zig");
    _ = @import("mcp.zig");
    _ = @import("fm.zig");
    _ = @import("config.zig");
    _ = @import("sensors.zig");
    _ = @import("update.zig");
    _ = @import("commands.zig");
}
