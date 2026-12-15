//! Zig 0.16 兼容层：std 的同步原语/时钟已迁移到 std.Io 范式，
//! socket 等 syscall 直接走 std.os.linux，这里统一收口供全项目使用。

const std = @import("std");
const dns = @import("dns.zig");

var process_io: std.Io.Threaded = .init_single_threaded;
var io_current: std.Io = std.Options.debug_io;

/// 在 main 启动时创建真实的 Threaded Io 实例。
/// debug_io 的全局单例内部缓冲极小，std.process.spawn 等操作会 OOM，
/// 因此进程启动后必须切换到自建实例。
pub fn initStartup(argv: std.process.Args, environ: std.process.Environ) void {
    process_environ = environ;
    process_io = .init(std.heap.page_allocator, .{
        .argv0 = .init(argv),
        .environ = environ,
    });
    io_current = process_io.io();
}

/// 测试环境初始化（空 argv/environ）。
pub fn initForTests() void {
    process_io = .init(std.heap.page_allocator, .{});
    io_current = process_io.io();
}

pub fn io() std.Io {
    return io_current;
}

/// 进程原始环境（供子进程继承）
pub var process_environ: std.process.Environ = .empty;

/// 解析为可修改的环境表
pub fn environMap(alloc: std.mem.Allocator) !std.process.Environ.Map {
    return process_environ.createMap(alloc);
}

pub const Mutex = struct {
    state: std.Io.Mutex = .init,

    pub fn lock(self: *Mutex) void {
        self.state.lockUncancelable(io());
    }

    pub fn unlock(self: *Mutex) void {
        self.state.unlock(io());
    }
};

/// 广播式条件变量（自带超时等待；调用方必须在循环中重查谓词）。
pub const Cond = struct {
    epoch: std.atomic.Value(u32) = .init(0),

    pub fn broadcast(self: *Cond) void {
        _ = self.epoch.fetchAdd(1, .release);
        std.Io.futexWake(io(), u32, &self.epoch.raw, std.math.maxInt(u32));
    }

    /// 不带互斥锁的定时睡眠：仅被 broadcast 唤醒或超时。
    /// 返回 false 表示超时（未被广播打断）。
    pub fn timedSleep(self: *Cond, timeout_ns: u64) bool {
        const snap = self.epoch.load(.acquire);
        const timeout: std.Io.Timeout = .{ .duration = .{
            .raw = .fromNanoseconds(@intCast(timeout_ns)),
            .clock = .boot,
        } };
        std.Io.futexWaitTimeout(io(), u32, &self.epoch.raw, snap, timeout) catch return false;
        return true;
    }

    /// 语义：解锁 m → 限时等待 → 重新加锁 m。返回 false 表示超时。
    pub fn timedWait(self: *Cond, m: *Mutex, timeout_ns: u64) bool {
        const snap = self.epoch.load(.acquire);
        m.unlock();
        defer m.lock();
        const timeout: std.Io.Timeout = .{ .duration = .{
            .raw = .fromNanoseconds(@intCast(timeout_ns)),
            .clock = .boot,
        } };
        std.Io.futexWaitTimeout(io(), u32, &self.epoch.raw, snap, timeout) catch return false;
        return true;
    }
};

pub fn sleep(ns: u64) void {
    if (ns == 0) return;
    const timeout: std.Io.Timeout = .{ .duration = .{
        .raw = .fromNanoseconds(@intCast(ns)),
        .clock = .boot,
    } };
    timeout.sleep(io()) catch {};
}

pub fn nanoTimestamp() i96 {
    return std.Io.Timestamp.now(io(), .real).nanoseconds;
}

pub fn timestamp() i64 {
    return std.Io.Timestamp.now(io(), .real).toSeconds();
}

pub const ns_per_s: u64 = std.time.ns_per_s;

// ---------------------------------------------------------------------------
// 文件 / socket syscall 封装

fn mapNetErrno(e: std.posix.E) anyerror {
    return switch (e) {
        .CONNRESET => error.ConnectionResetByPeer,
        .CONNREFUSED => error.ConnectionRefused,
        .CONNABORTED => error.ConnectionAborted,
        .TIMEDOUT => error.ConnectionTimedOut,
        .PIPE => error.BrokenPipe,
        .AGAIN => error.WouldBlock,
        .IO => error.InputOutput,
        .INTR => error.WouldBlock,
        .BADF => error.NotOpenForReading,
        .NOTCONN => error.SocketNotConnected,
        else => std.posix.unexpectedErrno(e),
    };
}

pub fn read(fd: std.posix.fd_t, buf: []u8) !usize {
    const rc = std.os.linux.read(@intCast(fd), buf.ptr, buf.len);
    return switch (std.posix.errno(rc)) {
        .SUCCESS => @intCast(rc),
        else => |e| mapNetErrno(e),
    };
}

pub fn write(fd: std.posix.fd_t, bytes: []const u8) !usize {
    const rc = std.os.linux.write(@intCast(fd), bytes.ptr, bytes.len);
    return switch (std.posix.errno(rc)) {
        .SUCCESS => @intCast(rc),
        else => |e| mapNetErrno(e),
    };
}

pub fn close(fd: std.posix.fd_t) void {
    _ = std.os.linux.close(@intCast(fd));
}

pub fn readFileNoSeek(path: [*:0]const u8, buf: []u8) ?[]u8 {
    const fd = openRead(path) catch return null;
    defer close(fd);
    var off: usize = 0;
    while (off < buf.len) {
        const n = read(fd, buf[off..]) catch return null;
        if (n == 0) break;
        off += n;
    }
    return buf[0..off];
}

pub fn openRead(path: [*:0]const u8) !std.posix.fd_t {
    const rc = std.os.linux.openat(std.posix.AT.FDCWD, path, .{}, 0);
    return switch (std.posix.errno(rc)) {
        .SUCCESS => @intCast(rc),
        .NOENT => error.FileNotFound,
        .ACCES => error.AccessDenied,
        .PERM => error.AccessDenied,
        .MFILE => error.ProcessFdQuotaExceeded,
        else => |e| std.posix.unexpectedErrno(e),
    };
}

pub fn pathExists(path: [*:0]const u8) bool {
    const fd = openRead(path) catch return false;
    close(fd);
    return true;
}

pub const TcpStream = struct {
    fd: std.posix.fd_t,
};

/// /etc/hosts 精确匹配（忽略大小写）。返回是否命中。
fn lookupHosts(host: []const u8, port: u16, out: *dns.AddressList) bool {
    var buf: [16 * 1024]u8 = undefined;
    const data = readFileNoSeek("/etc/hosts", &buf) orelse return false;
    var found = false;
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        var it = std.mem.tokenizeAny(u8, line, " \t");
        const ip_text = it.next() orelse continue;
        var matched = false;
        while (it.next()) |name| {
            if (name.len > 0 and name[0] == '#') break;
            if (std.ascii.eqlIgnoreCase(name, host)) {
                matched = true;
                break;
            }
        }
        if (!matched) continue;
        if (std.Io.net.IpAddress.parse(ip_text, port)) |ip| {
            out.append(ip);
            found = true;
        } else |_| {}
    }
    return found;
}

/// 系统解析器（/etc/resolv.conf 或 nsswitch 配置），仅在未配置自定义 DNS 时使用。
fn lookupSystem(host: []const u8, port: u16, out: *dns.AddressList) bool {
    const hostname = std.Io.net.HostName.init(host) catch return false;
    var results: [16]std.Io.net.HostName.LookupResult = undefined;
    var q: std.Io.Queue(std.Io.net.HostName.LookupResult) = .init(&results);
    std.Io.net.HostName.lookup(hostname, io(), &q, .{ .port = port }) catch return false;
    while (true) {
        const r = q.getOne(io()) catch break; // error.Closed => 解析结束
        switch (r) {
            .canonical_name => {},
            .address => |ip| out.append(ip),
        }
    }
    return out.len > 0;
}

/// 域名解析顺序：/etc/hosts -> config.dns（若配置）-> 系统解析器。
fn resolveAll(host: []const u8, port: u16) !dns.AddressList {
    var out = dns.AddressList{};
    if (lookupHosts(host, port, &out)) return out;
    if (dns.hasServers()) return dns.resolve(host, port);
    if (!lookupSystem(host, port, &out)) return error.UnknownHostName;
    return out;
}

/// 建立 TCP 连接：IP 字面量直连，域名解析后依次尝试所有地址。
pub fn tcpConnect(host: []const u8, port: u16) !TcpStream {
    if (std.Io.net.IpAddress.parse(host, port)) |ip| {
        return tcpConnectIp(ip);
    } else |_| {}
    const addrs = try resolveAll(host, port);
    var last_err: anyerror = error.UnknownHostName;
    for (addrs.slice()) |ip| {
        return tcpConnectIp(ip) catch |e| {
            last_err = e;
            continue;
        };
    }
    return last_err;
}

fn socketForIp(ip: std.Io.net.IpAddress, extra_flags: u32) !std.posix.fd_t {
    const domain: u32 = switch (ip) {
        .ip4 => std.posix.AF.INET,
        .ip6 => std.posix.AF.INET6,
    };
    const rc = std.os.linux.socket(domain, std.posix.SOCK.STREAM | std.posix.SOCK.CLOEXEC | extra_flags, 0);
    return switch (std.posix.errno(rc)) {
        .SUCCESS => @as(std.posix.fd_t, @intCast(rc)),
        else => |e| mapNetErrno(e),
    };
}

fn fillSockaddr(ip: std.Io.net.IpAddress, addr_buf: *[28]u8) std.posix.socklen_t {
    var addr_len: std.posix.socklen_t = 0;
    switch (ip) {
        .ip4 => |v4| {
            const sa: *std.posix.sockaddr.in = @ptrCast(@alignCast(addr_buf));
            sa.* = .{
                .family = std.posix.AF.INET,
                .port = std.mem.nativeToBig(u16, v4.port),
                .addr = std.mem.readInt(u32, &v4.bytes, .little),
                .zero = @splat(0),
            };
            addr_len = @sizeOf(std.posix.sockaddr.in);
        },
        .ip6 => |v6| {
            const sa: *std.posix.sockaddr.in6 = @ptrCast(@alignCast(addr_buf));
            sa.* = .{
                .family = std.posix.AF.INET6,
                .port = std.mem.nativeToBig(u16, v6.port),
                .flowinfo = v6.flow,
                .addr = v6.bytes,
                .scope_id = 0,
            };
            addr_len = @sizeOf(std.posix.sockaddr.in6);
        },
    }
    return addr_len;
}

fn setNoDelay(fd: std.posix.fd_t) void {
    const one: c_int = 1;
    _ = std.os.linux.setsockopt(@intCast(fd), std.os.linux.IPPROTO.TCP, std.os.linux.TCP.NODELAY, @ptrCast(&one), @sizeOf(c_int));
}

pub fn tcpConnectIp(ip: std.Io.net.IpAddress) !TcpStream {
    const fd = try socketForIp(ip, 0);
    errdefer close(fd);
    setNoDelay(fd);

    var addr_buf: [28]u8 align(@alignOf(std.posix.sockaddr.in6)) = undefined; // sockaddr_in6 大小
    const addr_len = fillSockaddr(ip, &addr_buf);
    const rc = std.os.linux.connect(@intCast(fd), @ptrCast(&addr_buf), addr_len);
    switch (std.posix.errno(rc)) {
        .SUCCESS => {},
        else => |e| return mapNetErrno(e),
    }
    return .{ .fd = fd };
}

/// 带超时的 TCP 连接（非阻塞 connect + poll），用于 ping 任务。
pub fn tcpConnectIpTimeout(ip: std.Io.net.IpAddress, timeout_ms: u32) !TcpStream {
    const fd = try socketForIp(ip, std.posix.SOCK.NONBLOCK);
    errdefer close(fd);
    setNoDelay(fd);

    var addr_buf: [28]u8 align(@alignOf(std.posix.sockaddr.in6)) = undefined;
    const addr_len = fillSockaddr(ip, &addr_buf);
    const rc = std.os.linux.connect(@intCast(fd), @ptrCast(&addr_buf), addr_len);
    switch (std.posix.errno(rc)) {
        .SUCCESS => {},
        .INPROGRESS, .AGAIN => {
            var pfd = [_]std.os.linux.pollfd{.{ .fd = @intCast(fd), .events = std.os.linux.POLL.OUT, .revents = 0 }};
            const pn = std.os.linux.poll(&pfd, 1, @intCast(timeout_ms));
            switch (std.posix.errno(pn)) {
                .SUCCESS => {},
                .INTR => return error.ConnectionTimedOut,
                else => |e| return mapNetErrno(e),
            }
            if (pn == 0) return error.ConnectionTimedOut;

            var so_err: i32 = 0;
            var so_len: std.posix.socklen_t = @sizeOf(i32);
            const grc = std.os.linux.getsockopt(@intCast(fd), std.os.linux.SOL.SOCKET, std.os.linux.SO.ERROR, @ptrCast(&so_err), &so_len);
            if (std.posix.errno(grc) != .SUCCESS) return error.ConnectionFailed;
            if (so_err != 0) return mapNetErrno(@enumFromInt(so_err));
        },
        else => |e| return mapNetErrno(e),
    }

    // 恢复阻塞模式（后续读线程按阻塞语义使用该 fd）
    const fl = std.os.linux.fcntl(@intCast(fd), std.os.linux.F.GETFL, 0);
    if (std.posix.errno(fl) == .SUCCESS) {
        const nonblock_bit = @as(usize, 1) << @bitOffsetOf(std.os.linux.O, "NONBLOCK");
        _ = std.os.linux.fcntl(@intCast(fd), std.os.linux.F.SETFL, fl & ~nonblock_bit);
    }
    return .{ .fd = fd };
}

/// 解析主机名为 IP（ICMP ping 用）。支持字面量、hosts、自定义 DNS 与系统解析器。
pub fn resolveHost(host: []const u8) ?std.Io.net.IpAddress {
    if (std.Io.net.IpAddress.parse(host, 0)) |ip| {
        return ip;
    } else |_| {}
    const addrs = resolveAll(host, 0) catch return null;
    return addrs.first();
}

/// 兼容入口：仅返回 IPv4。
pub fn resolveHostV4(host: []const u8) ?[4]u8 {
    const ip = resolveHost(host) orelse return null;
    return switch (ip) {
        .ip4 => |v4| v4.bytes,
        .ip6 => null,
    };
}

pub const HostPort = struct { host: []const u8, port: u16 };

/// 解析 "host:port" / "[v6]:port"（对齐 Go net.SplitHostPort 的常用行为）。
pub fn splitHostPort(s: []const u8) ?HostPort {
    if (s.len == 0) return null;
    if (s[0] == '[') {
        const close_bracket = std.mem.findScalar(u8, s, ']') orelse return null;
        if (close_bracket + 1 >= s.len or s[close_bracket + 1] != ':') return null;
        const port = std.fmt.parseInt(u16, s[close_bracket + 2 ..], 10) catch return null;
        if (close_bracket == 1) return null;
        return .{ .host = s[1..close_bracket], .port = port };
    }
    const colon = std.mem.lastIndexOfScalar(u8, s, ':') orelse return null;
    if (std.mem.findScalar(u8, s[0..colon], ':') != null) return null; // 裸 IPv6 必须加 []
    if (colon == 0 or colon + 1 >= s.len) return null;
    const port = std.fmt.parseInt(u16, s[colon + 1 ..], 10) catch return null;
    return .{ .host = s[0..colon], .port = port };
}

/// 解析 "host:port" 并建立 TCP 连接（NAT/FM 目标地址）。
pub fn tcpConnectSplit(host_port: []const u8) !TcpStream {
    const hp = splitHostPort(host_port) orelse return error.InvalidAddress;
    return tcpConnect(hp.host, hp.port);
}

pub fn shutdownWrite(fd: std.posix.fd_t) void {
    // SHUT_RDWR = 2
    _ = std.os.linux.shutdown(@intCast(fd), 2);
}

pub fn milliTimestamp() i64 {
    return std.Io.Timestamp.now(io(), .real).toMilliseconds();
}

const testing = std.testing;

test "splitHostPort" {
    const a = splitHostPort("example.com:443").?;
    try testing.expectEqualStrings("example.com", a.host);
    try testing.expectEqual(@as(u16, 443), a.port);

    const b = splitHostPort("[2606:4700::1111]:8443").?;
    try testing.expectEqualStrings("2606:4700::1111", b.host);
    try testing.expectEqual(@as(u16, 8443), b.port);

    try testing.expectEqual(@as(?HostPort, null), splitHostPort("example.com"));
    try testing.expectEqual(@as(?HostPort, null), splitHostPort("2606:4700::1111:443"));
    try testing.expectEqual(@as(?HostPort, null), splitHostPort("host:bad"));
    try testing.expectEqual(@as(?HostPort, null), splitHostPort(":80"));
    try testing.expectEqual(@as(?HostPort, null), splitHostPort("[::1]"));
}
