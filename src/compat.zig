//! Zig 0.16 兼容层：std 的同步原语/时钟已迁移到 std.Io 范式，
//! socket 等 syscall 直接走 std.os.linux，这里统一收口供全项目使用。

const std = @import("std");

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

/// 建立 TCP 连接：先试 IP 字面量，否则走 DNS（/etc/hosts + resolv.conf）。
pub fn tcpConnect(host: []const u8, port: u16) !TcpStream {
    if (std.Io.net.IpAddress.parse(host, port)) |ip| {
        return tcpConnectIp(ip);
    } else |_| {}
    return tcpConnectDns(host, port);
}

fn tcpConnectDns(host: []const u8, port: u16) !TcpStream {
    const hostname = std.Io.net.HostName.init(host) catch return error.UnknownHostName;
    var results: [16]std.Io.net.HostName.LookupResult = undefined;
    var q: std.Io.Queue(std.Io.net.HostName.LookupResult) = .init(&results);
    std.Io.net.HostName.lookup(hostname, io(), &q, .{ .port = port }) catch return error.UnknownHostName;

    var last_err: anyerror = error.UnknownHostName;
    while (true) {
        const r = q.getOne(io()) catch break; // error.Closed => 解析结束
        switch (r) {
            .canonical_name => {},
            .address => |ip| {
                return tcpConnectIp(ip) catch |e| {
                    last_err = e;
                    continue;
                };
            },
        }
    }
    return last_err;
}

pub fn tcpConnectIp(ip: std.Io.net.IpAddress) !TcpStream {
    const fd = blk: {
        switch (ip) {
            .ip4 => {
                const rc = std.os.linux.socket(std.posix.AF.INET, std.posix.SOCK.STREAM | std.posix.SOCK.CLOEXEC, 0);
                break :blk switch (std.posix.errno(rc)) {
                    .SUCCESS => @as(std.posix.fd_t, @intCast(rc)),
                    else => |e| return std.posix.unexpectedErrno(e),
                };
            },
            .ip6 => {
                const rc = std.os.linux.socket(std.posix.AF.INET6, std.posix.SOCK.STREAM | std.posix.SOCK.CLOEXEC, 0);
                break :blk switch (std.posix.errno(rc)) {
                    .SUCCESS => @as(std.posix.fd_t, @intCast(rc)),
                    else => |e| return std.posix.unexpectedErrno(e),
                };
            },
        }
    };
    errdefer close(fd);

    // TCP_NODELAY
    const one: c_int = 1;
    _ = std.os.linux.setsockopt(@intCast(fd), std.os.linux.IPPROTO.TCP, std.os.linux.TCP.NODELAY, @ptrCast(&one), @sizeOf(c_int));

    var addr_len: std.posix.socklen_t = 0;
    var addr_buf: [28]u8 = undefined; // sockaddr_in6 大小
    switch (ip) {
        .ip4 => |v4| {
            const sa: *std.posix.sockaddr.in = @ptrCast(@alignCast(&addr_buf));
            sa.* = .{
                .family = std.posix.AF.INET,
                .port = std.mem.nativeToBig(u16, v4.port),
                .addr = std.mem.readInt(u32, &v4.bytes, .little),
                .zero = @splat(0),
            };
            addr_len = @sizeOf(std.posix.sockaddr.in);
        },
        .ip6 => |v6| {
            const sa: *std.posix.sockaddr.in6 = @ptrCast(@alignCast(&addr_buf));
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
    const rc = std.os.linux.connect(@intCast(fd), @ptrCast(&addr_buf), addr_len);
    switch (std.posix.errno(rc)) {
        .SUCCESS => {},
        else => |e| return std.posix.unexpectedErrno(e),
    }
    return .{ .fd = @intCast(fd) };
}

/// 解析主机名为 IPv4 地址（ICMP ping 用）。支持字面量与 DNS。
pub fn resolveHostV4(host: []const u8) ?[4]u8 {
    if (std.Io.net.IpAddress.parse(host, 0)) |ip| {
        return switch (ip) {
            .ip4 => |v4| v4.bytes,
            .ip6 => null,
        };
    } else |_| {}
    const hostname = std.Io.net.HostName.init(host) catch return null;
    var results: [8]std.Io.net.HostName.LookupResult = undefined;
    var q: std.Io.Queue(std.Io.net.HostName.LookupResult) = .init(&results);
    std.Io.net.HostName.lookup(hostname, io(), &q, .{ .port = 0 }) catch return null;
    while (true) {
        const r = q.getOne(io()) catch break;
        switch (r) {
            .canonical_name => {},
            .address => |ip| {
                switch (ip) {
                    .ip4 => |v4| return v4.bytes,
                    .ip6 => continue,
                }
            },
        }
    }
    return null;
}

/// 解析 "host:port" 并建立 TCP 连接（NAT/FM 目标地址）。
pub fn tcpConnectSplit(host_port: []const u8) !TcpStream {
    const colon = std.mem.lastIndexOfScalar(u8, host_port, ':') orelse return error.InvalidAddress;
    const port = std.fmt.parseInt(u16, host_port[colon + 1 ..], 10) catch return error.InvalidAddress;
    return tcpConnect(host_port[0..colon], port);
}

pub fn shutdownWrite(fd: std.posix.fd_t) void {
    // SHUT_RDWR = 2
    _ = std.os.linux.shutdown(@intCast(fd), 2);
}

pub fn milliTimestamp() i64 {
    return std.Io.Timestamp.now(io(), .real).toMilliseconds();
}
