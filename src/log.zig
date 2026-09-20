const std = @import("std");
const compat = @import("compat.zig");

var mutex: compat.Mutex = .{};
var debug_on = false;

pub fn setDebug(on: bool) void {
    debug_on = on;
}

fn writeFd(fd: std.posix.fd_t, msg: []const u8) void {
    var off: usize = 0;
    while (off < msg.len) {
        const n = compat.write(fd, msg[off..]) catch return;
        if (n == 0) return;
        off += n;
    }
}

pub fn log(comptime fmt: []const u8, args: anytype) void {
    mutex.lock();
    defer mutex.unlock();
    var buf: [4096]u8 = undefined;
    const now = compat.milliTimestamp();
    const secs = @divTrunc(now, 1000);
    const ms: u64 = @intCast(@mod(now, 1000));
    const day_secs: u64 = @intCast(@mod(secs, 86400));
    const msg = std.fmt.bufPrint(&buf, "[{d:0>2}:{d:0>2}:{d:0>2}.{d:0>3}] NEZHA-ZIG>> " ++ fmt ++ "\n", .{
        day_secs / 3600,
        (day_secs % 3600) / 60,
        day_secs % 60,
        ms,
    } ++ args) catch buf[0..0];
    writeFd(2, msg);
}

/// 无缓冲、无视 debug 开关的追踪输出（用于排查挂起）
pub fn trace(comptime fmt: []const u8, args: anytype) void {
    var buf: [1024]u8 = undefined;
    const msg = std.fmt.bufPrint(&buf, "TRACE " ++ fmt ++ "\n", args) catch return;
    writeFd(2, msg);
}

pub fn debug(comptime fmt: []const u8, args: anytype) void {
    if (!debug_on) return;
    log(fmt, args);
}
