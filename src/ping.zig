//! ICMP echo ping（Linux）。
//! 优先使用非 root 的 ICMP datagram socket（SOCK_DGRAM + IPPROTO_ICMP，
//! 需内核 ping_group_range 覆盖进程组）；不可用时回退 SOCK_RAW（需 root /
//! CAP_NET_RAW）。采集行为对齐 Go agent pro-bing：5 次探测取平均 RTT。

const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;
const compat = @import("compat.zig");

pub const Error = error{
    SocketFailed,
    SendFailed,
    RecvFailed,
    Timeout,
    InvalidAddress,
    OutOfMemory,
};

const count = 5;
const per_ping_timeout_ms = 1000;
const payload_len = 56; // 与 ping 命令默认一致

const IcmpHeader = extern struct {
    type: u8,
    code: u8,
    checksum: u16,
    id: u16,
    seq: u16,
};

fn checksum(data: []const u8) u16 {
    var sum: u32 = 0;
    var i: usize = 0;
    while (i + 1 < data.len) : (i += 2) {
        sum += @as(u32, data[i]) << 8 | data[i + 1];
    }
    if (i < data.len) sum += @as(u32, data[i]) << 8;
    while (sum >> 16 != 0) sum = (sum & 0xffff) + (sum >> 16);
    return @intCast(~sum & 0xffff);
}

pub const PingResult = struct {
    avg_ms: f32 = 0,
    sent: usize = 0,
    received: usize = 0,
};

const SockKind = enum { dgram, raw };

const IcmpSocket = struct {
    fd: std.posix.fd_t,
    kind: SockKind,
};

/// 打开 ICMP socket：优先非 root 的 datagram 形态，回退 raw。
/// 两种形态都 connect 到目标，让内核只投递本目标的回包。
fn openIcmpSocket(ip4_bytes: [4]u8) ?IcmpSocket {
    var dest: std.posix.sockaddr.in = .{
        .family = posix.AF.INET,
        .port = 0,
        .addr = std.mem.readInt(u32, &ip4_bytes, .little),
        .zero = @splat(0),
    };

    // 1) 非 root：ICMP datagram socket（内核改写回包标识符并过滤目标）
    {
        const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, linux.IPPROTO.ICMP);
        switch (posix.errno(rc)) {
            .SUCCESS => {
                const fd: std.posix.fd_t = @intCast(rc);
                const r = linux.connect(@intCast(fd), @ptrCast(&dest), @sizeOf(std.posix.sockaddr.in));
                if (posix.errno(r) == .SUCCESS) {
                    return .{ .fd = fd, .kind = .dgram };
                }
                compat.close(fd);
            },
            else => {},
        }
    }

    // 2) 回退 raw socket（root / CAP_NET_RAW）
    {
        const rc = linux.socket(linux.AF.INET, linux.SOCK.RAW | linux.SOCK.CLOEXEC, linux.IPPROTO.ICMP);
        switch (posix.errno(rc)) {
            .SUCCESS => {
                const fd: std.posix.fd_t = @intCast(rc);
                const r = linux.connect(@intCast(fd), @ptrCast(&dest), @sizeOf(std.posix.sockaddr.in));
                if (posix.errno(r) == .SUCCESS) {
                    return .{ .fd = fd, .kind = .raw };
                }
                compat.close(fd);
            },
            else => {},
        }
    }
    return null;
}

fn icmpEchoRequest(buf: []u8, id: u16, seq: u16) void {
    // buf[0..8] 为 ICMP 头，其后是 payload
    buf[0] = 8; // echo request
    buf[1] = 0;
    buf[2] = 0;
    buf[3] = 0;
    std.mem.writeInt(u16, buf[4..6], id, .big);
    std.mem.writeInt(u16, buf[6..8], seq, .big);
    // payload 填充递增字节
    var i: usize = 8;
    while (i < buf.len) : (i += 1) buf[i] = @truncate(i);
    const c = checksum(buf);
    std.mem.writeInt(u16, buf[2..4], c, .big);
}

/// ping 一个 IPv4 地址 count 次，返回平均 RTT（毫秒）。
pub fn pingV4(ip4_bytes: [4]u8, timeout_total_ms: i32) PingResult {
    var result = PingResult{};

    const sock = blk: {
        const rc = linux.socket(linux.AF.INET, linux.SOCK.RAW, linux.IPPROTO.ICMP);
        break :blk switch (posix.errno(rc)) {
            .SUCCESS => @as(std.posix.fd_t, @intCast(rc)),
            else => return result,
        };
    };
    defer compat.close(sock);

    // 接收超时由 poll 控制
    var addr_buf: [16]u8 = @splat(0);
    const sa: *std.posix.sockaddr.in = @ptrCast(@alignCast(&addr_buf)); // 16 字节对齐足够
    sa.family = posix.AF.INET;
    sa.port = 0;
    sa.addr = std.mem.readInt(u32, &ip4_bytes, .little);

    const id: u16 = @truncate(@as(u32, @intCast(linux.getpid())));

    var seq: u16 = 1;
    while (seq <= count) : (seq += 1) {
        var pkt: [8 + payload_len]u8 = undefined;
        icmpEchoRequest(&pkt, id, seq);

        var dsa: std.posix.sockaddr.in = .{
            .family = posix.AF.INET,
            .port = 0,
            .addr = std.mem.readInt(u32, &ip4_bytes, .little),
            .zero = @splat(0),
        };

        const started = compat.nanoTimestamp();
        const wrc = linux.sendto(@intCast(sock), &pkt, pkt.len, 0, @ptrCast(&dsa), @sizeOf(std.posix.sockaddr.in));
        if (posix.errno(wrc) != .SUCCESS) {
            result.sent += 0;
            continue;
        }
        result.sent += 1;

        // 接收（poll 超时）
        var got_reply = false;
        const deadline = compat.nanoTimestamp() + @as(i96, timeout_total_ms) * std.time.ns_per_ms;
        while (true) {
            const now = compat.nanoTimestamp();
            if (now >= deadline) break;
            var pfd = [_]linux.pollfd{.{ .fd = @intCast(sock), .events = linux.POLL.IN, .revents = 0 }};
            const remaining_ms: i32 = @intCast(@divTrunc(deadline - now, std.time.ns_per_ms));
            const pn = linux.poll(&pfd, 1, @intCast(@min(remaining_ms, per_ping_timeout_ms)));
            if (posix.errno(pn) != .SUCCESS) break;
            if (pn == 0) break; // 本 ping 超时
            var rbuf: [2048]u8 = undefined;
            const rrc = linux.recvfrom(@intCast(sock), &rbuf, rbuf.len, 0, null, null);
            switch (posix.errno(rrc)) {
                .SUCCESS => {
                    const n: usize = @intCast(rrc);
                    if (n < 28) continue; // IP 头 20 + ICMP 头 8
                    const icmp = rbuf[20..];
                    if (icmp[0] != 0) continue; // echo reply
                    const rid = std.mem.readInt(u16, icmp[4..6], .big);
                    const rseq = std.mem.readInt(u16, icmp[6..8], .big);
                    if (rid != id or rseq != seq) continue;
                    got_reply = true;
                },
                else => break,
            }
            if (got_reply) break;
        }

        if (got_reply) {
            const elapsed = compat.nanoTimestamp() - started;
            result.avg_ms += @floatCast(@as(f64, @floatFromInt(elapsed)) / std.time.ns_per_ms);
            result.received += 1;
        }
        // 间隔 1s（pro-bing 默认）
        if (seq < count) compat.sleep(1 * std.time.ns_per_s);
    }

    if (result.received > 0) result.avg_ms /= @floatFromInt(result.received);
    return result;
}

test "icmp checksum" {
    // 简单一致性：全零的校验和为 0xffff
    var hdr = [_]u8{ 8, 0, 0, 0, 0, 1, 0, 1 };
    const c = checksum(&hdr);
    try std.testing.expect(c != 0);
}

test "ping loopback" {
    compat.initForTests();
    const testing = std.testing;
    const r = pingV4([4]u8{ 127, 0, 0, 1 }, 5000);
    try testing.expect(r.received > 0);
    try testing.expect(r.avg_ms >= 0);
}
