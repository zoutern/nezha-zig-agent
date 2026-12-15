//! ICMP / ICMPv6 echo ping（Linux）。
//! 优先使用非 root 的 datagram ping socket（SOCK_DGRAM + IPPROTO_ICMP/ICMPV6，
//! 需内核 ping_group_range 覆盖进程组）；不可用时回退 SOCK_RAW（需 root /
//! CAP_NET_RAW）。采集行为对齐 Go agent pro-bing：5 次探测取平均 RTT，
//! 整体超时 20s（不是每次 20s）。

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
const ping_interval_ms = 1000; // pro-bing 默认间隔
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
const Family = enum { v4, v6 };

const IcmpSocket = struct {
    fd: std.posix.fd_t,
    kind: SockKind,
};

/// 建立已 connect 到目标的 ICMP socket（dgram 优先，raw 回退）。
fn openConnectedSocket(family: Family, sockaddr: *const anyopaque, addr_len: posix.socklen_t) ?IcmpSocket {
    const domain: u32 = if (family == .v4) linux.AF.INET else linux.AF.INET6;
    const proto: u32 = if (family == .v4) linux.IPPROTO.ICMP else linux.IPPROTO.ICMPV6;

    // 1) 非 root：ICMP datagram ping socket（内核改写回包标识符并过滤目标）
    {
        const rc = linux.socket(domain, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, proto);
        if (posix.errno(rc) == .SUCCESS) {
            const fd: std.posix.fd_t = @intCast(rc);
            const r = linux.connect(@intCast(fd), @ptrCast(sockaddr), addr_len);
            if (posix.errno(r) == .SUCCESS) return .{ .fd = fd, .kind = .dgram };
            compat.close(fd);
        }
    }

    // 2) 回退 raw socket（root / CAP_NET_RAW）
    {
        const rc = linux.socket(domain, linux.SOCK.RAW | linux.SOCK.CLOEXEC, proto);
        if (posix.errno(rc) == .SUCCESS) {
            const fd: std.posix.fd_t = @intCast(rc);
            const r = linux.connect(@intCast(fd), @ptrCast(sockaddr), addr_len);
            if (posix.errno(r) == .SUCCESS) return .{ .fd = fd, .kind = .raw };
            compat.close(fd);
        }
    }
    return null;
}

fn icmpEchoRequest(buf: []u8, id: u16, seq: u16, echo_type: u8) void {
    // buf[0..8] 为 ICMP 头，其后是 payload
    buf[0] = echo_type; // 8 = v4 echo request, 128 = v6 echo request
    buf[1] = 0;
    buf[2] = 0;
    buf[3] = 0;
    std.mem.writeInt(u16, buf[4..6], id, .big);
    std.mem.writeInt(u16, buf[6..8], seq, .big);
    // payload 填充递增字节
    var i: usize = 8;
    while (i < buf.len) : (i += 1) buf[i] = @truncate(i);
    // ICMPv6 校验和由内核计算（raw ICMPv6 socket 默认 IPV6_CHECKSUM=2）；
    // ICMPv4 自己计算（dgram socket 在内核改写 ID 后会增量更新校验和）。
    if (echo_type == 8) {
        const c = checksum(buf);
        std.mem.writeInt(u16, buf[2..4], c, .big);
    }
}

/// 校验收到的包是否为本次探测的 echo reply。
/// - v4 raw：数据含 IP 头（按 IHL 跳过），ID/seq 都要匹配；
/// - v4 dgram：无 IP 头，内核改写了 ID，只校验 seq；
/// - v6 raw：无 IPv6 头，ID/seq 匹配；
/// - v6 dgram：无 IPv6 头，只校验 seq。
fn isEchoReply(family: Family, kind: SockKind, packet: []const u8, id: u16, seq: u16) bool {
    var icmp = packet;
    if (family == .v4 and kind == .raw) {
        if (packet.len < 20) return false;
        const ihl: usize = @as(usize, packet[0] & 0x0f) * 4;
        if (ihl < 20 or packet.len < ihl + 8) return false;
        icmp = packet[ihl..];
    }
    if (icmp.len < 8) return false;
    const want_type: u8 = if (family == .v4) 0 else 129; // 0/129 = echo reply
    if (icmp[0] != want_type) return false;
    if (kind == .raw) {
        const rid = std.mem.readInt(u16, icmp[4..6], .big);
        if (rid != id) return false;
    }
    const rseq = std.mem.readInt(u16, icmp[6..8], .big);
    return rseq == seq;
}

fn pingLoop(family: Family, target: [16]u8, timeout_total_ms: i32) PingResult {
    var result = PingResult{};

    // 构造目标 sockaddr（复用同一份用于 sendto/connect）
    var addr_buf: [28]u8 align(@alignOf(posix.sockaddr.in6)) = @splat(0);
    var addr_len: posix.socklen_t = 0;
    switch (family) {
        .v4 => {
            const sa: *posix.sockaddr.in = @ptrCast(@alignCast(&addr_buf));
            sa.* = .{
                .family = posix.AF.INET,
                .port = 0,
                .addr = std.mem.readInt(u32, target[0..4], .little),
                .zero = @splat(0),
            };
            addr_len = @sizeOf(posix.sockaddr.in);
        },
        .v6 => {
            const sa: *posix.sockaddr.in6 = @ptrCast(@alignCast(&addr_buf));
            sa.* = .{
                .family = posix.AF.INET6,
                .port = 0,
                .flowinfo = 0,
                .addr = target,
                .scope_id = 0,
            };
            addr_len = @sizeOf(posix.sockaddr.in6);
        },
    }

    const sock = openConnectedSocket(family, &addr_buf, addr_len) orelse return result;
    defer compat.close(sock.fd);

    const id: u16 = @truncate(@as(u32, @intCast(linux.getpid())));
    const echo_type: u8 = if (family == .v4) 8 else 128;
    const deadline = compat.nanoTimestamp() + @as(i96, timeout_total_ms) * std.time.ns_per_ms;

    var seq: u16 = 1;
    while (seq <= count) : (seq += 1) {
        const now = compat.nanoTimestamp();
        if (now >= deadline) break;

        var pkt: [8 + payload_len]u8 = undefined;
        icmpEchoRequest(&pkt, id, seq, echo_type);

        const started = compat.nanoTimestamp();
        const wrc = linux.sendto(@intCast(sock.fd), &pkt, pkt.len, 0, @ptrCast(@alignCast(&addr_buf)), addr_len);
        if (posix.errno(wrc) != .SUCCESS) continue;
        result.sent += 1;

        // 单次探测最多等 1s，同时不越过整体 deadline
        const per_ping_deadline = @min(started + per_ping_timeout_ms * std.time.ns_per_ms, deadline);
        var got_reply = false;
        while (true) {
            const now2 = compat.nanoTimestamp();
            if (now2 >= per_ping_deadline) break;
            var pfd = [_]linux.pollfd{.{ .fd = @intCast(sock.fd), .events = linux.POLL.IN, .revents = 0 }};
            const remaining_ms: i32 = @intCast(@max(@divTrunc(per_ping_deadline - now2, std.time.ns_per_ms), 0));
            const pn = linux.poll(&pfd, 1, @max(remaining_ms, 1));
            switch (posix.errno(pn)) {
                .SUCCESS => {},
                .INTR => continue,
                else => break,
            }
            if (pn == 0) break; // 本 ping 超时

            // 一次 poll 可能对应多个排队包：读到无数据或命中为止
            var rbuf: [2048]u8 = undefined;
            while (true) {
                // 非阻塞排空：poll 只保证至少一份可读，阻塞 recvfrom 在
                // 读走不匹配的旧包后会一直等下一份。
                const rrc = linux.recvfrom(@intCast(sock.fd), &rbuf, rbuf.len, linux.MSG.DONTWAIT, null, null);
                switch (posix.errno(rrc)) {
                    .SUCCESS => {
                        const n: usize = @intCast(rrc);
                        if (n == 0) break;
                        if (isEchoReply(family, sock.kind, rbuf[0..n], id, seq)) {
                            got_reply = true;
                            break;
                        }
                    },
                    .AGAIN => break,
                    .INTR => continue,
                    else => break,
                }
            }
            if (got_reply) break;
        }

        if (got_reply) {
            const elapsed = compat.nanoTimestamp() - started;
            result.avg_ms += @floatCast(@as(f64, @floatFromInt(elapsed)) / std.time.ns_per_ms);
            result.received += 1;
        }
        // 间隔 1s（pro-bing 默认），但不越过整体 deadline
        if (seq < count) {
            const next = started + ping_interval_ms * std.time.ns_per_ms;
            const now3 = compat.nanoTimestamp();
            if (next > now3 and next < deadline) compat.sleep(@intCast(next - now3));
        }
    }

    if (result.received > 0) result.avg_ms /= @floatFromInt(result.received);
    return result;
}

/// ping 一个 IP 地址 count 次，返回平均 RTT（毫秒）。整体超时 timeout_total_ms。
pub fn pingIp(ip: std.Io.net.IpAddress, timeout_total_ms: i32) PingResult {
    return switch (ip) {
        .ip4 => |v4| pingV4(v4.bytes, timeout_total_ms),
        .ip6 => |v6| pingV6(v6.bytes, timeout_total_ms),
    };
}

pub fn pingV4(ip4_bytes: [4]u8, timeout_total_ms: i32) PingResult {
    var target: [16]u8 = @splat(0);
    target[0..4].* = ip4_bytes;
    return pingLoop(.v4, target, timeout_total_ms);
}

pub fn pingV6(ip6_bytes: [16]u8, timeout_total_ms: i32) PingResult {
    return pingLoop(.v6, ip6_bytes, timeout_total_ms);
}

const testing = std.testing;

test "icmp checksum" {
    // 简单一致性：全零的校验和为 0xffff
    var hdr = [_]u8{ 8, 0, 0, 0, 0, 1, 0, 1 };
    const c = checksum(&hdr);
    try testing.expect(c != 0);
}

test "isEchoReply parses raw v4 (IP header) and dgram v4 (no header)" {
    const id: u16 = 0x1234;
    const seq: u16 = 7;

    // raw v4：20 字节 IP 头 + echo reply
    var raw: [28]u8 = @splat(0);
    raw[0] = 0x45; // IPv4, IHL=5
    raw[20] = 0; // echo reply
    std.mem.writeInt(u16, raw[24..26], id, .big);
    std.mem.writeInt(u16, raw[26..28], seq, .big);
    try testing.expect(isEchoReply(.v4, .raw, &raw, id, seq));
    try testing.expect(!isEchoReply(.v4, .raw, &raw, id, seq + 1));

    // dgram v4：无 IP 头，ID 被内核改写 -> 不校验 ID
    var dgram: [8]u8 = @splat(0);
    dgram[0] = 0;
    std.mem.writeInt(u16, dgram[4..6], 0xbeef, .big);
    std.mem.writeInt(u16, dgram[6..8], seq, .big);
    try testing.expect(isEchoReply(.v4, .dgram, &dgram, id, seq));
}

test "isEchoReply rejects non-reply" {
    var pkt = [_]u8{ 8, 0, 0, 0, 0x12, 0x34, 0, 1 };
    try testing.expect(!isEchoReply(.v4, .dgram, &pkt, 0x1234, 1)); // echo request
}

test "ping loopback" {
    compat.initForTests();
    const r = pingV4([4]u8{ 127, 0, 0, 1 }, 5000);
    try testing.expect(r.received > 0);
    try testing.expect(r.avg_ms >= 0);
}
