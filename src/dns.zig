//! 极简 DNS 解析器：按 config.dns 配置的服务器做 A/AAAA 查询。
//! - UDP 单次超时 2s，多服务器顺序尝试（最多 4 台），同时发出 A 与 AAAA 查询；
//! - 支持响应压缩指针与 CNAME 链（同响应中的 A/AAAA 全部收集）；
//! - 未配置服务器时由调用方回退系统解析器（std.Io.net.HostName.lookup）。
//! 配置通过双缓冲 + 序号原子发布，重载时无需加锁，解析线程可并发读取。

const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;

pub const max_servers = 8;
pub const max_addresses = 8;

const query_timeout_ms = 2000;
/// 单次解析最多尝试的 DNS 服务器数量（避免多台全部超时造成长阻塞）。
const max_server_try = 4;

pub const AddressList = struct {
    items: [max_addresses]std.Io.net.IpAddress = undefined,
    len: usize = 0,

    pub fn slice(self: *const AddressList) []const std.Io.net.IpAddress {
        return self.items[0..self.len];
    }

    pub fn first(self: *const AddressList) ?std.Io.net.IpAddress {
        if (self.len == 0) return null;
        return self.items[0];
    }

    pub fn append(self: *AddressList, ip: std.Io.net.IpAddress) void {
        if (self.len >= self.items.len) return;
        self.items[self.len] = ip;
        self.len += 1;
    }
};

const Server = struct { ip: std.Io.net.IpAddress };

const zero_server = Server{ .ip = .{ .ip4 = .{ .bytes = .{ 0, 0, 0, 0 }, .port = 0 } } };
var servers: [max_servers]Server = @splat(zero_server);
var server_count: std.atomic.Value(usize) = .init(0);
/// 奇数表示正在写入
var config_seq: std.atomic.Value(u32) = .init(0);

/// 设置自定义 DNS 服务器列表；解析失败的条目会被忽略。
pub fn setServers(entries: []const []const u8) void {
    var parsed: [max_servers]Server = @splat(zero_server);
    var n: usize = 0;
    for (entries) |entry| {
        if (n >= max_servers) break;
        const srv = parseServer(entry) orelse continue;
        parsed[n] = srv;
        n += 1;
    }

    // 写端：seq 变奇数 -> 写数据 -> count -> seq 加 2（偶数）
    const seq = config_seq.fetchAdd(1, .acq_rel);
    servers = parsed;
    server_count.store(n, .release);
    config_seq.store(seq + 2, .release);
}

pub fn hasServers() bool {
    return server_count.load(.acquire) > 0;
}

/// 读取一致的服务器快照；写端长时间占用时返回 null。
fn snapshot(out: *[max_servers]Server) ?usize {
    var tries: usize = 0;
    while (tries < 64) : (tries += 1) {
        const s1 = config_seq.load(.acquire);
        if (s1 & 1 != 0) continue;
        const n = server_count.load(.acquire);
        out.* = servers;
        const s2 = config_seq.load(.acquire);
        if (s1 == s2) return @min(n, max_servers);
    }
    return null;
}

pub const ResolveError = error{
    NoServers,
    InvalidName,
    ResolveFailed,
};

/// 查询 host 的 A 与 AAAA 记录，返回带端口的地址列表。
pub fn resolve(host: []const u8, port: u16) ResolveError!AddressList {
    var snap: [max_servers]Server = undefined;
    const n = snapshot(&snap) orelse return error.ResolveFailed;
    if (n == 0) return error.NoServers;

    // 先校验名字可编码，避免每台服务器重复失败
    var probe: [512]u8 = undefined;
    if (encodeQuery(&probe, 0, host, 1) == null) return error.InvalidName;

    const try_n = @min(n, max_server_try);
    for (snap[0..try_n]) |srv| {
        var out = AddressList{};
        if (queryServer(srv, host, port, &out)) return out;
    }
    return error.ResolveFailed;
}

fn parseServer(entry: []const u8) ?Server {
    const s = std.mem.trim(u8, entry, " \t\r\n");
    if (s.len == 0) return null;

    // [IPv6]:port 或 [IPv6]
    if (s[0] == '[') {
        const close = std.mem.findScalar(u8, s, ']') orelse return null;
        const host = s[1..close];
        var port: u16 = 53;
        if (close + 1 < s.len) {
            if (s[close + 1] != ':') return null;
            port = std.fmt.parseInt(u16, s[close + 2 ..], 10) catch return null;
        }
        const addr = std.Io.net.IpAddress.parseIp6(host, port) catch return null;
        return .{ .ip = addr };
    }

    // 纯 IPv6（多个冒号）只能不带端口
    if (std.mem.count(u8, s, ":") > 1) {
        const addr = std.Io.net.IpAddress.parseIp6(s, 53) catch return null;
        return .{ .ip = addr };
    }

    // IPv4:port
    if (std.mem.findScalar(u8, s, ':')) |i| {
        const host = s[0..i];
        const port = std.fmt.parseInt(u16, s[i + 1 ..], 10) catch return null;
        const addr = std.Io.net.IpAddress.parseIp4(host, port) catch return null;
        return .{ .ip = addr };
    }

    const addr = std.Io.net.IpAddress.parseIp4(s, 53) catch return null;
    return .{ .ip = addr };
}

/// 编码 DNS 查询报文（单问题）；返回报文长度，名字非法时返回 null。
fn encodeQuery(buf: []u8, id: u16, host: []const u8, qtype: u16) ?usize {
    if (buf.len < 12 + 5) return null;

    var name = host;
    if (name.len > 0 and name[name.len - 1] == '.') name = name[0 .. name.len - 1];
    if (name.len == 0 or name.len > 253) return null;

    std.mem.writeInt(u16, buf[0..2], id, .big);
    std.mem.writeInt(u16, buf[2..4], 0x0100, .big); // RD=1
    std.mem.writeInt(u16, buf[4..6], 1, .big); // QDCOUNT
    std.mem.writeInt(u16, buf[6..8], 0, .big); // ANCOUNT
    std.mem.writeInt(u16, buf[8..10], 0, .big); // NSCOUNT
    std.mem.writeInt(u16, buf[10..12], 0, .big); // ARCOUNT

    var off: usize = 12;
    var it = std.mem.splitScalar(u8, name, '.');
    while (it.next()) |label| {
        if (label.len == 0 or label.len > 63) return null;
        if (off + 1 + label.len + 5 > buf.len) return null;
        buf[off] = @intCast(label.len);
        off += 1;
        @memcpy(buf[off .. off + label.len], label);
        off += label.len;
    }
    buf[off] = 0;
    off += 1;
    std.mem.writeInt(u16, buf[off..][0..2], qtype, .big);
    off += 2;
    std.mem.writeInt(u16, buf[off..][0..2], 1, .big); // IN
    off += 2;
    return off;
}

/// 跳过域名（支持压缩指针），返回下一个字段的偏移。
fn skipName(packet: []const u8, start: usize) ?usize {
    var off = start;
    while (true) {
        if (off >= packet.len) return null;
        const len = packet[off];
        if (len == 0) return off + 1;
        if (len & 0xc0 == 0xc0) {
            if (off + 1 >= packet.len) return null;
            return off + 2; // 指针即域名结尾
        }
        if (len & 0xc0 != 0) return null;
        off += 1 + @as(usize, len);
    }
}

fn readU16(buf: []const u8, off: usize) u16 {
    return (@as(u16, buf[off]) << 8) | buf[off + 1];
}

/// 解析响应。返回 null 表示不是有效响应；true/false 表示有效响应中是否
/// 收集到地址记录。
fn parseResponse(packet: []const u8, qtype: u16, port: u16, out: *AddressList) ?bool {
    if (packet.len < 12) return null;
    const flags = readU16(packet, 2);
    if (flags & 0x8000 == 0) return null; // 必须是响应
    if (flags & 0x0200 != 0) return null; // TC：UDP 截断，忽略
    const rcode = flags & 0x000f;
    if (rcode != 0 and rcode != 3) return null; // 3 = NXDOMAIN，合法但无记录

    const qd = readU16(packet, 4);
    const an = readU16(packet, 6);

    var off: usize = 12;
    var i: usize = 0;
    while (i < qd) : (i += 1) {
        off = skipName(packet, off) orelse return null;
        if (off + 4 > packet.len) return null;
        off += 4;
    }

    var added = false;
    i = 0;
    while (i < an) : (i += 1) {
        off = skipName(packet, off) orelse return null;
        if (off + 10 > packet.len) return null;
        const rtype = readU16(packet, off);
        const rclass = readU16(packet, off + 2);
        const rdlen = readU16(packet, off + 8);
        off += 10;
        if (off + rdlen > packet.len) return null;

        if (rclass == 1) {
            if (rtype == 1 and qtype == 1 and rdlen == 4) {
                const bytes = @as(*const [4]u8, @ptrCast(packet.ptr + off)).*;
                out.append(.{ .ip4 = .{ .bytes = bytes, .port = port } });
                added = true;
            } else if (rtype == 28 and qtype == 28 and rdlen == 16) {
                const bytes = @as(*const [16]u8, @ptrCast(packet.ptr + off)).*;
                out.append(.{ .ip6 = .{ .port = port, .bytes = bytes } });
                added = true;
            }
        }
        off += rdlen;
    }
    return added;
}

fn monoMs() i64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, @intCast(ts.sec)) * 1000 + @divTrunc(@as(i64, @intCast(ts.nsec)), std.time.ns_per_ms);
}

var query_id_counter: std.atomic.Value(u16) = .init(0x5a17);

/// DNS 事务 ID；优先使用内核随机数，失败时退化为原子计数器。
fn randomId() u16 {
    var buf: [2]u8 = undefined;
    const rc = linux.getrandom(&buf, buf.len, 0);
    if (posix.errno(rc) == .SUCCESS) return std.mem.readInt(u16, &buf, .little);
    return query_id_counter.fetchAdd(1, .monotonic);
}

fn sendQuery(fd: posix.fd_t, addr: *const linux.sockaddr, addr_len: posix.socklen_t, query: []const u8) bool {
    const rc = linux.sendto(@intCast(fd), query.ptr, query.len, 0, addr, addr_len);
    return posix.errno(rc) == .SUCCESS;
}

/// 向单台服务器同时发出 A/AAAA 查询，超时内收集响应。
fn queryServer(srv: Server, host: []const u8, port: u16, out: *AddressList) bool {
    var query_a: [512]u8 = undefined;
    var query_aaaa: [512]u8 = undefined;
    const id_a = randomId();
    var id_aaaa = randomId();
    if (id_aaaa == id_a) id_aaaa +%= 1;

    const len_a = encodeQuery(&query_a, id_a, host, 1) orelse return false;
    const len_aaaa = encodeQuery(&query_aaaa, id_aaaa, host, 28) orelse return false;

    const domain: u32 = switch (srv.ip) {
        .ip4 => linux.AF.INET,
        .ip6 => linux.AF.INET6,
    };
    const rc = linux.socket(domain, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (posix.errno(rc) != .SUCCESS) return false;
    const fd: posix.fd_t = @intCast(rc);
    defer _ = linux.close(@intCast(fd));

    var addr_buf: [28]u8 align(@alignOf(posix.sockaddr.in6)) = @splat(0);
    var addr_len: posix.socklen_t = 0;
    switch (srv.ip) {
        .ip4 => |v4| {
            const sa: *posix.sockaddr.in = @ptrCast(@alignCast(&addr_buf));
            sa.* = .{
                .family = posix.AF.INET,
                .port = std.mem.nativeToBig(u16, v4.port),
                .addr = std.mem.readInt(u32, &v4.bytes, .little),
                .zero = @splat(0),
            };
            addr_len = @sizeOf(posix.sockaddr.in);
        },
        .ip6 => |v6| {
            const sa: *posix.sockaddr.in6 = @ptrCast(@alignCast(&addr_buf));
            sa.* = .{
                .family = posix.AF.INET6,
                .port = std.mem.nativeToBig(u16, v6.port),
                .flowinfo = v6.flow,
                .addr = v6.bytes,
                .scope_id = 0,
            };
            addr_len = @sizeOf(posix.sockaddr.in6);
        },
    }

    const sa_ptr: *const linux.sockaddr = @ptrCast(@alignCast(&addr_buf));
    if (!sendQuery(fd, sa_ptr, addr_len, query_a[0..len_a])) return false;
    if (!sendQuery(fd, sa_ptr, addr_len, query_aaaa[0..len_aaaa])) return false;

    const before = out.len;
    const deadline = monoMs() + query_timeout_ms;
    var got_a = false;
    var got_aaaa = false;

    while (true) {
        const remaining = deadline - monoMs();
        if (remaining <= 0) break;

        var pfd = [_]linux.pollfd{.{ .fd = @intCast(fd), .events = linux.POLL.IN, .revents = 0 }};
        const pn = linux.poll(&pfd, 1, @intCast(remaining));
        switch (posix.errno(pn)) {
            .SUCCESS => {},
            .INTR => continue,
            else => break,
        }
        if (pn == 0) break;

        var rbuf: [1500]u8 = undefined;
        while (true) {
            // 非阻塞排空：poll 只报告“可读”，阻塞 recvfrom 在读走第一份
            // 报文后可能永久等待第二份。每次排空前先等 poll，再循环读到 EAGAIN。
            const rrc = linux.recvfrom(@intCast(fd), &rbuf, rbuf.len, linux.MSG.DONTWAIT, null, null);
            switch (posix.errno(rrc)) {
                .SUCCESS => {
                    const n: usize = @intCast(rrc);
                    if (n < 2) continue;
                    const pkt = rbuf[0..n];
                    const id = readU16(pkt, 0);
                    if (id == id_a) {
                        // 有效响应（含 NODATA/NXDOMAIN）即可停止等待该查询
                        if (parseResponse(pkt, 1, port, out) != null) got_a = true;
                    } else if (id == id_aaaa) {
                        if (parseResponse(pkt, 28, port, out) != null) got_aaaa = true;
                    }
                },
                .AGAIN => break,
                .INTR => continue,
                else => break,
            }
        }

        // 等 A 与 AAAA 两个响应都到齐（或超时）再返回，避免只拿到一个地址族就丢另一半
        if (got_a and got_aaaa) break;
    }
    return out.len > before;
}

const testing = std.testing;

test "encodeQuery builds A query" {
    var buf: [512]u8 = undefined;
    const n = encodeQuery(&buf, 0x1234, "example.com", 1).?;
    try testing.expectEqual(@as(usize, 29), n);
    try testing.expectEqualSlices(u8, &.{
        0x12, 0x34, // id
        0x01, 0x00, // flags: RD
        0x00, 0x01, // qd
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        7,    'e',
        'x',  'a',
        'm',  'p',
        'l',  'e',
        3,    'c',
        'o',  'm',
        0,    0x00,
        0x01, 0x00,
        0x01,
    }, buf[0..n]);
}

test "encodeQuery accepts trailing dot and rejects bad labels" {
    var buf: [512]u8 = undefined;
    try testing.expectEqual(@as(usize, 21), encodeQuery(&buf, 0, "a.b.", 28).?);
    const long = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; // 64 字节标签 > 63
    try testing.expectEqual(@as(?usize, null), encodeQuery(&buf, 0, long, 1));
    try testing.expectEqual(@as(?usize, null), encodeQuery(&buf, 0, "a..b", 1));
}

test "parseServer forms" {
    const a = parseServer("1.1.1.1").?;
    try testing.expectEqual(@as(u16, 53), a.ip.ip4.port);
    const b = parseServer("8.8.8.8:5353").?;
    try testing.expectEqual(@as(u16, 5353), b.ip.ip4.port);
    const c = parseServer("[2606:4700:4700::1111]").?;
    try testing.expectEqual(@as(u16, 53), c.ip.ip6.port);
    const d = parseServer("[2606:4700:4700::1001]:5353").?;
    try testing.expectEqual(@as(u16, 5353), d.ip.ip6.port);
    const e = parseServer("2606:4700:4700::1111").?;
    try testing.expectEqual(@as(u16, 53), e.ip.ip6.port);
    try testing.expectEqual(@as(?Server, null), parseServer("not-an-ip"));
    try testing.expectEqual(@as(?Server, null), parseServer("1.1.1.1:99999"));
}

test "parseResponse handles compression pointer and multiple records" {
    // 头部 + 问题 + A + AAAA（记录名字使用 0xc00c 压缩指针）
    var pkt: [12 + 17 + 2 + 10 + 4 + 2 + 10 + 16]u8 = @splat(0);
    std.mem.writeInt(u16, pkt[0..2], 0xbeef, .big);
    std.mem.writeInt(u16, pkt[2..4], 0x8180, .big);
    std.mem.writeInt(u16, pkt[4..6], 1, .big);
    std.mem.writeInt(u16, pkt[6..8], 2, .big);
    var off: usize = 12;
    pkt[off] = 7;
    off += 1;
    @memcpy(pkt[off .. off + 7], "example");
    off += 7;
    pkt[off] = 3;
    off += 1;
    @memcpy(pkt[off .. off + 3], "com");
    off += 3;
    pkt[off] = 0;
    off += 1;
    std.mem.writeInt(u16, pkt[off..][0..2], 1, .big);
    off += 2;
    std.mem.writeInt(u16, pkt[off..][0..2], 1, .big);
    off += 2;

    // A 记录
    std.mem.writeInt(u16, pkt[off..][0..2], 0xc00c, .big);
    off += 2;
    std.mem.writeInt(u16, pkt[off..][0..2], 1, .big); // type A
    off += 2;
    std.mem.writeInt(u16, pkt[off..][0..2], 1, .big); // class IN
    off += 2;
    std.mem.writeInt(u32, pkt[off..][0..4], 60, .big); // ttl
    off += 4;
    std.mem.writeInt(u16, pkt[off..][0..2], 4, .big);
    off += 2;
    const v4 = [_]u8{ 93, 184, 216, 34 };
    @memcpy(pkt[off .. off + 4], &v4);
    off += 4;

    // AAAA 记录
    std.mem.writeInt(u16, pkt[off..][0..2], 0xc00c, .big);
    off += 2;
    std.mem.writeInt(u16, pkt[off..][0..2], 28, .big);
    off += 2;
    std.mem.writeInt(u16, pkt[off..][0..2], 1, .big);
    off += 2;
    std.mem.writeInt(u32, pkt[off..][0..4], 60, .big);
    off += 4;
    std.mem.writeInt(u16, pkt[off..][0..2], 16, .big);
    off += 2;
    const v6 = [_]u8{ 0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0x02, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46 };
    @memcpy(pkt[off .. off + 16], &v6);
    off += 16;
    try testing.expectEqual(off, pkt.len);

    var list = AddressList{};
    try testing.expect(parseResponse(&pkt, 1, 443, &list).?);
    try testing.expectEqual(@as(usize, 1), list.len);
    try testing.expectEqualSlices(u8, &.{ 93, 184, 216, 34 }, &list.items[0].ip4.bytes);
    try testing.expectEqual(@as(u16, 443), list.items[0].ip4.port);

    var list2 = AddressList{};
    try testing.expect(parseResponse(&pkt, 28, 53, &list2).?);
    try testing.expectEqualSlices(u8, &v6, &list2.items[0].ip6.bytes);
}

test "parseResponse rejects malformed and non-response" {
    var list = AddressList{};
    try testing.expectEqual(@as(?bool, null), parseResponse(&[_]u8{ 0, 1, 2 }, 1, 53, &list));
    var pkt = [_]u8{0} ** 12;
    std.mem.writeInt(u16, pkt[0..2], 1, .big);
    std.mem.writeInt(u16, pkt[2..4], 0x0100, .big); // query, not response
    try testing.expectEqual(@as(?bool, null), parseResponse(&pkt, 1, 53, &list));
    std.mem.writeInt(u16, pkt[2..4], 0x8183, .big); // NXDOMAIN
    try testing.expectEqual(@as(?bool, false), parseResponse(&pkt, 1, 53, &list));
}

test "skipName follows compression pointer" {
    const pkt = [_]u8{ 3, 'w', 'w', 'w', 0xc0, 0x00, 0xaa };
    try testing.expectEqual(@as(?usize, 6), skipName(&pkt, 0));
    try testing.expectEqual(@as(?usize, 6), skipName(&pkt, 4));
    try testing.expectEqual(@as(?usize, null), skipName(&pkt, 6));
}

test "setServers publishes snapshot" {
    const old = [_][]const u8{ "1.1.1.1", "8.8.8.8:5353" };
    setServers(&old);
    try testing.expect(hasServers());
    var snap: [max_servers]Server = undefined;
    const n = snapshot(&snap).?;
    try testing.expectEqual(@as(usize, 2), n);
    try testing.expectEqual(@as(u16, 53), snap[0].ip.ip4.port);
    try testing.expectEqual(@as(u16, 5353), snap[1].ip.ip4.port);

    setServers(&.{"invalid"});
    try testing.expect(!hasServers());
}

/// 本地 UDP DNS 服务器：收到 A 查询后返回 1.2.3.4。
const DnsTestServer = struct {
    fd: posix.fd_t,

    fn run(self: *DnsTestServer) void {
        var round: usize = 0;
        while (round < 2) : (round += 1) {
            var pfd = [_]linux.pollfd{.{ .fd = @intCast(self.fd), .events = linux.POLL.IN, .revents = 0 }};
            const pn = linux.poll(&pfd, 1, 1000);
            if (posix.errno(pn) != .SUCCESS or pn == 0) return;

            var src: linux.sockaddr.storage = undefined;
            var src_len: posix.socklen_t = @sizeOf(linux.sockaddr.storage);
            var qbuf: [512]u8 = undefined;
            const rrc = linux.recvfrom(@intCast(self.fd), &qbuf, qbuf.len, 0, @ptrCast(&src), &src_len);
            if (posix.errno(rrc) != .SUCCESS) return;
            const qlen: usize = @intCast(rrc);
            if (qlen < 12) continue;

            var off: usize = 12;
            while (off < qlen and qbuf[off] != 0) off += 1 + qbuf[off];
            if (off + 5 > qlen) continue;
            off += 1;
            const qtype: u16 = (@as(u16, qbuf[off]) << 8) | qbuf[off + 1];
            off += 4;

            var resp: [512]u8 = undefined;
            @memcpy(resp[0..off], qbuf[0..off]);
            resp[2] = 0x81;
            resp[3] = 0x80;
            resp[4] = 0;
            resp[5] = 1;
            resp[6] = 0;
            resp[7] = 1;
            resp[8] = 0;
            resp[9] = 0;
            resp[10] = 0;
            resp[11] = 0;

            var w = off;
            resp[w] = 0xc0;
            resp[w + 1] = 0x0c; // name -> question
            w += 2;
            if (qtype == 28) {
                resp[w] = 0;
                resp[w + 1] = 28;
                w += 2;
                resp[w] = 0;
                resp[w + 1] = 1;
                w += 2;
                resp[w..][0..4].* = .{ 0, 0, 0, 60 };
                w += 4;
                resp[w] = 0;
                resp[w + 1] = 16;
                w += 2;
                const v6 = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
                @memcpy(resp[w .. w + 16], &v6);
                w += 16;
            } else {
                resp[w] = 0;
                resp[w + 1] = 1;
                w += 2;
                resp[w] = 0;
                resp[w + 1] = 1;
                w += 2;
                resp[w..][0..4].* = .{ 0, 0, 0, 60 };
                w += 4;
                resp[w] = 0;
                resp[w + 1] = 4;
                w += 2;
                const v4 = [_]u8{ 1, 2, 3, 4 };
                @memcpy(resp[w .. w + 4], &v4);
                w += 4;
            }

            _ = linux.sendto(@intCast(self.fd), &resp, w, 0, @ptrCast(&src), src_len);
            if (qtype == 1) return;
        }
    }
};

test "resolve queries custom UDP DNS server" {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    try testing.expectEqual(posix.E.SUCCESS, posix.errno(rc));
    const fd: posix.fd_t = @intCast(rc);
    defer _ = linux.close(@intCast(fd));

    const loopback = [_]u8{ 127, 0, 0, 1 };
    var addr: posix.sockaddr.in = .{
        .family = posix.AF.INET,
        .port = 0,
        .addr = std.mem.readInt(u32, &loopback, .little),
        .zero = @splat(0),
    };
    const brc = linux.bind(@intCast(fd), @ptrCast(&addr), @sizeOf(posix.sockaddr.in));
    try testing.expectEqual(posix.E.SUCCESS, posix.errno(brc));

    var bound: posix.sockaddr.in = undefined;
    var bound_len: posix.socklen_t = @sizeOf(posix.sockaddr.in);
    const grc = linux.getsockname(@intCast(fd), @ptrCast(&bound), &bound_len);
    try testing.expectEqual(posix.E.SUCCESS, posix.errno(grc));
    const port = std.mem.nativeToBig(u16, bound.port);

    var srv = DnsTestServer{ .fd = fd };
    const th = try std.Thread.spawn(.{}, DnsTestServer.run, .{&srv});
    defer th.join();

    const entry = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{port});
    defer testing.allocator.free(entry);
    const entries = [_][]const u8{entry};
    setServers(&entries);
    defer setServers(&.{});

    const out = try resolve("example.test", 8443);
    try testing.expect(out.len >= 1);
    try testing.expectEqual(@as(u16, 8443), out.items[0].ip4.port);
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, &out.items[0].ip4.bytes);
}

test "queryServer waits for both A and AAAA responses" {
    // 服务器同时应答 A 与 AAAA，验证 resolve 收集两个地址族
    const DualServer = struct {
        fd: posix.fd_t,
        fn run(self: *@This()) void {
            var rounds: usize = 0;
            while (rounds < 2) : (rounds += 1) {
                var pfd = [_]linux.pollfd{.{ .fd = @intCast(self.fd), .events = linux.POLL.IN, .revents = 0 }};
                const pn = linux.poll(&pfd, 1, 1000);
                if (posix.errno(pn) != .SUCCESS or pn == 0) return;
                var src: linux.sockaddr.storage = undefined;
                var src_len: posix.socklen_t = @sizeOf(linux.sockaddr.storage);
                var qbuf: [512]u8 = undefined;
                const rrc = linux.recvfrom(@intCast(self.fd), &qbuf, qbuf.len, 0, @ptrCast(&src), &src_len);
                if (posix.errno(rrc) != .SUCCESS) return;
                const qlen: usize = @intCast(rrc);
                if (qlen < 12) continue;
                var off: usize = 12;
                while (off < qlen and qbuf[off] != 0) off += 1 + qbuf[off];
                if (off + 5 > qlen) continue;
                off += 1;
                const qtype: u16 = (@as(u16, qbuf[off]) << 8) | qbuf[off + 1];
                off += 4;
                var resp: [512]u8 = undefined;
                @memcpy(resp[0..off], qbuf[0..off]);
                resp[2] = 0x81;
                resp[3] = 0x80;
                resp[4] = 0;
                resp[5] = 1;
                resp[6] = 0;
                resp[7] = 1;
                resp[8] = 0;
                resp[9] = 0;
                resp[10] = 0;
                resp[11] = 0;
                var w = off;
                resp[w] = 0xc0;
                resp[w + 1] = 0x0c;
                w += 2;
                if (qtype == 28) {
                    resp[w..][0..2].* = .{ 0, 28 };
                    w += 2;
                    resp[w..][0..2].* = .{ 0, 1 };
                    w += 2;
                    resp[w..][0..4].* = .{ 0, 0, 0, 60 };
                    w += 4;
                    resp[w..][0..2].* = .{ 0, 16 };
                    w += 2;
                    const v6 = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
                    @memcpy(resp[w .. w + 16], &v6);
                    w += 16;
                } else {
                    resp[w..][0..2].* = .{ 0, 1 };
                    w += 2;
                    resp[w..][0..2].* = .{ 0, 1 };
                    w += 2;
                    resp[w..][0..4].* = .{ 0, 0, 0, 60 };
                    w += 4;
                    resp[w..][0..2].* = .{ 0, 4 };
                    w += 2;
                    const v4 = [_]u8{ 1, 2, 3, 4 };
                    @memcpy(resp[w .. w + 4], &v4);
                    w += 4;
                }
                _ = linux.sendto(@intCast(self.fd), &resp, w, 0, @ptrCast(&src), src_len);
            }
        }
    };
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    try testing.expectEqual(posix.E.SUCCESS, posix.errno(rc));
    const fd: posix.fd_t = @intCast(rc);
    defer _ = linux.close(@intCast(fd));
    const loopback = [_]u8{ 127, 0, 0, 1 };
    var addr: posix.sockaddr.in = .{
        .family = posix.AF.INET,
        .port = 0,
        .addr = std.mem.readInt(u32, &loopback, .little),
        .zero = @splat(0),
    };
    try testing.expectEqual(posix.E.SUCCESS, posix.errno(linux.bind(@intCast(fd), @ptrCast(&addr), @sizeOf(posix.sockaddr.in))));
    var bound: posix.sockaddr.in = undefined;
    var bound_len: posix.socklen_t = @sizeOf(posix.sockaddr.in);
    try testing.expectEqual(posix.E.SUCCESS, posix.errno(linux.getsockname(@intCast(fd), @ptrCast(&bound), &bound_len)));
    const port = std.mem.nativeToBig(u16, bound.port);
    var srv = DualServer{ .fd = fd };
    const th = try std.Thread.spawn(.{}, DualServer.run, .{&srv});
    defer th.join();
    const entry = try std.fmt.allocPrint(testing.allocator, "127.0.0.1:{d}", .{port});
    defer testing.allocator.free(entry);
    const entries = [_][]const u8{entry};
    setServers(&entries);
    defer setServers(&.{});

    const out = try resolve("dual.test", 443);
    var has_v4 = false;
    var has_v6 = false;
    for (out.slice()) |ip| {
        switch (ip) {
            .ip4 => has_v4 = true,
            .ip6 => has_v6 = true,
        }
    }
    try testing.expect(has_v4 and has_v6);
}
