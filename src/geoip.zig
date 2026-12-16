//! GeoIP：从 Cloudflare /cdn-cgi/trace 等端点获取出口 IP（v4/v6），
//! 上报 ReportGeoIP，携带面板侧回传的国家码与 boot time。

const std = @import("std");
const http = @import("http.zig");
const compat = @import("compat.zig");

pub const endpoints = [_][]const u8{
    "https://blog.cloudflare.com/cdn-cgi/trace",
    "https://developers.cloudflare.com/cdn-cgi/trace",
    "https://hostinger.com/cdn-cgi/trace",
    "https://ahrefs.com/cdn-cgi/trace",
};

/// 解析可用端点列表：配置了 custom_ip_api 时优先使用（对齐 Go FetchIP）
pub fn resolveEndpoints(custom: []const []const u8) []const []const u8 {
    if (custom.len > 0) return custom;
    return &endpoints;
}

/// 从 trace 响应体解析 IP（`ip=x.x.x.x` 行，或整个 body 即 IP）
fn extractIp(body: []const u8, is_v6: bool) ?[]const u8 {
    var candidate: ?[]const u8 = null;
    if (std.mem.indexOf(u8, body, "ip=") != null) {
        var it = std.mem.splitScalar(u8, body, '\n');
        while (it.next()) |line| {
            if (std.mem.startsWith(u8, line, "ip=")) {
                candidate = line["ip=".len..];
                break;
            }
        }
    } else if (body.len > 0 and body.len < 64) {
        candidate = std.mem.trim(u8, body, " \r\n\t");
    }
    const ip = candidate orelse return null;
    if (ip.len == 0) return null;

    const has_colon = std.mem.indexOfScalar(u8, ip, ':') != null;
    const has_dot = std.mem.indexOfScalar(u8, ip, '.') != null;
    if (is_v6) {
        // 必须是 IPv6（排除 v4-mapped 后仍是 v4 的场景）
        if (!has_colon) return null;
    } else {
        if (!has_dot or has_colon) return null;
    }
    return ip;
}

/// 依次尝试各端点获取出口 IP；is_v6=true 时要求返回 IPv6。
pub fn fetchIp(alloc: std.mem.Allocator, is_v6: bool, server_list: []const []const u8) ?[]u8 {
    for (server_list) |url| {
        // 对齐 Go agent：GeoIP 客户端校验证书；v4/v6 端点分别只走对应地址族
        const family: http.Family = if (is_v6) .v6 else .v4;
        const resp = http.getRedirectFamily(alloc, url, false, 20_000, http.max_body, 3, family) catch continue;
        defer resp.deinit(alloc);
        if (resp.status < 200 or resp.status > 399) continue;
        if (extractIp(resp.body, is_v6)) |ip| {
            // 栈缓冲中转，隔离 resp 生命周期
            var tmp: [64]u8 = undefined;
            if (ip.len == 0 or ip.len > tmp.len) continue;
            @memcpy(tmp[0..ip.len], ip);
            return alloc.dupe(u8, tmp[0..ip.len]) catch null;
        }
    }
    return null;
}

pub const FetchResult = struct {
    ipv4: ?[]u8 = null,
    ipv6: ?[]u8 = null,
};

pub fn fetchBoth(alloc: std.mem.Allocator, custom: []const []const u8) FetchResult {
    const server_list = resolveEndpoints(custom);
    // Go agent 双栈并发获取；这里串行短超时即可（失败的端点会快速跳过）
    return .{
        .ipv4 = fetchIp(alloc, false, server_list),
        .ipv6 = fetchIp(alloc, true, server_list),
    };
}

const testing = std.testing;

test "extractIp v4" {
    const body = "fl=1\nip=1.2.3.4\nts=1\n";
    const ip = extractIp(body, false).?;
    try testing.expectEqualStrings("1.2.3.4", ip);
}

test "extractIp v6 rejects v4" {
    const body = "ip=1.2.3.4\n";
    try testing.expect(extractIp(body, true) == null);
}

test "extractIp plain body" {
    try testing.expectEqualStrings("2606::1", extractIp("2606::1\n", true).?);
}

test "resolveEndpoints prefers custom" {
    const custom = [_][]const u8{"https://api.ip.sb/ip"};
    try testing.expectEqual(@as(usize, 1), resolveEndpoints(&custom).len);
    try testing.expectEqual(@as(usize, endpoints.len), resolveEndpoints(&.{}).len);
}
