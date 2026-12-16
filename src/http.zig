//! 极简 HTTP/1.1 客户端（明文 + TLS），用于 GeoIP IP 探测与 HTTP-GET 监控任务。
//! 仅支持 GET、Connection: close、读至 EOF；不跟随重定向（与 Go agent 行为一致）。

const std = @import("std");
const h2 = @import("h2.zig");
const compat = @import("compat.zig");

pub const Error = error{
    InvalidUrl,
    UnsupportedScheme,
    ConnectFailed,
    RequestFailed,
    BadResponse,
    OutOfMemory,
};

pub const max_body = 1024 * 1024;

pub const TlsMode = enum { plain, tls_insecure, tls_verify };

pub const Response = struct {
    status: u16,
    body: []u8, // alloc 分配，调用者释放
    /// HTTPS 时为服务端叶子证书的签发者 CN（alloc 分配）与 NotAfter（unix 秒）。
    /// 对齐 Go agent 的 HTTP-GET 任务行为：result.Data = Issuer.CommonName + "|" + NotAfter
    tls_issuer_cn: []u8 = &.{},
    tls_not_after: u64 = 0,
    /// 响应头 Location（重定向；仅 getRedirect 使用，alloc 分配）
    location: []u8 = &.{},

    pub fn deinit(self: Response, alloc: std.mem.Allocator) void {
        alloc.free(self.body);
        if (self.tls_issuer_cn.len > 0) alloc.free(self.tls_issuer_cn);
        if (self.location.len > 0) alloc.free(self.location);
    }
};

const Url = struct {
    scheme: []const u8,
    host: []const u8, // 不含端口
    port: u16,
    path: []const u8, // 含查询串，以 / 开头
};

fn parseUrl(url: []const u8) Error!Url {
    const scheme_end = std.mem.indexOf(u8, url, "://") orelse return Error.InvalidUrl;
    const scheme = url[0..scheme_end];
    const rest = url[scheme_end + 3 ..];
    const path_start = std.mem.indexOfScalar(u8, rest, '/') orelse rest.len;
    const authority = rest[0..path_start];
    const path = if (path_start < rest.len) rest[path_start..] else "/";
    if (authority.len == 0) return Error.InvalidUrl;

    var host: []const u8 = authority;
    var port: u16 = 80;
    if (std.mem.eql(u8, scheme, "https")) port = 443;

    // IPv6 字面量 [::1]:8080
    if (authority[0] == '[') {
        const close = std.mem.indexOfScalar(u8, authority, ']') orelse return Error.InvalidUrl;
        host = authority[1..close];
        if (close + 2 <= authority.len and authority[close + 1] == ':') {
            port = std.fmt.parseInt(u16, authority[close + 2 ..], 10) catch return Error.InvalidUrl;
        }
    } else if (std.mem.lastIndexOfScalar(u8, authority, ':')) |colon| {
        host = authority[0..colon];
        port = std.fmt.parseInt(u16, authority[colon + 1 ..], 10) catch return Error.InvalidUrl;
    }
    if (!std.mem.eql(u8, scheme, "http") and !std.mem.eql(u8, scheme, "https")) return Error.UnsupportedScheme;
    return .{ .scheme = scheme, .host = host, .port = port, .path = path };
}

pub const chrome_ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";

/// GET 一个 URL。timeout_ms 目前仅约束连接阶段；读阶段读至 EOF。不跟随重定向
/// （对齐 Go agent HTTP-GET 任务的 ErrUseLastResponse 行为）。
pub fn get(alloc: std.mem.Allocator, url: []const u8, tls_insecure: bool, timeout_ms: u32) Error!Response {
    return getRedirect(alloc, url, tls_insecure, timeout_ms, max_body, 0);
}

/// 同 get，但可指定响应体上限与重定向跟随次数（自更新下载资产 / GeoIP 用）。
pub fn getRedirect(
    alloc: std.mem.Allocator,
    url: []const u8,
    tls_insecure: bool,
    timeout_ms: u32,
    max_limit: usize,
    max_redirects: u32,
) Error!Response {
    return getRedirectOpts(alloc, url, tls_insecure, timeout_ms, max_limit, max_redirects, .any);
}

pub const Family = enum { any, v4, v6 };

pub fn getRedirectFamily(
    alloc: std.mem.Allocator,
    url: []const u8,
    tls_insecure: bool,
    timeout_ms: u32,
    max_limit: usize,
    max_redirects: u32,
    family: Family,
) Error!Response {
    return getRedirectOpts(alloc, url, tls_insecure, timeout_ms, max_limit, max_redirects, family);
}

fn getRedirectOpts(
    alloc: std.mem.Allocator,
    url: []const u8,
    tls_insecure: bool,
    timeout_ms: u32,
    max_limit: usize,
    max_redirects: u32,
    family: Family,
) Error!Response {
    var owned_url: ?[]u8 = null;
    defer if (owned_url) |u| alloc.free(u);
    var current_url = url;
    var attempts: u32 = 0;
    while (true) {
        var resp = try getOnce(alloc, current_url, tls_insecure, timeout_ms, max_limit, family);
        const redirectable = resp.status == 301 or resp.status == 302 or resp.status == 303 or
            resp.status == 307 or resp.status == 308;
        if (!redirectable or attempts >= max_redirects or resp.location.len == 0) return resp;
        // 跟随 Location（仅支持绝对地址；GitHub/Gitee 资产直链均为绝对地址）
        if (std.mem.startsWith(u8, resp.location, "http://") or std.mem.startsWith(u8, resp.location, "https://")) {
            const next = try alloc.dupe(u8, resp.location);
            resp.deinit(alloc);
            if (owned_url) |u| alloc.free(u);
            owned_url = next;
            current_url = next;
            attempts += 1;
        } else {
            return resp;
        }
    }
}

fn getOnce(alloc: std.mem.Allocator, url: []const u8, tls_insecure: bool, timeout_ms: u32, max_limit: usize, family: Family) Error!Response {
    const parsed = parseUrl(url) catch return Error.InvalidUrl;
    const use_tls = std.mem.eql(u8, parsed.scheme, "https");

    const stream = switch (family) {
        .any => compat.tcpConnectTimeout(parsed.host, parsed.port, timeout_ms),
        .v4 => compat.tcpConnectTimeoutFamily(parsed.host, parsed.port, timeout_ms, false),
        .v6 => compat.tcpConnectTimeoutFamily(parsed.host, parsed.port, timeout_ms, true),
    } catch return Error.ConnectFailed;
    defer compat.close(stream.fd);

    // 整体截止时间：connect 之后的握手/发送/读取都受 timeout_ms 约束
    const deadline = compat.milliTimestamp() + @as(i64, timeout_ms);
    {
        // 套接字读写超时（TLS 与明文读取共用）
        const tv = std.posix.timeval{ .sec = 1, .usec = 0 };
        _ = std.os.linux.setsockopt(@intCast(stream.fd), std.os.linux.SOL.SOCKET, std.os.linux.SO.RCVTIMEO, @ptrCast(&tv), @sizeOf(std.posix.timeval));
        _ = std.os.linux.setsockopt(@intCast(stream.fd), std.os.linux.SOL.SOCKET, std.os.linux.SO.SNDTIMEO, @ptrCast(&tv), @sizeOf(std.posix.timeval));
    }

    var tls_wrap: ?*h2.TlsWrap = null;
    defer if (tls_wrap) |w| h2.destroyTlsWrap(alloc, w);

    if (use_tls) {
        const mode: h2.TlsMode = if (tls_insecure) .insecure else .verify;
        // HTTP/1.1：不提供 ALPN h2
        tls_wrap = h2.createTlsWrap(alloc, stream.fd, parsed.host, mode, false) catch return Error.ConnectFailed;
    }

    // 构造请求
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(alloc);
    const host_header: []const u8 = if ((use_tls and parsed.port != 443) or (!use_tls and parsed.port != 80))
        std.fmt.allocPrint(alloc, "{s}:{d}", .{ parsed.host, parsed.port }) catch return Error.OutOfMemory
    else
        alloc.dupe(u8, parsed.host) catch return Error.OutOfMemory;
    defer alloc.free(@constCast(host_header));

    req.appendSlice(alloc, "GET ") catch return Error.OutOfMemory;
    req.appendSlice(alloc, parsed.path) catch return Error.OutOfMemory;
    req.appendSlice(alloc, " HTTP/1.1\r\nHost: ") catch return Error.OutOfMemory;
    req.appendSlice(alloc, host_header) catch return Error.OutOfMemory;
    req.appendSlice(alloc, "\r\nUser-Agent: ") catch return Error.OutOfMemory;
    req.appendSlice(alloc, chrome_ua) catch return Error.OutOfMemory;
    req.appendSlice(alloc, "\r\nAccept: */*\r\nConnection: close\r\n\r\n") catch return Error.OutOfMemory;

    // 发送
    writeAllStream(stream.fd, tls_wrap, req.items) catch return Error.RequestFailed;

    // 读取响应到 EOF（受整体 deadline 约束；读错误/超时不再当作正常 EOF）
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(alloc);
    if (tls_wrap) |w| {
        var buf: [16384]u8 = undefined;
        while (body.items.len < max_limit) {
            if (compat.milliTimestamp() >= deadline) return Error.RequestFailed;
            const n = w.readSome(&buf) catch return Error.RequestFailed;
            if (n == 0) break;
            body.appendSlice(alloc, buf[0..n]) catch return Error.OutOfMemory;
        }
    } else {
        var buf: [16384]u8 = undefined;
        while (body.items.len < max_limit) {
            if (compat.milliTimestamp() >= deadline) return Error.RequestFailed;
            var pfd = [_]std.os.linux.pollfd{.{ .fd = @intCast(stream.fd), .events = std.os.linux.POLL.IN, .revents = 0 }};
            const pn = std.os.linux.poll(&pfd, 1, 100);
            switch (std.posix.errno(pn)) {
                .SUCCESS => {},
                .INTR => continue,
                else => return Error.RequestFailed,
            }
            if (pn == 0) continue;
            const n = compat.read(stream.fd, &buf) catch return Error.RequestFailed;
            if (n == 0) break;
            body.appendSlice(alloc, buf[0..n]) catch return Error.OutOfMemory;
        }
    }

    // 解析状态行与响应头
    const resp_end = std.mem.indexOf(u8, body.items, "\r\n\r\n") orelse body.items.len;
    const head = body.items[0..resp_end];
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    const status_line = lines.next() orelse return Error.BadResponse;
    if (!std.mem.startsWith(u8, status_line, "HTTP/")) return Error.BadResponse;
    var status_parts = std.mem.tokenizeScalar(u8, status_line[5..], ' ');
    _ = status_parts.next() orelse return Error.BadResponse; // 版本
    const status = std.fmt.parseInt(u16, status_parts.next() orelse return Error.BadResponse, 10) catch return Error.BadResponse;

    // 响应头：chunked / content-length / location
    var is_chunked = false;
    var content_length: ?usize = null;
    var location: []u8 = &.{};
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const key = std.mem.trim(u8, line[0..colon], " \t");
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(key, "transfer-encoding") and std.ascii.indexOfIgnoreCase(value, "chunked") != null) {
            is_chunked = true;
        } else if (std.ascii.eqlIgnoreCase(key, "content-length")) {
            content_length = std.fmt.parseInt(usize, value, 10) catch null;
        } else if (std.ascii.eqlIgnoreCase(key, "location") and location.len == 0) {
            location = alloc.dupe(u8, value) catch return Error.OutOfMemory;
        }
    }
    errdefer if (location.len > 0) alloc.free(location);

    // 跳过头部与正文的 CRLF 分隔
    const raw_body = if (resp_end + 4 <= body.items.len) body.items[resp_end + 4 ..] else body.items[resp_end..];

    // 正文处理：chunked 解帧 → content-length 截断 → 原样（读至 EOF）
    var final_body: []const u8 = raw_body;
    var dechunked: ?[]u8 = null;
    if (is_chunked) {
        dechunked = dechunk(alloc, raw_body) catch return Error.BadResponse;
        final_body = dechunked.?;
    } else if (content_length) |cl| {
        if (cl < final_body.len) final_body = final_body[0..cl];
    }
    defer if (dechunked) |d| alloc.free(d);

    const owned = alloc.dupe(u8, final_body) catch return Error.OutOfMemory;
    var tls_issuer_cn: []u8 = &.{};
    var tls_not_after: u64 = 0;
    if (tls_wrap) |w| {
        if (w.peer_issuer_cn.len > 0) {
            tls_issuer_cn = alloc.dupe(u8, w.peer_issuer_cn) catch return Error.OutOfMemory;
        }
        tls_not_after = w.peer_not_after;
    }
    return .{
        .status = status,
        .body = owned,
        .tls_issuer_cn = tls_issuer_cn,
        .tls_not_after = tls_not_after,
        .location = location,
    };
}

/// HTTP/1.1 chunked 传输解码（用于 GitHub/Gitee 等 API 响应）
fn dechunk(alloc: std.mem.Allocator, input: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    var rest = input;
    while (true) {
        const line_end = std.mem.indexOf(u8, rest, "\r\n") orelse return error.BadChunk;
        const size_line = std.mem.trim(u8, rest[0..line_end], " \t");
        const semi = std.mem.indexOfScalar(u8, size_line, ';');
        const hex_part = if (semi) |s| size_line[0..s] else size_line;
        const size = std.fmt.parseInt(usize, hex_part, 16) catch return error.BadChunk;
        rest = rest[line_end + 2 ..];
        if (size == 0) break; // 终止块（忽略 trailer）
        if (rest.len < size) return error.BadChunk;
        try out.appendSlice(alloc, rest[0..size]);
        rest = rest[size..];
        // 块数据后的 CRLF
        if (std.mem.startsWith(u8, rest, "\r\n")) {
            rest = rest[2..];
        } else if (rest.len != 0) {
            return error.BadChunk;
        }
    }
    return out.toOwnedSlice(alloc);
}

/// NotAfter（unix 秒）格式化为 Go time.Time.String() 风格：
/// "2006-01-02 15:04:05 +0000 UTC"（面板直接展示该字符串）。
pub fn formatCertNotAfter(not_after: u64, buf: []u8) []const u8 {
    const epoch_secs: u64 = not_after;
    const es: std.time.epoch.EpochSeconds = .{ .secs = epoch_secs };
    const day = es.getEpochDay();
    const year_day = day.calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    const ds = es.getDaySeconds();
    return std.fmt.bufPrint(buf, "{d:0>4}-{d:0>2}-{d:0>2} {d:0>2}:{d:0>2}:{d:0>2} +0000 UTC", .{
        year_day.year,
        month_day.month.numeric(),
        month_day.day_index + 1,
        ds.getHoursIntoDay(),
        ds.getMinutesIntoHour(),
        ds.getSecondsIntoMinute(),
    }) catch buf[0..0];
}

fn writeAllStream(fd: std.posix.fd_t, tls_wrap: ?*h2.TlsWrap, bytes: []const u8) !void {
    if (tls_wrap) |w| return w.writeAll(bytes);
    var off: usize = 0;
    while (off < bytes.len) {
        const n = try compat.write(fd, bytes[off..]);
        if (n == 0) return Error.RequestFailed;
        off += n;
    }
}

const testing = std.testing;

test "parse url" {
    const u = try parseUrl("https://blog.cloudflare.com/cdn-cgi/trace?a=1");
    try testing.expectEqualStrings("https", u.scheme);
    try testing.expectEqualStrings("blog.cloudflare.com", u.host);
    try testing.expectEqual(@as(u16, 443), u.port);
    try testing.expectEqualStrings("/cdn-cgi/trace?a=1", u.path);

    const u_v6 = try parseUrl("http://[::1]:8080/x");
    try testing.expectEqualStrings("::1", u_v6.host);
    try testing.expectEqual(@as(u16, 8080), u_v6.port);
}

test "get local dashboard" {
    compat.initForTests();
    const alloc = testing.allocator;
    var resp = get(alloc, "http://127.0.0.1:8008/", false, 5000) catch |err| switch (err) {
        // 本地没有 dashboard 时跳过（CI/开发机不保证 8008 端口服务）
        Error.ConnectFailed => return error.SkipZigTest,
        else => return err,
    };
    defer resp.deinit(alloc);
    try testing.expect(resp.status == 200);
    try testing.expect(resp.body.len > 0);
}

test "dechunk framing" {
    compat.initForTests();
    const alloc = testing.allocator;
    // 两个数据块 + 终止块
    const raw = "4\r\nWiki\r\n5\r\npedia\r\nB\r\n in chunks.\r\n0\r\n\r\n";
    const out = try dechunk(alloc, raw);
    defer alloc.free(out);
    try testing.expectEqualStrings("Wikipedia in chunks.", out);
    // 空体终止块
    const out2 = try dechunk(alloc, "0\r\n\r\n");
    defer alloc.free(out2);
    try testing.expectEqual(@as(usize, 0), out2.len);
    // 块大小带扩展字段
    const out3 = try dechunk(alloc, "3;ext=1\r\nabc\r\n0\r\n\r\n");
    defer alloc.free(out3);
    try testing.expectEqualStrings("abc", out3);
}
