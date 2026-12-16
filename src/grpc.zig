//! gRPC over HTTP/2 的客户端封装：消息 5 字节前缀封装、元数据头、
//! 一元调用与常驻流的消息收发。

const std = @import("std");
const h2 = @import("h2.zig");
const logger = @import("log.zig");
const compat = @import("compat.zig");

pub const Error = error{
    GrpcStatus,
    HttpError,
    UnexpectedEof,
    Timeout,
    ConnectionDead,
    ProtocolError,
    StreamReset,
    OutOfMemory,
};

pub fn framedSize(msg_len: usize) usize {
    return 5 + msg_len;
}

/// 把一条 protobuf 消息封装成 gRPC 帧（压缩标志 0 + 大端长度 + 消息体）
pub fn frameMessage(alloc: std.mem.Allocator, msg: []const u8, out: *std.ArrayList(u8)) !void {
    try out.ensureTotalCapacity(alloc, out.items.len + 5 + msg.len);
    try out.append(alloc, 0);
    var len_bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &len_bytes, @intCast(msg.len), .big);
    try out.appendSlice(alloc, &len_bytes);
    try out.appendSlice(alloc, msg);
}

/// 构造 gRPC 请求头（不含业务元数据）。scheme 传 "http" 或 "https"。
pub fn requestHeaders(alloc: std.mem.Allocator, path: []const u8, authority: []const u8, scheme: []const u8, metadata: []const h2.HeaderPair) !std.ArrayList(h2.HeaderPair) {
    var headers: std.ArrayList(h2.HeaderPair) = .empty;
    errdefer headers.deinit(alloc);
    try headers.append(alloc, .{ ":method", "POST" });
    try headers.append(alloc, .{ ":scheme", scheme });
    try headers.append(alloc, .{ ":path", path });
    try headers.append(alloc, .{ ":authority", authority });
    try headers.append(alloc, .{ "content-type", "application/grpc" });
    try headers.append(alloc, .{ "te", "trailers" });
    try headers.append(alloc, .{ "user-agent", "nezha-agent-zig/0.1.0 grpc-zig/0.1.0" });
    for (metadata) |m| try headers.append(alloc, m);
    return headers;
}

pub const Call = struct {
    conn: *h2.Conn,
    stream: *h2.Stream,
    /// grpc-status 非零时的错误信息
    status_message: []u8 = &.{},
    released: bool = false,

    /// 释放流槽位与连接/流引用。可重复调用。
    pub fn deinit(self: *Call) void {
        if (self.status_message.len > 0) self.conn.alloc.free(self.status_message);
        self.status_message = &.{};
        if (!self.released) {
            self.released = true;
            self.conn.releaseStream(self.stream);
        }
    }

    /// 发送一条消息（自动 5 字节封装）。
    pub fn sendMessage(self: *Call, msg: []const u8) !void {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(self.conn.alloc);
        try frameMessage(self.conn.alloc, msg, &buf);
        try self.conn.sendData(self.stream, buf.items, false);
    }

    pub fn closeSend(self: *Call) !void {
        try self.conn.sendEndStream(self.stream);
    }

    /// 接收一条消息（阻塞，带截止时间）。返回拷贝，调用者释放。
    pub fn recvMessage(self: *Call, alloc: std.mem.Allocator, deadline_ns: i96) ![]u8 {
        const stream = self.stream;
        while (true) {
            var message: ?[]u8 = null;
            var status_snapshot: ?i64 = null;
            var consumed: usize = 0;
            {
                stream.mutex.lock();
                defer stream.mutex.unlock();

                if (stream.buf.items.len >= 5) {
                    const compressed = stream.buf.items[0];
                    const body_len = std.mem.readInt(u32, stream.buf.items[1..5], .big);
                    if (compressed != 0) return Error.ProtocolError;
                    if (stream.buf.items.len >= 5 + body_len) {
                        const body = try alloc.dupe(u8, stream.buf.items[5 .. 5 + body_len]);
                        // 从缓冲头部移除已消费字节
                        consumed = 5 + @as(usize, body_len);
                        std.mem.copyForwards(u8, stream.buf.items[0 .. stream.buf.items.len - consumed], stream.buf.items[consumed..]);
                        stream.buf.shrinkRetainingCapacity(stream.buf.items.len - consumed);
                        message = body;
                    }
                }
                status_snapshot = stream.grpc_status;

                if (message == null) {
                    // 无完整消息时检查终止条件
                    if (status_snapshot) |status| {
                        if (status != 0) {
                            self.copyStatusMessage();
                            return Error.GrpcStatus;
                        }
                    }
                    if (stream.reset_code != null) return Error.StreamReset;
                    if (stream.remote_closed) return Error.UnexpectedEof;
                    if (self.conn.isDead()) return Error.ConnectionDead;
                }
            }

            // 消费后补偿接收窗口
            if (consumed > 0) self.conn.onStreamConsumed(stream, consumed);

            if (message) |m| {
                if (status_snapshot) |status| {
                    if (status != 0) {
                        self.copyStatusMessage();
                        alloc.free(m);
                        return Error.GrpcStatus;
                    }
                }
                return m;
            }

            const now = compat.nanoTimestamp();
            if (now >= deadline_ns) return Error.Timeout;
            // timedWait 契约：调用时持锁，内部解锁等待、返回时重新加锁
            stream.mutex.lock();
            _ = stream.cond.timedWait(&stream.mutex, @intCast(@min(deadline_ns - now, 100 * std.time.ns_per_ms)));
            stream.mutex.unlock();
        }
    }

    fn copyStatusMessage(self: *Call) void {
        if (self.stream.grpc_message.len > 0 and self.status_message.len == 0) {
            self.status_message = self.conn.alloc.dupe(u8, self.stream.grpc_message) catch &.{};
        }
        logger.debug("grpc status={any} msg={s}", .{ self.stream.grpc_status, self.stream.grpc_message });
    }

    pub fn statusMessageOr(self: *const Call, fallback: []const u8) []const u8 {
        return if (self.status_message.len > 0) self.status_message else fallback;
    }

    /// 等待远端关闭（trailers 到达），随后校验 grpc-status。
    pub fn waitClosed(self: *Call, deadline_ns: i96) !void {
        const stream = self.stream;
        while (true) {
            {
                stream.mutex.lock();
                defer stream.mutex.unlock();
                if (stream.remote_closed) {
                    if (stream.grpc_status) |status| {
                        if (status != 0) {
                            self.copyStatusMessage();
                            return Error.GrpcStatus;
                        }
                        return;
                    }
                    return Error.UnexpectedEof;
                }
                if (self.conn.isDead()) return Error.ConnectionDead;
            }
            const now = compat.nanoTimestamp();
            if (now >= deadline_ns) return Error.Timeout;
            stream.mutex.lock();
            _ = stream.cond.timedWait(&stream.mutex, @intCast(@min(deadline_ns - now, 100 * std.time.ns_per_ms)));
            stream.mutex.unlock();
        }
    }
};

/// 一元调用：发送单条请求，半关闭，等待响应与 trailers。
pub fn unaryCall(
    conn: *h2.Conn,
    alloc: std.mem.Allocator,
    path: []const u8,
    authority: []const u8,
    metadata: []const h2.HeaderPair,
    request_msg: []const u8,
    timeout_ns: u64,
) ![]u8 {
    return unaryCallScheme(conn, alloc, path, authority, "http", metadata, request_msg, timeout_ns);
}

pub fn unaryCallScheme(
    conn: *h2.Conn,
    alloc: std.mem.Allocator,
    path: []const u8,
    authority: []const u8,
    scheme: []const u8,
    metadata: []const h2.HeaderPair,
    request_msg: []const u8,
    timeout_ns: u64,
) ![]u8 {
    var headers = try requestHeaders(alloc, path, authority, scheme, metadata);
    defer headers.deinit(alloc);
    const stream = try conn.startRequest(headers.items);

    var call = Call{ .conn = conn, .stream = stream };
    defer call.deinit();
    var framed: std.ArrayList(u8) = .empty;
    defer framed.deinit(alloc);
    try frameMessage(alloc, request_msg, &framed);
    try conn.sendData(stream, framed.items, true);

    const deadline: i96 = @as(i96, @intCast(timeout_ns)) + compat.nanoTimestamp();
    const resp = try call.recvMessage(alloc, deadline);
    errdefer alloc.free(resp);
    try call.waitClosed(deadline);
    return resp;
}
