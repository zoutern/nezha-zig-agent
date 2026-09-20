//! NAT 内网穿透（type=9）：面板下发 TaskNAT{StreamID, Host}，
//! agent 打开 IOStream 发送 attach 帧，然后桥接 IOStream <-> TCP(Host)。
//! 协议帧与终端一致（attach: ff 05 ff 05 + streamID；keepalive 空帧 30s）。

const std = @import("std");
const h2 = @import("h2.zig");
const grpc = @import("grpc.zig");
const proto = @import("proto.zig");
const pb = @import("pb.zig");
const compat = @import("compat.zig");
const logger = @import("log.zig");

pub const TaskNAT = struct {
    @"StreamID": []const u8 = "",
    Host: []const u8 = "",
};

pub const Session = struct {
    alloc: std.mem.Allocator,
    conn: *h2.Conn,
    call: grpc.Call,
    tcp_fd: std.posix.fd_t,
    stop: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    wake: compat.Cond = .{},
    producer_thread: ?std.Thread = null,
    keepalive_thread: ?std.Thread = null,

    fn sendIOStreamData(self: *Session, payload: []const u8) !void {
        const msg = proto.IOStreamData{ .data = payload };
        var w = pb.Writer.init(self.alloc);
        defer w.deinit();
        try msg.encode(&w);
        try self.call.sendMessage(w.items());
    }

    /// TCP -> IOStream。本地读到 EOF 后半关闭发送端并进入 30s 排空期。
    fn producerRun(self: *Session) void {
        var buf: [32 * 1024]u8 = undefined;
        var local_ended = false;
        while (!self.stop.load(.acquire)) {
            const n = compat.read(self.tcp_fd, &buf) catch |e| {
                logger.debug("NAT tcp read ended: {s}", .{@errorName(e)});
                break;
            };
            if (n == 0) {
                local_ended = true;
                break;
            }
            self.sendIOStreamData(buf[0..n]) catch break;
        }
        if (local_ended) {
            // 本地 EOF：半关闭 gRPC 发送端，给对端 30s 排空时间
            self.call.closeSend() catch {};
            const deadline = compat.nanoTimestamp() + 30 * std.time.ns_per_s;
            while (!self.stop.load(.acquire) and compat.nanoTimestamp() < deadline) {
                _ = self.wake.timedSleep(500 * std.time.ns_per_ms);
            }
        }
        self.stop.store(true, .release);
        self.wake.broadcast();
    }

    fn keepaliveRun(self: *Session) void {
        while (!self.stop.load(.acquire)) {
            if (!self.wake.timedSleep(30 * std.time.ns_per_s)) {
                if (self.stop.load(.acquire)) break;
                self.sendIOStreamData(&.{}) catch break;
            }
        }
    }

    fn mainRun(self: *Session) void {
        // IOStream -> TCP
        while (!self.stop.load(.acquire)) {
            const deadline: i96 = compat.nanoTimestamp() + 5 * std.time.ns_per_s;
            const msg = self.call.recvMessage(self.alloc, deadline) catch |err| switch (err) {
                error.Timeout => continue,
                else => {
                    logger.debug("NAT recv ended: {s} status={any} msg={s}", .{ @errorName(err), self.call.stream.grpc_status, self.call.stream.grpc_message });
                    break;
                },
            };
            defer self.alloc.free(msg);
            logger.debug("NAT recv {d} bytes: {s}", .{ msg.len, msg[0..@min(msg.len, 60)] });
            if (msg.len == 0) continue;
            const frame_msg = proto.IOStreamData.decode(msg) catch continue;
            if (frame_msg.data.len == 0) continue;
            // NAT 流的全部数据都是 TCP 载荷
            tcpWriteAll(self.tcp_fd, frame_msg.data) catch |e| {
                logger.debug("NAT tcp write failed: {s}", .{@errorName(e)});
                break;
            };
        }
        self.stop.store(true, .release);
        self.wake.broadcast();
        compat.shutdownWrite(self.tcp_fd); // 解除 producer 阻塞
        if (self.producer_thread) |t| t.join();
        self.call.closeSend() catch {};
        if (self.keepalive_thread) |t| {
            self.wake.broadcast();
            t.join();
        }
        self.call.deinit();
        compat.close(self.tcp_fd);
        self.alloc.destroy(self);
        logger.log("NAT session closed", .{});
    }

    fn tcpWriteAll(fd: std.posix.fd_t, bytes: []const u8) !void {
        var off: usize = 0;
        while (off < bytes.len) {
            const n = try compat.write(fd, bytes[off..]);
            if (n == 0) return error.Unexpected;
            off += n;
        }
    }
};

/// 启动 NAT 会话线程（失败时记录日志，无 TaskResult 回执，与 Go agent 一致）。
pub fn spawnSession(
    agent_alloc: std.mem.Allocator,
    conn: *h2.Conn,
    authority: []const u8,
    metadata: []const h2.HeaderPair,
    task_data: []const u8,
    scheme: []const u8,
) void {
    spawnSessionInner(agent_alloc, conn, authority, metadata, task_data, scheme) catch |err| {
        logger.log("NAT session failed to start: {s}", .{@errorName(err)});
    };
}

fn spawnSessionInner(
    alloc: std.mem.Allocator,
    conn: *h2.Conn,
    authority: []const u8,
    metadata: []const h2.HeaderPair,
    task_data: []const u8,
    scheme: []const u8,
) !void {
    const parsed = std.json.parseFromSlice(TaskNAT, alloc, task_data, .{ .ignore_unknown_fields = true }) catch {
        logger.log("NAT 任务解析错误", .{});
        return;
    };
    defer parsed.deinit();
    const stream_id = parsed.value.@"StreamID";
    const host = parsed.value.Host;
    if (stream_id.len == 0 or host.len == 0) {
        logger.debug("NAT probe ignored", .{});
        return;
    }

    var headers = try grpc.requestHeaders(alloc, proto.rpc.iostream, authority, scheme, metadata);
    defer headers.deinit(alloc);
    const stream = try conn.startRequest(headers.items);

    const sid_copy = try alloc.dupe(u8, stream_id);
    defer alloc.free(sid_copy);
    const host_copy = try alloc.dupe(u8, host);
    defer alloc.free(host_copy);

    // 连接本地目标服务
    const tcp = compat.tcpConnectSplit(host_copy) catch |err| {
        logger.log("NAT Dial {s} 失败：{s}", .{ host_copy, @errorName(err) });
        conn.rstStream(stream, 2); // INTERNAL_ERROR
        return;
    };

    const sess = try alloc.create(Session);
    sess.* = .{
        .alloc = alloc,
        .conn = conn,
        .call = .{ .conn = conn, .stream = stream },
        .tcp_fd = tcp.fd,
    };

    // attach 帧
    var frame: std.ArrayList(u8) = .empty;
    defer frame.deinit(alloc);
    try frame.appendSlice(alloc, &.{ 0xff, 0x05, 0xff, 0x05 });
    try frame.appendSlice(alloc, sid_copy);
    {
        const msg = proto.IOStreamData{ .data = frame.items };
        var w = pb.Writer.init(alloc);
        defer w.deinit();
        try msg.encode(&w);
        try sess.call.sendMessage(w.items());
    }

    logger.log("NAT init {s} -> {s}", .{ sid_copy, host_copy });

    sess.producer_thread = try std.Thread.spawn(.{}, Session.producerRun, .{sess});
    sess.keepalive_thread = try std.Thread.spawn(.{}, Session.keepaliveRun, .{sess});
    const main_thread = try std.Thread.spawn(.{}, Session.mainRun, .{sess});
    main_thread.detach();
}
