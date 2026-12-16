//! NAT 内网穿透（type=9）：面板下发 TaskNAT{StreamID, Host}，
//! agent 打开 IOStream 发送 attach 帧，然后桥接 IOStream <-> TCP(Host)。
//! 协议帧与终端一致（attach: ff 05 ff 05 + streamID；keepalive 空帧 30s）。
//!
//! 生命周期对齐 Go nat_session.go / nat_half_close.go：
//! - attach 帧先发，再拨号本地目标（拨号失败时发错误帧并关闭写端）；
//! - 本地读到 EOF：停止 keepalive，发送 EOF 文本帧（对端依赖它识别半关闭），
//!   关闭发送端，最多 30s 排空远端数据；
//! - 远端 EOF：关闭 TCP、停止 producer、closeSend 一次并退出。

const std = @import("std");
const h2 = @import("h2.zig");
const grpc = @import("grpc.zig");
const proto = @import("proto.zig");
const pb = @import("pb.zig");
const compat = @import("compat.zig");
const logger = @import("log.zig");
const agent_mod = @import("agent.zig");

pub const TaskNAT = struct {
    StreamID: []const u8 = "",
    Host: []const u8 = "",
};

const half_close_drain_ns: u64 = 30 * std.time.ns_per_s;

pub const Session = struct {
    alloc: std.mem.Allocator,
    tracker: *agent_mod.SessionTracker,
    conn: *h2.Conn,
    call: grpc.Call,
    tcp_fd: std.posix.fd_t,
    stop: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    /// 本地 EOF 后进入排空期：此时远端仍可写，但本地不再发数据
    draining: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    send_closed: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    keepalive_stop: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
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

    fn closeSendOnce(self: *Session) void {
        if (self.send_closed.swap(true, .acq_rel)) return;
        self.call.closeSend() catch {};
    }

    /// TCP -> IOStream。本地读到 EOF 后半关闭发送端并进入 30s 排空期。
    fn producerRun(self: *Session) void {
        var buf: [10240]u8 = undefined;
        var local_ended = false;
        while (!self.stop.load(.acquire) and !self.draining.load(.acquire)) {
            const n = compat.read(self.tcp_fd, &buf) catch |e| {
                if (self.stop.load(.acquire)) break;
                // 与 Go 一致：读错误文本作为最后一帧发给对端
                self.sendIOStreamData(@errorName(e)) catch {};
                local_ended = true;
                break;
            };
            if (n == 0) {
                local_ended = true;
                break;
            }
            self.sendIOStreamData(buf[0..n]) catch break;
        }
        if (local_ended and !self.stop.load(.acquire)) {
            // 本地 EOF：停止 keepalive，发送 EOF 文本帧（对端据此判断半关闭），
            // 再关闭发送端，进入最多 30s 的排空期等待远端结束。
            self.keepalive_stop.store(true, .release);
            self.wake.broadcast();
            self.sendIOStreamData("EOF") catch {};
            self.draining.store(true, .release);
            self.closeSendOnce();
            const deadline = compat.nanoTimestamp() + half_close_drain_ns;
            while (!self.stop.load(.acquire) and compat.nanoTimestamp() < deadline) {
                _ = self.wake.timedSleep(200 * std.time.ns_per_ms);
            }
        }
        self.stop.store(true, .release);
        self.wake.broadcast();
    }

    fn keepaliveRun(self: *Session) void {
        while (!self.stop.load(.acquire) and !self.keepalive_stop.load(.acquire)) {
            if (!self.wake.timedSleep(30 * std.time.ns_per_s)) {
                if (self.stop.load(.acquire) or self.keepalive_stop.load(.acquire)) break;
                self.sendIOStreamData(&.{}) catch break;
            }
        }
    }

    fn mainRun(self: *Session) void {
        defer {
            self.tracker.done();
            self.conn.releaseRef();
            self.alloc.destroy(self);
        }
        // IOStream -> TCP
        while (!self.stop.load(.acquire)) {
            if (self.conn.isDead() or self.tracker.isClosing()) break;
            const deadline: i96 = compat.nanoTimestamp() + 500 * std.time.ns_per_ms;
            const msg = self.call.recvMessage(self.alloc, deadline) catch |err| switch (err) {
                error.Timeout => continue,
                else => {
                    logger.debug("NAT recv ended: {s} status={any} msg={s}", .{ @errorName(err), self.call.stream.grpc_status, self.call.stream.grpc_message });
                    break;
                },
            };
            defer self.alloc.free(msg);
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
        self.closeSendOnce();
        if (self.keepalive_thread) |t| {
            self.wake.broadcast();
            t.join();
        }
        self.call.deinit();
        compat.close(self.tcp_fd);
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
    tracker: *agent_mod.SessionTracker,
    conn: *h2.Conn,
    authority: []const u8,
    metadata: []const h2.HeaderPair,
    task_data: []const u8,
    scheme: []const u8,
) void {
    spawnSessionInner(agent_alloc, tracker, conn, authority, metadata, task_data, scheme) catch |err| {
        logger.log("NAT session failed to start: {s}", .{@errorName(err)});
    };
}

fn spawnSessionInner(
    alloc: std.mem.Allocator,
    tracker: *agent_mod.SessionTracker,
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
    const stream_id = parsed.value.StreamID;
    const host = parsed.value.Host;
    if (stream_id.len == 0 or host.len == 0) {
        logger.debug("NAT probe ignored", .{});
        return;
    }

    var headers = try grpc.requestHeaders(alloc, proto.rpc.iostream, authority, scheme, metadata);
    defer headers.deinit(alloc);
    const stream = try conn.startRequest(headers.items);
    var call = grpc.Call{ .conn = conn, .stream = stream };

    const sid_copy = try alloc.dupe(u8, stream_id);
    defer alloc.free(sid_copy);
    const host_copy = try alloc.dupe(u8, host);
    defer alloc.free(host_copy);

    // 先发送 attach 帧（对齐 Go：openStream → attach → dial）
    {
        var frame: std.ArrayList(u8) = .empty;
        defer frame.deinit(alloc);
        try frame.appendSlice(alloc, &.{ 0xff, 0x05, 0xff, 0x05 });
        try frame.appendSlice(alloc, sid_copy);
        const msg = proto.IOStreamData{ .data = frame.items };
        var w = pb.Writer.init(alloc);
        defer w.deinit();
        try msg.encode(&w);
        call.sendMessage(w.items()) catch |err| {
            call.closeSend() catch {};
            call.deinit();
            return err;
        };
    }

    // 连接本地目标服务（可超时，不无限阻塞）
    const hp = compat.splitHostPort(host_copy) orelse {
        logger.log("NAT Dial {s} 失败：invalid address", .{host_copy});
        const msg = proto.IOStreamData{ .data = "invalid address" };
        var w = pb.Writer.init(alloc);
        defer w.deinit();
        msg.encode(&w) catch {};
        call.sendMessage(w.items()) catch {};
        call.closeSend() catch {};
        call.deinit();
        return;
    };
    const resolved = compat.resolveHost(hp.host) orelse {
        logger.log("NAT Dial {s} 失败：resolve failed", .{host_copy});
        var w = pb.Writer.init(alloc);
        defer w.deinit();
        const msg = proto.IOStreamData{ .data = "dial resolve failed" };
        msg.encode(&w) catch {};
        call.sendMessage(w.items()) catch {};
        call.closeSend() catch {};
        call.deinit();
        return;
    };
    var ip = resolved;
    switch (ip) {
        .ip4 => |*v4| v4.port = hp.port,
        .ip6 => |*v6| v6.port = hp.port,
    }
    const tcp = compat.tcpConnectIpTimeout(ip, 15_000) catch |err| {
        logger.log("NAT Dial {s} 失败：{s}", .{ host_copy, @errorName(err) });
        var w = pb.Writer.init(alloc);
        defer w.deinit();
        const msg = proto.IOStreamData{ .data = "dial failed" };
        msg.encode(&w) catch {};
        call.sendMessage(w.items()) catch {};
        call.closeSend() catch {};
        call.deinit();
        return;
    };

    const sess = try alloc.create(Session);
    conn.retainRef();
    sess.* = .{
        .alloc = alloc,
        .tracker = tracker,
        .conn = conn,
        .call = call,
        .tcp_fd = tcp.fd,
    };

    logger.log("NAT init {s} -> {s}", .{ sid_copy, host_copy });

    sess.producer_thread = try std.Thread.spawn(.{}, Session.producerRun, .{sess});
    sess.keepalive_thread = try std.Thread.spawn(.{}, Session.keepaliveRun, .{sess});
    if (!tracker.start(Session.mainRun, .{sess})) {
        sess.stop.store(true, .release);
        sess.wake.broadcast();
        compat.shutdownWrite(sess.tcp_fd);
        sess.producer_thread.?.join();
        sess.keepalive_thread.?.join();
        sess.call.deinit();
        sess.conn.releaseRef();
        compat.close(sess.tcp_fd);
        alloc.destroy(sess);
        return;
    }
}
