//! 面向 gRPC 客户端场景的最小 HTTP/2 实现：
//! 连接前奏、SETTINGS/PING/WINDOW_UPDATE/GOAWAY、DATA/HEADERS/CONTINUATION、
//! 发送流控与接收侧 WINDOW_UPDATE 补偿。TLS 与 h2c 均通过外部传入的 fd 使用。
//!
//! 生命周期：Conn 使用引用计数。`connect` 返回的实例带 1 个 owner 引用，每个
//! 活跃流（Call）额外持有 1 个引用；`close()` 只标记死亡、唤醒读者并释放 owner
//! 引用，真正的内存释放在最后一个流释放后发生，避免会话线程在连接关闭后 UAF。

const std = @import("std");
const posix = std.posix;
const hpack = @import("hpack.zig");
const TlsClient = @import("tls_client.zig");
const compat = @import("compat.zig");

pub const Error = error{
    ConnectionDead,
    ProtocolError,
    StreamReset,
    NoFreeStream,
    OutOfMemory,
    Canceled,
};

pub const max_streams = 128;
/// 单流接收缓冲上限（超过即重置该流，不影响其他流）
const max_stream_buf = 4 * 1024 * 1024;
const window_top_up_threshold = 16 * 1024;

pub const HeaderPair = [2][]const u8;

pub const TlsMode = enum { insecure, verify };

/// TLS 层：vendored std TLS 客户端（带 ALPN h2 补丁）包在 socket fd 上。
pub const TlsWrap = struct {
    client: TlsClient,
    /// 堆分配的缓冲，close 时统一释放
    raw_read_buf: []u8,
    raw_write_buf: []u8,
    tls_read_buf: []u8,
    tls_write_buf: []u8,
    file_reader: std.Io.File.Reader = undefined,
    file_writer: std.Io.File.Writer = undefined,
    ca_bundle: std.crypto.Certificate.Bundle = .empty,
    ca_lock: ?*std.Io.RwLock = null,
    /// 服务端叶子证书信息（握手时捕获；HTTP-GET 监控任务上报用）
    peer_cn_buf: [96]u8 = [_]u8{0} ** 96,
    peer_issuer_cn: []const u8 = &.{},
    peer_not_after: u64 = 0,

    pub fn writeAll(wrap: *TlsWrap, bytes: []const u8) !void {
        wrap.client.writer.writeAll(bytes) catch return Error.ConnectionDead;
        wrap.client.writer.flush() catch return Error.ConnectionDead;
        wrap.file_writer.interface.flush() catch return Error.ConnectionDead;
    }

    /// 读到 EOF 或填满 buf；TLS 层对端正常关闭返回已读数据。
    /// 返回 null 表示底层读失败（非正常 EOF）。
    pub fn readSome(wrap: *TlsWrap, buf: []u8) Error!usize {
        return wrap.client.reader.readSliceShort(buf) catch return Error.ConnectionDead;
    }

    /// 读取到对端关闭，追加到 out；返回总字节数。读错误向上抛出。
    pub fn readAllTo(wrap: *TlsWrap, alloc: std.mem.Allocator, out: *std.ArrayList(u8), max: usize) !usize {
        var total: usize = 0;
        var buf: [16384]u8 = undefined;
        while (total < max) {
            const chunk = try wrap.readSome(&buf);
            if (chunk == 0) break;
            const space = max -| total;
            out.appendSlice(alloc, buf[0..@min(chunk, space)]) catch return Error.OutOfMemory;
            total += chunk;
            if (space == 0) break;
        }
        return total;
    }
};

fn loadCaBundle() !std.crypto.Certificate.Bundle {
    var bundle: std.crypto.Certificate.Bundle = .empty;
    errdefer bundle.deinit(std.heap.page_allocator);
    try bundle.rescan(std.heap.page_allocator, compat.io(), std.Io.Timestamp.now(compat.io(), .real));
    return bundle;
}

/// 独立创建 TLS 包装（HTTP 客户端等非 h2 场景复用）
pub fn createTlsWrap(alloc: std.mem.Allocator, fd: posix.fd_t, host: []const u8, mode: TlsMode, offer_alpn_h2: bool) !*TlsWrap {
    const wrap = try alloc.create(TlsWrap);
    errdefer alloc.destroy(wrap);
    wrap.* = .{
        .client = undefined,
        .raw_read_buf = try alloc.alloc(u8, TlsClient.min_buffer_len),
        .raw_write_buf = try alloc.alloc(u8, TlsClient.min_buffer_len),
        .tls_read_buf = try alloc.alloc(u8, TlsClient.min_buffer_len),
        .tls_write_buf = try alloc.alloc(u8, TlsClient.min_buffer_len),
    };
    errdefer {
        alloc.free(wrap.raw_read_buf);
        alloc.free(wrap.raw_write_buf);
        alloc.free(wrap.tls_read_buf);
        alloc.free(wrap.tls_write_buf);
    }

    const file: std.Io.File = .{ .handle = fd, .flags = .{ .nonblocking = false } };
    wrap.file_reader = file.reader(compat.io(), wrap.raw_read_buf);
    wrap.file_writer = file.writer(compat.io(), wrap.raw_write_buf);

    var entropy: [TlsClient.Options.entropy_len]u8 = undefined;
    compat.io().random(&entropy);
    const now = std.Io.Timestamp.now(compat.io(), .real);

    const opts: TlsClient.Options = switch (mode) {
        .insecure => .{
            // 跳过 CA 与主机名校验（对齐 Go InsecureSkipVerify），仍发送 SNI。
            .host = .{ .explicit = host },
            .ca = .{ .no_verification = {} },
            .read_buffer = wrap.tls_read_buf,
            .write_buffer = wrap.tls_write_buf,
            .entropy = &entropy,
            .realtime_now = now,
            .allow_truncation_attacks = true,
            .offer_alpn_h2 = offer_alpn_h2,
        },
        .verify => blk: {
            wrap.ca_bundle = try loadCaBundle();
            const lock = try alloc.create(std.Io.RwLock);
            lock.* = .init;
            wrap.ca_lock = lock;
            break :blk .{
                .host = .{ .explicit = host },
                .ca = .{ .bundle = .{
                    .gpa = std.heap.page_allocator,
                    .io = compat.io(),
                    .lock = lock,
                    .bundle = &wrap.ca_bundle,
                } },
                .read_buffer = wrap.tls_read_buf,
                .write_buffer = wrap.tls_write_buf,
                .entropy = &entropy,
                .realtime_now = now,
                .offer_alpn_h2 = offer_alpn_h2,
            };
        },
    };

    wrap.client = try TlsClient.init(&wrap.file_reader.interface, &wrap.file_writer.interface, opts);
    // 叶子证书信息已在握手期间复制进 client，转存到 wrap（HTTP 客户端读取）
    const cn = wrap.client.peerIssuerCommonName();
    if (cn.len > 0) {
        @memcpy(wrap.peer_cn_buf[0..cn.len], cn);
        wrap.peer_issuer_cn = wrap.peer_cn_buf[0..cn.len];
    }
    wrap.peer_not_after = wrap.client.peer_cert_not_after;
    return wrap;
}

pub fn destroyTlsWrap(alloc: std.mem.Allocator, wrap: *TlsWrap) void {
    wrap.client = undefined;
    alloc.free(wrap.raw_read_buf);
    alloc.free(wrap.raw_write_buf);
    alloc.free(wrap.tls_read_buf);
    alloc.free(wrap.tls_write_buf);
    if (wrap.ca_lock) |l| alloc.destroy(l);
    wrap.ca_bundle.deinit(std.heap.page_allocator);
    alloc.destroy(wrap);
}

pub const Stream = struct {
    alloc: std.mem.Allocator,
    id: u32 = 0,
    /// 服务端响应头已到
    response_headers_done: bool = false,
    /// 已收到 END_STREAM（HEADERS 带 END_STREAM 即 trailers）
    remote_closed: bool = false,
    /// 我们已发送 END_STREAM
    local_closed: bool = false,
    reset_code: ?u32 = null,
    grpc_status: ?i64 = null,
    grpc_message: []u8 = &.{},
    send_window: i64 = 65535,
    recv_unacked: usize = 0,
    buf: std.ArrayList(u8) = .empty,
    /// 串行化同一流上的 DATA 帧，避免并发发送把 gRPC 消息帧交错
    send_mutex: compat.Mutex = .{},
    /// 可选取消标志：置位后阻塞中的 sendData 立即返回 error.Canceled
    cancel_flag: ?*std.atomic.Value(bool) = null,
    mutex: compat.Mutex = .{},
    cond: compat.Cond = .{},
    refs: std.atomic.Value(u32) = .init(1),

    fn retain(self: *Stream) void {
        _ = self.refs.fetchAdd(1, .monotonic);
    }

    fn release(self: *Stream) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) {
            self.buf.deinit(self.alloc);
            if (self.grpc_message.len > 0) self.alloc.free(self.grpc_message);
            self.alloc.destroy(self);
        }
    }
};

pub fn streamRetain(s: *Stream) void {
    s.retain();
}

pub fn streamRelease(s: *Stream) void {
    s.release();
}

pub const Conn = struct {
    alloc: std.mem.Allocator,
    fd: posix.fd_t,
    streams: [max_streams]?*Stream = @splat(null),
    streams_mutex: compat.Mutex = .{},
    next_stream_id: u32 = 1,
    dead: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    refs: std.atomic.Value(u32) = .init(1),

    writer_mutex: compat.Mutex = .{},
    windows_mutex: compat.Mutex = .{},
    windows_cond: compat.Cond = .{},

    conn_send_window: i64 = 65535,
    conn_recv_unacked: usize = 0,
    peer_max_frame: u32 = 16384,
    peer_initial_window: i64 = 65535,

    tls: ?*TlsWrap = null,

    /// 以下字段仅 reader 线程访问
    hpack_dyn: hpack.DynamicTable,
    continuation_buf: std.ArrayList(u8) = .empty,
    continuation_stream: ?u32 = null,
    continuation_end_stream: bool = false,
    reader_thread: ?std.Thread = null,

    pub fn connect(alloc: std.mem.Allocator, host: []const u8, port: u16, tls_mode: ?TlsMode) !*Conn {
        const stream = try compat.tcpConnect(host, port);
        const fd = stream.fd;
        errdefer compat.close(fd);

        const self = try alloc.create(Conn);
        errdefer alloc.destroy(self);
        self.* = .{
            .alloc = alloc,
            .fd = fd,
            .hpack_dyn = hpack.DynamicTable.init(alloc),
        };

        if (tls_mode) |mode| try self.startTls(host, mode);

        // 连接前奏 + 我方 SETTINGS（默认值）
        try self.writeAll("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        try self.writeFrame(0x4, 0, 0, &.{});

        self.reader_thread = std.Thread.spawn(.{}, readerLoop, .{self}) catch |err| {
            self.markDead();
            return err;
        };
        return self;
    }

    pub fn retain(self: *Conn) void {
        _ = self.refs.fetchAdd(1, .monotonic);
    }

    fn release(self: *Conn) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) self.destroy();
    }

    pub fn retainRef(self: *Conn) void {
        self.retain();
    }

    pub fn releaseRef(self: *Conn) void {
        self.release();
    }

    fn destroy(self: *Conn) void {
        compat.close(self.fd);
        if (self.tls) |wrap| destroyTlsWrap(self.alloc, wrap);
        self.hpack_dyn.deinit();
        self.continuation_buf.deinit(self.alloc);
        self.alloc.destroy(self);
    }

    /// 关闭连接：标记死亡、唤醒读者并释放 owner 引用。
    /// 内存释放延迟到所有活跃流释放之后。
    pub fn close(self: *Conn) void {
        self.markDead();
        compat.shutdownWrite(self.fd);
        if (self.reader_thread) |t| {
            t.join();
            self.reader_thread = null;
        }
        self.release();
    }

    fn startTls(self: *Conn, host: []const u8, mode: TlsMode) !void {
        self.tls = try createTlsWrap(self.alloc, self.fd, host, mode, true);
    }

    pub fn markDead(self: *Conn) void {
        if (self.dead.swap(true, .acq_rel)) return;
        // 先取 streams 快照并 retain，再逐个唤醒，避免持锁调用回调
        var snap: [max_streams]?*Stream = @splat(null);
        self.streams_mutex.lock();
        for (self.streams, 0..) |slot, i| {
            if (slot) |s| {
                s.retain();
                snap[i] = s;
            }
        }
        self.streams_mutex.unlock();
        for (snap) |maybe| {
            if (maybe) |s| {
                s.mutex.lock();
                s.cond.broadcast();
                s.mutex.unlock();
                s.release();
            }
        }
        self.windows_mutex.lock();
        self.windows_cond.broadcast();
        self.windows_mutex.unlock();
    }

    pub fn isDead(self: *Conn) bool {
        return self.dead.load(.acquire);
    }

    fn writeAll(self: *Conn, bytes: []const u8) !void {
        if (self.tls) |wrap| {
            wrap.writeAll(bytes) catch return Error.ConnectionDead;
            return;
        }
        var off: usize = 0;
        while (off < bytes.len) {
            const n = compat.write(self.fd, bytes[off..]) catch return Error.ConnectionDead;
            if (n == 0) return Error.ConnectionDead;
            off += n;
        }
    }

    pub fn writeFrame(self: *Conn, ftype: u8, flags: u8, stream_id: u32, payload: []const u8) !void {
        self.writer_mutex.lock();
        defer self.writer_mutex.unlock();
        try self.writeFrameLocked(ftype, flags, stream_id, payload);
    }

    /// 调用方必须已持有 writer_mutex。
    fn writeFrameLocked(self: *Conn, ftype: u8, flags: u8, stream_id: u32, payload: []const u8) !void {
        var hdr: [9]u8 = undefined;
        const len: u24 = @intCast(payload.len);
        std.mem.writeInt(u24, hdr[0..3], len, .big);
        hdr[3] = ftype;
        hdr[4] = flags;
        std.mem.writeInt(u32, hdr[5..9], stream_id, .big);
        try self.writeAll(&hdr);
        if (payload.len > 0) try self.writeAll(payload);
    }

    /// 分配流并作为客户端发送请求头（END_HEADERS，流保持打开）。
    /// 新流持有一个 Conn 引用，由 releaseStream 释放。
    pub fn startRequest(self: *Conn, headers: []const HeaderPair) !*Stream {
        var block: std.ArrayList(u8) = .empty;
        defer block.deinit(self.alloc);
        try hpack.encodeBlock(self.alloc, headers, &block);

        const stream = try self.alloc.create(Stream);
        errdefer self.alloc.destroy(stream);
        stream.* = .{ .alloc = self.alloc };

        self.writer_mutex.lock();
        defer self.writer_mutex.unlock();

        self.streams_mutex.lock();
        var slot_idx: ?usize = null;
        for (self.streams, 0..) |s, i| {
            if (s == null) {
                slot_idx = i;
                break;
            }
        }
        const idx = slot_idx orelse {
            self.streams_mutex.unlock();
            return Error.NoFreeStream;
        };
        stream.id = self.next_stream_id;
        self.next_stream_id += 2;
        self.windows_mutex.lock();
        stream.send_window = self.peer_initial_window;
        self.windows_mutex.unlock();
        self.streams[idx] = stream;
        self.streams_mutex.unlock();
        self.retain();

        self.writeFrameLocked(0x1, 0x4, stream.id, block.items) catch |err| {
            self.streams_mutex.lock();
            if (self.streams[idx] == stream) self.streams[idx] = null;
            self.streams_mutex.unlock();
            stream.release();
            self.release();
            return err;
        };
        return stream;
    }

    /// 释放流：从连接槽位移除并释放流与连接引用。由 Call.deinit 调用一次。
    pub fn releaseStream(self: *Conn, stream: *Stream) void {
        self.streams_mutex.lock();
        for (&self.streams) |*slot| {
            if (slot.* == stream) {
                slot.* = null;
                break;
            }
        }
        self.streams_mutex.unlock();
        stream.release();
        self.release();
    }

    /// 消费了流上的 n 字节后发送 WINDOW_UPDATE（消费驱动，避免缓冲无限增长）。
    pub fn onStreamConsumed(self: *Conn, stream: *Stream, n: usize) void {
        if (n == 0 or self.isDead()) return;
        var stream_inc: usize = 0;
        var conn_inc: usize = 0;
        self.windows_mutex.lock();
        stream.recv_unacked += n;
        self.conn_recv_unacked += n;
        if (stream.recv_unacked >= window_top_up_threshold) {
            stream_inc = stream.recv_unacked;
            stream.recv_unacked = 0;
        }
        if (self.conn_recv_unacked >= window_top_up_threshold) {
            conn_inc = self.conn_recv_unacked;
            self.conn_recv_unacked = 0;
        }
        self.windows_mutex.unlock();
        if (stream_inc > 0) {
            var buf: [4]u8 = undefined;
            std.mem.writeInt(u32, &buf, @intCast(stream_inc), .big);
            self.writeFrame(0x8, 0, stream.id, &buf) catch {};
        }
        if (conn_inc > 0) {
            var buf: [4]u8 = undefined;
            std.mem.writeInt(u32, &buf, @intCast(conn_inc), .big);
            self.writeFrame(0x8, 0, 0, &buf) catch {};
        }
    }

    fn sendConnWindowUpdate(self: *Conn, n: usize) void {
        if (n == 0 or self.isDead()) return;
        var buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &buf, @intCast(n), .big);
        self.writeFrame(0x8, 0, 0, &buf) catch {};
    }

    /// 发送 DATA（自动分帧、等待流控窗口）。同一流上的多次调用被 send_mutex 串行化。
    pub fn sendData(self: *Conn, stream: *Stream, bytes: []const u8, end_stream: bool) !void {
        stream.send_mutex.lock();
        defer stream.send_mutex.unlock();

        var off: usize = 0;
        while (true) {
            if (self.dead.load(.acquire)) return Error.ConnectionDead;
            if (stream.cancel_flag) |f| {
                if (f.load(.acquire)) return Error.Canceled;
            }
            {
                stream.mutex.lock();
                defer stream.mutex.unlock();
                if (stream.reset_code != null) return Error.StreamReset;
                if (stream.local_closed) return Error.StreamReset;
            }
            const remaining = bytes.len - off;
            const chunk_max = @min(remaining, self.peer_max_frame);
            // 等待流级 + 连接级发送窗口（不持写锁等待，避免阻塞 reader 的 ACK 帧）
            var take: usize = 0;
            self.windows_mutex.lock();
            while (true) {
                if (self.dead.load(.acquire)) {
                    self.windows_mutex.unlock();
                    return Error.ConnectionDead;
                }
                if (stream.cancel_flag) |f| {
                    if (f.load(.acquire)) {
                        self.windows_mutex.unlock();
                        return Error.Canceled;
                    }
                }
                {
                    stream.mutex.lock();
                    const reset = stream.reset_code != null or stream.local_closed;
                    stream.mutex.unlock();
                    if (reset) {
                        self.windows_mutex.unlock();
                        return Error.StreamReset;
                    }
                }
                const avail = @min(self.conn_send_window, stream.send_window);
                if (avail > 0) {
                    take = @intCast(@min(avail, @as(i64, @intCast(chunk_max))));
                    break;
                }
                _ = self.windows_cond.timedWait(&self.windows_mutex, 100 * std.time.ns_per_ms);
            }
            self.conn_send_window -= @intCast(take);
            stream.send_window -= @intCast(take);
            self.windows_mutex.unlock();

            const flags: u8 = if (end_stream and off + take >= bytes.len) 0x1 else 0;
            try self.writeFrame(0x0, flags, stream.id, bytes[off .. off + take]);
            off += take;
            if (off >= bytes.len) break;
        }
        if (end_stream) {
            stream.mutex.lock();
            stream.local_closed = true;
            stream.mutex.unlock();
        }
    }

    /// 发送空 END_STREAM（不消耗窗口，不等待流控）。
    pub fn sendEndStream(self: *Conn, stream: *Stream) !void {
        stream.send_mutex.lock();
        defer stream.send_mutex.unlock();
        if (self.dead.load(.acquire)) return Error.ConnectionDead;
        {
            stream.mutex.lock();
            defer stream.mutex.unlock();
            if (stream.local_closed) return;
            stream.local_closed = true;
        }
        try self.writeFrame(0x0, 0x1, stream.id, &.{});
    }

    pub fn rstStream(self: *Conn, stream: *Stream, code: u32) void {
        var payload: [4]u8 = undefined;
        std.mem.writeInt(u32, &payload, code, .big);
        self.writeFrame(0x3, 0, stream.id, &payload) catch {};
        stream.mutex.lock();
        stream.remote_closed = true;
        if (stream.reset_code == null) stream.reset_code = code;
        stream.cond.broadcast();
        stream.mutex.unlock();
        self.windows_mutex.lock();
        self.windows_cond.broadcast();
        self.windows_mutex.unlock();
    }

    fn readFull(self: *Conn, buf: []u8) !void {
        if (self.tls) |wrap| {
            wrap.client.reader.readSliceAll(buf) catch return Error.ConnectionDead;
            return;
        }
        var off: usize = 0;
        while (off < buf.len) {
            const n = compat.read(self.fd, buf[off..]) catch return Error.ConnectionDead;
            if (n == 0) return Error.ConnectionDead;
            off += n;
        }
    }

    fn readerLoop(self: *Conn) void {
        var hdr: [9]u8 = undefined;
        read_frames: while (true) {
            self.readFull(&hdr) catch break;
            const len = std.mem.readInt(u24, hdr[0..3], .big);
            const ftype = hdr[3];
            const flags = hdr[4];
            const stream_id = std.mem.readInt(u32, hdr[5..9], .big) & 0x7fffffff;

            var payload: []u8 = &.{};
            if (len > 0) {
                const p = self.alloc.alloc(u8, len) catch break;
                payload = p;
                self.readFull(p) catch {
                    self.alloc.free(p);
                    break;
                };
            }

            var keep_going = true;
            switch (ftype) {
                0x0 => self.handleData(stream_id, payload) catch break :read_frames,
                0x1, 0x9 => self.handleHeadersBlock(stream_id, ftype, flags, payload) catch break :read_frames,
                0x3 => self.handleRstStream(stream_id),
                0x4 => self.handleSettings(flags, payload) catch break :read_frames,
                0x6 => self.handlePing(flags, payload),
                0x7 => keep_going = false, // GOAWAY
                0x8 => self.handleWindowUpdate(stream_id, payload),
                else => {},
            }
            if (payload.len > 0) self.alloc.free(payload);
            if (!keep_going) break;
        }
        self.markDead();
    }

    fn findStreamRetained(self: *Conn, stream_id: u32) ?*Stream {
        self.streams_mutex.lock();
        defer self.streams_mutex.unlock();
        for (self.streams) |slot| {
            if (slot) |s| {
                if (s.id == stream_id) {
                    s.retain();
                    return s;
                }
            }
        }
        return null;
    }

    fn handleData(self: *Conn, stream_id: u32, payload: []const u8) !void {
        const stream = self.findStreamRetained(stream_id) orelse {
            // 已释放/未知的流：数据被丢弃，但必须补偿连接级窗口
            self.sendConnWindowUpdate(payload.len);
            return;
        };
        defer stream.release();

        var overflow = false;
        stream.mutex.lock();
        if (stream.remote_closed or stream.reset_code != null) {
            stream.mutex.unlock();
            self.sendConnWindowUpdate(payload.len);
            return;
        }
        if (stream.buf.items.len + payload.len > max_stream_buf) {
            stream.reset_code = 0xb; // ENHANCE_YOUR_CALM
            overflow = true;
        } else {
            stream.buf.appendSlice(self.alloc, payload) catch return Error.OutOfMemory;
        }
        stream.cond.broadcast();
        stream.mutex.unlock();

        if (overflow) {
            self.rstStream(stream, 0xb);
            self.sendConnWindowUpdate(payload.len);
        }
        // 流级窗口在消费（recvMessage）后由 onStreamConsumed 补偿
    }

    /// HEADERS / CONTINUATION 处理：跨帧拼接完整后解码并投递给流。
    fn handleHeadersBlock(self: *Conn, stream_id: u32, ftype: u8, flags: u8, payload: []const u8) !void {
        var data = payload;
        if (ftype == 0x1) {
            if (flags & 0x8 != 0) {
                if (data.len < 1) return Error.ProtocolError;
                const pad = data[0];
                data = data[1..];
                if (pad > data.len) return Error.ProtocolError;
                data = data[0 .. data.len - pad];
            }
            if (flags & 0x20 != 0) {
                if (data.len < 5) return Error.ProtocolError;
                data = data[5..];
            }
        }

        var end_stream = false;
        if (self.continuation_stream) |cs| {
            if (ftype != 0x9 or cs != stream_id) return Error.ProtocolError;
            self.continuation_buf.appendSlice(self.alloc, data) catch return Error.OutOfMemory;
            if (flags & 0x4 == 0) return;
            end_stream = self.continuation_end_stream;
            const full = self.continuation_buf.toOwnedSlice(self.alloc) catch return Error.OutOfMemory;
            defer self.alloc.free(full);
            self.continuation_stream = null;
            try self.finishHeaders(stream_id, full, end_stream);
            return;
        }

        if (ftype == 0x9) return Error.ProtocolError;
        if (flags & 0x4 == 0) {
            self.continuation_stream = stream_id;
            self.continuation_end_stream = flags & 0x1 != 0;
            self.continuation_buf.appendSlice(self.alloc, data) catch return Error.OutOfMemory;
            return;
        }
        end_stream = flags & 0x1 != 0;
        try self.finishHeaders(stream_id, data, end_stream);
    }

    fn finishHeaders(self: *Conn, stream_id: u32, block: []const u8, end_stream: bool) !void {
        // decodeBlock 返回的每个条目都是堆内存（静态表命中也会拷贝）
        const headers = hpack.decodeBlock(self.alloc, block, &self.hpack_dyn) catch return Error.ProtocolError;
        defer {
            for (headers) |h| {
                self.alloc.free(h.name);
                self.alloc.free(h.value);
            }
            self.alloc.free(headers);
        }
        const stream = self.findStreamRetained(stream_id) orelse return;
        defer stream.release();
        stream.mutex.lock();
        defer stream.mutex.unlock();
        for (headers) |h| {
            if (std.mem.eql(u8, h.name, "grpc-status")) {
                stream.grpc_status = std.fmt.parseInt(i64, h.value, 10) catch null;
            } else if (std.mem.eql(u8, h.name, "grpc-message")) {
                if (stream.grpc_message.len > 0) self.alloc.free(stream.grpc_message);
                stream.grpc_message = self.alloc.dupe(u8, h.value) catch &.{};
            }
        }
        stream.response_headers_done = true;
        if (end_stream) stream.remote_closed = true;
        stream.cond.broadcast();
    }

    fn handleRstStream(self: *Conn, stream_id: u32) void {
        const stream = self.findStreamRetained(stream_id) orelse return;
        defer stream.release();
        stream.mutex.lock();
        stream.remote_closed = true;
        if (stream.reset_code == null) stream.reset_code = 0;
        stream.cond.broadcast();
        stream.mutex.unlock();
        self.windows_mutex.lock();
        self.windows_cond.broadcast();
        self.windows_mutex.unlock();
    }

    fn handleSettings(self: *Conn, flags: u8, payload: []const u8) !void {
        if (flags & 0x1 != 0) return; // ACK
        if (payload.len % 6 != 0) return Error.ProtocolError;
        var i: usize = 0;
        var window_delta: i64 = 0;
        while (i + 6 <= payload.len) : (i += 6) {
            const id = std.mem.readInt(u16, payload[i..][0..2], .big);
            const value = std.mem.readInt(u32, payload[i + 2 ..][0..4], .big);
            switch (id) {
                5 => self.peer_max_frame = @max(value, 16384),
                4 => {
                    const new_win: i64 = @intCast(value & 0x7fffffff);
                    window_delta += new_win - self.peer_initial_window;
                    self.peer_initial_window = new_win;
                },
                else => {},
            }
        }
        if (window_delta != 0) {
            // 锁顺序约定：streams_mutex -> windows_mutex
            self.streams_mutex.lock();
            defer self.streams_mutex.unlock();
            self.windows_mutex.lock();
            defer self.windows_mutex.unlock();
            for (self.streams) |slot| {
                if (slot) |s| s.send_window += window_delta;
            }
            self.windows_cond.broadcast();
        }
        try self.writeFrame(0x4, 0x1, 0, &.{});
    }

    fn handlePing(self: *Conn, flags: u8, payload: []const u8) void {
        if (flags & 0x1 != 0) return;
        if (payload.len != 8) return;
        self.writeFrame(0x6, 0x1, 0, payload) catch {};
    }

    fn handleWindowUpdate(self: *Conn, stream_id: u32, payload: []const u8) void {
        if (payload.len != 4) return;
        const inc: i64 = @intCast(std.mem.readInt(u32, payload[0..4], .big) & 0x7fffffff);
        if (inc == 0) return;
        if (stream_id != 0) {
            // 锁顺序约定：streams_mutex -> windows_mutex
            self.streams_mutex.lock();
            defer self.streams_mutex.unlock();
            self.windows_mutex.lock();
            defer self.windows_mutex.unlock();
            for (self.streams) |slot| {
                if (slot) |s| {
                    if (s.id == stream_id) {
                        s.send_window += inc;
                        break;
                    }
                }
            }
            self.windows_cond.broadcast();
            return;
        }
        self.windows_mutex.lock();
        defer self.windows_mutex.unlock();
        self.conn_send_window += inc;
        self.windows_cond.broadcast();
    }
};

test "frame header layout" {
    var hdr: [9]u8 = undefined;
    std.mem.writeInt(u24, hdr[0..3], 5, .big);
    try std.testing.expect(hdr[0] == 0 and hdr[2] == 5);
}
