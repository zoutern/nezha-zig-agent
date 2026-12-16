//! FM 网页文件管理器（type=11）：面板 TaskFM{StreamID} → IOStream 会话。
//! 命令帧（面板→agent，首字节为操作码）：
//!   0x00 + path              列目录
//!   0x01 + path              下载文件
//!   0x02 + u64BE size + path 上传文件
//!   0x03 + version           协议版本协商（v2 带帧头协议）
//! 响应帧（agent→面板）：
//!   旧协议：
//!     NZFN(4B) + u32BE(pathLen) + path + [每项: 1B isDir + 1B nameLen + name]
//!     NZTD(4B) + u64BE size，之后为原始分块（每片 1MiB，最后一片可短）
//!     NZUP(4B)                                                                上传完成
//!   新协议（hello 协商后，见 Go pkg/fm/framed_protocol.go）：
//!     NZHI + version(1)                                                       问候应答
//!     NZL2 + flag(1) + u32BE pathLen + path + [1B type + u16BE nameLen + name]  目录分页
//!     NZTD + u64BE size
//!     NZDC + 内容                                                             下载分片（整帧 ≤ 1MiB）
//!     NZDE + u64BE sentBytes                                                  下载结束
//!   NERR(4B) + 错误文本                                                       错误

const std = @import("std");
const h2 = @import("h2.zig");
const grpc = @import("grpc.zig");
const proto = @import("proto.zig");
const pb = @import("pb.zig");
const compat = @import("compat.zig");
const logger = @import("log.zig");
const agent_mod = @import("agent.zig");

const magic_nzfn = [4]u8{ 0x4E, 0x5A, 0x46, 0x4E };
const magic_nztd = [4]u8{ 0x4E, 0x5A, 0x54, 0x44 };
const magic_nerr = [4]u8{ 0x4E, 0x45, 0x52, 0x52 };
const magic_nzup = [4]u8{ 0x4E, 0x5A, 0x55, 0x50 };
const magic_nzhi = [4]u8{ 0x4E, 0x5A, 0x48, 0x49 };
const magic_nzl2 = [4]u8{ 0x4E, 0x5A, 0x4C, 0x32 };
const magic_nzdc = [4]u8{ 0x4E, 0x5A, 0x44, 0x43 };
const magic_nzde = [4]u8{ 0x4E, 0x5A, 0x44, 0x45 };

const framed_protocol_version: u8 = 2;
const framed_frame_max_bytes: usize = 1024 * 1024;
const listing_last_page_flag: u8 = 0x01;
const download_chunk_size: usize = 1024 * 1024;

pub const TaskFM = struct {
    StreamID: []const u8 = "",
};

const Session = struct {
    alloc: std.mem.Allocator,
    tracker: *agent_mod.SessionTracker,
    conn: *h2.Conn,
    call: grpc.Call,
    stop: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    framed: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    wake: compat.Cond = .{},
    send_mutex: compat.Mutex = .{},
    keepalive_thread: ?std.Thread = null,
    /// 下载线程（下载在独立线程执行，不阻塞命令循环）
    download_thread: ?std.Thread = null,
    /// 当前下载是否进行中（同一时刻只允许一个下载线程，与 Go 的 files map 对齐）
    download_mutex: compat.Mutex = .{},
    download_active: ?*DownloadJob = null,

    fn sendIOStreamData(self: *Session, payload: []const u8) !void {
        const msg = proto.IOStreamData{ .data = payload };
        var w = pb.Writer.init(self.alloc);
        defer w.deinit();
        try msg.encode(&w);
        self.send_mutex.lock();
        defer self.send_mutex.unlock();
        try self.call.sendMessage(w.items());
    }

    fn sendErr(self: *Session, msg: []const u8) void {
        var frame: std.ArrayList(u8) = .empty;
        defer frame.deinit(self.alloc);
        frame.appendSlice(self.alloc, &magic_nerr) catch return;
        frame.appendSlice(self.alloc, msg) catch return;
        self.sendIOStreamData(frame.items) catch {};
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
        defer {
            self.stop.store(true, .release);
            self.wake.broadcast();
            // 等待下载线程结束
            self.download_mutex.lock();
            const job = self.download_active;
            self.download_active = null;
            self.download_mutex.unlock();
            if (job) |j| j.cancel();
            if (self.download_thread) |t| t.join();
            self.call.closeSend() catch {};
            if (self.keepalive_thread) |t| {
                self.wake.broadcast();
                t.join();
            }
            self.call.deinit();
            self.tracker.done();
            self.conn.releaseRef();
            self.alloc.destroy(self);
            logger.log("FM session closed", .{});
        }
        while (!self.stop.load(.acquire)) {
            if (self.conn.isDead() or self.tracker.isClosing()) break;
            const deadline: i96 = compat.nanoTimestamp() + 500 * std.time.ns_per_ms;
            const msg = self.call.recvMessage(self.alloc, deadline) catch |err| switch (err) {
                error.Timeout => continue,
                else => break,
            };
            defer self.alloc.free(msg);
            if (msg.len == 0) continue;
            const frame_msg = proto.IOStreamData.decode(msg) catch continue;
            const data = frame_msg.data;
            if (data.len == 0) continue;
            self.handleCommand(data) catch {};
        }
    }

    fn handleCommand(self: *Session, data: []const u8) !void {
        const op = data[0];
        switch (op) {
            0 => self.listDir(data[1..]),
            1 => self.startDownload(data[1..]),
            2 => {
                if (data.len < 9) {
                    self.sendErr("data is invalid");
                    return;
                }
                const size = std.mem.readInt(u64, data[1..9], .big);
                self.upload(data[9..], size);
            },
            3 => {
                // 协议版本协商（Go framed_protocol.go）
                if (data.len < 2) {
                    self.sendErr("data is invalid");
                    return;
                }
                const peer_version = data[1];
                var version: u8 = 1;
                if (peer_version >= framed_protocol_version) {
                    version = framed_protocol_version;
                    self.framed.store(true, .release);
                }
                var ack: [5]u8 = undefined;
                @memcpy(ack[0..4], &magic_nzhi);
                ack[4] = version;
                self.sendIOStreamData(&ack) catch {};
            },
            else => self.sendErr("data is invalid"),
        }
    }

    /// 列目录。旧协议：NZFN + u32BE(pathLen) + path + 条目。
    /// 新协议：NZL2 分页（每页 ≤ 1MiB，最后页带 0x01 标志）。
    /// 目录不可读时回退到用户主目录（对齐 Go agent）。
    fn listDir(self: *Session, dir_path: []const u8) void {
        const alloc = self.alloc;
        const io = compat.io();
        var target: []u8 = alloc.dupe(u8, dir_path) catch return;
        defer alloc.free(target);

        var dir: ?std.Io.Dir = std.Io.Dir.openDirAbsolute(io, target, .{ .iterate = true }) catch null;
        if (dir == null) {
            // 回退 home（只尝试一次）
            var env_map = compat.environMap(alloc) catch null;
            if (env_map) |*m| {
                defer m.deinit();
                if (m.get("HOME")) |home| {
                    alloc.free(target);
                    target = std.fmt.allocPrint(alloc, "{s}/", .{home}) catch return;
                    dir = std.Io.Dir.openDirAbsolute(io, target, .{ .iterate = true }) catch null;
                }
            }
        }
        var d = dir orelse {
            self.sendErr("open dir failed");
            return;
        };
        defer d.close(io);

        // 收集条目（名称拷贝出来，迭代结束再发送）
        const Entry = struct { is_dir: bool, name: []u8 };
        var entries: std.ArrayList(Entry) = .empty;
        defer {
            for (entries.items) |e| alloc.free(e.name);
            entries.deinit(alloc);
        }
        var it = d.iterate();
        while (it.next(io) catch null) |entry| {
            const name = alloc.dupe(u8, entry.name) catch continue;
            entries.append(alloc, .{ .is_dir = entry.kind == .directory, .name = name }) catch {
                alloc.free(name);
            };
        }

        if (self.framed.load(.acquire)) {
            self.sendFramedListing(target, entries.items);
        } else {
            self.sendLegacyListing(target, entries.items);
        }
    }

    fn sendLegacyListing(self: *Session, path: []const u8, entries: anytype) void {
        const alloc = self.alloc;
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(alloc);
        out.appendSlice(alloc, &magic_nzfn) catch return;
        var len_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &len_buf, @intCast(path.len), .big);
        out.appendSlice(alloc, &len_buf) catch return;
        out.appendSlice(alloc, path) catch return;
        for (entries) |entry| {
            if (entry.name.len > 255) continue; // 帧格式限制 nameLen 为 1 字节
            out.append(alloc, if (entry.is_dir) 1 else 0) catch return;
            out.append(alloc, @intCast(entry.name.len)) catch return;
            out.appendSlice(alloc, entry.name) catch return;
        }
        self.sendIOStreamData(out.items) catch {};
    }

    fn sendFramedListing(self: *Session, path: []const u8, entries: anytype) void {
        const alloc = self.alloc;
        var page: std.ArrayList(u8) = .empty;
        defer page.deinit(alloc);
        var pages: std.ArrayList([]u8) = .empty;
        defer {
            for (pages.items) |p| alloc.free(p);
            pages.deinit(alloc);
        }
        const empty_page_bytes = 4 + 1 + 4 + path.len;
        page.appendSlice(alloc, &magic_nzl2) catch return;
        page.append(alloc, 0) catch return;
        var len_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &len_buf, @intCast(path.len), .big);
        page.appendSlice(alloc, &len_buf) catch return;
        page.appendSlice(alloc, path) catch return;

        for (entries) |entry| {
            const entry_bytes = 1 + 2 + entry.name.len;
            if (entry.name.len > 0xFFFF or empty_page_bytes + entry_bytes > framed_frame_max_bytes) continue;
            if (page.items.len + entry_bytes > framed_frame_max_bytes) {
                pages.append(alloc, page.toOwnedSlice(alloc) catch return) catch return;
                page.appendSlice(alloc, &magic_nzl2) catch return;
                page.append(alloc, 0) catch return;
                page.appendSlice(alloc, &len_buf) catch return;
                page.appendSlice(alloc, path) catch return;
            }
            page.append(alloc, if (entry.is_dir) 1 else 0) catch return;
            var nlen: [2]u8 = undefined;
            std.mem.writeInt(u16, &nlen, @intCast(entry.name.len), .big);
            page.appendSlice(alloc, &nlen) catch return;
            page.appendSlice(alloc, entry.name) catch return;
        }
        // 最后一页带结束标志
        page.items[4] = listing_last_page_flag;
        for (pages.items) |p| self.sendIOStreamData(p) catch {};
        self.sendIOStreamData(page.items) catch {};
    }

    fn startDownload(self: *Session, path: []const u8) void {
        const path_copy = self.alloc.dupe(u8, path) catch return;
        const job = self.alloc.create(DownloadJob) catch {
            self.alloc.free(path_copy);
            return;
        };
        job.* = .{ .session = self, .path = path_copy, .cancel_flag = .init(false) };
        self.download_mutex.lock();
        if (self.download_active != null or self.download_thread != null) {
            self.download_mutex.unlock();
            self.alloc.free(path_copy);
            self.alloc.destroy(job);
            self.sendErr("a download is already in progress");
            return;
        }
        self.download_active = job;
        self.download_mutex.unlock();

        const t = std.Thread.spawn(.{}, DownloadJob.run, .{job}) catch {
            self.download_mutex.lock();
            self.download_active = null;
            self.download_mutex.unlock();
            self.alloc.free(path_copy);
            self.alloc.destroy(job);
            self.sendErr("failed to start download");
            return;
        };
        self.download_mutex.lock();
        self.download_thread = t;
        self.download_mutex.unlock();
        // 下载线程结束时由自身清除 active；线程句柄在 mainRun 收尾 join
    }

    /// 上传：接收原始分块写入文件，满 size 后回 NZUP。
    /// 失败时先排空剩余上传数据再报错（否则剩余内容帧会被命令循环误解析）。
    fn upload(self: *Session, path: []const u8, file_size: u64) void {
        const alloc = self.alloc;
        const io = compat.io();
        const file = std.Io.Dir.createFileAbsolute(io, path, .{ .truncate = true }) catch |err| {
            self.rejectUploadAfterDrainingBody(@errorName(err), file_size);
            return;
        };
        defer file.close(io);

        var received: u64 = 0;
        while (received < file_size) {
            if (self.stop.load(.acquire)) return;
            const deadline: i96 = compat.nanoTimestamp() + 5 * std.time.ns_per_s;
            const msg = self.call.recvMessage(alloc, deadline) catch |err| {
                self.sendErr(@errorName(err));
                return;
            };
            defer alloc.free(msg);
            const frame_msg = proto.IOStreamData.decode(msg) catch continue;
            if (frame_msg.data.len == 0) continue;
            const remaining = file_size - received;
            const to_write = @min(frame_msg.data.len, remaining);
            file.writePositionalAll(io, frame_msg.data[0..to_write], received) catch |err| {
                self.rejectUploadAfterDrainingBody(@errorName(err), remaining);
                return;
            };
            received += to_write;
        }
        logger.debug("FM received file {s} ({d} bytes)", .{ path, received });
        var done: std.ArrayList(u8) = .empty;
        defer done.deinit(alloc);
        done.appendSlice(alloc, &magic_nzup) catch return;
        self.sendIOStreamData(done.items) catch {};
    }

    /// 先读完并丢弃上传声明的剩余内容，再发送错误（对齐 Go rejectUploadAfterDrainingBody）。
    fn rejectUploadAfterDrainingBody(self: *Session, message: []const u8, remaining_in: u64) void {
        var remaining = remaining_in;
        while (remaining > 0) {
            if (self.stop.load(.acquire)) return;
            const deadline: i96 = compat.nanoTimestamp() + 5 * std.time.ns_per_s;
            const msg = self.call.recvMessage(self.alloc, deadline) catch {
                self.sendErr(message);
                return;
            };
            defer self.alloc.free(msg);
            const frame_msg = proto.IOStreamData.decode(msg) catch continue;
            if (frame_msg.data.len == 0) continue;
            if (frame_msg.data.len >= remaining) break;
            remaining -= frame_msg.data.len;
        }
        self.sendErr(message);
    }
};

/// FM 下载任务：独立线程执行，整片 1MiB 读取（对齐 Go io.ReadFull），
/// 新协议每片带 NZDC 前缀且总长 ≤ 1MiB，结束时发 NZDE。
const DownloadJob = struct {
    session: *Session,
    path: []u8,
    cancel_flag: std.atomic.Value(bool),

    fn cancel(self: *DownloadJob) void {
        self.cancel_flag.store(true, .release);
    }

    fn run(self: *DownloadJob) void {
        const alloc = self.session.alloc;
        defer {
            self.session.download_mutex.lock();
            if (self.session.download_active == self) self.session.download_active = null;
            self.session.download_mutex.unlock();
            alloc.free(self.path);
            alloc.destroy(self);
        }
        self.download() catch |err| {
            if (err != error.Canceled) self.session.sendErr(@errorName(err));
        };
    }

    fn download(self: *DownloadJob) !void {
        const s = self.session;
        const alloc = s.alloc;
        const io = compat.io();

        // O_NONBLOCK + 分类检查：FIFO/socket/设备直接拒绝，避免 open/read 永久阻塞
        const file = compat.openRegularNoFollow(self.path) catch |err| {
            const msg: []const u8 = switch (err) {
                error.NotRegularFile => "requested file is not a regular file",
                error.FileNotFound => "file does not exist",
                error.AccessDenied => "permission denied",
                else => @errorName(err),
            };
            s.sendErr(msg);
            return;
        };
        defer file.close(io);

        const st = file.stat(io) catch |err| {
            s.sendErr(@errorName(err));
            return;
        };
        if (st.kind != .file) {
            s.sendErr("requested file is not a regular file");
            return;
        }
        const size: u64 = st.size;
        const framed = s.framed.load(.acquire);
        if (size == 0 and !framed) {
            // 旧协议没有结束帧，0 字节文件无法表达
            s.sendErr("requested file is empty");
            return;
        }

        // 头：NZTD + u64BE size
        {
            var hdr: std.ArrayList(u8) = .empty;
            defer hdr.deinit(alloc);
            hdr.appendSlice(alloc, &magic_nztd) catch return;
            var size_buf: [8]u8 = undefined;
            std.mem.writeInt(u64, &size_buf, size, .big);
            hdr.appendSlice(alloc, &size_buf) catch return;
            s.sendIOStreamData(hdr.items) catch return;
        }

        const prefix_len: usize = if (framed) magic_nzdc.len else 0;
        const payload_cap = download_chunk_size - prefix_len;
        const buf = alloc.alloc(u8, download_chunk_size) catch return;
        defer alloc.free(buf);

        var sent: u64 = 0;
        while (sent < size) {
            if (s.stop.load(.acquire) or self.cancel_flag.load(.acquire)) return error.Canceled;
            const to_read: usize = @intCast(@min(@as(u64, payload_cap), size - sent));
            // 必须读满整片（除最后一片）：前端靠“整 1MiB 分片”区分内容与错误帧
            const n = readFullAt(io, file, buf[prefix_len .. prefix_len + to_read], sent) catch |err| {
                s.sendErr(@errorName(err));
                return;
            };
            if (n < to_read) {
                s.sendErr("source truncated mid-transfer");
                return;
            }
            if (framed) @memcpy(buf[0..prefix_len], &magic_nzdc);
            s.sendIOStreamData(buf[0 .. prefix_len + n]) catch return;
            sent += n;
        }
        if (framed) {
            var end: [12]u8 = undefined;
            @memcpy(end[0..4], &magic_nzde);
            std.mem.writeInt(u64, end[4..12], sent, .big);
            s.sendIOStreamData(&end) catch {};
        }
    }
};

/// 从 offset 读满 buf（处理短读）；EOF 返回已读字节数。
fn readFullAt(io: std.Io, file: std.Io.File, buf: []u8, offset: u64) !usize {
    var total: usize = 0;
    while (total < buf.len) {
        const n = try file.readPositional(io, &.{buf[total..]}, offset + total);
        if (n == 0) break;
        total += n;
    }
    return total;
}

/// FM 会话入口（不回 TaskResult，与 Go agent 一致）。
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
        logger.log("FM session failed to start: {s}", .{@errorName(err)});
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
    const parsed = std.json.parseFromSlice(TaskFM, alloc, task_data, .{ .ignore_unknown_fields = true }) catch {
        logger.log("FM 任务解析错误", .{});
        return;
    };
    defer parsed.deinit();
    const stream_id = parsed.value.StreamID;
    if (stream_id.len == 0) {
        logger.debug("FM probe ignored", .{});
        return;
    }

    var headers = try grpc.requestHeaders(alloc, "/proto.NezhaService/IOStream", authority, scheme, metadata);
    defer headers.deinit(alloc);
    const stream = try conn.startRequest(headers.items);

    const sid_copy = try alloc.dupe(u8, stream_id);
    defer alloc.free(sid_copy);

    const sess = try alloc.create(Session);
    errdefer alloc.destroy(sess);
    conn.retainRef();
    errdefer conn.releaseRef();
    sess.* = .{ .alloc = alloc, .tracker = tracker, .conn = conn, .call = .{ .conn = conn, .stream = stream } };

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

    logger.log("FM init {s}", .{sid_copy});

    sess.keepalive_thread = try std.Thread.spawn(.{}, Session.keepaliveRun, .{sess});
    if (!tracker.start(Session.mainRun, .{sess})) {
        sess.stop.store(true, .release);
        sess.wake.broadcast();
        sess.keepalive_thread.?.join();
        sess.call.deinit();
        sess.conn.releaseRef();
        alloc.destroy(sess);
        return;
    }
}
