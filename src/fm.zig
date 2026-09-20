//! FM 网页文件管理器（type=11）：面板 TaskFM{StreamID} → IOStream 会话。
//! 命令帧（面板→agent，首字节为操作码）：
//!   0x00 + path            列目录
//!   0x01 + path            下载文件
//!   0x02 + u64BE size + path  上传文件
//! 响应帧（agent→面板）：
//!   NZFN(4B) + u32BE(pathLen) + path + [每项: 1B isDir + 1B nameLen + name]  列目录
//!   NZTD(4B) + u64BE size                                                   下载头
//!   （下载头之后为原始文件分块，无封装）
//!   NZUP(4B)                                                                上传完成
//!   NERR(4B) + 错误文本                                                     错误

const std = @import("std");
const h2 = @import("h2.zig");
const grpc = @import("grpc.zig");
const proto = @import("proto.zig");
const pb = @import("pb.zig");
const compat = @import("compat.zig");
const logger = @import("log.zig");

const magic_nzfn = [4]u8{ 0x4E, 0x5A, 0x46, 0x4E };
const magic_nztd = [4]u8{ 0x4E, 0x5A, 0x54, 0x44 };
const magic_nerr = [4]u8{ 0x4E, 0x45, 0x52, 0x52 };
const magic_nzup = [4]u8{ 0x4E, 0x5A, 0x55, 0x50 };

pub const TaskFM = struct {
    @"StreamID": []const u8 = "",
};

const Session = struct {
    alloc: std.mem.Allocator,
    conn: *h2.Conn,
    call: grpc.Call,
    stop: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    wake: compat.Cond = .{},
    keepalive_thread: ?std.Thread = null,

    fn sendIOStreamData(self: *Session, payload: []const u8) !void {
        const msg = proto.IOStreamData{ .data = payload };
        var w = pb.Writer.init(self.alloc);
        defer w.deinit();
        try msg.encode(&w);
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

    fn mainRun(self: *Session, stream_id: []u8) void {
        _ = stream_id;
        while (!self.stop.load(.acquire)) {
            const deadline: i96 = compat.nanoTimestamp() + 5 * std.time.ns_per_s;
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
        self.stop.store(true, .release);
        self.wake.broadcast();
        self.call.closeSend() catch {};
        if (self.keepalive_thread) |t| {
            self.wake.broadcast();
            t.join();
        }
        self.call.deinit();
        self.alloc.destroy(self);
        logger.log("FM session closed", .{});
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
            else => self.sendErr("data is invalid"),
        }
    }

    /// 列目录：NZFN + u32BE(pathLen) + path + (1B isDir + 1B nameLen + name)*
    /// 目录不可读时回退到用户主目录（对齐 Go agent）。
    fn listDir(self: *Session, dir_path: []const u8) void {
        const alloc = self.alloc;
        const io = compat.io();
        var target: []u8 = alloc.dupe(u8, dir_path) catch return;
        defer alloc.free(target);

        var dir: ?std.Io.Dir = std.Io.Dir.openDirAbsolute(io, target, .{ .iterate = true }) catch null;
        if (dir == null) {
            // 回退 home
            if (compat.environMap(alloc) catch null) |map_val| {
                var m = map_val;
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

        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(alloc);
        out.appendSlice(alloc, &magic_nzfn) catch return;
        // u32BE pathLen + path
        var len_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &len_buf, @intCast(target.len), .big);
        out.appendSlice(alloc, &len_buf) catch return;
        out.appendSlice(alloc, target) catch return;

        var it = d.iterate();
        while (it.next(io) catch null) |entry| {
            out.append(alloc, if (entry.kind == .directory) 1 else 0) catch return;
            const name = entry.name;
            if (name.len > 255) continue; // 帧格式限制 nameLen 为 1 字节
            out.append(alloc, @intCast(name.len)) catch return;
            out.appendSlice(alloc, name) catch return;
        }
        self.sendIOStreamData(out.items) catch {};
    }

    /// 下载：NZTD + u64BE size 头，随后原始分块；空文件报错；错误 NERR。
    fn startDownload(self: *Session, path: []const u8) void {
        const alloc = self.alloc;
        const io = compat.io();
        const file = std.Io.Dir.openFileAbsolute(io, path, .{}) catch |err| {
            self.sendErr(@errorName(err));
            return;
        };
        defer file.close(io);
        const st = file.stat(io) catch |err| {
            self.sendErr(@errorName(err));
            return;
        };
        if (st.kind != .file) {
            self.sendErr("requested file is not a regular file");
            return;
        }
        const size: u64 = st.size;
        if (size == 0) {
            self.sendErr("requested file is empty");
            return;
        }

        var hdr: std.ArrayList(u8) = .empty;
        defer hdr.deinit(alloc);
        hdr.appendSlice(alloc, &magic_nztd) catch return;
        var size_buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &size_buf, size, .big);
        hdr.appendSlice(alloc, &size_buf) catch return;
        self.sendIOStreamData(hdr.items) catch return;

        var offset: u64 = 0;
        var buf = alloc.alloc(u8, 256 * 1024) catch return;
        defer alloc.free(buf);
        while (offset < size) {
            if (self.stop.load(.acquire)) return;
            const to_read: usize = @intCast(@min(size - offset, buf.len));
            const n = file.readPositionalAll(io, buf[0..to_read], offset) catch |err| {
                self.sendErr(@errorName(err));
                return;
            };
            if (n == 0) {
                self.sendErr("source truncated mid-transfer");
                return;
            }
            self.sendIOStreamData(buf[0..n]) catch return;
            offset += n;
        }
    }

    /// 上传：接收原始分块写入文件，满 size 后回 NZUP。
    fn upload(self: *Session, path: []const u8, file_size: u64) void {
        const alloc = self.alloc;
        const io = compat.io();
        const file = std.Io.Dir.createFileAbsolute(io, path, .{ .truncate = true }) catch |err| {
            self.sendErr(@errorName(err));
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
                self.sendErr(@errorName(err));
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
};

/// FM 会话入口（不回 TaskResult，与 Go agent 一致）。
pub fn spawnSession(
    agent_alloc: std.mem.Allocator,
    conn: *h2.Conn,
    authority: []const u8,
    metadata: []const [2][]const u8,
    scheme: []const u8,
    task_data: []const u8,
) void {
    spawnSessionInner(agent_alloc, conn, authority, metadata, scheme, task_data) catch |err| {
        logger.log("FM session failed to start: {s}", .{@errorName(err)});
    };
}

fn spawnSessionInner(
    alloc: std.mem.Allocator,
    conn: *h2.Conn,
    authority: []const u8,
    metadata: []const [2][]const u8,
    scheme: []const u8,
    task_data: []const u8,
) !void {
    const parsed = std.json.parseFromSlice(TaskFM, alloc, task_data, .{ .ignore_unknown_fields = true }) catch {
        logger.log("FM 任务解析错误", .{});
        return;
    };
    defer parsed.deinit();
    const stream_id = parsed.value.@"StreamID";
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
    sess.* = .{ .alloc = alloc, .conn = conn, .call = .{ .conn = conn, .stream = stream } };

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
    const main_thread = try std.Thread.spawn(.{}, Session.mainRun, .{ sess, sid_copy });
    main_thread.detach();
}
