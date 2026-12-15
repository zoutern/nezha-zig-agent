//! MCP 文件与执行工具（TaskType Exec=15, FsList=16, FsRead=17, FsWrite=18, FsDelete=19）。
//! 请求为 JSON（task.data），响应 JSON 写入 TaskResult.Data（与 Go agent 契约一致）。
//! 注意：defer 是块作用域——资源的释放统一放在函数级 defer 中。

const std = @import("std");
const posix = std.posix;
const compat = @import("compat.zig");
const pb = @import("pb.zig");
const logger = @import("log.zig");
const grpc = @import("grpc.zig");

pub const max_read = 1 * 1024 * 1024;
pub const max_write = 8 * 1024 * 1024;
pub const max_list_entries = 5000;
pub const exec_default_timeout_sec: u32 = 30;
pub const exec_max_timeout_sec: u32 = 3600;
pub const exec_default_max_output = 64 * 1024;
pub const exec_absolute_max_output = 8 * 1024 * 1024;

pub const Payload = struct {
    successful: bool,
    data: []u8,
};

const PathError = error{ InvalidPath, OutOfMemory };

/// 绝对路径 + Clean。返回堆拷贝，调用者释放。
fn resolveFsPath(alloc: std.mem.Allocator, p: []const u8) PathError![]u8 {
    if (p.len == 0) return error.InvalidPath;
    return std.fs.path.resolvePosix(alloc, &.{p});
}

fn replyJson(alloc: std.mem.Allocator, v: anytype) Payload {
    const body = std.json.Stringify.valueAlloc(alloc, v, .{ .emit_null_optional_fields = false }) catch {
        return .{ .successful = false, .data = alloc.dupe(u8, "{\"error\":\"agent: failed to marshal result\"}") catch @panic("oom") };
    };
    return .{ .successful = true, .data = body };
}

fn replyError(alloc: std.mem.Allocator, msg: []const u8) Payload {
    const body = std.json.Stringify.valueAlloc(alloc, msg, .{}) catch @panic("oom");
    return .{ .successful = false, .data = body };
}

const Oom = error{OutOfMemory};

/// 手写小写 hex 编码（0.16 移除了 fmtSliceHexLower）
fn hexEncode(out: []u8, bytes: []const u8) []const u8 {
    const digits = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        out[i * 2] = digits[b >> 4];
        out[i * 2 + 1] = digits[b & 0xf];
    }
    return out[0 .. bytes.len * 2];
}

fn oom(alloc: std.mem.Allocator) Payload {
    const body = "{\"error\":\"out of memory\"}";
    return .{ .successful = false, .data = alloc.dupe(u8, body) catch @panic("oom") };
}

/// disable_command_execute 门禁命中的任务类型。返回的 JSON 形状与 Go agent
/// 的 mcpReply(<结果结构体>{Error: ...}) 一致（Successful=true，payload 内含 error 字段）。
pub const Gate = enum { exec, fs_list, fs_read, fs_write, fs_delete };

pub fn disabled(alloc: std.mem.Allocator, gate: Gate) Payload {
    const body = switch (gate) {
        .exec => "{\"exit_code\":0,\"stdout\":\"\",\"stderr\":\"\",\"duration_ms\":0,\"error\":\"agent disabled command execution\"}",
        .fs_list => "{\"entries\":null,\"error\":\"agent disabled file operations\"}",
        .fs_read => "{\"content\":\"\",\"encoding\":\"\",\"size\":0,\"error\":\"agent disabled file operations\"}",
        .fs_write => "{\"size\":0,\"sha256\":\"\",\"error\":\"agent disabled file operations\"}",
        .fs_delete => "{\"deleted_count\":0,\"error\":\"agent disabled file operations\"}",
    };
    return .{ .successful = true, .data = alloc.dupe(u8, body) catch @panic("oom") };
}

// ---------- 路径校验 ----------

/// 绝对路径 + Clean。返回堆拷贝，调用者释放。
const InvalidPath = error{InvalidPath};

// ---------- fs.list ----------

const FsListRequest = struct {
    path: []const u8 = "",
    show_hidden: bool = false,
};

const FsEntry = struct {
    name: []const u8,
    type: []const u8,
    size: i64,
    mode: []const u8,
    mtime: i64,
    is_symlink: ?bool = null,
    link_target: ?[]const u8 = null,
};

const FsListResult = struct {
    entries: []const FsEntry = &.{},
    truncated: ?bool = null,
    total: ?i64 = null,
    @"error": ?[]const u8 = null,
};

pub fn fsList(alloc: std.mem.Allocator, task_data: []const u8) Payload {
    const parsed = std.json.parseFromSlice(FsListRequest, alloc, task_data, .{ .ignore_unknown_fields = true }) catch {
        return replyError(alloc, "invalid request");
    };
    defer parsed.deinit();

    const clean = resolveFsPath(alloc, parsed.value.path) catch |e| switch (e) {
        error.InvalidPath => return replyJson(alloc, FsListResult{ .@"error" = "path must be absolute" }),
        error.OutOfMemory => return oom(alloc),
    };
    defer alloc.free(clean);

    const io = compat.io();
    var dir = std.Io.Dir.openDirAbsolute(io, clean, .{ .iterate = true }) catch |err| {
        const msg: []const u8 = if (err == error.NotDir) "path is not a directory" else @errorName(err);
        return replyJson(alloc, FsListResult{ .@"error" = msg });
    };
    defer dir.close(io);

    var entries: std.ArrayList(FsEntry) = .empty;
    var total: i64 = 0;
    var truncated = false;
    var it = dir.iterate();
    while (it.next(io) catch null) |entry| {
        if (!parsed.value.show_hidden and entry.name.len > 0 and entry.name[0] == '.') continue;
        total += 1;
        if (entries.items.len >= max_list_entries) {
            truncated = true;
            continue;
        }
        const st = dir.statFile(io, entry.name, .{}) catch continue;
        const etype: []const u8 = switch (entry.kind) {
            .directory => "dir",
            .sym_link => "symlink",
            .file => "file",
            else => "special",
        };
        const mode_bits = st.permissions.toMode() & 0o777;
        entries.append(alloc, .{
            .name = alloc.dupe(u8, entry.name) catch continue,
            .type = etype,
            .size = @intCast(st.size),
            .mode = std.fmt.allocPrint(alloc, "0{o}", .{mode_bits}) catch continue,
            .mtime = @intCast(@divTrunc(st.mtime.nanoseconds, std.time.ns_per_s)),
            .is_symlink = if (entry.kind == .sym_link) true else null,
        }) catch break;
    }
    const out = entries.toOwnedSlice(alloc) catch return oom(alloc);
    defer {
        for (out) |e| {
            alloc.free(e.name);
            alloc.free(e.mode);
        }
        alloc.free(out);
    }
    return replyJson(alloc, FsListResult{
        .entries = out,
        .truncated = if (truncated) true else null,
        .total = total,
    });
}

// ---------- fs.read ----------

const FsReadRequest = struct {
    path: []const u8 = "",
    offset: i64 = 0,
    length: i64 = 0,
    encoding: []const u8 = "",
};

const FsReadResult = struct {
    content: []const u8,
    encoding: []const u8,
    size: i64,
    sha256: ?[]const u8 = null,
    truncated: ?bool = null,
    @"error": ?[]const u8 = null,
};

pub fn fsRead(alloc: std.mem.Allocator, task_data: []const u8) Payload {
    const parsed = std.json.parseFromSlice(FsReadRequest, alloc, task_data, .{ .ignore_unknown_fields = true }) catch {
        return replyError(alloc, "invalid request");
    };
    defer parsed.deinit();

    const clean = resolveFsPath(alloc, parsed.value.path) catch |e| switch (e) {
        error.InvalidPath => return replyJson(alloc, FsReadResult{ .content = "", .encoding = "", .size = 0, .@"error" = "path must be absolute" }),
        error.OutOfMemory => return oom(alloc),
    };
    defer alloc.free(clean);

    const io = compat.io();
    const file = std.Io.Dir.openFileAbsolute(io, clean, .{}) catch |err| {
        return replyJson(alloc, FsReadResult{ .content = "", .encoding = "", .size = 0, .@"error" = @errorName(err) });
    };
    defer file.close(io);
    const st = file.stat(io) catch |err| {
        return replyJson(alloc, FsReadResult{ .content = "", .encoding = "", .size = 0, .@"error" = @errorName(err) });
    };
    if (st.kind != .file) {
        return replyJson(alloc, FsReadResult{ .content = "", .encoding = "", .size = 0, .@"error" = "path is not a regular file" });
    }
    const total_size: i64 = @intCast(st.size);

    var offset = parsed.value.offset;
    if (offset < 0) offset = 0;
    var want_len = parsed.value.length;
    if (want_len <= 0 or want_len > max_read) want_len = max_read;
    if (offset > total_size) {
        return replyJson(alloc, FsReadResult{ .content = "", .encoding = "", .size = 0, .@"error" = "offset beyond end of file" });
    }
    const read_len: usize = @intCast(@min(want_len, total_size - offset));

    const buf = alloc.alloc(u8, read_len) catch return oom(alloc);
    defer alloc.free(buf);
    const n: usize = file.readPositionalAll(io, buf, @intCast(offset)) catch |err| {
        return replyJson(alloc, FsReadResult{ .content = "", .encoding = "", .size = 0, .@"error" = @errorName(err) });
    };
    const data = buf[0..n];
    const truncated = offset + @as(i64, @intCast(n)) < total_size;

    var encoding = parsed.value.encoding;
    if (encoding.len == 0) encoding = "utf8";

    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
    var hex_buf: [64]u8 = undefined;
    const hex = hexEncode(&hex_buf, &digest);

    if (std.mem.eql(u8, encoding, "base64")) {
        const enc = std.base64.standard.Encoder;
        const out = alloc.alloc(u8, enc.calcSize(n)) catch return oom(alloc);
        defer alloc.free(out);
        _ = enc.encode(out, data);
        return replyJson(alloc, FsReadResult{
            .content = out,
            .encoding = "base64",
            .size = @intCast(n),
            .sha256 = hex,
            .truncated = if (truncated) true else null,
        });
    }
    if (!std.mem.eql(u8, encoding, "utf8")) {
        return replyJson(alloc, FsReadResult{ .content = "", .encoding = "", .size = 0, .@"error" = "unknown encoding" });
    }
    return replyJson(alloc, FsReadResult{
        .content = data,
        .encoding = "utf8",
        .size = @intCast(n),
        .sha256 = hex,
        .truncated = if (truncated) true else null,
    });
}

// ---------- fs.write ----------

const FsWriteRequest = struct {
    path: []const u8 = "",
    content: []const u8 = "",
    encoding: []const u8 = "",
    mode: []const u8 = "",
    @"if_match_sha256": []const u8 = "",
    create_dirs: bool = false,
};

const FsWriteResult = struct {
    size: i64 = 0,
    sha256: []const u8 = "",
    @"error": ?[]const u8 = null,
};

pub fn fsWrite(alloc: std.mem.Allocator, task_data: []const u8) Payload {
    const parsed = std.json.parseFromSlice(FsWriteRequest, alloc, task_data, .{ .ignore_unknown_fields = true }) catch {
        return replyError(alloc, "invalid request");
    };
    defer parsed.deinit();

    const clean = resolveFsPath(alloc, parsed.value.path) catch |e| switch (e) {
        error.InvalidPath => return replyJson(alloc, FsWriteResult{ .@"error" = "path must be absolute" }),
        error.OutOfMemory => return oom(alloc),
    };
    defer alloc.free(clean);

    var encoding = parsed.value.encoding;
    if (encoding.len == 0) encoding = "utf8";
    var data: []const u8 = parsed.value.content;
    var owned_data: ?[]u8 = null;
    defer if (owned_data) |d| alloc.free(d);

    if (std.mem.eql(u8, encoding, "base64")) {
        const dec = std.base64.standard.Decoder;
        const sz = dec.calcSizeForSlice(parsed.value.content) catch {
            return replyJson(alloc, FsWriteResult{ .@"error" = "invalid base64" });
        };
        const out = alloc.alloc(u8, sz) catch return oom(alloc);
        owned_data = out;
        dec.decode(out, parsed.value.content) catch {
            return replyJson(alloc, FsWriteResult{ .@"error" = "invalid base64" });
        };
        data = out;
    } else if (!std.mem.eql(u8, encoding, "utf8")) {
        return replyJson(alloc, FsWriteResult{ .@"error" = "unknown encoding" });
    }

    if (data.len > max_write) {
        return replyJson(alloc, FsWriteResult{ .@"error" = "content exceeds max write size" });
    }

    if (parsed.value.@"if_match_sha256".len > 0) {
        var digest: [32]u8 = undefined;
        sha256OfFile(clean, &digest) catch {
            return replyJson(alloc, FsWriteResult{ .@"error" = "if_match precondition failed: file does not exist" });
        };
        var hex_buf: [64]u8 = undefined;
        const cur = hexEncode(&hex_buf, &digest);
        if (!std.ascii.eqlIgnoreCase(cur, parsed.value.@"if_match_sha256")) {
            return replyJson(alloc, FsWriteResult{ .@"error" = "if_match precondition failed: sha256 mismatch" });
        }
    }

    const io = compat.io();
    if (parsed.value.create_dirs) {
        if (std.fs.path.dirname(clean)) |dir_path| {
            std.Io.Dir.createDirPath(.cwd(), io, dir_path) catch |err| {
                return replyJson(alloc, FsWriteResult{ .@"error" = @errorName(err) });
            };
        }
    }

    var mode: std.posix.mode_t = 0o644;
    if (parsed.value.mode.len > 0) {
        mode = std.fmt.parseInt(std.posix.mode_t, parsed.value.mode, 8) catch 0o644;
    }

    const file = std.Io.Dir.createFileAbsolute(io, clean, .{
        .truncate = true,
        .permissions = std.Io.File.Permissions.fromMode(mode),
    }) catch |err| {
        return replyJson(alloc, FsWriteResult{ .@"error" = @errorName(err) });
    };
    defer file.close(io);
    _ = file.writePositionalAll(io, data, 0) catch |err| {
        return replyJson(alloc, FsWriteResult{ .@"error" = @errorName(err) });
    };

    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
    var hex_buf: [64]u8 = undefined;
    const hex = hexEncode(&hex_buf, &digest);
    return replyJson(alloc, FsWriteResult{ .size = @intCast(data.len), .sha256 = hex });
}

fn sha256OfFile(path: []const u8, out: *[32]u8) !void {
    const io = compat.io();
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    var buf: [16384]u8 = undefined;
    const file = try std.Io.Dir.openFileAbsolute(io, path, .{});
    defer file.close(io);
    var offset: u64 = 0;
    while (true) {
        const n = try file.readPositionalAll(io, &buf, offset);
        if (n == 0) break;
        hasher.update(buf[0..n]);
        offset += n;
    }
    hasher.final(out);
}

// ---------- fs.delete ----------

const FsDeleteRequest = struct {
    path: []const u8 = "",
    recursive: bool = false,
};

const FsDeleteResult = struct {
    deleted_count: i64 = 0,
    @"error": ?[]const u8 = null,
};

pub fn fsDelete(alloc: std.mem.Allocator, task_data: []const u8) Payload {
    const parsed = std.json.parseFromSlice(FsDeleteRequest, alloc, task_data, .{ .ignore_unknown_fields = true }) catch {
        return replyError(alloc, "invalid request");
    };
    defer parsed.deinit();

    const clean = resolveFsPath(alloc, parsed.value.path) catch |e| switch (e) {
        error.InvalidPath => return replyJson(alloc, FsDeleteResult{ .@"error" = "path must be absolute" }),
        error.OutOfMemory => return oom(alloc),
    };
    defer alloc.free(clean);

    if (std.mem.eql(u8, clean, "/")) {
        return replyJson(alloc, FsDeleteResult{ .@"error" = "refusing to delete root" });
    }

    const io = compat.io();
    var count: i64 = 0;
    if (parsed.value.recursive) {
        count = countTree(clean, 0) + 1;
        std.Io.Dir.deleteTree(.cwd(), io, clean) catch |err| {
            return replyJson(alloc, FsDeleteResult{ .@"error" = @errorName(err) });
        };
    } else {
        std.Io.Dir.deleteFile(.cwd(), io, clean) catch |err| {
            if (err == error.IsDir) {
                return replyJson(alloc, FsDeleteResult{ .@"error" = "is a directory; pass recursive=true to remove" });
            }
            return replyJson(alloc, FsDeleteResult{ .@"error" = @errorName(err) });
        };
        count = 1;
    }
    return replyJson(alloc, FsDeleteResult{ .deleted_count = count });
}

fn countTree(path: []const u8, depth: u32) i64 {
    var count: i64 = 0;
    countTreeWalk(path, &count, depth);
    return count;
}

fn countTreeWalk(path: []const u8, count: *i64, depth: u32) void {
    if (depth > 64) return;
    const io = compat.io();
    var d = std.Io.Dir.openDirAbsolute(io, path, .{ .iterate = true }) catch {
        count.* += 1;
        return;
    };
    defer d.close(io);
    var it = d.iterate();
    while (it.next(io) catch null) |entry| {
        count.* += 1;
        if (entry.kind == .directory) {
            const child = std.fs.path.join(std.heap.page_allocator, &.{ path, entry.name }) catch continue;
            defer std.heap.page_allocator.free(child);
            countTreeWalk(child, count, depth + 1);
        }
    }
}

// ---------- fs.transfer（type=20）：IOStream 分块上传/下载 ----------

pub const FsTransferRequest = struct {
    @"stream_id": []const u8 = "",
    op: []const u8 = "",
    path: []const u8 = "",
    size: i64 = 0,
    mode: []const u8 = "",
    create_dirs: bool = false,
    if_match_sha256: []const u8 = "",
    expected_sha256: []const u8 = "",
};

pub const xfer_magic_download = [4]u8{ 0x4E, 0x5A, 0x54, 0x44 }; // NZTD
pub const xfer_magic_upload = [4]u8{ 0x4E, 0x5A, 0x54, 0x55 }; // NZTU
pub const xfer_magic_ok = [4]u8{ 0x4E, 0x5A, 0x54, 0x4F }; // NZTO
pub const xfer_magic_err = [4]u8{ 0x4E, 0x5A, 0x54, 0x45 }; // NZTE
pub const xfer_magic_chunk = [4]u8{ 0x4E, 0x5A, 0x54, 0x43 }; // NZTC

pub const xfer_chunk_size = 1 * 1024 * 1024;
pub const xfer_max_size: i64 = 100 * 1024 * 1024;
pub const xfer_io_timeout_sec: u64 = 5 * 60;

const XferSession = struct {
    alloc: std.mem.Allocator,
    conn: *@import("h2.zig").Conn,
    call: @import("grpc.zig").Call,
    stop: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    wake: compat.Cond = .{},
    keepalive_thread: ?std.Thread = null,

    fn sendIOStreamData(self: *XferSession, payload: []const u8) !void {
        const msg = @import("proto.zig").IOStreamData{ .data = payload };
        var w = pb.Writer.init(self.alloc);
        defer w.deinit();
        try msg.encode(&w);
        try self.call.sendMessage(w.items());
    }

    fn keepaliveRun(self: *XferSession) void {
        while (!self.stop.load(.acquire)) {
            if (!self.wake.timedSleep(30 * std.time.ns_per_s)) {
                if (self.stop.load(.acquire)) break;
                self.sendIOStreamData(&.{}) catch break;
            }
        }
    }

    fn recvRaw(self: *XferSession) ![]u8 {
        const deadline: i96 = compat.nanoTimestamp() + @as(i96, xfer_io_timeout_sec) * std.time.ns_per_s;
        return self.call.recvMessage(self.alloc, deadline);
    }

    fn sendErr(self: *XferSession, message: []const u8) void {
        var frame: std.ArrayList(u8) = .empty;
        defer frame.deinit(self.alloc);
        frame.appendSlice(self.alloc, &xfer_magic_err) catch return;
        frame.appendSlice(self.alloc, message) catch return;
        self.sendIOStreamData(frame.items) catch {};
    }

    /// 下载：NZTD 头（size + 32B 零哈希）→ NZTC 分块 → NZTO（size + sha256）
    fn downloadRun(self: *XferSession, req: FsTransferRequest) void {
        const file = std.Io.Dir.openFileAbsolute(compat.io(), req.path, .{}) catch |err| {
            self.sendErr(@errorName(err));
            return;
        };
        defer file.close(compat.io());
        const st = file.stat(compat.io()) catch |err| {
            self.sendErr(@errorName(err));
            return;
        };
        if (st.kind != .file) {
            self.sendErr("path is not a regular file");
            return;
        }
        const size: i64 = @intCast(st.size);
        if (size > xfer_max_size) {
            self.sendErr("file exceeds MCP transfer cap (100MiB)");
            return;
        }
        // NZTD 头：magic + u64 size + 32B 零哈希
        {
            var hdr: std.ArrayList(u8) = .empty;
            defer hdr.deinit(self.alloc);
            hdr.appendSlice(self.alloc, &xfer_magic_download) catch return;
            appendU64(self.alloc, &hdr, @intCast(size)) catch return;
            hdr.appendNTimes(self.alloc, 0, 32) catch return;
            self.sendIOStreamData(hdr.items) catch return;
        }
        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        var offset: u64 = 0;
        const chunk_buf = self.alloc.alloc(u8, xfer_chunk_size) catch return;
        defer self.alloc.free(chunk_buf);
        while (offset < @as(u64, @intCast(size))) {
            if (self.stop.load(.acquire)) return;
            const to_read: usize = @intCast(@min(@as(u64, xfer_chunk_size), @as(u64, @intCast(size)) - offset));
            const n = file.readPositionalAll(compat.io(), chunk_buf[0..to_read], offset) catch |err| {
                self.sendErr(@errorName(err));
                return;
            };
            if (n == 0) {
                self.sendErr("source truncated mid-transfer");
                return;
            }
            hasher.update(chunk_buf[0..n]);
            // NZTC：magic + u64 len + payload
            var frame: std.ArrayList(u8) = .empty;
            defer frame.deinit(self.alloc);
            frame.appendSlice(self.alloc, &xfer_magic_chunk) catch return;
            appendU64(self.alloc, &frame, n) catch return;
            frame.appendSlice(self.alloc, chunk_buf[0..n]) catch return;
            self.sendIOStreamData(frame.items) catch return;
            offset += n;
        }
        // NZTO：magic + u64 size + sha256
        var digest: [32]u8 = undefined;
        hasher.final(&digest);
        var ok: std.ArrayList(u8) = .empty;
        defer ok.deinit(self.alloc);
        ok.appendSlice(self.alloc, &xfer_magic_ok) catch return;
        appendU64(self.alloc, &ok, @intCast(size)) catch return;
        ok.appendSlice(self.alloc, &digest) catch return;
        self.sendIOStreamData(ok.items) catch {};
    }

    /// 上传：NZTU 头（size，无哈希）→ 接收原始分块 → 校验 → 原子落盘 → NZTO
    fn uploadRun(self: *XferSession, req: FsTransferRequest) void {
        if (req.size < 0 or req.size > xfer_max_size) {
            self.sendErr("size out of range: must be 0..100MiB");
            return;
        }
        if (req.if_match_sha256.len > 0) {
            var digest: [32]u8 = undefined;
            sha256OfFile(req.path, &digest) catch {
                self.sendErr("if_match precondition failed: file does not exist");
                return;
            };
            var hex_buf: [64]u8 = undefined;
            const cur = hexEncode(&hex_buf, &digest);
            if (!std.ascii.eqlIgnoreCase(cur, req.@"if_match_sha256")) {
                self.sendErr("if_match precondition failed: sha256 mismatch");
                return;
            }
        }
        if (req.create_dirs) {
            if (std.fs.path.dirname(req.path)) |dir_path| {
                std.Io.Dir.createDirPath(.cwd(), compat.io(), dir_path) catch |err| {
                    self.sendErr(@errorName(err));
                    return;
                };
            }
        }
        var mode: std.posix.mode_t = 0o644;
        if (req.mode.len > 0) mode = std.fmt.parseInt(std.posix.mode_t, req.mode, 8) catch 0o644;

        // NZTU 头：magic + u64 size（无哈希）
        {
            var hdr: std.ArrayList(u8) = .empty;
            defer hdr.deinit(self.alloc);
            hdr.appendSlice(self.alloc, &xfer_magic_upload) catch return;
            appendU64(self.alloc, &hdr, @intCast(req.size)) catch return;
            self.sendIOStreamData(hdr.items) catch return;
        }

        // 临时文件落盘
        const dir_path = std.fs.path.dirname(req.path) orelse ".";
        const tmp_path = std.fmt.allocPrint(self.alloc, "{s}/.mcp-xfer-{d}", .{ dir_path, compat.nanoTimestamp() }) catch return;
        defer self.alloc.free(tmp_path);
        const tmp = std.Io.Dir.createFileAbsolute(compat.io(), tmp_path, .{ .truncate = true }) catch |err| {
            self.sendErr(@errorName(err));
            return;
        };

        var hasher = std.crypto.hash.sha2.Sha256.init(.{});
        var written: i64 = 0;
        var failed = false;
        while (written < req.size) {
            if (self.stop.load(.acquire)) {
                failed = true;
                break;
            }
            const payload = self.recvRaw() catch |err| {
                self.sendErr(@errorName(err));
                failed = true;
                break;
            };
            defer self.alloc.free(payload);
            if (payload.len == 0) continue;
            if (@as(i64, @intCast(payload.len)) > req.size - written) {
                self.sendErr("upload oversend: payload exceeds declared remaining size");
                failed = true;
                break;
            }
            _ = tmp.writePositionalAll(compat.io(), payload, @intCast(written)) catch |err| {
                self.sendErr(@errorName(err));
                failed = true;
                break;
            };
            hasher.update(payload);
            written += @intCast(payload.len);
        }
        tmp.close(compat.io());
        if (failed) {
            std.Io.Dir.deleteFileAbsolute(compat.io(), tmp_path) catch {};
            return;
        }
        if (req.expected_sha256.len > 0) {
            var digest: [32]u8 = undefined;
            hasher.final(&digest);
            var hex_buf: [64]u8 = undefined;
            const got = hexEncode(&hex_buf, &digest);
            if (!std.ascii.eqlIgnoreCase(got, req.expected_sha256)) {
                std.Io.Dir.deleteFileAbsolute(compat.io(), tmp_path) catch {};
                self.sendErr("sha256 mismatch");
                return;
            }
        }
        // chmod + rename 原子落盘
        {
            const f = std.Io.Dir.openFileAbsolute(compat.io(), tmp_path, .{ .mode = .read_write }) catch {
                std.Io.Dir.deleteFileAbsolute(compat.io(), tmp_path) catch {};
                self.sendErr("reopen temp failed");
                return;
            };
            defer f.close(compat.io());
            f.setPermissions(compat.io(), std.Io.File.Permissions.fromMode(mode)) catch {};
        }
        std.Io.Dir.renameAbsolute(tmp_path, req.path, compat.io()) catch |err| {
            std.Io.Dir.deleteFileAbsolute(compat.io(), tmp_path) catch {};
            self.sendErr(@errorName(err));
            return;
        };
        // NZTO：sha + size
        var digest: [32]u8 = undefined;
        var hex_buf: [64]u8 = undefined;
        sha256OfFile(req.path, &digest) catch return;
        const hex = hexEncode(&hex_buf, &digest);
        var ok: std.ArrayList(u8) = .empty;
        defer ok.deinit(self.alloc);
        ok.appendSlice(self.alloc, &xfer_magic_ok) catch return;
        appendU64(self.alloc, &ok, @intCast(written)) catch return;
        ok.appendSlice(self.alloc, hex) catch return;
        self.sendIOStreamData(ok.items) catch {};
    }

    fn mainRun(self: *XferSession, req: FsTransferRequest) void {
        if (std.mem.eql(u8, req.op, "download")) {
            self.downloadRun(req);
        } else if (std.mem.eql(u8, req.op, "upload")) {
            self.uploadRun(req);
        } else {
            self.sendErr("unknown op");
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
        logger.debug("FsTransfer session closed", .{});
    }
};

fn appendU64(alloc: std.mem.Allocator, out: *std.ArrayList(u8), v: u64) !void {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, v, .big);
    try out.appendSlice(alloc, &buf);
}

/// FsTransfer 会话入口：解析 JSON、开 IOStream、attach、keepalive、执行 op。
pub fn spawnFsTransfer(
    agent_alloc: std.mem.Allocator,
    conn: *@import("h2.zig").Conn,
    authority: []const u8,
    metadata: []const [2][]const u8,
    scheme: []const u8,
    task_data: []const u8,
) void {
    spawnFsTransferInner(agent_alloc, conn, authority, metadata, scheme, task_data) catch |err| {
        logger.log("FsTransfer session failed to start: {s}", .{@errorName(err)});
    };
}

fn spawnFsTransferInner(
    alloc: std.mem.Allocator,
    conn: *@import("h2.zig").Conn,
    authority: []const u8,
    metadata: []const [2][]const u8,
    scheme: []const u8,
    task_data: []const u8,
) !void {
    const parsed = std.json.parseFromSlice(FsTransferRequest, alloc, task_data, .{ .ignore_unknown_fields = true }) catch {
        logger.log("FsTransfer 任务解析失败", .{});
        return;
    };
    defer parsed.deinit();
    const req = FsTransferRequest{
        .@"stream_id" = alloc.dupe(u8, parsed.value.@"stream_id") catch return,
        .op = parsed.value.op,
        .path = parsed.value.path,
        .size = parsed.value.size,
        .mode = parsed.value.mode,
        .create_dirs = parsed.value.create_dirs,
        .expected_sha256 = parsed.value.expected_sha256,
    };
    if (req.@"stream_id".len == 0) {
        logger.log("FsTransfer 缺少 stream_id", .{});
        return;
    }

    var headers = try grpc.requestHeaders(alloc, "/proto.NezhaService/IOStream", authority, scheme, metadata);
    defer headers.deinit(alloc);
    const stream = try conn.startRequest(headers.items);

    const sess = try alloc.create(XferSession);
    sess.* = .{ .alloc = alloc, .conn = conn, .call = .{ .conn = conn, .stream = stream } };

    // attach 帧
    var frame: std.ArrayList(u8) = .empty;
    defer frame.deinit(alloc);
    try frame.appendSlice(alloc, &.{ 0xff, 0x05, 0xff, 0x05 });
    try frame.appendSlice(alloc, req.@"stream_id");
    {
        const msg = @import("proto.zig").IOStreamData{ .data = frame.items };
        var w = pb.Writer.init(alloc);
        defer w.deinit();
        try msg.encode(&w);
        try sess.call.sendMessage(w.items());
    }

    logger.log("FsTransfer init {s} op={s} path={s}", .{ req.@"stream_id", req.op, req.path });

    sess.keepalive_thread = try std.Thread.spawn(.{}, XferSession.keepaliveRun, .{sess});
    const main_thread = try std.Thread.spawn(.{}, XferSession.mainRun, .{ sess, req });
    main_thread.detach();
}

// ---------- exec ----------

const ExecRequest = struct {
    cmd: []const u8 = "",
    args: []const []const u8 = &.{},
    cwd: []const u8 = "",
    env: ?std.json.Value = null,
    timeout_seconds: u32 = 0,
    stdin: []const u8 = "",
    max_output_bytes: u32 = 0,
};

const ExecResult = struct {
    exit_code: i64 = 0,
    stdout: []const u8 = "",
    stderr: []const u8 = "",
    duration_ms: i64 = 0,
    stdout_truncated: ?bool = null,
    stderr_truncated: ?bool = null,
    timed_out: ?bool = null,
    @"error": ?[]const u8 = null,
};

fn buildEnv(alloc: std.mem.Allocator, overrides: ?std.json.Value) !std.process.Environ.Map {
    var map = try compat.environMap(alloc);
    errdefer map.deinit();
    if (overrides) |v| {
        if (v == .object) {
            var it = v.object.iterator();
            while (it.next()) |e| {
                if (e.value_ptr.* == .string) {
                    try map.put(e.key_ptr.*, e.value_ptr.string);
                }
            }
        }
    }
    return map;
}

pub fn exec(alloc: std.mem.Allocator, task_data: []const u8) Payload {
    const parsed = std.json.parseFromSlice(ExecRequest, alloc, task_data, .{ .ignore_unknown_fields = true }) catch {
        return replyError(alloc, "invalid exec request");
    };
    defer parsed.deinit();
    const request = parsed.value;
    if (std.mem.trim(u8, request.cmd, " \t").len == 0) {
        return replyJson(alloc, ExecResult{ .@"error" = "cmd required" });
    }

    var timeout_sec = request.timeout_seconds;
    if (timeout_sec == 0) timeout_sec = exec_default_timeout_sec;
    if (timeout_sec > exec_max_timeout_sec) timeout_sec = exec_max_timeout_sec;
    var max_out: usize = request.max_output_bytes;
    if (max_out == 0) max_out = exec_default_max_output;
    if (max_out > exec_absolute_max_output) max_out = exec_absolute_max_output;

    const argv_list = alloc.alloc([]const u8, 1 + request.args.len) catch return oom(alloc);
    defer alloc.free(argv_list);
    argv_list[0] = request.cmd;
    for (request.args, 0..) |a, i| argv_list[1 + i] = a;

    var env_map = buildEnv(alloc, request.env) catch return oom(alloc);
    defer env_map.deinit();

    const result = execRun(alloc, argv_list, request, &env_map, max_out, timeout_sec) catch |err| {
        const msg = std.fmt.allocPrint(alloc, "exec failed: {s}", .{@errorName(err)}) catch return oom(alloc);
        defer alloc.free(msg);
        return replyJson(alloc, ExecResult{ .@"error" = msg });
    };
    defer alloc.free(result.stdout);
    defer alloc.free(result.stderr);
    return replyJson(alloc, ExecResult{
        .exit_code = result.exit_code,
        .stdout = result.stdout,
        .stderr = result.stderr,
        .duration_ms = result.duration_ms,
        .stdout_truncated = if (result.stdout_truncated) true else null,
        .stderr_truncated = if (result.stderr_truncated) true else null,
        .timed_out = if (result.timed_out) true else null,
    });
}

const ExecRun = struct {
    exit_code: i64 = 0,
    stdout: []u8 = &.{},
    stderr: []u8 = &.{},
    duration_ms: i64 = 0,
    stdout_truncated: bool = false,
    stderr_truncated: bool = false,
    timed_out: bool = false,
};

fn pipe2(fds: *[2]std.posix.fd_t) !void {
    const rc = std.os.linux.pipe2(fds, .{});
    switch (posix.errno(rc)) {
        .SUCCESS => {},
        else => |e| return posix.unexpectedErrno(e),
    }
}

fn execRun(
    alloc: std.mem.Allocator,
    argv: []const []const u8,
    request: ExecRequest,
    env_map: *std.process.Environ.Map,
    max_out: usize,
    timeout_sec: u32,
) !ExecRun {
    const io = compat.io();
    const started = compat.nanoTimestamp();

    var out_fds: [2]std.posix.fd_t = undefined;
    var err_fds: [2]std.posix.fd_t = undefined;
    var in_fds = [2]std.posix.fd_t{ -1, -1 };
    try pipe2(&out_fds);
    try pipe2(&err_fds);
    const has_stdin = request.stdin.len > 0;
    if (has_stdin) try pipe2(&in_fds);

    var child = try std.process.spawn(io, .{
        .argv = argv,
        .cwd = if (request.cwd.len > 0) .{ .path = request.cwd } else .inherit,
        .environ_map = env_map,
        .stdin = if (has_stdin) .{ .file = .{ .handle = in_fds[0], .flags = .{ .nonblocking = false } } } else .ignore,
        .stdout = .{ .file = .{ .handle = out_fds[1], .flags = .{ .nonblocking = false } } },
        .stderr = .{ .file = .{ .handle = err_fds[1], .flags = .{ .nonblocking = false } } },
    });
    compat.close(out_fds[1]);
    compat.close(err_fds[1]);
    if (has_stdin) compat.close(in_fds[0]);

    if (has_stdin) {
        const stdin_data = try alloc.dupe(u8, request.stdin);
        defer alloc.free(stdin_data);
        const w = try std.Thread.spawn(.{}, writeStdinThread, .{ in_fds[1], stdin_data });
        w.detach();
    }

    var out_buf: std.ArrayList(u8) = .empty;
    var err_buf: std.ArrayList(u8) = .empty;
    var out_trunc_flag = false;
    var err_trunc_flag = false;

    const ReaderCtx = struct {
        fd: std.posix.fd_t,
        out: *std.ArrayList(u8),
        alloc: std.mem.Allocator,
        max: usize,
        truncated: *bool,

        fn run(ctx: @This()) void {
            var buf: [8192]u8 = undefined;
            while (true) {
                const n = compat.read(ctx.fd, &buf) catch break;
                if (n == 0) break;
                const space = ctx.max -| ctx.out.items.len;
                if (space > 0) {
                    ctx.out.appendSlice(ctx.alloc, buf[0..@min(n, space)]) catch break;
                }
                if (ctx.out.items.len >= ctx.max) ctx.truncated.* = true;
            }
        }
    };

    const t1 = try std.Thread.spawn(.{}, ReaderCtx.run, .{ReaderCtx{ .fd = out_fds[0], .out = &out_buf, .alloc = alloc, .max = max_out, .truncated = &out_trunc_flag }});
    const t2 = try std.Thread.spawn(.{}, ReaderCtx.run, .{ReaderCtx{ .fd = err_fds[0], .out = &err_buf, .alloc = alloc, .max = max_out, .truncated = &err_trunc_flag }});

    // 超时看门狗：到时强制结束子进程
    var done = std.atomic.Value(bool).init(false);
    var timed_out = false;
    const wd = try std.Thread.spawn(.{}, watchdogRun, .{ &done, &timed_out, &child, timeout_sec });

    const term = try child.wait(io);
    done.store(true, .release);
    wd.join();
    t1.join();
    t2.join();
    compat.close(out_fds[0]);
    compat.close(err_fds[0]);

    const elapsed_ms: i64 = @intCast(@divTrunc(compat.nanoTimestamp() - started, std.time.ns_per_ms));
    const exit_code: i64 = switch (term) {
        .exited => |code| code,
        .signal => |sig| -@as(i64, @intFromEnum(sig)),
        else => -1,
    };
    return .{
        .exit_code = exit_code,
        .stdout = try out_buf.toOwnedSlice(alloc),
        .stderr = try err_buf.toOwnedSlice(alloc),
        .duration_ms = elapsed_ms,
        .stdout_truncated = out_trunc_flag,
        .stderr_truncated = err_trunc_flag,
        .timed_out = timed_out,
    };
}

fn watchdogRun(done: *std.atomic.Value(bool), timed_out: *bool, child: *std.process.Child, timeout_sec: u32) void {
    var waited_ms: u64 = 0;
    const tick: u64 = 100 * std.time.ns_per_ms;
    const total_ms: u64 = @as(u64, timeout_sec) * 1000;
    while (waited_ms < total_ms) {
        compat.sleep(tick);
        waited_ms += 100;
        if (done.load(.acquire)) return;
    }
    if (!done.load(.acquire)) {
        timed_out.* = true;
        child.kill(compat.io());
    }
}

fn writeStdinThread(fd: std.posix.fd_t, data: []const u8) void {
    defer compat.close(fd);
    var off: usize = 0;
    while (off < data.len) {
        const n = compat.write(fd, data[off..]) catch return;
        if (n == 0) return;
        off += n;
    }
}

const testing = std.testing;

test "exec runs command and returns structured result" {
    compat.initForTests();
    const alloc = testing.allocator;
    const payload = exec(alloc, "{\"cmd\":\"echo\",\"args\":[\"mcp-exec-ok\"]}");
    defer alloc.free(payload.data);
    try testing.expect(payload.successful);
    try testing.expect(std.mem.indexOf(u8, payload.data, "mcp-exec-ok") != null);
    try testing.expect(std.mem.indexOf(u8, payload.data, "\"exit_code\":0") != null);
}

test "fs list read write delete round trip" {
    compat.initForTests();
    const alloc = testing.allocator;

    // write
    const payload = fsWrite(alloc, "{\"path\":\"/tmp/mcp-zig-test/hello.txt\",\"content\":\"aGVsbG8gd29ybGQ=\",\"encoding\":\"base64\",\"create_dirs\":true}");
    defer alloc.free(payload.data);
    try testing.expect(payload.successful);
    try testing.expect(std.mem.indexOf(u8, payload.data, "\"size\":11") != null);

    // read (utf8)
    const read_payload = fsRead(alloc, "{\"path\":\"/tmp/mcp-zig-test/hello.txt\"}");
    defer alloc.free(read_payload.data);
    try testing.expect(read_payload.successful);
    try testing.expect(std.mem.indexOf(u8, read_payload.data, "hello world") != null);
    try testing.expect(std.mem.indexOf(u8, read_payload.data, "\"size\":11") != null);

    // list
    const list_payload = fsList(alloc, "{\"path\":\"/tmp/mcp-zig-test\"}");
    defer alloc.free(list_payload.data);
    try testing.expect(list_payload.successful);
    try testing.expect(std.mem.indexOf(u8, list_payload.data, "hello.txt") != null);
    try testing.expect(std.mem.indexOf(u8, list_payload.data, "\"type\":\"file\"") != null);

    // delete recursive
    const del_payload = fsDelete(alloc, "{\"path\":\"/tmp/mcp-zig-test\",\"recursive\":true}");
    defer alloc.free(del_payload.data);
    try testing.expect(del_payload.successful);
    try testing.expect(std.mem.indexOf(u8, del_payload.data, "\"deleted_count\":2") != null);
}
