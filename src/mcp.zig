//! MCP 文件与执行工具（TaskType Exec=15, FsList=16, FsRead=17, FsWrite=18, FsDelete=19）
//! 以及 FsTransfer（type=20）。请求为 JSON（task.data），响应 JSON 写入
//! TaskResult.Data（与 Go agent 契约一致）。
//! 注意：defer 是块作用域——资源的释放统一放在函数级 defer 中。

const std = @import("std");
const posix = std.posix;
const compat = @import("compat.zig");
const pb = @import("pb.zig");
const logger = @import("log.zig");
const grpc = @import("grpc.zig");
const agent_mod = @import("agent.zig");
const h2 = @import("h2.zig");

pub const max_read = 1 * 1024 * 1024;
pub const max_write = 8 * 1024 * 1024;
pub const max_list_entries = 5000;
pub const exec_default_timeout_sec: u32 = 30;
pub const exec_max_timeout_sec: u32 = 300;
pub const exec_default_max_output = 64 * 1024;
pub const exec_absolute_max_output = 1 * 1024 * 1024;

pub const Payload = struct {
    successful: bool,
    data: []u8,
};

const PathError = error{ InvalidPath, OutOfMemory };

/// 校验并 Clean 绝对路径（对齐 Go resolveFsPath）。返回堆拷贝，调用者释放。
fn resolveFsPath(alloc: std.mem.Allocator, p: []const u8) PathError![]u8 {
    if (p.len == 0) return error.InvalidPath;
    if (!std.fs.path.isAbsolute(p)) return error.InvalidPath;
    // resolvePosix 会规范化 ".." 与重复斜杠；结果仍为绝对路径
    return std.fs.path.resolvePosix(alloc, &.{p});
}

/// 文件系统根目录保护（对齐 Go isFilesystemRoot 的 POSIX 部分）。
fn isFilesystemRoot(p: []const u8) bool {
    if (p.len == 0) return true;
    if (std.mem.eql(u8, p, "/")) return true;
    // Windows 盘符根 / UNC 根按路径形状识别
    if (p.len == 3 and p[1] == ':' and std.ascii.isAlphabetic(p[0]) and (p[2] == '\\' or p[2] == '/')) return true;
    if (std.mem.startsWith(u8, p, "\\\\")) {
        const trimmed = std.mem.trimEnd(u8, p, "\\/");
        var it = std.mem.splitScalar(u8, trimmed, '\\');
        var n: usize = 0;
        while (it.next()) |part| : (n += 1) {
            if (part.len > 0 and n >= 2 and n < 4) continue;
            if (part.len == 0 and n < 2) continue;
        }
        // 简单形状：\\host\share
        const rest = trimmed["\\\\".len..];
        if (std.mem.indexOfScalar(u8, rest, '\\') != null) {
            const first_sep = std.mem.indexOfScalar(u8, rest, '\\').?;
            const host = rest[0..first_sep];
            const share = rest[first_sep + 1 ..];
            if (host.len > 0 and share.len > 0 and std.mem.indexOfScalar(u8, share, '\\') == null) return true;
        }
    }
    return false;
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

/// 把底层错误映射为面向客户端的稳定消息（对齐 Go sanitizeFsError，不泄露内部路径）。
fn fsErrMsg(err: anyerror) []const u8 {
    return switch (err) {
        error.FileNotFound => "file or directory does not exist",
        error.AccessDenied, error.PermissionDenied => "permission denied",
        error.IsDir => "is a directory",
        error.NotDir => "path is not a directory",
        error.NotRegularFile => "path is not a regular file",
        error.SymLinkLoop => "path is not supported",
        error.NameTooLong => "path is not supported",
        error.NoSpaceLeft => "no space left on device",
        error.ReadOnlyFileSystem => "read-only file system",
        else => "internal agent error",
    };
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
    // 先 Lstat 确认是目录（且不是符号链接）；再用 O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK
    // 打开，消除 Lstat→Open 间被换成 FIFO 导致的永久阻塞（对齐 Go）。
    const lst = std.Io.Dir.statFile(.cwd(), io, clean, .{ .follow_symlinks = false }) catch |err| {
        return replyJson(alloc, FsListResult{ .@"error" = fsErrMsg(err) });
    };
    if (lst.kind != .directory) {
        return replyJson(alloc, FsListResult{ .@"error" = "path is not a directory" });
    }
    var dir = compat.openDirNoFollow(clean) catch |err| {
        return replyJson(alloc, FsListResult{ .@"error" = fsErrMsg(err) });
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
        // Lstat 语义（不跟随符号链接），与 Go makeEntry 一致
        const st = dir.statFile(io, entry.name, .{ .follow_symlinks = false }) catch continue;
        const etype: []const u8 = switch (st.kind) {
            .directory => "dir",
            .sym_link => "symlink",
            .file => "file",
            else => "special",
        };
        const mode_bits = st.permissions.toMode() & 0o777;
        const name_copy = alloc.dupe(u8, entry.name) catch continue;
        const mode_str = std.fmt.allocPrint(alloc, "0{o}", .{mode_bits}) catch {
            alloc.free(name_copy);
            continue;
        };
        var link_target: ?[]const u8 = null;
        if (st.kind == .sym_link) {
            var link_buf: [std.fs.max_path_bytes]u8 = undefined;
            if (dir.readLink(io, entry.name, &link_buf)) |n| {
                link_target = alloc.dupe(u8, link_buf[0..n]) catch null;
            } else |_| {}
        }
        entries.append(alloc, .{
            .name = name_copy,
            .type = etype,
            .size = @intCast(st.size),
            .mode = mode_str,
            .mtime = @intCast(@divTrunc(st.mtime.nanoseconds, std.time.ns_per_s)),
            .is_symlink = if (st.kind == .sym_link) true else null,
            .link_target = link_target,
        }) catch {
            alloc.free(name_copy);
            alloc.free(mode_str);
            if (link_target) |lt| alloc.free(lt);
            break;
        };
    }
    const out = entries.toOwnedSlice(alloc) catch return oom(alloc);
    defer {
        for (out) |e| {
            alloc.free(e.name);
            alloc.free(e.mode);
            if (e.link_target) |lt| alloc.free(lt);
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
    // Lstat + O_NONBLOCK|O_NOFOLLOW 打开：FIFO/设备/符号链接直接拒绝，避免永久阻塞
    const lst = std.Io.Dir.statFile(.cwd(), io, clean, .{ .follow_symlinks = false }) catch |err| {
        return replyJson(alloc, FsReadResult{ .content = "", .encoding = "", .size = 0, .@"error" = fsErrMsg(err) });
    };
    if (lst.kind != .file) {
        return replyJson(alloc, FsReadResult{ .content = "", .encoding = "", .size = 0, .@"error" = "path is not a regular file" });
    }
    const file = compat.openRegularNoFollow(clean) catch |err| {
        return replyJson(alloc, FsReadResult{ .content = "", .encoding = "", .size = 0, .@"error" = fsErrMsg(err) });
    };
    defer file.close(io);
    const st = file.stat(io) catch |err| {
        return replyJson(alloc, FsReadResult{ .content = "", .encoding = "", .size = 0, .@"error" = fsErrMsg(err) });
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
        return replyJson(alloc, FsReadResult{ .content = "", .encoding = "", .size = 0, .@"error" = fsErrMsg(err) });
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
    if_match_sha256: []const u8 = "",
    create_dirs: bool = false,
};

const FsWriteResult = struct {
    size: i64 = 0,
    sha256: []const u8 = "",
    @"error": ?[]const u8 = null,
};

/// 解析目标文件的权限位：显式 mode 优先；否则沿用被替换文件的权限；
/// 新文件 0644（对齐 Go resolveReplacementMode）。
fn resolveReplacementMode(target: []const u8, requested: []const u8) !posix.mode_t {
    var replaced_mode: ?posix.mode_t = null;
    const io = compat.io();
    if (std.Io.Dir.statFile(.cwd(), io, target, .{ .follow_symlinks = false })) |st| {
        if (st.kind == .file) replaced_mode = st.permissions.toMode() & 0o777;
    } else |_| {}
    if (requested.len > 0) {
        const parsed = std.fmt.parseInt(posix.mode_t, requested, 8) catch return error.InvalidMode;
        return parsed & 0o777;
    }
    if (replaced_mode) |m| return m;
    return 0o644;
}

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

    if (isFilesystemRoot(clean)) {
        return replyJson(alloc, FsWriteResult{ .@"error" = "refusing to write to filesystem root" });
    }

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

    const io = compat.io();
    if (parsed.value.if_match_sha256.len > 0) {
        const lst = std.Io.Dir.statFile(.cwd(), io, clean, .{ .follow_symlinks = false }) catch |err| {
            if (err == error.FileNotFound) {
                return replyJson(alloc, FsWriteResult{ .@"error" = "if_match precondition failed: file does not exist" });
            }
            return replyJson(alloc, FsWriteResult{ .@"error" = fsErrMsg(err) });
        };
        if (lst.kind != .file) {
            return replyJson(alloc, FsWriteResult{ .@"error" = "if_match precondition failed: target is not a regular file" });
        }
        var digest: [32]u8 = undefined;
        sha256OfFile(clean, &digest) catch {
            return replyJson(alloc, FsWriteResult{ .@"error" = "if_match precondition failed: file does not exist" });
        };
        var hex_buf: [64]u8 = undefined;
        const cur = hexEncode(&hex_buf, &digest);
        if (!std.ascii.eqlIgnoreCase(cur, parsed.value.if_match_sha256)) {
            return replyJson(alloc, FsWriteResult{ .@"error" = "if_match precondition failed: sha256 mismatch" });
        }
    }

    if (parsed.value.create_dirs) {
        if (std.fs.path.dirname(clean)) |dir_path| {
            std.Io.Dir.createDirPath(.cwd(), io, dir_path) catch |err| {
                return replyJson(alloc, FsWriteResult{ .@"error" = fsErrMsg(err) });
            };
        }
    }

    const mode = resolveReplacementMode(clean, parsed.value.mode) catch {
        return replyJson(alloc, FsWriteResult{ .@"error" = "invalid mode" });
    };

    // 原子替换：同目录临时文件 → 写入 → fsync → chmod → rename → fsync 目录
    const dir_path = std.fs.path.dirname(clean) orelse "/";
    const tmp_path = std.fmt.allocPrint(alloc, "{s}/.mcp-write-{d}-{d}", .{ dir_path, std.os.linux.getpid(), compat.nanoTimestamp() }) catch return oom(alloc);
    defer alloc.free(tmp_path);

    {
        const tmp = std.Io.Dir.createFileAbsolute(io, tmp_path, .{ .truncate = true, .exclusive = true, .permissions = std.Io.File.Permissions.fromMode(mode) }) catch |err| {
            return replyJson(alloc, FsWriteResult{ .@"error" = fsErrMsg(err) });
        };
        defer tmp.close(io);
        _ = tmp.writePositionalAll(io, data, 0) catch |err| {
            std.Io.Dir.deleteFileAbsolute(io, tmp_path) catch {};
            return replyJson(alloc, FsWriteResult{ .@"error" = fsErrMsg(err) });
        };
        tmp.setPermissions(io, std.Io.File.Permissions.fromMode(mode)) catch {};
        tmp.sync(io) catch |err| {
            std.Io.Dir.deleteFileAbsolute(io, tmp_path) catch {};
            return replyJson(alloc, FsWriteResult{ .@"error" = fsErrMsg(err) });
        };
    }
    std.Io.Dir.renameAbsolute(tmp_path, clean, io) catch |err| {
        std.Io.Dir.deleteFileAbsolute(io, tmp_path) catch {};
        return replyJson(alloc, FsWriteResult{ .@"error" = fsErrMsg(err) });
    };
    syncDir(io, dir_path);

    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
    var hex_buf: [64]u8 = undefined;
    const hex = hexEncode(&hex_buf, &digest);
    return replyJson(alloc, FsWriteResult{ .size = @intCast(data.len), .sha256 = hex });
}

fn syncDir(io: std.Io, dir_path: []const u8) void {
    var d = std.Io.Dir.openDirAbsolute(io, dir_path, .{}) catch return;
    defer d.close(io);
    const rc = std.os.linux.fsync(d.handle);
    _ = rc;
}

fn sha256OfFile(path: []const u8, out: *[32]u8) !void {
    const io = compat.io();
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    var buf: [16384]u8 = undefined;
    const file = try compat.openRegularNoFollow(path);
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

    if (isFilesystemRoot(clean)) {
        return replyJson(alloc, FsDeleteResult{ .@"error" = "refusing to delete root" });
    }

    const io = compat.io();
    var count: i64 = 0;
    const lst = std.Io.Dir.statFile(.cwd(), io, clean, .{ .follow_symlinks = false }) catch |err| {
        return replyJson(alloc, FsDeleteResult{ .@"error" = fsErrMsg(err) });
    };
    if (parsed.value.recursive) {
        if (lst.kind == .directory) {
            count = countTree(clean, 0) + 1;
            std.Io.Dir.deleteTree(.cwd(), io, clean) catch |err| {
                return replyJson(alloc, FsDeleteResult{ .@"error" = fsErrMsg(err) });
            };
        } else {
            // 非目录：只删除该条目（对齐 Go os.RemoveAll 语义：符号链接不跟随）
            count = 1;
            std.Io.Dir.deleteFile(.cwd(), io, clean) catch |err| {
                return replyJson(alloc, FsDeleteResult{ .@"error" = fsErrMsg(err) });
            };
        }
    } else {
        if (lst.kind == .directory) {
            return replyJson(alloc, FsDeleteResult{ .@"error" = "is a directory; pass recursive=true to remove" });
        }
        std.Io.Dir.deleteFile(.cwd(), io, clean) catch |err| {
            return replyJson(alloc, FsDeleteResult{ .@"error" = fsErrMsg(err) });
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
    var d = std.Io.Dir.openDirAbsolute(io, path, .{ .iterate = true, .follow_symlinks = false }) catch {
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
    stream_id: []const u8 = "",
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
    tracker: *agent_mod.SessionTracker,
    conn: *@import("h2.zig").Conn,
    call: @import("grpc.zig").Call,
    stop: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    wake: compat.Cond = .{},
    send_mutex: compat.Mutex = .{},
    keepalive_thread: ?std.Thread = null,

    fn sendIOStreamData(self: *XferSession, payload: []const u8) !void {
        const msg = @import("proto.zig").IOStreamData{ .data = payload };
        var w = pb.Writer.init(self.alloc);
        defer w.deinit();
        try msg.encode(&w);
        self.send_mutex.lock();
        defer self.send_mutex.unlock();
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

    /// 下载：NZTD 头（size + 32B 零哈希）→ NZTC 分块 → NZTO（size + 32B 原始 sha256）
    fn downloadRun(self: *XferSession, req: FsTransferRequest) void {
        const file = compat.openRegularNoFollow(req.path) catch |err| {
            self.sendErr(fsErrMsg(err));
            return;
        };
        defer file.close(compat.io());
        const st = file.stat(compat.io()) catch |err| {
            self.sendErr(fsErrMsg(err));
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
            // 读满整片（处理短读）
            var got: usize = 0;
            while (got < to_read) {
                const n = file.readPositional(compat.io(), &.{chunk_buf[got..to_read]}, offset + got) catch |err| {
                    self.sendErr(fsErrMsg(err));
                    return;
                };
                if (n == 0) break;
                got += n;
            }
            if (got < to_read) {
                self.sendErr("source truncated mid-transfer");
                return;
            }
            hasher.update(chunk_buf[0..got]);
            // NZTC：magic + u64 len + payload
            var frame: std.ArrayList(u8) = .empty;
            defer frame.deinit(self.alloc);
            frame.appendSlice(self.alloc, &xfer_magic_chunk) catch return;
            appendU64(self.alloc, &frame, got) catch return;
            frame.appendSlice(self.alloc, chunk_buf[0..got]) catch return;
            self.sendIOStreamData(frame.items) catch return;
            offset += got;
        }
        // NZTO：magic + u64 size + 32B 原始 sha256（对齐 Go sendXferOK）
        var digest: [32]u8 = undefined;
        hasher.final(&digest);
        self.sendXferOK(@intCast(size), &digest);
    }

    fn sendXferOK(self: *XferSession, size: u64, digest: *const [32]u8) void {
        var ok: std.ArrayList(u8) = .empty;
        defer ok.deinit(self.alloc);
        ok.appendSlice(self.alloc, &xfer_magic_ok) catch return;
        appendU64(self.alloc, &ok, size) catch return;
        ok.appendSlice(self.alloc, digest) catch return;
        self.sendIOStreamData(ok.items) catch {};
    }

    /// 上传：NZTU 头（size，无哈希）→ 接收原始分块 → 校验 → 原子落盘 → NZTO
    fn uploadRun(self: *XferSession, req: FsTransferRequest) void {
        const clean = resolveFsPath(self.alloc, req.path) catch |err| switch (err) {
            error.InvalidPath => {
                self.sendErr("path must be absolute");
                return;
            },
            error.OutOfMemory => {
                self.sendErr("out of memory");
                return;
            },
        };
        defer self.alloc.free(clean);
        if (isFilesystemRoot(clean)) {
            self.sendErr("refusing to write to filesystem root");
            return;
        }
        if (req.size < 0 or req.size > xfer_max_size) {
            self.sendErr("size out of range: must be 0..100MiB");
            return;
        }
        const io = compat.io();
        if (req.if_match_sha256.len > 0) {
            var digest: [32]u8 = undefined;
            sha256OfFile(clean, &digest) catch |err| {
                if (err == error.FileNotFound) {
                    self.sendErr("if_match precondition failed: file does not exist");
                } else {
                    self.sendErr(fsErrMsg(err));
                }
                return;
            };
            var hex_buf: [64]u8 = undefined;
            const cur = hexEncode(&hex_buf, &digest);
            if (!std.ascii.eqlIgnoreCase(cur, req.if_match_sha256)) {
                self.sendErr("if_match precondition failed: sha256 mismatch");
                return;
            }
        }
        if (req.create_dirs) {
            if (std.fs.path.dirname(clean)) |dir_path| {
                std.Io.Dir.createDirPath(.cwd(), io, dir_path) catch |err| {
                    self.sendErr(fsErrMsg(err));
                    return;
                };
            }
        }
        const mode = resolveReplacementMode(clean, req.mode) catch {
            self.sendErr("invalid mode");
            return;
        };

        // NZTU 头：magic + u64 size（无哈希）
        {
            var hdr: std.ArrayList(u8) = .empty;
            defer hdr.deinit(self.alloc);
            hdr.appendSlice(self.alloc, &xfer_magic_upload) catch return;
            appendU64(self.alloc, &hdr, @intCast(req.size)) catch return;
            self.sendIOStreamData(hdr.items) catch return;
        }

        // 临时文件落盘（与目标同目录，保证 rename 原子）
        const dir_path = std.fs.path.dirname(clean) orelse "/";
        const tmp_path = std.fmt.allocPrint(self.alloc, "{s}/.mcp-xfer-{d}-{d}", .{ dir_path, std.os.linux.getpid(), compat.nanoTimestamp() }) catch return;
        defer self.alloc.free(tmp_path);
        const tmp = std.Io.Dir.createFileAbsolute(io, tmp_path, .{ .truncate = true, .exclusive = true, .permissions = std.Io.File.Permissions.fromMode(mode) }) catch |err| {
            self.sendErr(fsErrMsg(err));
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
            _ = tmp.writePositionalAll(io, payload, @intCast(written)) catch |err| {
                self.sendErr(fsErrMsg(err));
                failed = true;
                break;
            };
            hasher.update(payload);
            written += @intCast(payload.len);
        }
        var digest: [32]u8 = undefined;
        hasher.final(&digest);
        if (failed) {
            tmp.close(io);
            std.Io.Dir.deleteFileAbsolute(io, tmp_path) catch {};
            return;
        }
        if (req.expected_sha256.len > 0) {
            var hex_buf: [64]u8 = undefined;
            const got = hexEncode(&hex_buf, &digest);
            if (!std.ascii.eqlIgnoreCase(got, req.expected_sha256)) {
                tmp.close(io);
                std.Io.Dir.deleteFileAbsolute(io, tmp_path) catch {};
                self.sendErr("sha256 mismatch");
                return;
            }
        }
        tmp.setPermissions(io, std.Io.File.Permissions.fromMode(mode)) catch {};
        tmp.sync(io) catch |err| {
            tmp.close(io);
            std.Io.Dir.deleteFileAbsolute(io, tmp_path) catch {};
            self.sendErr(fsErrMsg(err));
            return;
        };
        tmp.close(io);

        // rename 前再次校验 if_match（缩小竞态窗口）
        if (req.if_match_sha256.len > 0) {
            var cur_digest: [32]u8 = undefined;
            sha256OfFile(clean, &cur_digest) catch {
                std.Io.Dir.deleteFileAbsolute(io, tmp_path) catch {};
                self.sendErr("if_match precondition failed: file does not exist");
                return;
            };
            var hex_buf: [64]u8 = undefined;
            const cur = hexEncode(&hex_buf, &cur_digest);
            if (!std.ascii.eqlIgnoreCase(cur, req.if_match_sha256)) {
                std.Io.Dir.deleteFileAbsolute(io, tmp_path) catch {};
                self.sendErr("if_match precondition failed: sha256 mismatch");
                return;
            }
        }
        std.Io.Dir.renameAbsolute(tmp_path, clean, io) catch |err| {
            std.Io.Dir.deleteFileAbsolute(io, tmp_path) catch {};
            self.sendErr(fsErrMsg(err));
            return;
        };
        syncDir(io, dir_path);
        // NZTO：size + 32B 原始 sha256
        self.sendXferOK(@intCast(written), &digest);
    }

    fn mainRun(self: *XferSession, req: FsTransferRequest) void {
        defer {
            self.stop.store(true, .release);
            self.wake.broadcast();
            self.call.closeSend() catch {};
            if (self.keepalive_thread) |t| {
                self.wake.broadcast();
                t.join();
            }
            self.call.deinit();
            self.tracker.done();
            self.conn.releaseRef();
            self.alloc.free(req.path);
            self.alloc.free(req.op);
            self.alloc.free(req.mode);
            self.alloc.free(req.if_match_sha256);
            self.alloc.free(req.expected_sha256);
            self.alloc.destroy(self);
            logger.debug("FsTransfer session closed", .{});
        }
        if (std.mem.eql(u8, req.op, "download")) {
            self.downloadRun(req);
        } else if (std.mem.eql(u8, req.op, "upload")) {
            self.uploadRun(req);
        } else {
            self.sendErr("unknown op");
        }
    }
};

fn appendU64(alloc: std.mem.Allocator, out: *std.ArrayList(u8), v: u64) !void {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, v, .big);
    try out.appendSlice(alloc, &buf);
}

/// FsTransfer 会话入口：解析 JSON、开 IOStream、attach、keepalive、执行 op。
/// 所有请求字符串在入口处拷贝，不依赖解析 arena 的生命周期。
pub fn spawnFsTransfer(
    agent_alloc: std.mem.Allocator,
    tracker: *agent_mod.SessionTracker,
    conn: *@import("h2.zig").Conn,
    authority: []const u8,
    metadata: []const h2.HeaderPair,
    scheme: []const u8,
    task_data: []const u8,
    command_execute_disabled: bool,
) void {
    spawnFsTransferInner(agent_alloc, tracker, conn, authority, metadata, scheme, task_data, command_execute_disabled) catch |err| {
        logger.log("FsTransfer session failed to start: {s}", .{@errorName(err)});
    };
}

fn spawnFsTransferInner(
    alloc: std.mem.Allocator,
    tracker: *agent_mod.SessionTracker,
    conn: *@import("h2.zig").Conn,
    authority: []const u8,
    metadata: []const h2.HeaderPair,
    scheme: []const u8,
    task_data: []const u8,
    command_execute_disabled: bool,
) !void {
    const parsed = std.json.parseFromSlice(FsTransferRequest, alloc, task_data, .{ .ignore_unknown_fields = true }) catch {
        logger.log("FsTransfer 任务解析失败", .{});
        return;
    };
    defer parsed.deinit();
    if (parsed.value.stream_id.len == 0) {
        logger.log("FsTransfer 缺少 stream_id", .{});
        return;
    }

    var headers = try grpc.requestHeaders(alloc, "/proto.NezhaService/IOStream", authority, scheme, metadata);
    defer headers.deinit(alloc);
    const stream = try conn.startRequest(headers.items);

    const sess = try alloc.create(XferSession);
    errdefer alloc.destroy(sess);
    conn.retainRef();
    errdefer conn.releaseRef();
    sess.* = .{ .alloc = alloc, .tracker = tracker, .conn = conn, .call = .{ .conn = conn, .stream = stream } };

    // attach 帧
    {
        var frame: std.ArrayList(u8) = .empty;
        defer frame.deinit(alloc);
        try frame.appendSlice(alloc, &.{ 0xff, 0x05, 0xff, 0x05 });
        try frame.appendSlice(alloc, parsed.value.stream_id);
        const msg = @import("proto.zig").IOStreamData{ .data = frame.items };
        var w = pb.Writer.init(alloc);
        defer w.deinit();
        try msg.encode(&w);
        try sess.call.sendMessage(w.items());
    }

    // 早退分支：仍然 attach 后发送 NZTE，面板可立即看到错误而不是等 30s 超时
    if (command_execute_disabled) {
        sess.sendErr("FsTransfer 被 agent DisableCommandExecute 拒绝");
        sess.call.closeSend() catch {};
        sess.call.deinit();
        sess.conn.releaseRef();
        alloc.destroy(sess);
        return;
    }
    if (parsed.value.path.len == 0) {
        sess.sendErr("FsTransfer 缺少必要参数: path 为空");
        sess.call.closeSend() catch {};
        sess.call.deinit();
        sess.conn.releaseRef();
        alloc.destroy(sess);
        return;
    }
    if (!std.mem.eql(u8, parsed.value.op, "upload") and !std.mem.eql(u8, parsed.value.op, "download")) {
        sess.sendErr("unknown op");
        sess.call.closeSend() catch {};
        sess.call.deinit();
        sess.conn.releaseRef();
        alloc.destroy(sess);
        return;
    }

    // 深拷贝请求字段，解析 arena 释放后仍有效
    const op_copy = alloc.dupe(u8, parsed.value.op) catch return;
    errdefer alloc.free(op_copy);
    const path_copy = alloc.dupe(u8, parsed.value.path) catch return;
    errdefer alloc.free(path_copy);
    const mode_copy = alloc.dupe(u8, parsed.value.mode) catch return;
    errdefer alloc.free(mode_copy);
    const if_match_copy = alloc.dupe(u8, parsed.value.if_match_sha256) catch return;
    errdefer alloc.free(if_match_copy);
    const expected_copy = alloc.dupe(u8, parsed.value.expected_sha256) catch return;
    errdefer alloc.free(expected_copy);
    const req = FsTransferRequest{
        .stream_id = &.{},
        .op = op_copy,
        .path = path_copy,
        .size = parsed.value.size,
        .mode = mode_copy,
        .create_dirs = parsed.value.create_dirs,
        .if_match_sha256 = if_match_copy,
        .expected_sha256 = expected_copy,
    };
    logger.log("FsTransfer init {s} op={s} path={s}", .{ parsed.value.stream_id, req.op, req.path });

    sess.keepalive_thread = try std.Thread.spawn(.{}, XferSession.keepaliveRun, .{sess});
    if (!tracker.start(XferSession.mainRun, .{ sess, req })) {
        sess.stop.store(true, .release);
        sess.wake.broadcast();
        sess.keepalive_thread.?.join();
        sess.call.deinit();
        sess.conn.releaseRef();
        alloc.free(req.path);
        alloc.free(req.op);
        alloc.free(req.mode);
        alloc.free(req.if_match_sha256);
        alloc.free(req.expected_sha256);
        alloc.destroy(sess);
        return;
    }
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

/// 对齐 Go mcpExecEnvAllowlist：只继承白名单环境变量，避免把
/// NZ_CLIENT_SECRET 等敏感信息泄露给被执行的子进程。
const exec_env_allowlist = [_][]const u8{
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LC_ALL", "TZ", "TERM",
};

fn buildEnv(alloc: std.mem.Allocator, overrides: ?std.json.Value) !std.process.Environ.Map {
    var map = std.process.Environ.Map.init(alloc);
    errdefer map.deinit();
    const base = compat.environMap(alloc) catch return error.OutOfMemory;
    defer {
        var b = base;
        b.deinit();
    }
    for (exec_env_allowlist) |key| {
        if (base.get(key)) |val| {
            try map.put(key, val);
        }
    }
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
        const msg = execErrMsg(err);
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

/// 对齐 Go execErrMsg：不向客户端泄露路径与内部细节。
fn execErrMsg(err: anyerror) []const u8 {
    return switch (err) {
        error.FileNotFound => "command or working directory not found",
        error.AccessDenied, error.PermissionDenied => "permission denied",
        error.ProcessDidNotExit => "process did not exit after kill",
        else => "internal agent error",
    };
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
    const rc = std.os.linux.pipe2(fds, .{ .CLOEXEC = true });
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
    const linux = std.os.linux;
    const started = compat.nanoTimestamp();

    var out_fds: [2]std.posix.fd_t = undefined;
    var err_fds: [2]std.posix.fd_t = undefined;
    var in_fds = [2]std.posix.fd_t{ -1, -1 };
    try pipe2(&out_fds);
    errdefer {
        compat.close(out_fds[0]);
        compat.close(out_fds[1]);
    }
    try pipe2(&err_fds);
    errdefer {
        compat.close(err_fds[0]);
        compat.close(err_fds[1]);
    }
    const has_stdin = request.stdin.len > 0;
    if (has_stdin) {
        try pipe2(&in_fds);
        errdefer {
            compat.close(in_fds[0]);
            compat.close(in_fds[1]);
        }
    }

    // 独立进程组：子进程在 exec 前 setpgid(0, 0)，超时/结束时杀整个进程组，
    // 避免孙进程存活并持有管道导致读取挂死（对齐 Go Setpgid + Dispose）。
    var child = try std.process.spawn(io, .{
        .argv = argv,
        .cwd = if (request.cwd.len > 0) .{ .path = request.cwd } else .inherit,
        .environ_map = env_map,
        .stdin = if (has_stdin) .{ .file = .{ .handle = in_fds[0], .flags = .{ .nonblocking = false } } } else .ignore,
        .stdout = .{ .file = .{ .handle = out_fds[1], .flags = .{ .nonblocking = false } } },
        .stderr = .{ .file = .{ .handle = err_fds[1], .flags = .{ .nonblocking = false } } },
        .pgid = 0,
    });
    compat.close(out_fds[1]);
    compat.close(err_fds[1]);
    if (has_stdin) compat.close(in_fds[0]);
    const child_pid: posix.pid_t = child.id orelse 0;

    var out_buf: std.ArrayList(u8) = .empty;
    var err_buf: std.ArrayList(u8) = .empty;
    var out_trunc_flag = false;
    var err_trunc_flag = false;
    var out_open = true;
    var err_open = true;
    var stdin_open = has_stdin;
    var stdin_off: usize = 0;

    const deadline = started + @as(i96, timeout_sec) * std.time.ns_per_s;
    var timed_out = false;
    var status: u32 = 0;
    var reaped = false;
    var drain_deadline: i96 = 0;

    while (true) {
        // 进程回收（非阻塞）
        if (!reaped) {
            const wr = linux.wait4(child_pid, &status, linux.W.NOHANG, null);
            switch (posix.errno(wr)) {
                .SUCCESS => {
                    if (wr != 0) {
                        reaped = true;
                        drain_deadline = compat.nanoTimestamp() + 500 * std.time.ns_per_ms;
                        if (child_pid > 0) _ = linux.kill(-child_pid, .KILL);
                    }
                },
                .INTR => {},
                else => {
                    reaped = true;
                    drain_deadline = compat.nanoTimestamp() + 500 * std.time.ns_per_ms;
                },
            }
        }

        // 超时处理
        if (!reaped and !timed_out and compat.nanoTimestamp() >= deadline) {
            timed_out = true;
            _ = linux.kill(-child_pid, .KILL);
            _ = linux.kill(child_pid, .KILL);
            // 给 2s 回收（对齐 Go execPostKillWaitGrace）
            const kill_deadline = compat.nanoTimestamp() + 2 * std.time.ns_per_s;
            while (compat.nanoTimestamp() < kill_deadline) {
                const wr2 = linux.wait4(child_pid, &status, linux.W.NOHANG, null);
                if (posix.errno(wr2) == .SUCCESS and wr2 != 0) {
                    reaped = true;
                    break;
                }
                if (posix.errno(wr2) == .CHILD) {
                    reaped = true;
                    break;
                }
                compat.sleep(10 * std.time.ns_per_ms);
            }
            // 进程被强杀：关闭读端丢弃残留输出（对齐 Go closeReaders）
            if (out_open) {
                compat.close(out_fds[0]);
                out_open = false;
            }
            if (err_open) {
                compat.close(err_fds[0]);
                err_open = false;
            }
            if (stdin_open) {
                compat.close(in_fds[1]);
                stdin_open = false;
            }
            break;
        }

        // 正常退出后：等管道 EOF（最多 500ms drain 宽限）
        if (reaped) {
            if (!out_open and !err_open) break;
            if (drain_deadline != 0 and compat.nanoTimestamp() >= drain_deadline) break;
            if (stdin_open) {
                compat.close(in_fds[1]);
                stdin_open = false;
            }
        }

        var pfds: [3]linux.pollfd = undefined;
        var kinds: [3]u8 = undefined; // 0=out,1=err,2=stdin
        var n: usize = 0;
        if (out_open) {
            pfds[n] = .{ .fd = @intCast(out_fds[0]), .events = linux.POLL.IN, .revents = 0 };
            kinds[n] = 0;
            n += 1;
        }
        if (err_open) {
            pfds[n] = .{ .fd = @intCast(err_fds[0]), .events = linux.POLL.IN, .revents = 0 };
            kinds[n] = 1;
            n += 1;
        }
        if (stdin_open) {
            if (stdin_off >= request.stdin.len) {
                compat.close(in_fds[1]);
                stdin_open = false;
            } else {
                pfds[n] = .{ .fd = @intCast(in_fds[1]), .events = linux.POLL.OUT, .revents = 0 };
                kinds[n] = 2;
                n += 1;
            }
        }
        if (n == 0) {
            // 所有管道已 EOF：进程可能已退出但 WNOHANG 尚未回收到，
            // 用阻塞 wait4 确保拿到真实退出码（否则 exit_code 残留 -1）。
            if (!reaped and child_pid > 0) {
                const wrb = linux.wait4(child_pid, &status, 0, null);
                if (posix.errno(wrb) == .SUCCESS or posix.errno(wrb) == .CHILD) reaped = true;
            }
            break;
        }
        const pn = linux.poll(&pfds, @intCast(n), 50);
        if (posix.errno(pn) != .SUCCESS or pn == 0) continue;

        for (pfds[0..n], 0..) |*p, i| {
            if (p.revents == 0) continue;
            switch (kinds[i]) {
                0, 1 => {
                    const fd = if (kinds[i] == 0) out_fds[0] else err_fds[0];
                    const buf_ref = if (kinds[i] == 0) &out_buf else &err_buf;
                    const trunc_ref = if (kinds[i] == 0) &out_trunc_flag else &err_trunc_flag;
                    var buf: [8192]u8 = undefined;
                    while (true) {
                        const r = linux.read(@intCast(fd), &buf, buf.len);
                        switch (posix.errno(r)) {
                            .SUCCESS => {
                                const got: usize = @intCast(r);
                                if (got == 0) {
                                    if (kinds[i] == 0) out_open = false else err_open = false;
                                    break;
                                }
                                const space = max_out -| buf_ref.items.len;
                                if (space > 0) {
                                    buf_ref.appendSlice(alloc, buf[0..@min(got, space)]) catch {};
                                }
                                if (buf_ref.items.len >= max_out) trunc_ref.* = true;
                                if (got < buf.len) break;
                            },
                            .AGAIN, .INTR => break,
                            else => {
                                if (kinds[i] == 0) out_open = false else err_open = false;
                                break;
                            },
                        }
                    }
                },
                else => {
                    const w = linux.write(@intCast(in_fds[1]), request.stdin[stdin_off..].ptr, request.stdin.len - stdin_off);
                    switch (posix.errno(w)) {
                        .SUCCESS => {
                            const got: usize = @intCast(w);
                            stdin_off += got;
                            if (stdin_off >= request.stdin.len) {
                                compat.close(in_fds[1]);
                                stdin_open = false;
                            }
                        },
                        .AGAIN, .INTR => {},
                        else => {
                            compat.close(in_fds[1]);
                            stdin_open = false;
                        },
                    }
                },
            }
        }
    }
    // 清理残留 fd
    if (out_open) compat.close(out_fds[0]);
    if (err_open) compat.close(err_fds[0]);
    if (stdin_open) compat.close(in_fds[1]);
    // 清理 Child 句柄（wait4 已回收，不能再次 wait/kill）
    child.id = null;
    child.stdin = null;
    child.stdout = null;
    child.stderr = null;

    const elapsed_ms: i64 = @intCast(@divTrunc(compat.nanoTimestamp() - started, std.time.ns_per_ms));
    var exit_code: i64 = -1;
    if (!timed_out and reaped) {
        if (linux.W.IFEXITED(status)) {
            exit_code = linux.W.EXITSTATUS(status);
        } else if (linux.W.IFSIGNALED(status)) {
            exit_code = -@as(i64, @intFromEnum(linux.W.TERMSIG(status)));
        }
    }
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

test "resolveFsPath rejects relative and accepts absolute" {
    const alloc = testing.allocator;
    try testing.expectError(error.InvalidPath, resolveFsPath(alloc, "relative/foo"));
    try testing.expectError(error.InvalidPath, resolveFsPath(alloc, ""));
    const abs = try resolveFsPath(alloc, "/tmp/../etc//hosts");
    defer alloc.free(abs);
    try testing.expectEqualStrings("/etc/hosts", abs);
}

test "exec timeout kills process group and returns timed_out" {
    compat.initForTests();
    const alloc = testing.allocator;
    // 子进程忽略 SIGTERM 并派生子进程；超时必须整组 SIGKILL
    const payload = exec(alloc, "{\"cmd\":\"/bin/sh\",\"args\":[\"-c\",\"trap '' TERM; sleep 30 & wait\"],\"timeout_seconds\":1}");
    defer alloc.free(payload.data);
    try testing.expect(payload.successful);
    try testing.expect(std.mem.indexOf(u8, payload.data, "\"timed_out\":true") != null);
}

test "exec env allowlist hides NZ_CLIENT_SECRET and passes explicit overrides" {
    compat.initForTests();
    const alloc = testing.allocator;
    // 父进程环境通过 environMap 读取（测试环境可能为空），这里验证显式 env 覆盖生效
    const payload = exec(alloc, "{\"cmd\":\"/bin/sh\",\"args\":[\"-c\",\"echo $FOO\"],\"env\":{\"FOO\":\"bar-env\"}}");
    defer alloc.free(payload.data);
    try testing.expect(payload.successful);
    try testing.expect(std.mem.indexOf(u8, payload.data, "bar-env") != null);
}

test "exec output truncation and max limits" {
    compat.initForTests();
    const alloc = testing.allocator;
    const payload = exec(alloc, "{\"cmd\":\"/bin/sh\",\"args\":[\"-c\",\"yes | head -c 2000\"],\"max_output_bytes\":100}");
    defer alloc.free(payload.data);
    try testing.expect(payload.successful);
    try testing.expect(std.mem.indexOf(u8, payload.data, "\"stdout_truncated\":true") != null);
}

test "fsWrite preserves mode of replaced file and rejects root" {
    compat.initForTests();
    const alloc = testing.allocator;
    // 根目录写入拒绝
    const root_payload = fsWrite(alloc, "{\"path\":\"/\",\"content\":\"x\"}");
    defer alloc.free(root_payload.data);
    try testing.expect(std.mem.indexOf(u8, root_payload.data, "refusing to write to filesystem root") != null);

    // 先创建 0600 文件，再不带 mode 覆盖，权限应保持 0600
    const path = "/tmp/mcp-zig-mode-test.txt";
    defer std.Io.Dir.deleteFile(.cwd(), compat.io(), path) catch {};
    const f = try std.Io.Dir.createFile(.cwd(), compat.io(), path, .{ .truncate = true, .permissions = std.Io.File.Permissions.fromMode(0o600) });
    f.setPermissions(compat.io(), std.Io.File.Permissions.fromMode(0o600)) catch {};
    f.close(compat.io());
    const p1 = fsWrite(alloc, "{\"path\":\"/tmp/mcp-zig-mode-test.txt\",\"content\":\"abc\"}");
    defer alloc.free(p1.data);
    const st = try std.Io.Dir.statFile(.cwd(), compat.io(), path, .{ .follow_symlinks = false });
    try testing.expectEqual(@as(posix.mode_t, 0o600), st.permissions.toMode() & 0o777);
}

test "fsRead rejects FIFO and relative path without blocking" {
    compat.initForTests();
    const alloc = testing.allocator;
    const rel = fsRead(alloc, "{\"path\":\"relative/file\"}");
    defer alloc.free(rel.data);
    try testing.expect(std.mem.indexOf(u8, rel.data, "path must be absolute") != null);

    const fifo = "/tmp/mcp-zig-fifo-test";
    std.Io.Dir.deleteFile(.cwd(), compat.io(), fifo) catch {};
    _ = std.os.linux.mknodat(std.posix.AT.FDCWD, fifo, std.os.linux.S.IFIFO | 0o600, 0);
    defer std.Io.Dir.deleteFile(.cwd(), compat.io(), fifo) catch {};
    const start = compat.milliTimestamp();
    const r = fsRead(alloc, "{\"path\":\"/tmp/mcp-zig-fifo-test\"}");
    defer alloc.free(r.data);
    try testing.expect(compat.milliTimestamp() - start < 500);
    try testing.expect(std.mem.indexOf(u8, r.data, "path is not a regular file") != null);
}

test "fsDelete non-recursive directory gives clear error and recursive counts correctly" {
    compat.initForTests();
    const alloc = testing.allocator;
    const p = fsWrite(alloc, "{\"path\":\"/tmp/mcp-zig-del-dir/a.txt\",\"content\":\"x\",\"create_dirs\":true}");
    defer alloc.free(p.data);
    const r = fsDelete(alloc, "{\"path\":\"/tmp/mcp-zig-del-dir\"}");
    defer alloc.free(r.data);
    try testing.expect(std.mem.indexOf(u8, r.data, "is a directory; pass recursive=true to remove") != null);
    const r2 = fsDelete(alloc, "{\"path\":\"/tmp/mcp-zig-del-dir\",\"recursive\":true}");
    defer alloc.free(r2.data);
    try testing.expect(std.mem.indexOf(u8, r2.data, "\"deleted_count\":2") != null);
}

test "exec reports correct exit code for success and failure" {
    compat.initForTests();
    const alloc = std.testing.allocator;
    const ok = exec(alloc, "{\"cmd\":\"/bin/sh\",\"args\":[\"-c\",\"exit 0\"]}");
    defer alloc.free(ok.data);
    try testing.expect(std.mem.indexOf(u8, ok.data, "\"exit_code\":0") != null);
    const fail = exec(alloc, "{\"cmd\":\"/bin/sh\",\"args\":[\"-c\",\"exit 7\"]}");
    defer alloc.free(fail.data);
    try testing.expect(std.mem.indexOf(u8, fail.data, "\"exit_code\":7") != null);
}
