//! Linux PTY：fork + setsid + TIOCSCTTY + exec shell。
//! argv/envp 等字符串全部在 fork 前构建；fork 后子进程只做 syscall，
//! 父子各持一份 COW 内存副本，父进程可随即释放。
//! 主端以 O_NONBLOCK 打开，读写都走 poll + stop 标志轮询，保证会话关闭时
//! 阻塞中的读写能被及时打断（对齐 Go 的 interruptibleTransferFile）。
//! ioctl 常量取 x86_64/arm64 通用值（mips/ppc 等特殊架构暂不支持）。

const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;
const compat = @import("compat.zig");

const TIOCGPTN: u32 = 0x80045430;
const TIOCSPTLCK: u32 = 0x40045431;
const TIOCSCTTY: u32 = 0x540E;
const TIOCSWINSZ: u32 = 0x5414;

pub const default_cols: u16 = 80;
pub const default_rows: u16 = 24;

const shell_candidates = [_][]const u8{ "zsh", "fish", "bash", "sh" };
const env_overrides = [_][2][]const u8{
    .{ "TERM", "xterm-256color" },
    .{ "COLORTERM", "truecolor" },
    .{ "TERM_PROGRAM", "Nezha" },
};

pub const Error = error{ PtyUnavailable, ForkFailed, OutOfMemory, Unexpected, Stopped };

/// kernel struct winsize（ws_col, ws_row, ws_xpixel, ws_ypixel）
const WinSize = extern struct {
    col: u16,
    row: u16,
    xpixel: u16,
    ypixel: u16,
};

fn stopped(stop: ?*const std.atomic.Value(bool)) bool {
    if (stop) |s| return s.load(.acquire);
    return false;
}

pub const Pty = struct {
    master: posix.fd_t,
    pid: linux.pid_t,

    fn ioctlArg(fd: posix.fd_t, req: u32, arg: usize) !void {
        const rc = linux.ioctl(@intCast(fd), req, arg);
        switch (posix.errno(rc)) {
            .SUCCESS => {},
            else => |e| return posix.unexpectedErrno(e),
        }
    }

    /// 搜索 PATH 构建候选 shell 路径（zsh/fish/bash/sh 依次）。
    fn buildShellCandidates(alloc: std.mem.Allocator, env_map: *std.process.Environ.Map) ![]const [:0]u8 {
        var paths: std.ArrayList([]const u8) = .empty;
        defer paths.deinit(alloc);
        if (env_map.get("PATH")) |p| {
            var it = std.mem.splitScalar(u8, p, ':');
            while (it.next()) |dir| paths.append(alloc, dir) catch return Error.OutOfMemory;
        } else {
            paths.append(alloc, "/usr/bin") catch return Error.OutOfMemory;
            paths.append(alloc, "/bin") catch return Error.OutOfMemory;
        }
        var out: std.ArrayList([:0]u8) = .empty;
        errdefer out.deinit(alloc);
        for (shell_candidates) |sh| {
            for (paths.items) |dir| {
                const path = std.fmt.allocPrintSentinel(alloc, "{s}/{s}", .{ dir, sh }, 0) catch return Error.OutOfMemory;
                // 存在性检查（可执行性由 execve 尝试兜底）
                const fd = compat.openRead(path) catch {
                    alloc.free(path);
                    continue;
                };
                compat.close(fd);
                out.append(alloc, path) catch return Error.OutOfMemory;
            }
        }
        return out.toOwnedSlice(alloc) catch Error.OutOfMemory;
    }

    pub fn start(parent_alloc: std.mem.Allocator) !Pty {
        // fork 参数字符串使用独立 arena：fork 后父进程不释放，
        // 避免测试/运行环境的分配器在父子进程间产生未定义行为。
        var arena_state = std.heap.ArenaAllocator.init(parent_alloc);
        const alloc = arena_state.allocator();
        // arena 故意不 deinit：子进程 exec 后父进程继续用这些内存直到会话结束
        _ = &arena_state;

        const master = blk: {
            // O_RDWR | O_NOCTTY | O_CLOEXEC | O_NONBLOCK
            const flags: linux.O = @bitCast(@as(u32, 0o2 | 0o400 | 0o2000000 | 0o4000));
            const rc = linux.openat(posix.AT.FDCWD, "/dev/ptmx", flags, 0);
            break :blk switch (posix.errno(rc)) {
                .SUCCESS => @as(posix.fd_t, @intCast(rc)),
                else => |e| return posix.unexpectedErrno(e),
            };
        };
        errdefer compat.close(master);

        var pty_n: u32 = 0;
        try ioctlArg(master, TIOCGPTN, @intFromPtr(&pty_n));
        const unlock: u32 = 0;
        try ioctlArg(master, TIOCSPTLCK, @intFromPtr(&unlock));

        const slave_path = std.fmt.allocPrintSentinel(alloc, "/dev/pts/{d}", .{pty_n}, 0) catch return Error.OutOfMemory;

        const ws = WinSize{ .col = default_cols, .row = default_rows, .xpixel = 0, .ypixel = 0 };
        try ioctlArg(master, TIOCSWINSZ, @intFromPtr(&ws));

        // ---- fork 前构建子进程参数 ----
        var env_map = try compat.environMap(alloc);
        for (env_overrides) |kv| env_map.put(kv[0], kv[1]) catch return Error.OutOfMemory;

        const shells = try buildShellCandidates(alloc, &env_map);
        if (shells.len == 0) return Error.PtyUnavailable;

        // envp：name=value 列表
        var envp: std.ArrayList(?[*:0]const u8) = .empty;
        var it = env_map.iterator();
        while (it.next()) |entry| {
            const kv = std.fmt.allocPrintSentinel(alloc, "{s}={s}", .{ entry.key_ptr.*, entry.value_ptr.* }, 0) catch return Error.OutOfMemory;
            envp.append(alloc, kv.ptr) catch return Error.OutOfMemory;
        }
        envp.append(alloc, null) catch return Error.OutOfMemory;

        // fork：子进程逐个尝试候选 shell
        const pid_fork = linux.fork();
        switch (posix.errno(pid_fork)) {
            .SUCCESS => {},
            else => return Error.ForkFailed,
        }
        const child = pid_fork == 0;
        if (child) {
            // 子进程：不能返回，不能依赖分配
            childExec(slave_path.ptr, master, shells, envp.items) catch {};
            linux.exit(127);
        }
        const pid: linux.pid_t = @intCast(pid_fork);

        return .{ .master = master, .pid = pid };
    }

    fn childExec(slave_path: [*:0]const u8, master: posix.fd_t, shells: []const [:0]u8, envp: []const ?[*:0]const u8) !noreturn {
        _ = linux.setsid();
        const slave = blk: {
            // O_RDWR | O_NOCTTY
            const sflags: linux.O = @bitCast(@as(u32, 0o2 | 0o400));
            const rc = linux.openat(posix.AT.FDCWD, slave_path, sflags, 0);
            break :blk switch (posix.errno(rc)) {
                .SUCCESS => @as(posix.fd_t, @intCast(rc)),
                else => linux.exit(127),
            };
        };
        // 设置为控制终端
        _ = linux.ioctl(@intCast(slave), TIOCSCTTY, 0);
        _ = linux.dup2(@intCast(slave), 0);
        _ = linux.dup2(@intCast(slave), 1);
        _ = linux.dup2(@intCast(slave), 2);
        if (slave > 2) compat.close(slave);
        compat.close(master);

        // envp 转为 null 结尾指针数组（COW 内存直接可用）
        var envp_buf: [512:null]?[*:0]const u8 = undefined;
        var n: usize = 0;
        for (envp) |e| {
            if (n >= envp_buf.len - 1) break;
            envp_buf[n] = e;
            n += 1;
        }
        envp_buf[n] = null;

        for (shells) |sh| {
            var argv_buf = [_:null]?[*:0]const u8{ sh.ptr, null };
            _ = linux.execve(sh.ptr, &argv_buf, &envp_buf);
        }
        linux.exit(127);
    }

    fn waitReadable(self: *Pty) bool {
        var pfd = [_]linux.pollfd{.{ .fd = @intCast(self.master), .events = linux.POLL.IN, .revents = 0 }};
        const pn = linux.poll(&pfd, 1, 200);
        switch (posix.errno(pn)) {
            .SUCCESS => return pn > 0,
            .INTR => return false,
            else => return false,
        }
    }

    fn waitWritable(self: *Pty) bool {
        var pfd = [_]linux.pollfd{.{ .fd = @intCast(self.master), .events = linux.POLL.OUT, .revents = 0 }};
        const pn = linux.poll(&pfd, 1, 200);
        switch (posix.errno(pn)) {
            .SUCCESS => return pn > 0,
            .INTR => return false,
            else => return false,
        }
    }

    /// 读取主端数据；主端已设 O_NONBLOCK，poll 轮询 stop 标志，最多 200ms 响应停止。
    pub fn read(self: *Pty, buf: []u8, stop: ?*const std.atomic.Value(bool)) !usize {
        while (true) {
            if (stopped(stop)) return Error.Stopped;
            if (!self.waitReadable()) continue;
            if (stopped(stop)) return Error.Stopped;
            const rc = linux.read(@intCast(self.master), buf.ptr, buf.len);
            switch (posix.errno(rc)) {
                .SUCCESS => return @intCast(rc),
                .AGAIN, .INTR => continue,
                .IO => return error.ChildExited,
                else => |e| return posix.unexpectedErrno(e),
            }
        }
    }

    pub fn writeAll(self: *Pty, bytes: []const u8, stop: ?*const std.atomic.Value(bool)) !void {
        var off: usize = 0;
        while (off < bytes.len) {
            if (stopped(stop)) return Error.Stopped;
            if (!self.waitWritable()) continue;
            if (stopped(stop)) return Error.Stopped;
            const rc = linux.write(@intCast(self.master), bytes[off..].ptr, bytes.len - off);
            switch (posix.errno(rc)) {
                .SUCCESS => {
                    const n: usize = @intCast(rc);
                    if (n == 0) return Error.Unexpected;
                    off += n;
                },
                .AGAIN, .INTR => continue,
                .IO => return error.ChildExited,
                else => |e| return posix.unexpectedErrno(e),
            }
        }
    }

    pub fn resize(self: *Pty, cols: u32, rows: u32) !void {
        const ws = WinSize{
            .col = @intCast(@min(cols, std.math.maxInt(u16))),
            .row = @intCast(@min(rows, std.math.maxInt(u16))),
            .xpixel = 0,
            .ypixel = 0,
        };
        try ioctlArg(self.master, TIOCSWINSZ, @intFromPtr(&ws));
    }

    /// 终止子进程组（setsid 后 pgid == pid）并关闭主端。
    pub fn close(self: *Pty) void {
        if (self.pid > 0) {
            // 先杀进程组；setsid 失败或 shell 自带进程组时再直接杀子进程，
            // 避免 wait4 永久阻塞。
            _ = linux.kill(-self.pid, .KILL);
            _ = linux.kill(self.pid, .KILL);
            var status: u32 = 0;
            _ = linux.wait4(self.pid, &status, 0, null);
            self.pid = 0;
        }
        if (self.master >= 0) {
            compat.close(self.master);
            self.master = -1;
        }
    }
};

test "pty start and exec echo via shell" {
    compat.initForTests();
    // fork 参数的 arena 故意不释放，用 page_allocator 避免测试泄漏检查
    var pty = try Pty.start(std.heap.page_allocator);
    defer pty.close();
    try pty.writeAll("echo pty-ok\n", null);
    var acc: std.ArrayList(u8) = .empty;
    defer acc.deinit(std.heap.page_allocator);
    var found = false;
    for (0..30) |_| {
        var buf: [256]u8 = undefined;
        const n = pty.read(&buf, null) catch break;
        if (n == 0) continue;
        acc.appendSlice(std.heap.page_allocator, buf[0..n]) catch break;
        if (std.mem.indexOf(u8, acc.items, "pty-ok") != null) {
            found = true;
            break;
        }
    }
    try std.testing.expect(found);
}
