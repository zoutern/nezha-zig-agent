//! 自更新（对齐 Go agent doSelfUpdate + go-github-selfupdate 行为）：
//! 1. 更新源选择：use_gitee_to_upgrade / use_atomgit_to_upgrade 强制指定；
//!    否则 GeoIP 国家码为 cn 时随机选 Gitee/AtomGit 镜像，其余走 GitHub。
//! 2. 拉取 latest release（semver），匹配 `nezha-agent_{os}_{arch}.zip` 资产。
//! 3. 当前版本低于 latest 时下载 → 解压 → 取出 nezha-agent 二进制 →
//!    原子替换（写临时文件 + rename）自身可执行文件路径。
//! 4. /tmp 下 stat 文件协调同主机多实例并发更新。
//! 5. 返回 true 表示进程应退出（exit 1，服务管理器重启后进入新版本）。

const std = @import("std");
const compat = @import("compat.zig");
const config_mod = @import("config.zig");
const http = @import("http.zig");
const logger = @import("log.zig");

pub const binary_name = "nezha-agent";

const tmp_dir_name = "/tmp/nezha-agent-zig";

const github_api = "https://api.github.com/repos/nezhahq/agent/releases/latest";
const gitee_api = "https://gitee.com/api/v5/repos/naibahq/agent/releases/latest";
const atomgit_api = "https://api.atomgit.com/api/v5/repos/naiba/nezha-agent/releases/latest";

pub const Source = enum { github, gitee, atomgit };

pub const max_download_bytes = 256 * 1024 * 1024;

/// 更新检查间隔（分钟）——Go agent 的 minUpdateInterval/maxUpdateInterval
pub const min_update_interval_min: u64 = 1440;
pub const max_update_interval_min: u64 = 2880;

// ---------------------------------------------------------------------------
// semver

pub const Semver = struct {
    major: u32 = 0,
    minor: u32 = 0,
    patch: u32 = 0,

    pub fn less(a: Semver, b: Semver) bool {
        if (a.major != b.major) return a.major < b.major;
        if (a.minor != b.minor) return a.minor < b.minor;
        return a.patch < b.patch;
    }
};

/// 解析 "v0.20.5" / "0.20.5-beta.1" / "agent-1.2.3" 中的 x.y.z。
pub fn parseSemver(s: []const u8) ?Semver {
    // 跳过数字前的非数字前缀（Go 用正则 \d+\.\d+\.\d+ 搜索）
    var start: usize = 0;
    while (start < s.len and !std.ascii.isDigit(s[start])) start += 1;
    if (start >= s.len) return null;
    var rest = s[start..];
    // 取到第一个非 "x.y.z" 字符为止
    var end: usize = 0;
    while (end < rest.len and (std.ascii.isDigit(rest[end]) or rest[end] == '.')) end += 1;
    rest = rest[0..end];
    var it = std.mem.splitScalar(u8, rest, '.');
    var v = Semver{};
    v.major = std.fmt.parseInt(u32, it.next() orelse return null, 10) catch return null;
    v.minor = std.fmt.parseInt(u32, it.next() orelse return null, 10) catch return null;
    v.patch = std.fmt.parseInt(u32, it.next() orelse return null, 10) catch return null;
    return v;
}

// ---------------------------------------------------------------------------
// 更新源

pub fn pickSource(cfg: *const config_mod.Config, country_code: []const u8, rand_bits: u64) Source {
    if (cfg.use_gitee_to_upgrade) return .gitee;
    if (cfg.use_atomgit_to_upgrade) return .atomgit;
    if (std.ascii.eqlIgnoreCase(country_code, "cn")) {
        return if (rand_bits & 1 == 0) .gitee else .atomgit;
    }
    return .github;
}

pub fn sourceApiUrl(src: Source) []const u8 {
    return switch (src) {
        .github => github_api,
        .gitee => gitee_api,
        .atomgit => atomgit_api,
    };
}

/// AtomGit 的资产下载地址需要重写（对齐 Go update_atomgit.go rewriteAtomGitDownloadURL）：
/// in:  https://api.atomgit.com/{owner}/{repo}/releases/download/{tag}/{file}
/// out: https://api.atomgit.com/api/v5/repos/{owner}/{repo}/releases/{tag}/attach_files/{file}/download
pub fn rewriteAtomGitUrl(alloc: std.mem.Allocator, url: []const u8) ![]const u8 {
    const marker = "/releases/download/";
    const idx = std.mem.indexOf(u8, url, marker) orelse return url;
    if (!std.mem.startsWith(u8, url, "https://api.atomgit.com/")) return url;
    const prefix = url[0..idx]; // https://api.atomgit.com/{owner}/{repo}
    // prefix 去掉 "https://api.atomgit.com/" 得 owner/repo
    const host = "https://api.atomgit.com/";
    if (!std.mem.startsWith(u8, prefix, host)) return url;
    const owner_repo = prefix[host.len..];
    const rest = url[idx + marker.len ..]; // {tag}/{file}
    const slash = std.mem.indexOfScalar(u8, rest, '/') orelse return url;
    const tag = rest[0..slash];
    const file = rest[slash + 1 ..];
    return std.fmt.allocPrint(alloc, "https://api.atomgit.com/api/v5/repos/{s}/releases/{s}/attach_files/{s}/download", .{ owner_repo, tag, file });
}

// ---------------------------------------------------------------------------
// release JSON

pub const ReleaseAsset = struct {
    name: []const u8 = "",
    browser_download_url: []const u8 = "",
};

pub const ReleaseInfo = struct {
    tag_name: []const u8 = "",
    draft: bool = false,
    prerelease: bool = false,
    assets: []const ReleaseAsset = &.{},
};

/// 在 release 资产里找 `nezha-agent_{os}_{arch}.zip`（同 Go 的 suffix 候选逻辑，
/// 官方发版只出 zip；tar.gz 等其余格式不支持时返回 null）。
pub fn findAsset(rel: *const ReleaseInfo, goos: []const u8, arch: []const u8) ?*const ReleaseAsset {
    const seps = [_][]const u8{ "_", "-" };
    for (seps) |sep| {
        var suffix_buf: [64]u8 = undefined;
        const suffix = std.fmt.bufPrint(&suffix_buf, "{s}{s}{s}.zip", .{ goos, sep, arch }) catch continue;
        for (rel.assets) |*asset| {
            if (asset.name.len == 0) continue;
            if (std.mem.indexOf(u8, asset.name, binary_name) == null) continue;
            if (std.mem.endsWith(u8, asset.name, suffix)) return asset;
        }
    }
    return null;
}

fn parseReleaseJson(alloc: std.mem.Allocator, body: []const u8) ?std.json.Parsed(ReleaseInfo) {
    // 返回 Parsed 以保持所有权（内部分配的字符串切片在 deinit 前有效）
    return std.json.parseFromSlice(ReleaseInfo, alloc, body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    }) catch null;
}

// ---------------------------------------------------------------------------
// 对外入口

pub const CheckResult = struct {
    /// true：进程应退出（已更新 / 等待其他实例完成更新）
    exit: bool = false,
    /// 最新版本号（诊断用）
    latest_version: Semver = .{},
    message: [256]u8 = undefined,
    message_len: usize = 0,

    pub fn messageSlice(self: *const CheckResult) []const u8 {
        return self.message[0..self.message_len];
    }
};

/// 执行一次更新检查（force=true 跳过本地版本与 exe 版本一致性检查，
/// 对齐 Go doSelfUpdate(useLocalVersion=false)）。
/// 返回 exit=true 时调用方应立即 exit(1)。
pub fn checkAndApply(
    alloc: std.mem.Allocator,
    cfg: *const config_mod.Config,
    current_version: []const u8,
    country_code: []const u8,
) CheckResult {
    var res = CheckResult{};
    checkAndApplyInner(alloc, cfg, current_version, country_code, &res) catch |err| {
        const msg = std.fmt.bufPrint(&res.message, "更新失败: {s}", .{@errorName(err)}) catch "update failed";
        res.message_len = msg.len;
        logger.log("{s}", .{msg});
    };
    return res;
}

fn checkAndApplyInner(
    alloc: std.mem.Allocator,
    cfg: *const config_mod.Config,
    current_version: []const u8,
    country_code: []const u8,
    res: *CheckResult,
) !void {
    const cur = parseSemver(current_version) orelse {
        const msg = std.fmt.bufPrint(&res.message, "failed to parse current version string: {s}", .{current_version}) catch @as([]const u8, "bad version");
        res.message_len = msg.len;
        logger.log("{s}", .{res.messageSlice()});
        return;
    };

    // stat 文件协调：存在则等待其他实例完成更新；成功创建后必须在返回前删除
    const exe_path = try std.process.executablePathAlloc(compat.io(), alloc);
    const stat = try acquireStatFile(alloc, exe_path);
    defer std.Io.Dir.deleteFileAbsolute(compat.io(), stat.path) catch {};
    if (stat.waited) {
        // 等到了其他实例完成更新：退出让服务管理器重启后重新检查
        res.exit = true;
        return;
    }

    const rand_bits = blk: {
        var b: [8]u8 = undefined;
        compat.io().random(&b);
        break :blk std.mem.readInt(u64, &b, .little);
    };
    const src = pickSource(cfg, country_code, rand_bits);
    const api_url = sourceApiUrl(src);
    logger.log("检查更新: {d}.{d}.{d} (source: {s})", .{ cur.major, cur.minor, cur.patch, @tagName(src) });

    const resp = try http.getRedirect(alloc, api_url, false, 30_000, 8 * 1024 * 1024, 3);
    defer resp.deinit(alloc);
    if (resp.status < 200 or resp.status > 299) {
        logger.log("更新失败: release api status {d}", .{resp.status});
        return;
    }

    const rel = parseReleaseJson(alloc, resp.body) orelse return error.BadReleaseJson;
    defer rel.deinit();
    if (rel.value.draft or rel.value.prerelease) {
        logger.log("更新失败: latest release 是 draft/prerelease", .{});
        return;
    }
    const latest = parseSemver(rel.value.tag_name) orelse return error.BadReleaseTag;
    res.latest_version = latest;

    if (!cur.less(latest)) {
        logger.log("已是最新版本 {s}", .{rel.value.tag_name});
        return;
    }

    const goarch = currentGoArch();
    const asset = findAsset(&rel.value, "linux", goarch) orelse {
        logger.log("更新失败: release {s} 无 linux/{s} 资产", .{ rel.value.tag_name, goarch });
        return;
    };

    var asset_url = asset.browser_download_url;
    if (src == .atomgit) {
        asset_url = try rewriteAtomGitUrl(alloc, asset_url);
    }
    logger.log("下载更新: {s}", .{asset_url});

    // 下载（GitHub/Gitee 资产会 302 跳转到 CDN，跟随重定向；对齐 Go 下载客户端行为）
    const bin_resp = try http.getRedirect(alloc, asset_url, false, 120_000, max_download_bytes, 5);
    defer bin_resp.deinit(alloc);
    if (bin_resp.status < 200 or bin_resp.status > 299) {
        logger.log("更新失败: 资产下载 status {d}", .{bin_resp.status});
        return;
    }
    if (bin_resp.body.len < 1024) return error.AssetTooSmall;

    // 写临时 zip → 解压 → 找到二进制 → 替换自身
    const io = compat.io();
    std.Io.Dir.createDirAbsolute(io, tmp_dir_name, std.Io.File.Permissions.fromMode(0o755)) catch {};
    const zip_path = try std.fmt.allocPrint(alloc, "{s}/update.zip", .{tmp_dir_name});
    {
        const f = try std.Io.Dir.createFileAbsolute(io, zip_path, .{ .truncate = true });
        defer f.close(io);
        f.writePositionalAll(io, bin_resp.body, 0) catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            return error.WriteFailed;
        };
    }
    defer {
        std.Io.Dir.cwd().deleteTree(io, tmp_dir_name) catch {};
    }

    const extract_sub = try std.fmt.allocPrint(alloc, "{s}/extract", .{tmp_dir_name});
    std.Io.Dir.createDirAbsolute(io, extract_sub, std.Io.File.Permissions.fromMode(0o755)) catch {};
    {
        const zip_file = try std.Io.Dir.openFileAbsolute(io, zip_path, .{});
        defer zip_file.close(io);
        var zip_buf: [64 * 1024]u8 = undefined;
        var fr = zip_file.reader(io, &zip_buf);
        var dest_dir = try std.Io.Dir.openDirAbsolute(io, extract_sub, .{});
        defer dest_dir.close(io);
        try std.zip.extract(dest_dir, &fr, .{});
    }

    // 在解压目录中找 nezha-agent（对齐 Go BinaryName）
    const extracted_bin = try findExtractedBinary(alloc, extract_sub);

    // 替换自身：<exe_dir>/.nezha-agent-zig.new -> rename 覆盖 exe 路径
    const exe_dir = std.fs.path.dirname(exe_path) orelse return error.NoExeDir;
    const new_path = try std.fmt.allocPrint(alloc, "{s}/.nezha-agent-zig.new", .{exe_dir});
    {
        const src_f = try std.Io.Dir.openFileAbsolute(io, extracted_bin, .{});
        defer src_f.close(io);
        const dst_f = try std.Io.Dir.createFileAbsolute(io, new_path, .{ .truncate = true });
        defer dst_f.close(io);
        var buf: [64 * 1024]u8 = undefined;
        var off: u64 = 0;
        while (true) {
            const n = src_f.readPositionalAll(io, &buf, off) catch break;
            if (n == 0) break;
            dst_f.writePositionalAll(io, buf[0..n], off) catch return error.WriteFailed;
            off += n;
        }
        try dst_f.setPermissions(io, std.Io.File.Permissions.fromMode(0o755));
    }
    try std.Io.Dir.renameAbsolute(new_path, exe_path, io);

    res.exit = true;
    const msg = std.fmt.bufPrint(&res.message, "已经更新至: {s}, 正在结束进程", .{rel.value.tag_name}) catch "updated";
    res.message_len = msg.len;
    logger.log("{s}", .{msg});
}

fn findExtractedBinary(alloc: std.mem.Allocator, extract_sub: []const u8) ![]const u8 {
    const io = compat.io();
    var dir = try std.Io.Dir.openDirAbsolute(io, extract_sub, .{ .iterate = true });
    defer dir.close(io);
    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        switch (entry.kind) {
            .file, .sym_link => {
                if (std.mem.eql(u8, entry.name, binary_name)) {
                    return std.fmt.allocPrint(alloc, "{s}/{s}", .{ extract_sub, entry.name });
                }
            },
            else => {},
        }
    }
    return error.BinaryNotFound;
}

fn currentGoArch() []const u8 {
    const machine = std.posix.uname().machine;
    const arch = std.mem.sliceTo(&machine, 0);
    if (std.mem.eql(u8, arch, "x86_64")) return "amd64";
    if (std.mem.eql(u8, arch, "aarch64")) return "arm64";
    if (std.mem.startsWith(u8, arch, "armv7") or std.mem.startsWith(u8, arch, "armv6")) return "arm";
    if (std.mem.eql(u8, arch, "i686") or std.mem.eql(u8, arch, "i386")) return "386";
    if (std.mem.eql(u8, arch, "riscv64")) return "riscv64";
    if (std.mem.eql(u8, arch, "loongarch64")) return "loong64";
    if (std.mem.eql(u8, arch, "s390x")) return "s390x";
    return arch;
}

// ---------------------------------------------------------------------------
// stat 文件协调（简化版 Go fsnotifyx.ExitOnDeleteFile：轮询代替 inotify）

fn statFilePath(alloc: std.mem.Allocator, exe_path: []const u8) ![]const u8 {
    var digest: [16]u8 = undefined;
    std.crypto.hash.Md5.hash(exe_path, &digest, .{});
    var hex: [32]u8 = undefined;
    const digits = "0123456789abcdef";
    for (digest, 0..) |b, i| {
        hex[i * 2] = digits[b >> 4];
        hex[i * 2 + 1] = digits[b & 0xf];
    }
    return std.fmt.allocPrint(alloc, "{s}/agent-{s}.stat", .{ tmp_dir_name, hex[0..7] });
}

const StatFile = struct {
    path: []const u8,
    /// true：此前已有其他实例持锁，等待其完成更新后应退出重查
    waited: bool,
};

/// 创建 /tmp stat 文件协调同主机多实例并发更新（简化版 Go fsnotifyx 逻辑）。
/// 返回的 path 必须由调用者在更新流程结束时删除。
fn acquireStatFile(alloc: std.mem.Allocator, exe_path: []const u8) !StatFile {
    const io = compat.io();
    std.Io.Dir.createDirAbsolute(io, tmp_dir_name, std.Io.File.Permissions.fromMode(0o755)) catch {};
    const stat_path = try statFilePath(alloc, exe_path);

    if (std.Io.Dir.accessAbsolute(io, stat_path, .{})) {
        logger.log("found self-update stat file, waiting for another process to finish update...", .{});
        // 最多等 10 分钟（轮询 5s），超时则删除陈旧 stat 文件
        var waited: u64 = 0;
        while (waited < 10 * 60) : (waited += 5) {
            compat.sleep(5 * compat.ns_per_s);
            if (std.Io.Dir.accessAbsolute(io, stat_path, .{})) |_| {} else |_| {
                return .{ .path = stat_path, .waited = true };
            }
        }
        std.Io.Dir.deleteFileAbsolute(io, stat_path) catch {};
        return .{ .path = stat_path, .waited = true };
    } else |_| {}

    // 创建 stat 文件（O_EXCL 语义由 exclusive 提供）
    _ = std.Io.Dir.createFileAbsolute(io, stat_path, .{ .exclusive = true }) catch |err| {
        logger.log("failed to create self-update stat file: {s}", .{@errorName(err)});
        // 创建失败不阻塞更新流程：返回空路径（删除时 no-op）
        return .{ .path = "", .waited = false };
    };
    return .{ .path = stat_path, .waited = false };
}

// ---------------------------------------------------------------------------
// 测试

const testing = std.testing;

test "parse semver variants" {
    const v1 = parseSemver("v2.3.5").?;
    try testing.expectEqual(@as(u32, 2), v1.major);
    try testing.expectEqual(@as(u32, 3), v1.minor);
    try testing.expectEqual(@as(u32, 5), v1.patch);
    const v2 = parseSemver("agent-1.2.3-beta").?;
    try testing.expectEqual(@as(u32, 1), v2.major);
    try testing.expectEqual(@as(u32, 2), v2.minor);
    try testing.expectEqual(@as(u32, 3), v2.patch);
    try testing.expect(parseSemver("no-version") == null);
    try testing.expect(parseSemver("v0.20.0").?.less(parseSemver("v0.20.5").?));
    try testing.expect(!parseSemver("v2.3.5").?.less(parseSemver("v0.99.9").?));
}

test "find asset by os/arch suffix" {
    var assets = [_]ReleaseAsset{
        .{ .name = "checksums.txt", .browser_download_url = "https://x/c" },
        .{ .name = "nezha-agent_linux_amd64.zip", .browser_download_url = "https://x/amd64" },
        .{ .name = "nezha-agent_linux_arm64.zip", .browser_download_url = "https://x/arm64" },
    };
    var rel = ReleaseInfo{ .tag_name = "v2.3.5", .assets = &assets };
    const a = findAsset(&rel, "linux", "amd64").?;
    try testing.expectEqualStrings("nezha-agent_linux_amd64.zip", a.name);
    const b = findAsset(&rel, "linux", "arm64").?;
    try testing.expectEqualStrings("https://x/arm64", b.browser_download_url);
    try testing.expect(findAsset(&rel, "linux", "mips") == null);
}

test "pick source priority" {
    var cfg = config_mod.Config{};
    try testing.expectEqual(Source.github, pickSource(&cfg, "", 0));
    try testing.expectEqual(Source.github, pickSource(&cfg, "us", 1));
    try testing.expectEqual(Source.gitee, pickSource(&cfg, "cn", 0));
    try testing.expectEqual(Source.atomgit, pickSource(&cfg, "cn", 1));
    cfg.use_gitee_to_upgrade = true;
    try testing.expectEqual(Source.gitee, pickSource(&cfg, "us", 0));
    cfg.use_gitee_to_upgrade = false;
    cfg.use_atomgit_to_upgrade = true;
    try testing.expectEqual(Source.atomgit, pickSource(&cfg, "us", 0));
}

test "rewrite atomgit download url" {
    const alloc = testing.allocator;
    const in = "https://api.atomgit.com/naiba/nezha-agent/releases/download/v2.3.5/nezha-agent_linux_amd64.zip";
    const out = try rewriteAtomGitUrl(alloc, in);
    defer alloc.free(@constCast(out));
    try testing.expectEqualStrings(
        "https://api.atomgit.com/api/v5/repos/naiba/nezha-agent/releases/v2.3.5/attach_files/nezha-agent_linux_amd64.zip/download",
        out,
    );
    // 非 atomgit 地址原样返回（返回的是入参切片，不分配，无需释放）
    const github_url = "https://github.com/nezhahq/agent/releases/download/v2.3.5/x.zip";
    const unchanged = try rewriteAtomGitUrl(alloc, github_url);
    try testing.expectEqualStrings(github_url, unchanged);
}

// 手动端到端验证（需真实发版 zip）：
//   curl -sL -o /tmp/zig-e2e/update.zip https://github.com/nezhahq/agent/releases/download/v2.3.5/nezha-agent_linux_amd64.zip
//   zig test src/update.zig
test "e2e extract real release zip (file-gated)" {
    compat.initForTests();
    const alloc = std.heap.page_allocator;
    const io = compat.io();
    const work = "/tmp/zig-e2e";
    // 仅当真实发版 zip 存在时执行，否则跳过
    _ = std.Io.Dir.accessAbsolute(io, work ++ "/update.zip", .{}) catch return error.SkipZigTest;
    std.Io.Dir.cwd().deleteTree(io, work ++ "/extract") catch {};
    defer std.Io.Dir.cwd().deleteTree(io, work ++ "/extract") catch {};
    std.Io.Dir.createDirAbsolute(io, work ++ "/extract", std.Io.File.Permissions.fromMode(0o755)) catch {};

    const zip_file = try std.Io.Dir.openFileAbsolute(io, work ++ "/update.zip", .{});
    defer zip_file.close(io);
    var zip_buf: [64 * 1024]u8 = undefined;
    var fr = zip_file.reader(io, &zip_buf);
    var dest_dir = try std.Io.Dir.openDirAbsolute(io, work ++ "/extract", .{ .iterate = true });
    defer dest_dir.close(io);
    try std.zip.extract(dest_dir, &fr, .{});

    const bin = try findExtractedBinary(alloc, work ++ "/extract");
    defer alloc.free(@constCast(bin));
    const f = try std.Io.Dir.openFileAbsolute(io, bin, .{});
    defer f.close(io);
    const size = try f.length(io);
    try testing.expect(size > 1024 * 1024); // 真实 nezha-agent 约 7MB

    // 验证替换自身的关键步骤：写 .new → chmod 755 → rename 覆盖已有文件
    const target = work ++ "/fake-exe";
    const new_path = work ++ "/.fake-exe.new";
    {
        const dst = try std.Io.Dir.createFileAbsolute(io, target, .{ .truncate = true });
        defer dst.close(io);
        dst.writePositionalAll(io, "old", 0) catch {};
    }
    {
        const src_f = try std.Io.Dir.openFileAbsolute(io, bin, .{});
        defer src_f.close(io);
        const dst_f = try std.Io.Dir.createFileAbsolute(io, new_path, .{ .truncate = true });
        defer dst_f.close(io);
        var buf: [64 * 1024]u8 = undefined;
        var off: u64 = 0;
        while (true) {
            const n = src_f.readPositionalAll(io, &buf, off) catch break;
            if (n == 0) break;
            dst_f.writePositionalAll(io, buf[0..n], off) catch return error.WriteFailed;
            off += n;
        }
        try dst_f.setPermissions(io, std.Io.File.Permissions.fromMode(0o755));
    }
    try std.Io.Dir.renameAbsolute(new_path, target, io);
    const replaced = try std.Io.Dir.openFileAbsolute(io, target, .{});
    defer replaced.close(io);
    const st = try replaced.stat(io);
    try testing.expect(st.size == size);
}
