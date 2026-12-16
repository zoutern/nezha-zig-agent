//! 自更新（对齐 Go agent doSelfUpdate 行为，更新源为本仓库 GitHub Releases）：
//! 1. 更新源固定为 github.com/zoutern/nezha-zig-agent 的 latest release；
//!    `use_gitee_to_upgrade` / `use_atomgit_to_upgrade` 仅为兼容 Go agent 配置字段保留。
//! 2. 拉取 latest release（semver），按当前架构匹配 `nezha-agent-zig-linux-{amd64,arm64,armv7}`。
//! 3. 下载资产后使用同 release 的 SHA256SUMS 校验 sha256，并检查 ELF 魔数。
//! 4. 当前版本低于 latest 时写临时文件 + chmod 755 + rename 原子替换自身。
//! 5. /tmp 下 stat 文件协调同主机多实例并发更新。
//! 6. 返回 exit=true 表示进程应退出（exit 1，服务管理器重启后进入新版本）。

const std = @import("std");
const compat = @import("compat.zig");
const http = @import("http.zig");
const logger = @import("log.zig");

pub const binary_name = "nezha-agent-zig";

const tmp_dir_name = "/tmp/nezha-agent-zig";

pub const repo = "zoutern/nezha-zig-agent";
const github_api = "https://api.github.com/repos/" ++ repo ++ "/releases/latest";
pub const checksum_asset_name = "SHA256SUMS";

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
    /// 预发布标识非空（如 -beta.1）：semver 语义下预发布版本低于同 x.y.z 正式版
    prerelease: bool = false,

    pub fn less(a: Semver, b: Semver) bool {
        if (a.major != b.major) return a.major < b.major;
        if (a.minor != b.minor) return a.minor < b.minor;
        if (a.patch != b.patch) return a.patch < b.patch;
        // 同为 x.y.z：预发布 < 正式版
        if (a.prerelease != b.prerelease) return a.prerelease;
        return false;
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
    // 预发布后缀：紧跟在 x.y.z 之后的 '-'（如 0.20.5-beta.1）
    const tail = s[start + end ..];
    var it = std.mem.splitScalar(u8, rest, '.');
    var v = Semver{};
    v.major = std.fmt.parseInt(u32, it.next() orelse return null, 10) catch return null;
    v.minor = std.fmt.parseInt(u32, it.next() orelse return null, 10) catch return null;
    v.patch = std.fmt.parseInt(u32, it.next() orelse return null, 10) catch return null;
    if (tail.len > 0 and tail[0] == '-') v.prerelease = true;
    return v;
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

/// 按架构找本仓库发布的原始二进制资产：`nezha-agent-zig-linux-{arch}`。
pub fn findAsset(rel: *const ReleaseInfo, arch: []const u8) ?*const ReleaseAsset {
    var name_buf: [128]u8 = undefined;
    const wanted = std.fmt.bufPrint(&name_buf, "{s}-linux-{s}", .{ binary_name, arch }) catch return null;
    for (rel.assets) |*asset| {
        if (asset.name.len == 0) continue;
        if (std.mem.eql(u8, asset.name, wanted)) return asset;
    }
    return null;
}

pub fn findAssetByName(rel: *const ReleaseInfo, name: []const u8) ?*const ReleaseAsset {
    for (rel.assets) |*asset| {
        if (std.mem.eql(u8, asset.name, name)) return asset;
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
// SHA256SUMS 校验

/// 从 SHA256SUMS 文本中找到 filename 对应的 sha256（小写 64 位十六进制）。
/// 行格式：`<sha256>  <filename>`（兼容 `*filename` 二进制标记）。
pub fn findChecksum(sums: []const u8, filename: []const u8) ?[64]u8 {
    var lines = std.mem.splitScalar(u8, sums, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        var it = std.mem.tokenizeAny(u8, line, " \t");
        const hash = it.next() orelse continue;
        var name = it.next() orelse continue;
        if (name.len > 0 and name[0] == '*') name = name[1..];
        if (!std.mem.eql(u8, name, filename)) continue;
        if (hash.len != 64) return null;
        var out: [64]u8 = undefined;
        for (hash, 0..) |c, i| {
            if (!std.ascii.isHex(c)) return null;
            out[i] = std.ascii.toLower(c);
        }
        return out;
    }
    return null;
}

fn sha256Hex(data: []const u8) [64]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
    const digits = "0123456789abcdef";
    var out: [64]u8 = undefined;
    for (digest, 0..) |b, i| {
        out[i * 2] = digits[b >> 4];
        out[i * 2 + 1] = digits[b & 0xf];
    }
    return out;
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

/// 执行一次更新检查（对齐 Go doSelfUpdate(useLocalVersion=false)）。
/// 返回 exit=true 时调用方应立即 exit(1)。
pub fn checkAndApply(
    alloc: std.mem.Allocator,
    current_version: []const u8,
) CheckResult {
    return checkAndApplyOpts(alloc, current_version, false);
}

/// 启动时检查（useLocalVersion=true）：先核对磁盘上可执行文件的 `-v` 版本与当前
/// 进程版本是否一致；不一致说明二进制已被替换，退出让服务管理器重启后重新检查。
pub fn checkAndApplyStartup(
    alloc: std.mem.Allocator,
    current_version: []const u8,
) CheckResult {
    return checkAndApplyOpts(alloc, current_version, true);
}

fn checkAndApplyOpts(
    alloc: std.mem.Allocator,
    current_version: []const u8,
    verify_local: bool,
) CheckResult {
    var res = CheckResult{};
    checkAndApplyInner(alloc, current_version, verify_local, &res) catch |err| {
        const msg = std.fmt.bufPrint(&res.message, "更新失败: {s}", .{@errorName(err)}) catch "update failed";
        res.message_len = msg.len;
        logger.log("{s}", .{msg});
    };
    return res;
}

/// 运行 `<exe> -v` 并解析最后一段版本号（对齐 Go doSelfUpdate 的本地版本核对）。
fn localExecutableVersion(alloc: std.mem.Allocator, exe_path: []const u8) ?[]u8 {
    var child = std.process.spawn(compat.io(), .{
        .argv = &.{ exe_path, "-v" },
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .ignore,
    }) catch return null;
    defer child.kill(compat.io());
    const out = child.stdout orelse return null;
    var buf: [256]u8 = undefined;
    const n = out.readPositionalAll(compat.io(), &buf, 0) catch return null;
    _ = child.wait(compat.io()) catch {};
    var it = std.mem.tokenizeAny(u8, buf[0..n], " \t\r\n");
    var last: []const u8 = "";
    while (it.next()) |tok| last = tok;
    if (last.len == 0) return null;
    return alloc.dupe(u8, last) catch null;
}

fn checkAndApplyInner(
    alloc: std.mem.Allocator,
    current_version: []const u8,
    verify_local: bool,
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

    if (verify_local) {
        if (localExecutableVersion(alloc, exe_path)) |disk_ver| {
            defer alloc.free(disk_ver);
            if (parseSemver(disk_ver)) |dv| {
                if (dv.major != cur.major or dv.minor != cur.minor or dv.patch != cur.patch or dv.prerelease != cur.prerelease) {
                    logger.log("executable version differs from current version, exiting to re-check update...", .{});
                    res.exit = true;
                    return;
                }
            }
        }
    }
    const stat = try acquireStatFile(alloc, exe_path);
    defer if (stat.path.len > 0) std.Io.Dir.deleteFileAbsolute(compat.io(), stat.path) catch {};
    if (stat.waited) {
        // 等到了其他实例完成更新：退出让服务管理器重启后重新检查
        res.exit = true;
        return;
    }

    logger.log("检查更新: {d}.{d}.{d} (source: github {s})", .{ cur.major, cur.minor, cur.patch, repo });

    const resp = try http.getRedirect(alloc, github_api, false, 30_000, 8 * 1024 * 1024, 3);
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

    const arch = currentGoArch();
    const asset = findAsset(&rel.value, arch) orelse {
        logger.log("更新失败: release {s} 无 linux/{s} 资产", .{ rel.value.tag_name, arch });
        return;
    };
    const sums_asset = findAssetByName(&rel.value, checksum_asset_name) orelse {
        logger.log("更新失败: release {s} 缺少 {s} 资产", .{ rel.value.tag_name, checksum_asset_name });
        return;
    };
    logger.log("下载更新: {s}", .{asset.browser_download_url});

    // 下载原始二进制（GitHub 资产会 302 跳转到 CDN，跟随重定向）
    const bin_resp = try http.getRedirect(alloc, asset.browser_download_url, false, 120_000, max_download_bytes, 5);
    defer bin_resp.deinit(alloc);
    if (bin_resp.status < 200 or bin_resp.status > 299) {
        logger.log("更新失败: 资产下载 status {d}", .{bin_resp.status});
        return;
    }
    if (bin_resp.body.len < 1024) return error.AssetTooSmall;
    if (bin_resp.body.len < 4 or !std.mem.eql(u8, bin_resp.body[0..4], "\x7fELF")) return error.NotElfBinary;

    // 下载 SHA256SUMS 并校验资产
    const sums_resp = try http.getRedirect(alloc, sums_asset.browser_download_url, false, 30_000, 1024 * 1024, 3);
    defer sums_resp.deinit(alloc);
    if (sums_resp.status < 200 or sums_resp.status > 299) {
        logger.log("更新失败: {s} 下载 status {d}", .{ checksum_asset_name, sums_resp.status });
        return;
    }
    const expected = findChecksum(sums_resp.body, asset.name) orelse return error.ChecksumNotFound;
    const actual = sha256Hex(bin_resp.body);
    if (!std.mem.eql(u8, &actual, &expected)) {
        logger.log("更新失败: sha256 校验不匹配", .{});
        return error.ChecksumMismatch;
    }

    // 原子替换自身：<exe_dir>/.nezha-agent-zig.new -> rename 覆盖 exe 路径
    const io = compat.io();
    const exe_dir = std.fs.path.dirname(exe_path) orelse return error.NoExeDir;
    const new_path = try std.fmt.allocPrint(alloc, "{s}/.nezha-agent-zig.new", .{exe_dir});
    {
        const dst_f = try std.Io.Dir.createFileAbsolute(io, new_path, .{ .truncate = true });
        defer dst_f.close(io);
        dst_f.writePositionalAll(io, bin_resp.body, 0) catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            return error.WriteFailed;
        };
        try dst_f.setPermissions(io, std.Io.File.Permissions.fromMode(0o755));
        dst_f.sync(io) catch {};
    }
    try std.Io.Dir.renameAbsolute(new_path, exe_path, io);

    res.exit = true;
    const msg = std.fmt.bufPrint(&res.message, "已经更新至: {s}, 正在结束进程", .{rel.value.tag_name}) catch "updated";
    res.message_len = msg.len;
    logger.log("{s}", .{msg});
}

fn currentGoArch() []const u8 {
    const machine = std.posix.uname().machine;
    const arch = std.mem.sliceTo(&machine, 0);
    if (std.mem.eql(u8, arch, "x86_64")) return "amd64";
    if (std.mem.eql(u8, arch, "aarch64")) return "arm64";
    if (std.mem.startsWith(u8, arch, "armv7") or std.mem.startsWith(u8, arch, "armv6")) return "armv7";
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

test "find asset by arch" {
    var assets = [_]ReleaseAsset{
        .{ .name = "SHA256SUMS", .browser_download_url = "https://x/sums" },
        .{ .name = "nezha-agent-zig-linux-amd64", .browser_download_url = "https://x/amd64" },
        .{ .name = "nezha-agent-zig-linux-arm64", .browser_download_url = "https://x/arm64" },
        .{ .name = "nezha-agent-zig-linux-armv7", .browser_download_url = "https://x/armv7" },
    };
    var rel = ReleaseInfo{ .tag_name = "v0.2.0", .assets = &assets };
    const a = findAsset(&rel, "amd64").?;
    try testing.expectEqualStrings("nezha-agent-zig-linux-amd64", a.name);
    const b = findAsset(&rel, "arm64").?;
    try testing.expectEqualStrings("https://x/arm64", b.browser_download_url);
    const c = findAsset(&rel, "armv7").?;
    try testing.expectEqualStrings("https://x/armv7", c.browser_download_url);
    try testing.expect(findAsset(&rel, "mips") == null);
    try testing.expect(findAssetByName(&rel, "SHA256SUMS") != null);
    try testing.expect(findAssetByName(&rel, "missing") == null);
}

test "find checksum entry" {
    const sums =
        \\# comment
        \\0c38b47a58c661fa6a88d2d49550d2e8ebf329119acc92771aac52399664fa68  nezha-agent-zig-linux-amd64
        \\AFA6CD94817BF0BB732910891A35F942DFD470F2D7BADD0CB24A32CBCA454B41 *nezha-agent-zig-linux-arm64
        \\
    ;
    const amd64 = findChecksum(sums, "nezha-agent-zig-linux-amd64").?;
    try testing.expectEqualStrings("0c38b47a58c661fa6a88d2d49550d2e8ebf329119acc92771aac52399664fa68", &amd64);
    const arm64 = findChecksum(sums, "nezha-agent-zig-linux-arm64").?;
    try testing.expectEqualStrings("afa6cd94817bf0bb732910891a35f942dfd470f2d7badd0cb24a32cbca454b41", &arm64);
    try testing.expect(findChecksum(sums, "nezha-agent-zig-linux-armv7") == null);
    try testing.expect(findChecksum("badhash  nezha-agent-zig-linux-amd64", "nezha-agent-zig-linux-amd64") == null);
}

test "sha256 hex format" {
    const hex = sha256Hex("abc");
    try testing.expectEqualStrings("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", &hex);
}
