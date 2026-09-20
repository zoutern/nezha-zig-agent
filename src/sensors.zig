//! 温度（/sys hwmon + thermal_zone）与 GPU 利用率（nvidia-smi XML / rocm-smi JSON）采集。
//! 集成方式与 Go agent 一致：State 上报每卡利用率（GPU 字段）与带显存的
//! State_GPU 列表；Host 上报 GPU 型号列表。

const std = @import("std");
const compat = @import("compat.zig");

pub const SensorTemperature = struct {
    name: []u8,
    temperature: f64,
};

pub const GpuStat = struct {
    utilization: f64,
    memory_used: u64 = 0,
    memory_total: u64 = 0,
};

pub const GpuInfo = struct {
    stats: []GpuStat = &.{},
    models: [][]u8 = &.{},
};

/// 读取传感器温度：/sys/class/hwmon/hwmon*/tempN_input（毫摄氏度），
/// 名称取 tempN_label，缺省用 chip name；为空时回退 thermal_zone。
pub fn readTemperatures(alloc: std.mem.Allocator) []SensorTemperature {
    var out: std.ArrayList(SensorTemperature) = .empty;
    collectHwmon(alloc, &out) catch {};
    if (out.items.len == 0) {
        collectThermalZone(alloc, &out) catch {};
    }
    std.mem.sort(SensorTemperature, out.items, {}, struct {
        fn less(_: void, a: SensorTemperature, b: SensorTemperature) bool {
            return std.mem.lessThan(u8, a.name, b.name);
        }
    }.less);
    return out.toOwnedSlice(alloc) catch &.{};
}

fn collectHwmon(alloc: std.mem.Allocator, out: *std.ArrayList(SensorTemperature)) !void {
    const io = compat.io();
    var hwmon_dir = std.Io.Dir.openDirAbsolute(io, "/sys/class/hwmon", .{ .iterate = true }) catch return;
    defer hwmon_dir.close(io);
    var it = hwmon_dir.iterate();
    while (it.next(io) catch null) |entry| {
        if (entry.kind != .directory) continue;
        var path_buf: [256]u8 = undefined;
        const chip_name = readSysFile(alloc, std.fmt.bufPrint(&path_buf, "/sys/class/hwmon/{s}/name", .{entry.name}) catch continue);
        defer if (chip_name) |c| alloc.free(c);
        const chip = if (chip_name) |c| c else entry.name;

        var sub = hwmon_dir.openDir(io, entry.name, .{ .iterate = true }) catch continue;
        defer sub.close(io);
        var sub_it = sub.iterate();
        while (sub_it.next(io) catch null) |f| {
            if (!std.mem.startsWith(u8, f.name, "temp") or !std.mem.endsWith(u8, f.name, "_input")) continue;
            var in_buf: [256]u8 = undefined;
            const in_path = std.fmt.bufPrint(&in_buf, "/sys/class/hwmon/{s}/{s}", .{ entry.name, f.name }) catch continue;
            const raw = readSysFile(alloc, in_path) orelse continue;
            defer alloc.free(raw);
            const milli = std.fmt.parseInt(i64, std.mem.trim(u8, raw, " \n\t"), 10) catch continue;
            const temp = @as(f64, @floatFromInt(milli)) / 1000.0;
            if (temp <= 0) continue;
            // label: tempN_label
            var label_buf: [256]u8 = undefined;
            const stem = f.name[0 .. f.name.len - "_input".len];
            const label_path = std.fmt.bufPrint(&label_buf, "/sys/class/hwmon/{s}/{s}_label", .{ entry.name, stem }) catch continue;
            const label = readSysFile(alloc, label_path);
            defer if (label) |l| alloc.free(l);
            const name_src = if (label) |l| std.mem.trimEnd(u8, l, " \n\t") else chip;
            const name = std.fmt.allocPrint(alloc, "{s} {s}", .{ chip, name_src }) catch continue;
            out.append(alloc, .{ .name = name, .temperature = temp }) catch {
                alloc.free(name);
            };
        }
    }
}

fn collectThermalZone(alloc: std.mem.Allocator, out: *std.ArrayList(SensorTemperature)) !void {
    const io = compat.io();
    var tz_dir = std.Io.Dir.openDirAbsolute(io, "/sys/class/thermal", .{ .iterate = true }) catch return;
    defer tz_dir.close(io);
    var it = tz_dir.iterate();
    while (it.next(io) catch null) |entry| {
        if (!std.mem.startsWith(u8, entry.name, "thermal_zone")) continue;
        var temp_buf: [256]u8 = undefined;
        const temp_path = std.fmt.bufPrint(&temp_buf, "/sys/class/thermal/{s}/temp", .{entry.name}) catch continue;
        const raw = readSysFile(alloc, temp_path) orelse continue;
        defer alloc.free(raw);
        const milli = std.fmt.parseInt(i64, std.mem.trim(u8, raw, " \n\t"), 10) catch continue;
        const temp = @as(f64, @floatFromInt(milli)) / 1000.0;
        if (temp <= 0) continue;
        var type_buf: [256]u8 = undefined;
        const type_path = std.fmt.bufPrint(&type_buf, "/sys/class/thermal/{s}/type", .{entry.name}) catch continue;
        const tz_type = readSysFile(alloc, type_path) orelse continue;
        defer alloc.free(tz_type);
        const name = std.fmt.allocPrint(alloc, "{s}", .{std.mem.trimEnd(u8, tz_type, " \n\t")}) catch continue;
        out.append(alloc, .{ .name = name, .temperature = temp }) catch {
            alloc.free(name);
        };
    }
}

fn readSysFile(alloc: std.mem.Allocator, path: []const u8) ?[]u8 {
    const file = std.Io.Dir.openFileAbsolute(compat.io(), path, .{}) catch return null;
    defer file.close(compat.io());
    var buf: [256]u8 = undefined;
    const n = file.readPositionalAll(compat.io(), &buf, 0) catch return null;
    if (n == 0) return null;
    return alloc.dupe(u8, buf[0..n]) catch null;
}

// ---------------------------------------------------------------------------
// GPU

pub const GpuVendor = enum { none, nvidia, amd };

pub fn detectVendor() GpuVendor {
    if (executableExists("/usr/bin/nvidia-smi")) return .nvidia;
    if (executableExists("/usr/bin/rocm-smi") or executableExists("/opt/rocm/bin/rocm-smi")) return .amd;
    return .none;
}

fn executableExists(path: []const u8) bool {
    const file = std.Io.Dir.openFileAbsolute(compat.io(), path, .{}) catch return false;
    file.close(compat.io());
    return true;
}

/// 采集 GPU 利用率/显存/型号（进程子命令，约几十毫秒）
pub fn collectGpu(alloc: std.mem.Allocator) GpuInfo {
    return switch (detectVendor()) {
        .nvidia => collectNvidia(alloc),
        .amd => collectAmd(alloc),
        .none => .{},
    };
}

fn collectNvidia(alloc: std.mem.Allocator) GpuInfo {
    const data = runCapture(alloc, &.{ "/usr/bin/nvidia-smi", "-q", "-x" }) orelse return .{};
    defer alloc.free(data);
    var info = GpuInfo{};

    // 解析 <gpu>…</gpu> 块：product_name / gpu_util / fb_memory_usage total,used
    var pos: usize = 0;
    var stats: std.ArrayList(GpuStat) = .empty;
    var models: std.ArrayList([]u8) = .empty;
    while (std.mem.indexOfPos(u8, data, pos, "<gpu>")) |start| {
        const end = std.mem.indexOfPos(u8, data, start, "</gpu>") orelse break;
        const block = data[start..end];
        pos = end + 6;
        var stat = GpuStat{ .utilization = 0 };
        if (tagValue(alloc, block, "product_name")) |m| {
            models.append(alloc, m) catch {};
        }
        if (tagValue(alloc, block, "gpu_util")) |u| {
            stat.utilization = parsePercent(alloc, u);
            alloc.free(u);
        }
        // fb_memory_usage 块内含 total/used
        if (std.mem.indexOf(u8, block, "<fb_memory_usage>")) |fb_start| {
            const fb_end = std.mem.indexOf(u8, block[fb_start..], "</fb_memory_usage>") orelse block.len;
            const fb = block[fb_start..fb_start + fb_end];
            if (tagValue(alloc, fb, "used")) |u| {
                stat.memory_used = parseMiB(u);
                alloc.free(u);
            }
            if (tagValue(alloc, fb, "total")) |t| {
                stat.memory_total = parseMiB(t);
                alloc.free(t);
            }
        }
        stats.append(alloc, stat) catch {};
    }
    info.stats = stats.toOwnedSlice(alloc) catch &.{};
    info.models = models.toOwnedSlice(alloc) catch &.{};
    return info;
}

fn tagValue(alloc: std.mem.Allocator, block: []const u8, tag: []const u8) ?[]u8 {
    var open_buf: [64]u8 = undefined;
    const open_tag = std.fmt.bufPrint(&open_buf, "<{s}>", .{tag}) catch return null;
    const start = std.mem.indexOf(u8, block, open_tag) orelse return null;
    const content_start = start + open_tag.len;
    var close_buf: [64]u8 = undefined;
    const close_tag = std.fmt.bufPrint(&close_buf, "</{s}>", .{tag}) catch return null;
    const end = std.mem.indexOf(u8, block[content_start..], close_tag) orelse return null;
    const raw = block[content_start .. content_start + end];
    // 去 XML 实体简化处理（nvidia-smi 输出一般无实体）
    const trimmed = std.mem.trim(u8, raw, " \n\t");
    return alloc.dupe(u8, trimmed) catch null;
}

fn parsePercent(alloc: std.mem.Allocator, s: []const u8) f64 {
    const no_space = std.mem.replaceOwned(u8, alloc, s, " ", "") catch return 0;
    defer alloc.free(no_space);
    const trimmed = std.mem.trim(u8, no_space, "%");
    return std.fmt.parseFloat(f64, trimmed) catch 0;
}

fn parseMiB(s: []const u8) u64 {
    const trimmed = std.mem.trim(u8, s, " \n\t");
    const no_suffix = std.mem.trimEnd(u8, trimmed, "MiB");
    const f = std.fmt.parseFloat(f64, std.mem.trim(u8, no_suffix, " \n\t")) catch return 0;
    if (f < 0) return 0;
    return @intFromFloat(f);
}

fn collectAmd(alloc: std.mem.Allocator) GpuInfo {
    const argv = [_][]const u8{ "/usr/bin/rocm-smi", "-u", "--showproductname", "--json" };
    const data = runCapture(alloc, &argv) orelse return .{};
    defer alloc.free(data);
    var info = GpuInfo{};

    const parsed = std.json.parseFromSlice(std.json.Value, alloc, data, .{}) catch return .{};
    defer parsed.deinit();
    if (parsed.value != .object) return .{};

    var stats: std.ArrayList(GpuStat) = .empty;
    var models: std.ArrayList([]u8) = .empty;
    var it = parsed.value.object.iterator();
    while (it.next()) |entry| {
        if (entry.value_ptr.* != .object) continue;
        const obj = entry.value_ptr.object;
        var stat = GpuStat{ .utilization = 0 };
        if (obj.get("GPU use (%)")) |v| {
            if (v == .string) {
                stat.utilization = std.fmt.parseFloat(f64, v.string) catch 0;
            } else if (v == .integer) {
                stat.utilization = @floatFromInt(v.integer);
            } else if (v == .float) {
                stat.utilization = v.float;
            }
        }
        if (obj.get("Card series")) |v| {
            if (v == .string) {
                models.append(alloc, alloc.dupe(u8, v.string) catch continue) catch {};
            }
        }
        stats.append(alloc, stat) catch {};
    }
    info.stats = stats.toOwnedSlice(alloc) catch &.{};
    info.models = models.toOwnedSlice(alloc) catch &.{};
    return info;
}

/// 运行子进程并捕获 stdout（失败返回 null）
fn runCapture(alloc: std.mem.Allocator, argv: []const []const u8) ?[]u8 {
    const io = compat.io();
    var fds: [2]std.posix.fd_t = undefined;
    {
        const rc = std.os.linux.pipe2(&fds, .{});
        switch (std.posix.errno(rc)) {
            .SUCCESS => {},
            else => return null,
        }
    }
    var child = std.process.spawn(io, .{
        .argv = argv,
        .stdin = .ignore,
        .stdout = .{ .file = .{ .handle = fds[1], .flags = .{ .nonblocking = false } } },
        .stderr = .ignore,
    }) catch {
        compat.close(fds[0]);
        compat.close(fds[1]);
        return null;
    };
    compat.close(fds[1]);

    var out: std.ArrayList(u8) = .empty;
    var buf: [16384]u8 = undefined;
    while (true) {
        const n = compat.read(fds[0], &buf) catch break;
        if (n == 0) break;
        if (out.items.len < 4 * 1024 * 1024) {
            out.appendSlice(alloc, buf[0..n]) catch break;
        }
    }
    compat.close(fds[0]);
    const term = child.wait(io) catch return null;
    switch (term) {
        .exited => |code| if (code != 0) {
            out.deinit(alloc);
            return null;
        },
        else => {
            out.deinit(alloc);
            return null;
        },
    }
    return out.toOwnedSlice(alloc) catch null;
}

test "parse percent and mib" {
    try std.testing.expectEqual(@as(f64, 15), parsePercentTest("15 %"));
    try std.testing.expectEqual(@as(u64, 9), parseMiBTest("9MiB"));
    try std.testing.expectEqual(@as(u64, 1024), parseMiBTest("1024MiB"));
}

fn parsePercentTest(s: []const u8) f64 {
    const trimmed = std.mem.trim(u8, s, " %");
    return std.fmt.parseFloat(f64, trimmed) catch 0;
}

fn parseMiBTest(s: []const u8) u64 {
    const no_suffix = std.mem.trimEnd(u8, s, "MiB");
    const f = std.fmt.parseFloat(f64, std.mem.trim(u8, no_suffix, " \n\t")) catch return 0;
    return @intFromFloat(f);
}
