//! Linux /proc 采集：Host 静态信息与 State 周期采样。
//! 热路径全部使用栈缓冲 + 直读 syscall，避免每秒堆分配。

const std = @import("std");
const compat = @import("compat.zig");
const sensors = @import("sensors.zig");
const config_mod = @import("config.zig");

pub const Error = error{ ProcUnavailable, OutOfMemory, ParseFailed };

/// statfs(2) 返回结构（x86_64 布局，字段顺序与内核一致）
const StatfsBuf = extern struct {
    ty: i64,
    bsize: i64,
    blocks: u64,
    bfree: u64,
    bavail: u64,
    files: u64,
    ffree: u64,
    fsid: [2]i32,
    namelen: i64,
    frsize: i64,
    flags: i64,
    spare: [4]i64,
};

/// 直读小文件到栈缓冲，返回去掉尾部的内容切片。
fn readSmallFile(path: [*:0]const u8, buf: []u8) ?[]u8 {
    return compat.readFileNoSeek(path, buf);
}

fn findLine(data: []const u8, key: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, data, '\n');
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, key)) return line;
    }
    return null;
}

fn parseU64Field(line: []const u8, key_len: usize) ?u64 {
    // 形如 "MemTotal:       16384256 kB"
    const rest = std.mem.trimStart(u8, line[key_len..], " \t:");
    var it = std.mem.tokenizeAny(u8, rest, " \t");
    const num = it.next() orelse return null;
    return std.fmt.parseInt(u64, num, 10) catch null;
}

// ---------------------------------------------------------------------------

pub const HostInfo = struct {
    platform: []const u8 = "linux",
    platform_version: []const u8 = "",
    cpu: []const []const u8 = &.{},
    mem_total: u64 = 0,
    disk_total: u64 = 0,
    swap_total: u64 = 0,
    arch: []const u8 = "",
    virtualization: []const u8 = "",
    boot_time: u64 = 0,
    version: []const u8 = "",
    gpu: []const []const u8 = &.{},
};

/// 从 /etc/os-release 读取发行版名称与版本（对齐 gopsutil host.Info()）。
/// Platform = ID（如 debian/ubuntu），PlatformVersion = VERSION_ID。
fn readOsRelease(buf: []u8, platform: *[]const u8, platform_version: *[]const u8) void {
    const data = readSmallFile("/etc/os-release", buf) orelse
        readSmallFile("/usr/lib/os-release", buf) orelse return;
    var it = std.mem.splitScalar(u8, data, '\n');
    var id: []const u8 = "";
    var version_id: []const u8 = "";
    var name: []const u8 = "";
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, "ID=")) {
            id = stripQuotes(line[3..]);
        } else if (std.mem.startsWith(u8, line, "VERSION_ID=")) {
            version_id = stripQuotes(line["VERSION_ID=".len..]);
        } else if (std.mem.startsWith(u8, line, "NAME=")) {
            name = stripQuotes(line[5..]);
        }
    }
    if (id.len > 0) {
        platform.* = id;
    } else if (name.len > 0) {
        // NAME 可能含空格，取首词
        var w = std.mem.tokenizeAny(u8, name, " ");
        if (w.next()) |first| platform.* = first;
    }
    if (version_id.len > 0) platform_version.* = version_id;
}

fn stripQuotes(s: []const u8) []const u8 {
    var v = std.mem.trim(u8, s, " \t");
    if (v.len >= 2 and (v[0] == '"' or v[0] == '\'') and v[v.len - 1] == v[0]) v = v[1 .. v.len - 1];
    return v;
}

pub fn mapArch(machine: []const u8) []const u8 {
    if (std.mem.eql(u8, machine, "x86_64")) return "amd64";
    if (std.mem.eql(u8, machine, "aarch64") or std.mem.eql(u8, machine, "arm64")) return "arm64";
    if (std.mem.eql(u8, machine, "i686") or std.mem.eql(u8, machine, "i386")) return "386";
    if (std.mem.startsWith(u8, machine, "armv7")) return "arm";
    if (std.mem.startsWith(u8, machine, "armv6")) return "arm";
    if (std.mem.eql(u8, machine, "riscv64")) return "riscv64";
    if (std.mem.eql(u8, machine, "loongarch64")) return "loong64";
    if (std.mem.eql(u8, machine, "s390x")) return "s390x";
    if (std.mem.eql(u8, machine, "ppc64le")) return "ppc64le";
    if (std.mem.eql(u8, machine, "mips")) return "mips";
    if (std.mem.eql(u8, machine, "mipsel")) return "mipsel";
    return machine;
}

fn detectVirtualization(buf: []u8) []const u8 {
    // DMI 供应商/产品名优先
    if (readSmallFile("/sys/class/dmi/id/product_name", buf)) |pn| {
        const name = std.mem.trimEnd(u8, pn, " \n\t\x00");
        const vendors = [_][]const u8{ "VMware", "VirtualBox", "KVM", "QEMU", "Bochs", "Xen", "Microsoft Corporation", "BHYVE", "Parallels", "oVirt", "OpenStack", "DigitalOcean", "Google", "Amazon EC2", "Oracle Corporation" };
        const vendor_names = [_][]const u8{ "vmware", "virtualbox", "kvm", "qemu", "bochs", "xen", "hyper-v", "bhyve", "parallels", "ovirt", "openstack", "lxc", "docker", "podman" };
        if (name.len > 0) {
            var lower_buf: [128]u8 = undefined;
            const lower = std.ascii.lowerString(lower_buf[0..@min(name.len, lower_buf.len)], name[0..@min(name.len, lower_buf.len)]);
            for (vendor_names) |v| {
                if (std.mem.indexOf(u8, lower, v) != null) return mapVirtualName(lower);
            }
            for (vendors) |v| {
                if (std.mem.indexOf(u8, name, v) != null) return mapVirtualName(lower);
            }
        }
    }
    if (compat.pathExists("/proc/xen")) return "xen";
    if (compat.pathExists("/proc/vz")) return "openvz";
    if (compat.pathExists("/proc/bc/0")) return "openvz";
    // systemd-detect-virt 的容器标记文件
    const container_markers = [_]struct { path: [*:0]const u8, kind: []const u8 }{
        .{ .path = "/run/.containerenv", .kind = "podman" },
        .{ .path = "/.dockerenv", .kind = "docker" },
    };
    for (container_markers) |m| {
        if (compat.pathExists(m.path)) return m.kind;
    }
    if (readSmallFile("/proc/1/sched", buf)) |sched| {
        if (std.mem.indexOf(u8, sched, " (1,1/#us)")) |_| return "lxc";
    }
    return "";
}

fn mapVirtualName(lower: []const u8) []const u8 {
    const mappings = [_]struct { key: []const u8, name: []const u8 }{
        .{ .key = "vmware", .name = "vmware" },
        .{ .key = "virtualbox", .name = "virtualbox" },
        .{ .key = "kvm", .name = "kvm" },
        .{ .key = "qemu", .name = "qemu" },
        .{ .key = "bochs", .name = "kvm" },
        .{ .key = "xen", .name = "xen" },
        .{ .key = "microsoft", .name = "hyper-v" },
        .{ .key = "bhyve", .name = "bhyve" },
        .{ .key = "parallels", .name = "parallels" },
        .{ .key = "ovirt", .name = "ovirt" },
        .{ .key = "openstack", .name = "openstack" },
        .{ .key = "docker", .name = "docker" },
        .{ .key = "podman", .name = "podman" },
    };
    for (mappings) |m| {
        if (std.mem.indexOf(u8, lower, m.key) != null) return m.name;
    }
    return "";
}

/// 收集静态 Host 信息。返回结构中的切片都从 alloc 分配，由调用者释放。
pub fn collectHost(alloc: std.mem.Allocator, agent_version: []const u8, want_gpu: bool, disk_allowlist: []const []const u8) !HostInfo {
    var info = HostInfo{ .version = agent_version };
    var scratch: [8192]u8 = undefined;

    const uts = std.posix.uname();
    // 对齐 Go host.Info：直接上报内核架构名（x86_64 / aarch64 等），不做 amd64 映射
    info.arch = try alloc.dupe(u8, std.mem.sliceTo(&uts.machine, 0));

    // platform / platform_version：/etc/os-release（对齐 Go agent 的 gopsutil 行为），
    // 读取失败回退 "linux" + 内核版本
    {
        var platform: []const u8 = "linux";
        var platform_version: []const u8 = "";
        readOsRelease(&scratch, &platform, &platform_version);
        info.platform = try alloc.dupe(u8, platform);
        if (platform_version.len > 0) {
            info.platform_version = try alloc.dupe(u8, platform_version);
        } else {
            info.platform_version = try alloc.dupe(u8, std.mem.sliceTo(&uts.release, 0));
        }
    }

    if (readSmallFile("/proc/meminfo", &scratch)) |data| {
        if (findLine(data, "MemTotal")) |line| info.mem_total = (parseU64Field(line, "MemTotal".len) orelse 0) * 1024;
        if (findLine(data, "SwapTotal")) |line| info.swap_total = (parseU64Field(line, "SwapTotal".len) orelse 0) * 1024;
    }

    const disk_usage_sum = diskUsage(alloc, disk_allowlist);
    info.disk_total = disk_usage_sum.total;

    if (readSmallFile("/proc/stat", &scratch)) |data| {
        if (findLine(data, "btime")) |line| {
            info.boot_time = parseU64Field(line, "btime".len) orelse 0;
        }
    }

    const virt = detectVirtualization(&scratch);
    info.virtualization = try alloc.dupe(u8, virt);

    // CPU 型号：对齐 Go cpu.GetHost —— 格式 "%s %d %s Core"，
    // count = 该型号逻辑 CPU 数 × 每颗物理 CPU 的 cores。
    if (readSmallFile("/proc/cpuinfo", &scratch)) |data| {
        const CpuModel = struct { name: []const u8, logical: u64, cores_per: u64 };
        var models: std.ArrayList(CpuModel) = .empty;
        defer models.deinit(alloc);
        var cur_name: []const u8 = "";
        var cur_cores: u64 = 1;
        var it = std.mem.splitScalar(u8, data, '\n');
        var block_model: []const u8 = "";
        var block_cores: u64 = 1;
        while (it.next()) |line| {
            if (line.len == 0) {
                // 一个 processor 块结束
                if (block_model.len > 0) {
                    var found = false;
                    for (models.items) |*m| {
                        if (std.mem.eql(u8, m.name, block_model)) {
                            m.logical += 1;
                            m.cores_per = block_cores;
                            found = true;
                            break;
                        }
                    }
                    if (!found) {
                        models.append(alloc, .{ .name = block_model, .logical = 1, .cores_per = block_cores }) catch {};
                    }
                }
                block_model = "";
                block_cores = 1;
                continue;
            }
            if (std.mem.startsWith(u8, line, "model name")) {
                const sep = std.mem.indexOfScalar(u8, line, ':') orelse continue;
                block_model = std.mem.trim(u8, line[sep + 1 ..], " \t");
            } else if (std.mem.startsWith(u8, line, "cpu cores")) {
                const sep = std.mem.indexOfScalar(u8, line, ':') orelse continue;
                const v = std.mem.trim(u8, line[sep + 1 ..], " \t");
                block_cores = std.fmt.parseInt(u64, v, 10) catch 1;
            }
        }
        _ = &cur_name;
        _ = &cur_cores;
        var out_models: std.ArrayList([]const u8) = .empty;
        errdefer out_models.deinit(alloc);
        const cpu_type: []const u8 = if (info.virtualization.len > 0) "Virtual" else "Physical";
        for (models.items) |m| {
            const count = m.logical * (if (m.cores_per > 0) m.cores_per else 1);
            const text = std.fmt.allocPrint(alloc, "{s} {d} {s} Core", .{ m.name, count, cpu_type }) catch continue;
            out_models.append(alloc, text) catch alloc.free(text);
        }
        info.cpu = try out_models.toOwnedSlice(alloc);
    }

    if (want_gpu) {
        const gpu_info = sensors.collectGpu(alloc);
        // 这里只保留型号列表；利用率/显存切片由 State 上报使用，丢弃前释放
        if (gpu_info.stats.len > 0) alloc.free(gpu_info.stats);
        info.gpu = gpu_info.models;
    }

    return info;
}

pub fn freeHost(alloc: std.mem.Allocator, info: *HostInfo) void {
    // 必须先释放各元素，再释放切片数组（反过来会在释放后读取切片内容）
    alloc.free(info.platform);
    alloc.free(info.platform_version);
    alloc.free(info.arch);
    for (info.cpu) |c| alloc.free(c);
    if (info.cpu.len > 0) alloc.free(info.cpu);
    if (info.virtualization.len > 0) alloc.free(info.virtualization);
    for (info.gpu) |g| alloc.free(g);
    if (info.gpu.len > 0) alloc.free(info.gpu);
    info.* = .{};
}

// ---------------------------------------------------------------------------
// 磁盘：枚举真实文件系统分区并汇总（对齐 Go agent pkg/monitor/disk）

/// Go agent 的 expectDiskFsTypes
const expect_disk_fs_types = [_][]const u8{
    "apfs",    "ext4", "ext3",  "ext2", "f2fs",  "reiserfs", "jfs", "bcachefs",    "btrfs",
    "fuseblk", "zfs",  "simfs", "ntfs", "fat32", "exfat",    "xfs", "fuse.rclone",
};

pub const DiskPartition = struct {
    device: []const u8,
    mountpoint: []const u8,
    fstype: []const u8,
};

/// 解析 /proc/self/mounts（device、mountpoint、fstype 以空格分隔，八进制转义还原略过）。
pub fn listPartitions(alloc: std.mem.Allocator) ![]DiskPartition {
    var buf: [32768]u8 = undefined;
    const data = readSmallFile("/proc/self/mounts", &buf) orelse return &.{};
    var out: std.ArrayList(DiskPartition) = .empty;
    errdefer out.deinit(alloc);
    var it = std.mem.splitScalar(u8, data, '\n');
    while (it.next()) |line| {
        if (line.len == 0) continue;
        var f = std.mem.tokenizeAny(u8, line, " \t");
        const dev = f.next() orelse continue;
        const mp = f.next() orelse continue;
        const fs = f.next() orelse continue;
        try out.append(alloc, .{
            .device = try alloc.dupe(u8, dev),
            .mountpoint = try alloc.dupe(u8, mp),
            .fstype = try alloc.dupe(u8, fs),
        });
    }
    return out.toOwnedSlice(alloc);
}

fn fstypeExpected(fs: []const u8) bool {
    for (expect_disk_fs_types) |t| {
        if (std.mem.eql(u8, t, fs)) return true;
    }
    return false;
}

fn statfsPath(mountpoint: []const u8, path_buf: []u8, sb: *StatfsBuf) bool {
    if (mountpoint.len >= path_buf.len) return false;
    @memcpy(path_buf[0..mountpoint.len], mountpoint);
    path_buf[mountpoint.len] = 0;
    const rc = std.os.linux.syscall2(.statfs, @intFromPtr(path_buf.ptr), @intFromPtr(sb));
    return std.posix.errno(rc) == .SUCCESS;
}

fn statfsBytes(sb: *const StatfsBuf) struct { total: u64, free: u64 } {
    const bsize: u64 = @intCast(if (sb.bsize > 0) sb.bsize else sb.frsize);
    return .{
        .total = @as(u64, @intCast(sb.blocks)) * bsize,
        .free = @as(u64, @intCast(sb.bfree)) * bsize,
    };
}

pub const DiskUsage = struct { total: u64 = 0, used: u64 = 0 };

/// 汇总磁盘用量：配置了 allowlist 时只统计指定挂载点；否则统计真实文件系统
/// 分区（跳过 kubelet 虚拟挂载点，设备去重）；全为 0 时回退根分区（OpenVZ 等）。
pub fn diskUsage(alloc: ?std.mem.Allocator, allowlist: []const []const u8) DiskUsage {
    var sb: StatfsBuf = undefined;
    var path_buf: [4096]u8 = undefined;
    var usage = DiskUsage{};

    if (allowlist.len > 0) {
        for (allowlist) |mp| {
            if (!statfsPath(mp, &path_buf, &sb)) continue;
            const b = statfsBytes(&sb);
            usage.total += b.total;
            usage.used += b.total - b.free;
        }
        if (usage.total == 0 and statfsPath("/", &path_buf, &sb)) {
            const b = statfsBytes(&sb);
            usage.total = b.total;
            usage.used = b.total - b.free;
        }
        return usage;
    }

    // 无 allowlist：枚举 /proc/self/mounts，按 fstype 过滤、设备去重
    if (alloc) |a| {
        const parts = listPartitions(a) catch &.{};
        defer if (parts.len > 0) {
            for (parts) |p| {
                a.free(p.device);
                a.free(p.mountpoint);
                a.free(p.fstype);
            }
            a.free(parts);
        };
        // 设备去重后统计
        var seen: std.ArrayList([]const u8) = .empty;
        defer seen.deinit(a);
        for (parts) |p| {
            if (!fstypeExpected(p.fstype)) continue;
            if (std.mem.indexOf(u8, p.mountpoint, "/var/lib/kubelet") != null) continue;
            var already = false;
            for (seen.items) |dev| {
                if (std.mem.eql(u8, dev, p.device)) {
                    already = true;
                    break;
                }
            }
            if (already) continue;
            seen.append(a, p.device) catch continue;
            if (!statfsPath(p.mountpoint, &path_buf, &sb)) continue;
            const b = statfsBytes(&sb);
            usage.total += b.total;
            usage.used += b.total - b.free;
        }
    }

    // Fallback：仅统计根路径（OpenVZ 之类）
    if (usage.total == 0 and statfsPath("/", &path_buf, &sb)) {
        const b = statfsBytes(&sb);
        usage.total = b.total;
        usage.used = b.total - b.free;
    }
    return usage;
}

// ---------------------------------------------------------------------------

pub const StateSample = struct {
    cpu: f64 = 0,
    mem_used: u64 = 0,
    swap_used: u64 = 0,
    disk_used: u64 = 0,
    net_in_transfer: u64 = 0,
    net_out_transfer: u64 = 0,
    net_in_speed: u64 = 0,
    net_out_speed: u64 = 0,
    uptime: u64 = 0,
    load1: f64 = 0,
    load5: f64 = 0,
    load15: f64 = 0,
    tcp_conn_count: u64 = 0,
    udp_conn_count: u64 = 0,
    process_count: u64 = 0,
    temperatures: []sensors.SensorTemperature = &.{},
    gpus: []sensors.GpuStat = &.{},
    gpu_models: [][]u8 = &.{},
};

const CpuTimes = struct { total: u64 = 0, idle: u64 = 0 };

fn readCpuTimes(buf: []u8) ?CpuTimes {
    const data = readSmallFile("/proc/stat", buf) orelse return null;
    const line = findLine(data, "cpu ") orelse return null;
    var it = std.mem.tokenizeAny(u8, line["cpu ".len..], " ");
    var total: u64 = 0;
    var idle: u64 = 0;
    var idx: usize = 0;
    while (it.next()) |tok| {
        const v = std.fmt.parseInt(u64, tok, 10) catch 0;
        if (idx == 3 or idx == 4) idle += v; // idle + iowait
        total += v;
        idx += 1;
    }
    return .{ .total = total, .idle = idle };
}

const NetCounters = struct { in_bytes: u64 = 0, out_bytes: u64 = 0 };

/// Go agent 的 excludeNetInterfaces（子串匹配，大小写敏感）
const exclude_net_interfaces = [_][]const u8{
    "lo", "tun", "docker", "veth", "br-", "vmbr", "vnet", "kube", "Meta", "tailscale", "fw", "tap",
};

fn nicAllowed(allowlist: []const config_mod.NicEntry, name: []const u8) bool {
    for (allowlist) |e| {
        if (std.mem.eql(u8, e.name, name)) return e.allow;
    }
    return false;
}

/// 对齐 Go pkg/monitor/nic 语义：
/// 1) 命中排除子串且未被 allowlist 允许 → 排除
/// 2) allowlist 非空且未被允许 → 排除
pub fn nicExcluded(name: []const u8, allowlist: []const config_mod.NicEntry) bool {
    const allowed = nicAllowed(allowlist, name);
    for (exclude_net_interfaces) |sub| {
        if (std.mem.indexOf(u8, name, sub) != null) return !allowed;
    }
    if (allowlist.len > 0 and !allowed) return true;
    return false;
}

fn readNetCounters(buf: []u8, allowlist: []const config_mod.NicEntry) ?NetCounters {
    const data = readSmallFile("/proc/net/dev", buf) orelse return null;
    var out = NetCounters{};
    var it = std.mem.splitScalar(u8, data, '\n');
    var line_no: usize = 0;
    while (it.next()) |line| : (line_no += 1) {
        if (line_no < 2) continue; // 两行表头
        const sep = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const ifname = std.mem.trim(u8, line[0..sep], " ");
        if (nicExcluded(ifname, allowlist)) continue;
        var fields = std.mem.tokenizeAny(u8, line[sep + 1 ..], " ");
        const rx = fields.next() orelse continue;
        // rx_bytes 是第 1 列，tx_bytes 是第 9 列
        var col: usize = 1;
        var tx: ?u64 = null;
        while (fields.next()) |tok| {
            if (col == 8) {
                tx = std.fmt.parseInt(u64, tok, 10) catch null;
                break;
            }
            col += 1;
        }
        const rxv = std.fmt.parseInt(u64, rx, 10) catch 0;
        out.in_bytes += rxv;
        out.out_bytes += tx orelse 0;
    }
    return out;
}

/// 流式统计 /proc/net/{tcp,tcp6,udp,udp6} 的连接数：不把整个文件读进固定
/// 栈缓冲，连接多的机器不会截断少报。
fn countProcNet(path: [*:0]const u8, _: []u8) u64 {
    const fd = compat.openRead(path) catch return 0;
    defer compat.close(fd);
    var count: u64 = 0;
    var buf: [8192]u8 = undefined;
    var first_line = true;
    var line_has_data = false;
    while (true) {
        const n = compat.read(fd, &buf) catch break;
        if (n == 0) {
            if (line_has_data and !first_line) count += 1;
            break;
        }
        for (buf[0..n]) |c| {
            if (c == '\n') {
                if (first_line) {
                    first_line = false;
                } else if (line_has_data) {
                    count += 1;
                }
                line_has_data = false;
            } else {
                line_has_data = true;
            }
        }
    }
    return count;
}

/// 统计 /proc 下的数字目录（PID）数量，对齐 Go process.Pids()。
fn countProcesses() u64 {
    const io = compat.io();
    var dir = std.Io.Dir.openDirAbsolute(io, "/proc", .{ .iterate = true }) catch return 0;
    defer dir.close(io);
    var count: u64 = 0;
    var it = dir.iterate();
    while (it.next(io) catch null) |entry| {
        if (entry.name.len == 0) continue;
        var all_digits = true;
        for (entry.name) |c| {
            if (c < '0' or c > '9') {
                all_digits = false;
                break;
            }
        }
        if (all_digits) count += 1;
    }
    return count;
}

pub const Collector = struct {
    skip_connection_count: bool = false,
    skip_procs_count: bool = false,
    nic_allowlist: []const config_mod.NicEntry = &.{},
    disk_allowlist: []const []const u8 = &.{},
    has_prev: bool = false,
    prev_cpu: CpuTimes = .{},
    prev_net: NetCounters = .{},
    prev_net_ms: i64 = 0,
    /// 静态总量缓存（每 60s 刷新一次 disk）
    disk_total: u64 = 0,
    disk_used: u64 = 0,
    disk_last_refresh: i64 = 0,
    host: ?HostInfo = null,

    pub fn sample(self: *Collector, alloc: ?std.mem.Allocator, want_temperature: bool, want_gpu: bool) StateSample {
        var buf: [16384]u8 = undefined;
        var s = StateSample{};

        // CPU 占用率
        if (readCpuTimes(&buf)) |cur| {
            if (self.has_prev and cur.total > self.prev_cpu.total) {
                const d_total = cur.total - self.prev_cpu.total;
                const d_idle = cur.idle -| self.prev_cpu.idle;
                if (d_total > 0) {
                    s.cpu = @as(f64, @floatFromInt(d_total - d_idle)) / @as(f64, @floatFromInt(d_total)) * 100.0;
                }
            }
            self.prev_cpu = cur;
            self.has_prev = true;
        }

        // 内存 / swap
        if (readSmallFile("/proc/meminfo", &buf)) |data| {
            var mem_total: u64 = 0;
            if (findLine(data, "MemTotal")) |line| mem_total = (parseU64Field(line, "MemTotal".len) orelse 0) * 1024;
            if (findLine(data, "MemAvailable")) |line| {
                const avail = (parseU64Field(line, "MemAvailable".len) orelse 0) * 1024;
                s.mem_used = mem_total -| avail;
            } else if (findLine(data, "MemFree")) |line| {
                const free = (parseU64Field(line, "MemFree".len) orelse 0) * 1024;
                s.mem_used = mem_total -| free;
            }
            if (findLine(data, "SwapTotal")) |line| {
                const total = (parseU64Field(line, "SwapTotal".len) orelse 0) * 1024;
                if (findLine(data, "SwapFree")) |line2| {
                    const free = (parseU64Field(line2, "SwapFree".len) orelse 0) * 1024;
                    s.swap_used = total -| free;
                }
            }
        }

        // 磁盘（60s 刷新一次；对齐 Go：枚举分区 + allowlist）
        const now = compat.timestamp();
        if (now - self.disk_last_refresh >= 60 or self.disk_last_refresh == 0) {
            const du = diskUsage(alloc, self.disk_allowlist);
            self.disk_total = du.total;
            self.disk_used = du.used;
            self.disk_last_refresh = now;
        }
        s.disk_used = self.disk_used;

        // 网络：速率 = 字节差 / 采样间隔秒数（对齐 Go TrackNetworkSpeed）
        if (readNetCounters(&buf, self.nic_allowlist)) |cur| {
            const now_ms = compat.milliTimestamp();
            if (self.has_prev and self.prev_net_ms > 0) {
                const elapsed_ms = now_ms - self.prev_net_ms;
                if (elapsed_ms > 0) {
                    const in_diff = cur.in_bytes -| self.prev_net.in_bytes;
                    const out_diff = cur.out_bytes -| self.prev_net.out_bytes;
                    s.net_in_speed = @as(u64, @intCast(in_diff)) * 1000 / @as(u64, @intCast(elapsed_ms));
                    s.net_out_speed = @as(u64, @intCast(out_diff)) * 1000 / @as(u64, @intCast(elapsed_ms));
                }
            }
            s.net_in_transfer = cur.in_bytes;
            s.net_out_transfer = cur.out_bytes;
            self.prev_net = cur;
            self.prev_net_ms = now_ms;
        }

        // load
        if (readSmallFile("/proc/loadavg", &buf)) |data| {
            var it = std.mem.tokenizeAny(u8, data, " ");
            if (it.next()) |t| s.load1 = std.fmt.parseFloat(f64, t) catch 0;
            if (it.next()) |t| s.load5 = std.fmt.parseFloat(f64, t) catch 0;
            if (it.next()) |t| s.load15 = std.fmt.parseFloat(f64, t) catch 0;
        }
        if (self.skip_procs_count) {
            s.process_count = 0;
        } else {
            // 进程数：统计 /proc 下数字 PID 目录（Go process.Pids() 同款）
            s.process_count = countProcesses();
        }

        // 连接数（未启用跳过选项时）
        if (!self.skip_connection_count) {
            s.tcp_conn_count = countProcNet("/proc/net/tcp", &buf) + countProcNet("/proc/net/tcp6", &buf);
            s.udp_conn_count = countProcNet("/proc/net/udp", &buf) + countProcNet("/proc/net/udp6", &buf);
        }

        // uptime
        if (readSmallFile("/proc/uptime", &buf)) |data| {
            var it = std.mem.tokenizeAny(u8, data, " ");
            if (it.next()) |t| s.uptime = @intFromFloat(std.fmt.parseFloat(f64, t) catch 0);
        }

        // 温度 / GPU（调用者负责释放切片）
        if (want_temperature) {
            if (alloc) |a| s.temperatures = sensors.readTemperatures(a);
        }
        if (want_gpu) {
            if (alloc) |a| {
                const info = sensors.collectGpu(a);
                s.gpus = info.stats;
                s.gpu_models = info.models;
            }
        }

        return s;
    }
};

const testing = std.testing;

test "freeHost releases elements before slice arrays" {
    const alloc = std.testing.allocator;
    var info = HostInfo{};
    info.platform = try alloc.dupe(u8, "linux");
    info.platform_version = try alloc.dupe(u8, "12");
    info.arch = try alloc.dupe(u8, "amd64");
    info.virtualization = try alloc.dupe(u8, "docker");
    const cpu = try alloc.alloc([]const u8, 2);
    cpu[0] = try alloc.dupe(u8, "cpu a");
    cpu[1] = try alloc.dupe(u8, "cpu b");
    info.cpu = cpu;
    const gpu = try alloc.alloc([]const u8, 1);
    gpu[0] = try alloc.dupe(u8, "gpu model");
    info.gpu = gpu;
    freeHost(alloc, &info);
    try std.testing.expectEqual(@as(usize, 0), info.cpu.len);
    try std.testing.expectEqual(@as(usize, 0), info.gpu.len);
}

test "parseU64Field" {
    const line = "MemTotal:       16384256 kB";
    try testing.expectEqual(@as(u64, 16384256), parseU64Field(line, "MemTotal".len).?);
}

test "mapArch" {
    try testing.expectEqualStrings("amd64", mapArch("x86_64"));
    try testing.expectEqualStrings("arm64", mapArch("aarch64"));
}

test "nic exclusion semantics match Go" {
    const no_allow: []const config_mod.NicEntry = &.{};
    // 默认排除列表
    try testing.expect(nicExcluded("lo", no_allow));
    try testing.expect(nicExcluded("eth0", no_allow) == false); // 名字里没有子串命中
    try testing.expect(nicExcluded("vethabc123", no_allow));
    try testing.expect(nicExcluded("docker0", no_allow));
    try testing.expect(nicExcluded("br-1a2b3c", no_allow));
    try testing.expect(nicExcluded("tailscale0", no_allow));
    try testing.expect(nicExcluded("Meta", no_allow));
    try testing.expect(nicExcluded("ens18", no_allow) == false);
    // allowlist 允许的网卡即使命中排除子串也保留
    const allow = [_]config_mod.NicEntry{.{ .name = "tun0", .allow = true }};
    try testing.expect(nicExcluded("tun0", &allow) == false);
    // allowlist 非空时未列出的全部排除
    const allow2 = [_]config_mod.NicEntry{.{ .name = "eth0", .allow = true }};
    try testing.expect(nicExcluded("ens18", &allow2));
    // 显式 allow=false 也排除
    const deny = [_]config_mod.NicEntry{.{ .name = "eth1", .allow = false }};
    try testing.expect(nicExcluded("eth1", &deny));
}

test "fstype expected filter" {
    try testing.expect(fstypeExpected("ext4"));
    try testing.expect(fstypeExpected("xfs"));
    try testing.expect(fstypeExpected("fuse.rclone"));
    try testing.expect(fstypeExpected("tmpfs") == false);
    try testing.expect(fstypeExpected("overlay") == false);
    try testing.expect(fstypeExpected("proc") == false);
}

test "stripQuotes" {
    try testing.expectEqualStrings("debian", stripQuotes("\"debian\""));
    try testing.expectEqualStrings("12.5", stripQuotes("'12.5'"));
    try testing.expectEqualStrings("bare", stripQuotes("bare"));
}

test "cpu times parse" {
    var buf: [4096]u8 = undefined;
    const data = std.fmt.bufPrint(&buf, "cpu  100 0 50 850 0 0 0 0 0 0\n", .{}) catch unreachable;
    // readCpuTimes 只读 /proc，直接验证解析逻辑内联
    var total: u64 = 0;
    var idle: u64 = 0;
    var it = std.mem.tokenizeAny(u8, data["cpu ".len..], " ");
    var idx: usize = 0;
    while (it.next()) |tok| {
        const v = std.fmt.parseInt(u64, tok, 10) catch 0;
        if (idx == 3 or idx == 4) idle += v;
        total += v;
        idx += 1;
    }
    try testing.expectEqual(@as(u64, 1000), total);
    try testing.expectEqual(@as(u64, 850), idle);
}
