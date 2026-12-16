//! agent 配置：config.yml（可执行文件同目录）+ NZ_* 环境变量覆盖。
//! 字段名与 Go agent 的 koanf 标签一致；YAML 解析覆盖 agent 用到的扁平结构
//! （标量 / 字符串列表 / 字符串-布尔 map）。

const std = @import("std");
const posix = std.posix;
const compat = @import("compat.zig");

pub const Config = struct {
    debug: bool = false,
    server: []const u8 = "",
    client_secret: []const u8 = "",
    uuid: []const u8 = "",

    hard_drive_partition_allowlist: []const []const u8 = &.{},
    nic_allowlist: []const NicEntry = &.{},
    dns: []const []const u8 = &.{},
    gpu: bool = false,
    temperature: bool = false,
    skip_connection_count: bool = false,
    skip_procs_count: bool = false,
    /// 对齐 Go agent：默认开启自动更新（更新源为本仓库 GitHub Releases）。
    disable_auto_update: bool = false,
    disable_force_update: bool = false,
    disable_command_execute: bool = false,
    report_delay: u32 = 3,
    tls: bool = false,
    insecure_tls: bool = false,
    use_ipv6_country_code: bool = false,
    use_gitee_to_upgrade: bool = false,
    use_atomgit_to_upgrade: bool = false,
    disable_nat: bool = false,
    disable_send_query: bool = false,
    ip_report_period: u32 = 1800,
    self_update_period: u32 = 0,
    custom_ip_api: []const []const u8 = &.{},

    /// 配置文件路径（Save 用）
    file_path: []const u8 = "",
};

pub const NicEntry = struct {
    name: []const u8,
    allow: bool,
};

const ParseError = error{ OutOfMemory, InvalidConfig };

/// 读取配置：先 YAML 文件（存在时），后 NZ_* 环境变量覆盖。
/// file_path 为配置文件路径；分配的内存来自 alloc（进程生命周期）。
pub fn load(alloc: std.mem.Allocator, file_path: []const u8) ParseError!Config {
    var cfg = Config{};
    // 相对路径（-c ./config.yml）解析为绝对路径，后续 Save/ApplyConfig 不再触发
    // 绝对路径断言
    cfg.file_path = resolveAbsolute(alloc, file_path) catch return error.OutOfMemory;

    if (readFileAlloc(alloc, cfg.file_path)) |content| {
        defer alloc.free(content);
        try parseYamlInto(alloc, &cfg, content);
    }

    applyEnv(alloc, &cfg) catch return error.OutOfMemory;

    if (cfg.uuid.len == 0) {
        cfg.uuid = generateUuid(alloc) catch return error.OutOfMemory;
        save(alloc, &cfg) catch {};
    }

    // 默认值（对齐 Go ValidateConfig；server/secret 的非空校验在 flag 覆盖后进行）
    validate(&cfg) catch return error.InvalidConfig;
    if (cfg.uuid.len > 0 and !isValidUuid(cfg.uuid)) return error.InvalidConfig;
    return cfg;
}

/// 把路径转为绝对路径（已绝对则直接拷贝）。
pub fn resolveAbsolute(alloc: std.mem.Allocator, path: []const u8) ![]u8 {
    if (std.fs.path.isAbsolute(path)) return alloc.dupe(u8, path);
    var cwd_buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = try std.process.currentPath(compat.io(), &cwd_buf);
    return std.fs.path.join(alloc, &.{ cwd_buf[0..n], path });
}

/// 对齐 Go ValidateConfig 的取值规整与校验（不含 server/secret/uuid 非空校验，
/// 因为 CLI 旗标可能稍后覆盖）。面板远程下发配置必须用 validateForApply。
pub fn validate(cfg: *Config) !void {
    if (cfg.report_delay == 0) cfg.report_delay = 3;
    if (cfg.report_delay < 1 or cfg.report_delay > 4) return error.InvalidReportDelay;
    if (cfg.ip_report_period == 0) {
        cfg.ip_report_period = 1800;
    } else if (cfg.ip_report_period < 30) {
        cfg.ip_report_period = 30;
    }
    for (cfg.custom_ip_api) |api_url| {
        if (!hasHttpScheme(api_url)) return error.InvalidCustomIPApi;
    }
}

/// 远程下发配置（ApplyConfig / ServerTransferApply）的完整校验：
/// 在 validate 的基础上检查连接三要素。Go agent 的 ValidateConfig 对远程编辑
/// 同样要求 server/client_secret/uuid 合法——一旦把这三者改成空值落盘，
/// agent 就再也连不回面板、也没法再远程改回来。
pub fn validateForApply(cfg: *Config) !void {
    try validate(cfg);
    if (cfg.server.len == 0) return error.InvalidServer;
    if (cfg.client_secret.len == 0) return error.InvalidClientSecret;
    if (!isValidUuid(cfg.uuid)) return error.InvalidUuid;
}

/// UUID 形态校验（8-4-4-4-12 十六进制，大小写均可）。
pub fn isValidUuid(s: []const u8) bool {
    if (s.len != 36) return false;
    for (s, 0..) |c, i| {
        switch (i) {
            8, 13, 18, 23 => if (c != '-') return false,
            else => if (!std.ascii.isHex(c)) return false,
        }
    }
    return true;
}

fn hasHttpScheme(url: []const u8) bool {
    const scheme_end = std.mem.indexOf(u8, url, "://") orelse return false;
    const scheme = url[0..scheme_end];
    return std.mem.eql(u8, scheme, "http") or std.mem.eql(u8, scheme, "https");
}

/// CLI 参数覆盖配置（urfave/cli 语义：命令行 > 配置文件）
pub fn overrideFromFlags(cfg: *Config, server: ?[]const u8, secret: ?[]const u8, uuid: ?[]const u8, tls: ?bool, debug: ?bool) void {
    if (server) |v| cfg.server = v;
    if (secret) |v| cfg.client_secret = v;
    if (uuid) |v| cfg.uuid = v;
    if (tls) |v| {
        cfg.tls = v;
        if (!v) cfg.insecure_tls = false;
    }
    if (debug) |v| cfg.debug = v;
}

// ---------------------------------------------------------------------------
// 极简 YAML 解析：key: value / key: + "- item" 列表 / key: + "name: bool" map。
// 支持行内 flow 集合（dns: [1.1.1.1, 8.8.8.8]、nic_allowlist: {eth0: true}）、
// 单/双引号标量（含转义）以及行尾注释。

fn isYamlSpace(c: u8) bool {
    return c == ' ' or c == '\t';
}

fn isListKey(key: []const u8) bool {
    return std.mem.eql(u8, key, "hard_drive_partition_allowlist") or
        std.mem.eql(u8, key, "dns") or
        std.mem.eql(u8, key, "custom_ip_api");
}

/// 去掉行内注释：`#` 仅在引号外、且位于行首或空白之后时才开始注释。
fn stripComment(line: []const u8) []const u8 {
    var quote: u8 = 0;
    var i: usize = 0;
    while (i < line.len) : (i += 1) {
        const c = line[i];
        if (quote != 0) {
            if (quote == '"' and c == '\\') {
                i += 1;
                continue;
            }
            if (c == quote) {
                if (quote == '\'' and i + 1 < line.len and line[i + 1] == '\'') {
                    i += 1;
                    continue;
                }
                quote = 0;
            }
        } else if (c == '"' or c == '\'') {
            quote = c;
        } else if (c == '#' and (i == 0 or isYamlSpace(line[i - 1]))) {
            return line[0..i];
        }
    }
    return line;
}

/// 在引号/嵌套集合之外查找字符（用于 key: value 的冒号）。
fn indexOfUnquoted(line: []const u8, needle: u8) ?usize {
    var quote: u8 = 0;
    var depth: usize = 0;
    var i: usize = 0;
    while (i < line.len) : (i += 1) {
        const c = line[i];
        if (quote != 0) {
            if (quote == '"' and c == '\\') {
                i += 1;
                continue;
            }
            if (c == quote) {
                if (quote == '\'' and i + 1 < line.len and line[i + 1] == '\'') {
                    i += 1;
                    continue;
                }
                quote = 0;
            }
            continue;
        }
        switch (c) {
            '"', '\'' => quote = c,
            '[', '{' => depth += 1,
            ']', '}' => depth -|= 1,
            else => {},
        }
        if (depth == 0 and c == needle) return i;
    }
    return null;
}

fn unescapeDouble(alloc: std.mem.Allocator, s: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        const c = s[i];
        if (c != '\\' or i + 1 >= s.len) {
            try out.append(alloc, c);
            continue;
        }
        i += 1;
        switch (s[i]) {
            'n' => try out.append(alloc, '\n'),
            'r' => try out.append(alloc, '\r'),
            't' => try out.append(alloc, '\t'),
            '"' => try out.append(alloc, '"'),
            '\\' => try out.append(alloc, '\\'),
            '0' => try out.append(alloc, 0),
            else => {
                try out.append(alloc, '\\');
                try out.append(alloc, s[i]);
            },
        }
    }
    return out.toOwnedSlice(alloc);
}

/// 解析 YAML 标量：去空白、去引号并处理转义。返回值由调用者释放。
fn parseScalar(alloc: std.mem.Allocator, raw: []const u8) ![]const u8 {
    const s = std.mem.trim(u8, raw, " \t");
    if (s.len >= 2 and s[0] == '"' and s[s.len - 1] == '"') {
        return unescapeDouble(alloc, s[1 .. s.len - 1]);
    }
    if (s.len >= 2 and s[0] == '\'' and s[s.len - 1] == '\'') {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(alloc);
        var i: usize = 1;
        while (i + 1 < s.len) : (i += 1) {
            if (s[i] == '\'' and s[i + 1] == '\'') {
                try out.append(alloc, '\'');
                i += 1;
            } else {
                try out.append(alloc, s[i]);
            }
        }
        return out.toOwnedSlice(alloc);
    }
    return alloc.dupe(u8, s);
}

/// 切分 flow 集合内容（忽略引号内与嵌套 []/{} 中的分隔符）。
fn splitFlow(alloc: std.mem.Allocator, inner: []const u8, sep: u8) ![][]const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    errdefer out.deinit(alloc);
    var quote: u8 = 0;
    var depth: usize = 0;
    var start: usize = 0;
    var i: usize = 0;
    while (i < inner.len) : (i += 1) {
        const c = inner[i];
        if (quote != 0) {
            if (quote == '"' and c == '\\') {
                i += 1;
                continue;
            }
            if (c == quote) {
                if (quote == '\'' and i + 1 < inner.len and inner[i + 1] == '\'') {
                    i += 1;
                    continue;
                }
                quote = 0;
            }
            continue;
        }
        switch (c) {
            '"', '\'' => quote = c,
            '[', '{' => depth += 1,
            ']', '}' => depth -|= 1,
            else => {},
        }
        if (depth == 0 and c == sep) {
            try out.append(alloc, std.mem.trim(u8, inner[start..i], " \t"));
            start = i + 1;
        }
    }
    const tail = std.mem.trim(u8, inner[start..], " \t");
    if (tail.len > 0 or out.items.len > 0) try out.append(alloc, tail);
    return out.toOwnedSlice(alloc);
}

fn parseFlowListInto(alloc: std.mem.Allocator, cfg: *Config, key: []const u8, raw: []const u8) ParseError!void {
    const s = std.mem.trim(u8, raw, " \t");
    if (s.len < 2 or s[0] != '[' or s[s.len - 1] != ']') return error.InvalidConfig;
    const items = splitFlow(alloc, s[1 .. s.len - 1], ',') catch return error.OutOfMemory;
    defer alloc.free(items);
    for (items) |item_raw| {
        if (item_raw.len == 0) continue;
        const item = parseScalar(alloc, item_raw) catch return error.OutOfMemory;
        appendListValue(alloc, cfg, key, item) catch {
            alloc.free(item);
            return error.OutOfMemory;
        };
        alloc.free(item);
    }
}

fn parseFlowMapInto(alloc: std.mem.Allocator, cfg: *Config, raw: []const u8) ParseError!void {
    const s = std.mem.trim(u8, raw, " \t");
    if (s.len < 2 or s[0] != '{' or s[s.len - 1] != '}') return error.InvalidConfig;
    const items = splitFlow(alloc, s[1 .. s.len - 1], ',') catch return error.OutOfMemory;
    defer alloc.free(items);
    for (items) |item_raw| {
        if (item_raw.len == 0) continue;
        const colon = indexOfUnquoted(item_raw, ':') orelse continue;
        const name = parseScalar(alloc, item_raw[0..colon]) catch return error.OutOfMemory;
        const value = parseScalar(alloc, item_raw[colon + 1 ..]) catch {
            alloc.free(name);
            return error.OutOfMemory;
        };
        cfg.nic_allowlist = appendSlice(NicEntry, alloc, cfg.nic_allowlist, .{
            .name = name,
            .allow = boolish(value),
        }) catch {
            alloc.free(name);
            alloc.free(value);
            return error.OutOfMemory;
        };
        alloc.free(value);
    }
}

fn parseYamlInto(alloc: std.mem.Allocator, cfg: *Config, content: []const u8) ParseError!void {
    var current_list_key: ?[]const u8 = null;
    var current_map_key = false;

    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |raw_line| {
        const no_comment = stripComment(raw_line);
        const line = std.mem.trimEnd(u8, no_comment, " \t\r");
        if (line.len == 0) continue;

        const trimmed = std.mem.trimStart(u8, line, " \t");
        const is_indented = trimmed.len < line.len;

        if (is_indented) {
            // 列表项 "- item"
            if (trimmed.len > 0 and trimmed[0] == '-' and (trimmed.len == 1 or isYamlSpace(trimmed[1]))) {
                if (current_list_key) |key| {
                    const item = parseScalar(alloc, trimmed[1..]) catch return error.OutOfMemory;
                    appendListValue(alloc, cfg, key, item) catch {
                        alloc.free(item);
                        return error.OutOfMemory;
                    };
                    alloc.free(item);
                }
                continue;
            }
            // 缩进的 map 子项 "name: true"（仅 nic_allowlist）
            if (current_map_key) {
                if (indexOfUnquoted(trimmed, ':')) |colon| {
                    const name = parseScalar(alloc, trimmed[0..colon]) catch return error.OutOfMemory;
                    const value = parseScalar(alloc, trimmed[colon + 1 ..]) catch {
                        alloc.free(name);
                        return error.OutOfMemory;
                    };
                    cfg.nic_allowlist = appendSlice(NicEntry, alloc, cfg.nic_allowlist, .{
                        .name = name,
                        .allow = boolish(value),
                    }) catch {
                        alloc.free(name);
                        alloc.free(value);
                        return error.OutOfMemory;
                    };
                    alloc.free(value);
                }
            }
            continue;
        }

        current_list_key = null;
        current_map_key = false;

        const colon = indexOfUnquoted(line, ':') orelse continue;
        const key = std.mem.trim(u8, line[0..colon], " \t");
        const value_raw = std.mem.trim(u8, line[colon + 1 ..], " \t");

        if (isListKey(key)) {
            if (value_raw.len == 0) {
                current_list_key = key;
            } else if (value_raw[0] == '[') {
                try parseFlowListInto(alloc, cfg, key, value_raw);
            } else {
                const item = parseScalar(alloc, value_raw) catch return error.OutOfMemory;
                appendListValue(alloc, cfg, key, item) catch {
                    alloc.free(item);
                    return error.OutOfMemory;
                };
                alloc.free(item);
            }
            continue;
        }

        if (std.mem.eql(u8, key, "nic_allowlist")) {
            if (value_raw.len == 0) {
                current_map_key = true;
            } else if (value_raw[0] == '{') {
                try parseFlowMapInto(alloc, cfg, value_raw);
            }
            continue;
        }

        if (value_raw.len == 0) continue; // 非列表字段的空值：忽略
        const value = parseScalar(alloc, value_raw) catch return error.OutOfMemory;
        defer alloc.free(value);
        setValue(alloc, cfg, key, value) catch return error.OutOfMemory;
    }
}

fn appendSlice(comptime T: type, alloc: std.mem.Allocator, old: []const T, item: T) ![]const T {
    var list: std.ArrayList(T) = .empty;
    try list.appendSlice(alloc, old);
    try list.append(alloc, item);
    return list.toOwnedSlice(alloc);
}

fn appendListValue(alloc: std.mem.Allocator, cfg: *Config, key: []const u8, item: []const u8) !void {
    const duped = try alloc.dupe(u8, item);
    if (std.mem.eql(u8, key, "hard_drive_partition_allowlist")) {
        cfg.hard_drive_partition_allowlist = try appendSlice([]const u8, alloc, cfg.hard_drive_partition_allowlist, duped);
    } else if (std.mem.eql(u8, key, "dns")) {
        cfg.dns = try appendSlice([]const u8, alloc, cfg.dns, duped);
    } else if (std.mem.eql(u8, key, "custom_ip_api")) {
        cfg.custom_ip_api = try appendSlice([]const u8, alloc, cfg.custom_ip_api, duped);
    }
}

fn setValue(alloc: std.mem.Allocator, cfg: *Config, key: []const u8, value: []const u8) !void {
    if (std.mem.eql(u8, key, "debug")) {
        cfg.debug = boolish(value);
    } else if (std.mem.eql(u8, key, "server")) {
        cfg.server = try alloc.dupe(u8, value);
    } else if (std.mem.eql(u8, key, "client_secret")) {
        cfg.client_secret = try alloc.dupe(u8, value);
    } else if (std.mem.eql(u8, key, "uuid")) {
        cfg.uuid = try alloc.dupe(u8, value);
    } else if (std.mem.eql(u8, key, "gpu")) {
        cfg.gpu = boolish(value);
    } else if (std.mem.eql(u8, key, "temperature")) {
        cfg.temperature = boolish(value);
    } else if (std.mem.eql(u8, key, "skip_connection_count")) {
        cfg.skip_connection_count = boolish(value);
    } else if (std.mem.eql(u8, key, "skip_procs_count")) {
        cfg.skip_procs_count = boolish(value);
    } else if (std.mem.eql(u8, key, "disable_auto_update")) {
        cfg.disable_auto_update = boolish(value);
    } else if (std.mem.eql(u8, key, "disable_force_update")) {
        cfg.disable_force_update = boolish(value);
    } else if (std.mem.eql(u8, key, "disable_command_execute")) {
        cfg.disable_command_execute = boolish(value);
    } else if (std.mem.eql(u8, key, "report_delay")) {
        cfg.report_delay = std.fmt.parseInt(u32, value, 10) catch cfg.report_delay;
    } else if (std.mem.eql(u8, key, "tls")) {
        cfg.tls = boolish(value);
    } else if (std.mem.eql(u8, key, "insecure_tls")) {
        cfg.insecure_tls = boolish(value);
        if (cfg.insecure_tls) cfg.tls = true;
    } else if (std.mem.eql(u8, key, "use_ipv6_country_code")) {
        cfg.use_ipv6_country_code = boolish(value);
    } else if (std.mem.eql(u8, key, "use_gitee_to_upgrade")) {
        cfg.use_gitee_to_upgrade = boolish(value);
    } else if (std.mem.eql(u8, key, "use_atomgit_to_upgrade")) {
        cfg.use_atomgit_to_upgrade = boolish(value);
    } else if (std.mem.eql(u8, key, "disable_nat")) {
        cfg.disable_nat = boolish(value);
    } else if (std.mem.eql(u8, key, "disable_send_query")) {
        cfg.disable_send_query = boolish(value);
    } else if (std.mem.eql(u8, key, "ip_report_period")) {
        cfg.ip_report_period = std.fmt.parseInt(u32, value, 10) catch cfg.ip_report_period;
    } else if (std.mem.eql(u8, key, "self_update_period")) {
        cfg.self_update_period = std.fmt.parseInt(u32, value, 10) catch cfg.self_update_period;
    }
}

/// YAML 1.1 布尔（sigs.k8s.io/yaml 同款语义）：true/false、yes/no、on/off、1/0。
fn boolish(v: []const u8) bool {
    const s = std.mem.trim(u8, v, " \t");
    return std.ascii.eqlIgnoreCase(s, "true") or
        std.ascii.eqlIgnoreCase(s, "yes") or
        std.ascii.eqlIgnoreCase(s, "on") or
        std.mem.eql(u8, s, "1");
}

/// NZ_* 环境变量覆盖（键名去掉前缀后小写匹配）。标量走 setValue，
/// 列表（逗号分隔）与 nic_allowlist（name=true,...）单独处理。
fn applyEnv(alloc: std.mem.Allocator, cfg: *Config) !void {
    var map = try compat.environMap(alloc);
    defer map.deinit();
    var it = map.iterator();
    while (it.next()) |entry| {
        const raw_key = entry.key_ptr.*;
        if (!std.ascii.startsWithIgnoreCase(raw_key, "NZ_")) continue;
        const key = try std.ascii.allocLowerString(alloc, raw_key["NZ_".len..]);
        defer alloc.free(key);
        const value = entry.value_ptr.*;

        if (isListKey(key)) {
            try applyEnvList(alloc, cfg, key, value);
        } else if (std.mem.eql(u8, key, "nic_allowlist")) {
            try applyEnvNicMap(alloc, cfg, value);
        } else {
            setValue(alloc, cfg, key, value) catch return error.OutOfMemory;
        }
    }
}

fn applyEnvList(alloc: std.mem.Allocator, cfg: *Config, key: []const u8, value: []const u8) !void {
    var it = std.mem.splitScalar(u8, value, ',');
    while (it.next()) |raw| {
        const item = std.mem.trim(u8, raw, " \t");
        if (item.len == 0) continue;
        try appendListValue(alloc, cfg, key, item);
    }
}

/// NZ_NIC_ALLOWLIST="eth0=true,eth1=false"
fn applyEnvNicMap(alloc: std.mem.Allocator, cfg: *Config, value: []const u8) !void {
    var it = std.mem.splitScalar(u8, value, ',');
    while (it.next()) |raw| {
        const item = std.mem.trim(u8, raw, " \t");
        if (item.len == 0) continue;
        const sep = std.mem.indexOfAny(u8, item, "=:") orelse item.len;
        const name = std.mem.trim(u8, item[0..sep], " \t");
        if (name.len == 0) continue;
        const allow_raw = if (sep < item.len) item[sep + 1 ..] else "true";
        cfg.nic_allowlist = try appendSlice(NicEntry, alloc, cfg.nic_allowlist, .{
            .name = try alloc.dupe(u8, name),
            .allow = boolish(allow_raw),
        });
    }
}

// ---------------------------------------------------------------------------
// JSON 输出（TaskTypeReportConfig，字段名与 Go AgentConfig 的 json 标签一致）

pub fn toJson(alloc: std.mem.Allocator, cfg: *const Config) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    const w = &out;
    var first = true;
    try w.appendSlice(alloc, "{");
    try appendJsonBool(alloc, w, &first, "debug", cfg.debug);
    try appendJsonStr(alloc, w, &first, "server", cfg.server);
    try appendJsonStr(alloc, w, &first, "client_secret", cfg.client_secret);
    try appendJsonStr(alloc, w, &first, "uuid", cfg.uuid);
    // 列表字段（omitempty：空时省略）
    if (cfg.hard_drive_partition_allowlist.len > 0)
        try appendJsonStrList(alloc, w, &first, "hard_drive_partition_allowlist", cfg.hard_drive_partition_allowlist);
    if (cfg.nic_allowlist.len > 0)
        try appendJsonNicMap(alloc, w, &first, "nic_allowlist", cfg.nic_allowlist);
    if (cfg.dns.len > 0)
        try appendJsonStrList(alloc, w, &first, "dns", cfg.dns);
    try appendJsonBool(alloc, w, &first, "gpu", cfg.gpu);
    try appendJsonBool(alloc, w, &first, "temperature", cfg.temperature);
    try appendJsonBool(alloc, w, &first, "skip_connection_count", cfg.skip_connection_count);
    try appendJsonBool(alloc, w, &first, "skip_procs_count", cfg.skip_procs_count);
    try appendJsonBool(alloc, w, &first, "disable_auto_update", cfg.disable_auto_update);
    try appendJsonBool(alloc, w, &first, "disable_force_update", cfg.disable_force_update);
    try appendJsonBool(alloc, w, &first, "disable_command_execute", cfg.disable_command_execute);
    try appendJsonU32(alloc, w, &first, "report_delay", cfg.report_delay);
    try appendJsonBool(alloc, w, &first, "tls", cfg.tls);
    try appendJsonBool(alloc, w, &first, "insecure_tls", cfg.insecure_tls);
    try appendJsonBool(alloc, w, &first, "use_ipv6_country_code", cfg.use_ipv6_country_code);
    try appendJsonBool(alloc, w, &first, "use_gitee_to_upgrade", cfg.use_gitee_to_upgrade);
    try appendJsonBool(alloc, w, &first, "use_atomgit_to_upgrade", cfg.use_atomgit_to_upgrade);
    try appendJsonBool(alloc, w, &first, "disable_nat", cfg.disable_nat);
    try appendJsonBool(alloc, w, &first, "disable_send_query", cfg.disable_send_query);
    try appendJsonU32(alloc, w, &first, "ip_report_period", cfg.ip_report_period);
    try appendJsonU32(alloc, w, &first, "self_update_period", cfg.self_update_period);
    if (cfg.custom_ip_api.len > 0)
        try appendJsonStrList(alloc, w, &first, "custom_ip_api", cfg.custom_ip_api);
    try w.appendSlice(alloc, "}");
    return out.toOwnedSlice(alloc);
}

fn appendJsonKey(alloc: std.mem.Allocator, w: *std.ArrayList(u8), first: *bool, key: []const u8) !void {
    if (!first.*) try w.append(alloc, ',');
    first.* = false;
    try w.append(alloc, '"');
    try w.appendSlice(alloc, key);
    try w.appendSlice(alloc, "\":");
}

fn appendJsonBool(alloc: std.mem.Allocator, w: *std.ArrayList(u8), first: *bool, key: []const u8, v: bool) !void {
    try appendJsonKey(alloc, w, first, key);
    try w.appendSlice(alloc, if (v) "true" else "false");
}

fn appendJsonU32(alloc: std.mem.Allocator, w: *std.ArrayList(u8), first: *bool, key: []const u8, v: u32) !void {
    try appendJsonKey(alloc, w, first, key);
    var buf: [16]u8 = undefined;
    try w.appendSlice(alloc, std.fmt.bufPrint(&buf, "{d}", .{v}) catch "0");
}

fn appendJsonStr(alloc: std.mem.Allocator, w: *std.ArrayList(u8), first: *bool, key: []const u8, v: []const u8) !void {
    try appendJsonKey(alloc, w, first, key);
    try appendJsonEscaped(alloc, w, v);
}

fn appendJsonEscaped(alloc: std.mem.Allocator, w: *std.ArrayList(u8), v: []const u8) !void {
    try w.append(alloc, '"');
    for (v) |c| {
        switch (c) {
            '"' => try w.appendSlice(alloc, "\\\""),
            '\\' => try w.appendSlice(alloc, "\\\\"),
            '\n' => try w.appendSlice(alloc, "\\n"),
            '\r' => try w.appendSlice(alloc, "\\r"),
            '\t' => try w.appendSlice(alloc, "\\t"),
            else => try w.append(alloc, c),
        }
    }
    try w.append(alloc, '"');
}

fn appendJsonStrList(alloc: std.mem.Allocator, w: *std.ArrayList(u8), first: *bool, key: []const u8, list: []const []const u8) !void {
    try appendJsonKey(alloc, w, first, key);
    try w.append(alloc, '[');
    for (list, 0..) |item, i| {
        if (i > 0) try w.append(alloc, ',');
        try appendJsonEscaped(alloc, w, item);
    }
    try w.append(alloc, ']');
}

fn appendJsonNicMap(alloc: std.mem.Allocator, w: *std.ArrayList(u8), first: *bool, key: []const u8, list: []const NicEntry) !void {
    try appendJsonKey(alloc, w, first, key);
    try w.append(alloc, '{');
    for (list, 0..) |e, i| {
        if (i > 0) try w.append(alloc, ',');
        try appendJsonEscaped(alloc, w, e.name);
        try w.append(alloc, ':');
        try w.appendSlice(alloc, if (e.allow) "true" else "false");
    }
    try w.append(alloc, '}');
}

// ---------------------------------------------------------------------------
// JSON 合并（TaskTypeApplyConfig / TaskTypeServerTransferApply：面板推送配置）。
// 语义与 Go json.Unmarshal 到 AgentConfig 副本一致：只覆盖 payload 中出现的字段。

pub const JsonMirror = struct {
    debug: ?bool = null,
    server: ?[]const u8 = null,
    client_secret: ?[]const u8 = null,
    uuid: ?[]const u8 = null,
    hard_drive_partition_allowlist: ?[]const []const u8 = null,
    nic_allowlist: ?std.json.Value = null,
    dns: ?[]const []const u8 = null,
    gpu: ?bool = null,
    temperature: ?bool = null,
    skip_connection_count: ?bool = null,
    skip_procs_count: ?bool = null,
    disable_auto_update: ?bool = null,
    disable_force_update: ?bool = null,
    disable_command_execute: ?bool = null,
    report_delay: ?u32 = null,
    tls: ?bool = null,
    insecure_tls: ?bool = null,
    use_ipv6_country_code: ?bool = null,
    use_gitee_to_upgrade: ?bool = null,
    use_atomgit_to_upgrade: ?bool = null,
    disable_nat: ?bool = null,
    disable_send_query: ?bool = null,
    ip_report_period: ?u32 = null,
    self_update_period: ?u32 = null,
    custom_ip_api: ?[]const []const u8 = null,
};

/// 解析 JSON payload 并合并到 cfg（原地修改）。返回是否至少覆盖了一个字段。
/// 注意：内存来自 alloc（进程生命周期）；解析失败返回 error。
pub fn mergeJson(alloc: std.mem.Allocator, cfg: *Config, json_bytes: []const u8) !bool {
    const parsed = std.json.parseFromSlice(JsonMirror, alloc, json_bytes, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    }) catch |err| return err;
    defer parsed.deinit();
    const m = parsed.value;

    // 列表字段显式为 null 时清空（Go json.Unmarshal 到 nil 切片语义）
    const raw = std.json.parseFromSlice(std.json.Value, alloc, json_bytes, .{}) catch null;
    defer if (raw) |r| r.deinit();
    if (raw) |r| {
        if (r.value == .object) {
            const obj = r.value.object;
            if (obj.get("dns")) |v| if (v == .null) {
                cfg.dns = &.{};
            };
            if (obj.get("hard_drive_partition_allowlist")) |v| if (v == .null) {
                cfg.hard_drive_partition_allowlist = &.{};
            };
            if (obj.get("custom_ip_api")) |v| if (v == .null) {
                cfg.custom_ip_api = &.{};
            };
            if (obj.get("nic_allowlist")) |v| if (v == .null) {
                cfg.nic_allowlist = &.{};
            };
        }
    }

    var touched = false;
    if (m.debug) |v| {
        cfg.debug = v;
        touched = true;
    }
    if (m.server) |v| {
        cfg.server = try alloc.dupe(u8, v);
        touched = true;
    }
    if (m.client_secret) |v| {
        cfg.client_secret = try alloc.dupe(u8, v);
        touched = true;
    }
    if (m.uuid) |v| {
        cfg.uuid = try alloc.dupe(u8, v);
        touched = true;
    }
    if (m.hard_drive_partition_allowlist) |list| {
        cfg.hard_drive_partition_allowlist = try dupeStrList(alloc, list);
        touched = true;
    }
    if (m.nic_allowlist) |val| {
        cfg.nic_allowlist = try parseNicAllowlist(alloc, val);
        touched = true;
    }
    if (m.dns) |list| {
        cfg.dns = try dupeStrList(alloc, list);
        touched = true;
    }
    if (m.gpu) |v| {
        cfg.gpu = v;
        touched = true;
    }
    if (m.temperature) |v| {
        cfg.temperature = v;
        touched = true;
    }
    if (m.skip_connection_count) |v| {
        cfg.skip_connection_count = v;
        touched = true;
    }
    if (m.skip_procs_count) |v| {
        cfg.skip_procs_count = v;
        touched = true;
    }
    if (m.disable_auto_update) |v| {
        cfg.disable_auto_update = v;
        touched = true;
    }
    if (m.disable_force_update) |v| {
        cfg.disable_force_update = v;
        touched = true;
    }
    if (m.disable_command_execute) |v| {
        cfg.disable_command_execute = v;
        touched = true;
    }
    if (m.report_delay) |v| {
        cfg.report_delay = v;
        touched = true;
    }
    if (m.tls) |v| {
        cfg.tls = v;
        touched = true;
    }
    if (m.insecure_tls) |v| {
        cfg.insecure_tls = v;
        if (v) cfg.tls = true;
        touched = true;
    }
    if (m.use_ipv6_country_code) |v| {
        cfg.use_ipv6_country_code = v;
        touched = true;
    }
    if (m.use_gitee_to_upgrade) |v| {
        cfg.use_gitee_to_upgrade = v;
        touched = true;
    }
    if (m.use_atomgit_to_upgrade) |v| {
        cfg.use_atomgit_to_upgrade = v;
        touched = true;
    }
    if (m.disable_nat) |v| {
        cfg.disable_nat = v;
        touched = true;
    }
    if (m.disable_send_query) |v| {
        cfg.disable_send_query = v;
        touched = true;
    }
    if (m.ip_report_period) |v| {
        cfg.ip_report_period = v;
        touched = true;
    }
    if (m.self_update_period) |v| {
        cfg.self_update_period = v;
        touched = true;
    }
    if (m.custom_ip_api) |list| {
        cfg.custom_ip_api = try dupeStrList(alloc, list);
        touched = true;
    }
    return touched;
}

fn dupeStrList(alloc: std.mem.Allocator, list: []const []const u8) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    errdefer out.deinit(alloc);
    for (list) |item| try out.append(alloc, try alloc.dupe(u8, item));
    return out.toOwnedSlice(alloc);
}

/// nic_allowlist 兼容两种 JSON 形态：{"eth0": true} 或 ["eth0", "eth1"]（true）
fn parseNicAllowlist(alloc: std.mem.Allocator, val: std.json.Value) ![]const NicEntry {
    var out: std.ArrayList(NicEntry) = .empty;
    errdefer out.deinit(alloc);
    switch (val) {
        .object => |obj| {
            var it = obj.iterator();
            while (it.next()) |entry| {
                const allow = switch (entry.value_ptr.*) {
                    .bool => |b| b,
                    .string => |s| boolish(s),
                    else => false,
                };
                try out.append(alloc, .{ .name = try alloc.dupe(u8, entry.key_ptr.*), .allow = allow });
            }
        },
        .array => |arr| {
            for (arr.items) |item| {
                switch (item) {
                    .string => |s| try out.append(alloc, .{ .name = try alloc.dupe(u8, s), .allow = true }),
                    else => {},
                }
            }
        },
        else => {},
    }
    return out.toOwnedSlice(alloc);
}

// ---------------------------------------------------------------------------
// 保存（首次运行生成 UUID / secret 时写回）

pub fn save(alloc: std.mem.Allocator, cfg: *Config) !void {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(alloc);
    const w = &out;
    try w.appendSlice(alloc, "debug: ");
    try w.appendSlice(alloc, if (cfg.debug) "true" else "false");
    try w.appendSlice(alloc, "\nserver: ");
    try appendQuoted(alloc, w, cfg.server);
    try w.appendSlice(alloc, "\nclient_secret: ");
    try appendQuoted(alloc, w, cfg.client_secret);
    try w.appendSlice(alloc, "\nuuid: ");
    try appendQuoted(alloc, w, cfg.uuid);
    if (cfg.hard_drive_partition_allowlist.len > 0) {
        try w.appendSlice(alloc, "\nhard_drive_partition_allowlist:");
        for (cfg.hard_drive_partition_allowlist) |item| {
            try w.appendSlice(alloc, "\n  - ");
            try appendQuoted(alloc, w, item);
        }
    }
    if (cfg.nic_allowlist.len > 0) {
        try w.appendSlice(alloc, "\nnic_allowlist:");
        for (cfg.nic_allowlist) |e| {
            try w.appendSlice(alloc, "\n  ");
            try appendQuoted(alloc, w, e.name);
            try w.appendSlice(alloc, ": ");
            try w.appendSlice(alloc, if (e.allow) "true" else "false");
        }
    }
    if (cfg.dns.len > 0) {
        try w.appendSlice(alloc, "\ndns:");
        for (cfg.dns) |item| {
            try w.appendSlice(alloc, "\n  - ");
            try appendQuoted(alloc, w, item);
        }
    }
    if (cfg.custom_ip_api.len > 0) {
        try w.appendSlice(alloc, "\ncustom_ip_api:");
        for (cfg.custom_ip_api) |item| {
            try w.appendSlice(alloc, "\n  - ");
            try appendQuoted(alloc, w, item);
        }
    }
    try w.appendSlice(alloc, "\ngpu: ");
    try w.appendSlice(alloc, if (cfg.gpu) "true" else "false");
    try w.appendSlice(alloc, "\ntemperature: ");
    try w.appendSlice(alloc, if (cfg.temperature) "true" else "false");
    try w.appendSlice(alloc, "\nskip_connection_count: ");
    try w.appendSlice(alloc, if (cfg.skip_connection_count) "true" else "false");
    try w.appendSlice(alloc, "\nskip_procs_count: ");
    try w.appendSlice(alloc, if (cfg.skip_procs_count) "true" else "false");
    try w.appendSlice(alloc, "\ndisable_auto_update: ");
    try w.appendSlice(alloc, if (cfg.disable_auto_update) "true" else "false");
    try w.appendSlice(alloc, "\ndisable_force_update: ");
    try w.appendSlice(alloc, if (cfg.disable_force_update) "true" else "false");
    try w.appendSlice(alloc, "\ndisable_command_execute: ");
    try w.appendSlice(alloc, if (cfg.disable_command_execute) "true" else "false");
    var num_buf: [16]u8 = undefined;
    try w.appendSlice(alloc, "\nreport_delay: ");
    try w.appendSlice(alloc, std.fmt.bufPrint(&num_buf, "{d}", .{cfg.report_delay}) catch "3");
    try w.appendSlice(alloc, "\ntls: ");
    try w.appendSlice(alloc, if (cfg.tls) "true" else "false");
    try w.appendSlice(alloc, "\ninsecure_tls: ");
    try w.appendSlice(alloc, if (cfg.insecure_tls) "true" else "false");
    try w.appendSlice(alloc, "\nuse_ipv6_country_code: ");
    try w.appendSlice(alloc, if (cfg.use_ipv6_country_code) "true" else "false");
    try w.appendSlice(alloc, "\nuse_gitee_to_upgrade: ");
    try w.appendSlice(alloc, if (cfg.use_gitee_to_upgrade) "true" else "false");
    try w.appendSlice(alloc, "\nuse_atomgit_to_upgrade: ");
    try w.appendSlice(alloc, if (cfg.use_atomgit_to_upgrade) "true" else "false");
    try w.appendSlice(alloc, "\ndisable_nat: ");
    try w.appendSlice(alloc, if (cfg.disable_nat) "true" else "false");
    try w.appendSlice(alloc, "\ndisable_send_query: ");
    try w.appendSlice(alloc, if (cfg.disable_send_query) "true" else "false");
    try w.appendSlice(alloc, "\nself_update_period: ");
    try w.appendSlice(alloc, std.fmt.bufPrint(&num_buf, "{d}", .{cfg.self_update_period}) catch "0");
    try w.appendSlice(alloc, "\nip_report_period: ");
    try w.appendSlice(alloc, std.fmt.bufPrint(&num_buf, "{d}", .{cfg.ip_report_period}) catch "1800");
    try w.appendSlice(alloc, "\n");

    // 错误必须上抛：ApplyConfig 的 save-first 语义依赖"落盘失败就不换配置"，
    // 这里静默吞掉写入错误会让 agent 内存配置与磁盘配置分叉。
    // 用相对/绝对均可的 cwd 操作，并先写临时文件再原子替换，避免写一半崩溃损坏配置。
    const io = compat.io();
    if (std.fs.path.dirname(cfg.file_path)) |dir_path| {
        if (dir_path.len > 0) std.Io.Dir.createDirPath(.cwd(), io, dir_path) catch {};
    }
    var tmp_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_path = std.fmt.bufPrint(&tmp_buf, "{s}.tmp.{d}", .{ cfg.file_path, std.os.linux.getpid() }) catch return error.OutOfMemory;
    {
        const file = try std.Io.Dir.createFile(.cwd(), io, tmp_path, .{ .truncate = true });
        errdefer std.Io.Dir.deleteFile(.cwd(), io, tmp_path) catch {};
        defer file.close(io);
        // client_secret 在文件里：对齐 Go Save()，收紧到 0600。
        try file.setPermissions(io, std.Io.File.Permissions.fromMode(0o600));
        try file.writePositionalAll(io, out.items, 0);
        try file.sync(io);
    }
    std.Io.Dir.rename(.cwd(), tmp_path, .cwd(), cfg.file_path, io) catch |err| {
        std.Io.Dir.deleteFile(.cwd(), io, tmp_path) catch {};
        return err;
    };
}

fn appendQuoted(alloc: std.mem.Allocator, w: *std.ArrayList(u8), s: []const u8) !void {
    try w.append(alloc, '"');
    for (s) |c| {
        switch (c) {
            '"' => try w.appendSlice(alloc, "\\\""),
            '\\' => try w.appendSlice(alloc, "\\\\"),
            '\n' => try w.appendSlice(alloc, "\\n"),
            '\r' => try w.appendSlice(alloc, "\\r"),
            '\t' => try w.appendSlice(alloc, "\\t"),
            else => try w.append(alloc, c),
        }
    }
    try w.append(alloc, '"');
}

// ---------------------------------------------------------------------------
// 工具

fn readFileAlloc(alloc: std.mem.Allocator, path: []const u8) ?[]u8 {
    const file = std.Io.Dir.openFile(.cwd(), compat.io(), path, .{}) catch return null;
    defer file.close(compat.io());
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    var buf: [16384]u8 = undefined;
    while (true) {
        const n = file.readPositionalAll(compat.io(), &buf, out.items.len) catch break;
        if (n == 0) break;
        out.appendSlice(alloc, buf[0..n]) catch return null;
    }
    return out.toOwnedSlice(alloc) catch null;
}

/// 生成 UUID v4（随机数来自 Io 实例）
pub fn generateUuid(alloc: std.mem.Allocator) ![]u8 {
    var raw: [16]u8 = undefined;
    @import("compat.zig").io().random(&raw);
    raw[6] = (raw[6] & 0x0f) | 0x40; // version 4
    raw[8] = (raw[8] & 0x3f) | 0x80; // variant
    var hex: [32]u8 = undefined;
    const digits = "0123456789abcdef";
    for (raw, 0..) |b, i| {
        hex[i * 2] = digits[b >> 4];
        hex[i * 2 + 1] = digits[b & 0xf];
    }
    return std.fmt.allocPrint(alloc, "{s}-{s}-{s}-{s}-{s}", .{
        hex[0..8], hex[8..12], hex[12..16], hex[16..20], hex[20..32],
    });
}

/// 默认配置路径：可执行文件同目录下 config.yml
pub fn defaultPath(alloc: std.mem.Allocator) ?[]const u8 {
    const exe = std.process.executablePathAlloc(compat.io(), alloc) catch return null;
    defer alloc.free(exe);
    const dir = std.fs.path.dirname(exe) orelse return null;
    return std.fs.path.join(alloc, &.{ dir, "config.yml" }) catch null;
}

test "parse yaml config" {
    // 解析过程中字符串常驻（进程生命周期），用 page_allocator 避免泄漏检查
    const alloc = std.heap.page_allocator;
    const yaml =
        \\server: 1.2.3.4:8008
        \\client_secret: "abc"
        \\uuid: 550e8400-e29b-41d4-a716-446655440000
        \\gpu: true
        \\report_delay: 2
        \\hard_drive_partition_allowlist:
        \\  - /dev/sda1
        \\  - /dev/sdb1
        \\
    ;
    var cfg = Config{};
    try parseYamlInto(alloc, &cfg, yaml);
    try std.testing.expectEqualStrings("1.2.3.4:8008", cfg.server);
    try std.testing.expectEqualStrings("abc", cfg.client_secret);
    try std.testing.expect(cfg.gpu);
    try std.testing.expectEqual(@as(u32, 2), cfg.report_delay);
    try std.testing.expectEqual(@as(usize, 2), cfg.hard_drive_partition_allowlist.len);
    try std.testing.expectEqualStrings("/dev/sdb1", cfg.hard_drive_partition_allowlist[1]);
}

test "generate uuid format" {
    const alloc = std.testing.allocator;
    const id = try generateUuid(alloc);
    defer alloc.free(id);
    try std.testing.expectEqual(@as(usize, 36), id.len);
    try std.testing.expect(id[14] == '4');
}

test "to json and merge json round trip" {
    const alloc = std.heap.page_allocator;
    var cfg = Config{
        .server = "1.2.3.4:8008",
        .client_secret = "sec\"ret\n",
        .uuid = "550e8400-e29b-41d4-a716-446655440000",
        .gpu = true,
        .report_delay = 2,
        .dns = &.{"1.1.1.1:53"},
        .custom_ip_api = &.{"https://api.ip.sb/ip"},
    };
    const json = try toJson(alloc, &cfg);
    defer alloc.free(json);

    var cfg2 = Config{};
    const touched = try mergeJson(alloc, &cfg2, json);
    try std.testing.expect(touched);
    try std.testing.expectEqualStrings("1.2.3.4:8008", cfg2.server);
    try std.testing.expectEqualStrings("sec\"ret\n", cfg2.client_secret);
    try std.testing.expect(cfg2.gpu);
    try std.testing.expectEqual(@as(u32, 2), cfg2.report_delay);
    try std.testing.expectEqual(@as(usize, 1), cfg2.dns.len);
    try std.testing.expectEqualStrings("1.1.1.1:53", cfg2.dns[0]);
    try std.testing.expectEqual(@as(usize, 1), cfg2.custom_ip_api.len);
}

test "merge json partial override" {
    const alloc = std.heap.page_allocator;
    var cfg = Config{ .report_delay = 3, .gpu = false, .server = "a:1" };
    const payload =
        \\{"gpu": true, "report_delay": 4, "nic_allowlist": {"eth0": true}, "unknown_field": 1}
    ;
    _ = try mergeJson(alloc, &cfg, payload);
    try std.testing.expect(cfg.gpu);
    try std.testing.expectEqual(@as(u32, 4), cfg.report_delay);
    try std.testing.expectEqualStrings("a:1", cfg.server); // 未出现则保持
    try std.testing.expectEqual(@as(usize, 1), cfg.nic_allowlist.len);
    try std.testing.expectEqualStrings("eth0", cfg.nic_allowlist[0].name);
    try std.testing.expect(cfg.nic_allowlist[0].allow);
}

test "merge json rejects bad types" {
    const alloc = std.heap.page_allocator;
    var cfg = Config{};
    const r = mergeJson(alloc, &cfg, "not-json-at-all");
    try std.testing.expect(std.meta.isError(r));
}

test "validate config rules" {
    var cfg = Config{ .report_delay = 5 };
    try std.testing.expectError(error.InvalidReportDelay, validate(&cfg));
    cfg.report_delay = 0;
    try validate(&cfg);
    try std.testing.expectEqual(@as(u32, 3), cfg.report_delay);
    cfg.custom_ip_api = &.{"ftp://example.com"};
    try std.testing.expectError(error.InvalidCustomIPApi, validate(&cfg));
    cfg.custom_ip_api = &.{"http://example.com/ip"};
    try validate(&cfg);
}

test "parse yaml flow collections, quotes, comments and yaml booleans" {
    const alloc = std.heap.page_allocator;
    const yaml =
        \\# leading comment
        \\server: "1.2.3.4:8008"   # trailing comment
        \\client_secret: 'a''b#c'
        \\uuid: 550e8400-e29b-41d4-a716-446655440000
        \\gpu: yes
        \\temperature: off
        \\debug: 1
        \\report_delay: 2
        \\dns: [1.1.1.1, "8.8.8.8:53"] # inline list
        \\custom_ip_api: ["https://a/b?x=1#frag", 'https://c']
        \\hard_drive_partition_allowlist:
        \\  - "/dev/sda1" # item comment
        \\  - /dev/sdb1
        \\nic_allowlist: {eth0: true, "eth1": false}
        \\
    ;
    var cfg = Config{};
    try parseYamlInto(alloc, &cfg, yaml);
    try std.testing.expectEqualStrings("1.2.3.4:8008", cfg.server);
    try std.testing.expectEqualStrings("a'b#c", cfg.client_secret);
    try std.testing.expect(cfg.gpu);
    try std.testing.expect(!cfg.temperature);
    try std.testing.expect(cfg.debug);
    try std.testing.expectEqual(@as(u32, 2), cfg.report_delay);
    try std.testing.expectEqual(@as(usize, 2), cfg.dns.len);
    try std.testing.expectEqualStrings("8.8.8.8:53", cfg.dns[1]);
    try std.testing.expectEqual(@as(usize, 2), cfg.custom_ip_api.len);
    try std.testing.expectEqualStrings("https://a/b?x=1#frag", cfg.custom_ip_api[0]);
    try std.testing.expectEqual(@as(usize, 2), cfg.hard_drive_partition_allowlist.len);
    try std.testing.expectEqualStrings("/dev/sda1", cfg.hard_drive_partition_allowlist[0]);
    try std.testing.expectEqual(@as(usize, 2), cfg.nic_allowlist.len);
    try std.testing.expect(std.mem.eql(u8, cfg.nic_allowlist[0].name, "eth0") or std.mem.eql(u8, cfg.nic_allowlist[1].name, "eth0"));
    try std.testing.expect(!cfg.nic_allowlist[1].allow);
}

test "parse yaml block list keeps state across comments and CRLF" {
    const alloc = std.heap.page_allocator;
    const yaml = "dns:\r\n  - 9.9.9.9\r\n# comment line\r\n  - 1.0.0.1\r\nnic_allowlist:\r\n  eth0: true\r\n";
    var cfg = Config{};
    try parseYamlInto(alloc, &cfg, yaml);
    try std.testing.expectEqual(@as(usize, 2), cfg.dns.len);
    try std.testing.expectEqualStrings("1.0.0.1", cfg.dns[1]);
    try std.testing.expectEqual(@as(usize, 1), cfg.nic_allowlist.len);
    try std.testing.expect(cfg.nic_allowlist[0].allow);
}

test "validateForApply requires connection triple" {
    var cfg = Config{ .server = "host:8008", .client_secret = "secret" };
    try std.testing.expectError(error.InvalidUuid, validateForApply(&cfg));
    cfg.uuid = "550e8400-e29b-41d4-a716-446655440000";
    try validateForApply(&cfg);

    cfg.server = "";
    try std.testing.expectError(error.InvalidServer, validateForApply(&cfg));
    cfg.server = "host:8008";
    cfg.client_secret = "";
    try std.testing.expectError(error.InvalidClientSecret, validateForApply(&cfg));
    cfg.client_secret = "secret";
    cfg.uuid = "not-a-uuid";
    try std.testing.expectError(error.InvalidUuid, validateForApply(&cfg));
}

test "save writes a parseable config with escaped values" {
    compat.initForTests();
    const alloc = std.heap.page_allocator;
    const path = try std.fmt.allocPrintSentinel(alloc, "/tmp/opencode/nezha-config-save-{d}.yml", .{std.os.linux.getpid()}, 0);
    defer alloc.free(path);
    defer std.Io.Dir.deleteFileAbsolute(compat.io(), path) catch {};

    var cfg = Config{
        .file_path = path,
        .server = "example.com:443",
        .client_secret = "a\"b\\c\nd",
        .uuid = "550e8400-e29b-41d4-a716-446655440000",
        .report_delay = 2,
    };
    cfg.dns = &.{ "1.1.1.1", "[2606:4700::1111]:53" };
    cfg.custom_ip_api = &.{"https://example.com/ip?x=1#y"};
    cfg.nic_allowlist = &.{.{ .name = "eth0", .allow = true }};
    try save(alloc, &cfg);

    var buf: [8192]u8 = undefined;
    const content = compat.readFileNoSeek(path, &buf) orelse return error.Unexpected;
    var parsed = Config{};
    try parseYamlInto(alloc, &parsed, content);
    try std.testing.expectEqualStrings(cfg.server, parsed.server);
    try std.testing.expectEqualStrings(cfg.client_secret, parsed.client_secret);
    try std.testing.expectEqualStrings(cfg.uuid, parsed.uuid);
    try std.testing.expectEqual(@as(u32, 2), parsed.report_delay);
    try std.testing.expectEqual(@as(usize, 2), parsed.dns.len);
    try std.testing.expectEqualStrings("[2606:4700::1111]:53", parsed.dns[1]);
    try std.testing.expectEqualStrings("https://example.com/ip?x=1#y", parsed.custom_ip_api[0]);
    try std.testing.expectEqual(@as(usize, 1), parsed.nic_allowlist.len);
    try std.testing.expect(parsed.nic_allowlist[0].allow);
}
