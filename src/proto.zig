//! nezha 协议消息（对应 proto/nezha.proto）。

const std = @import("std");
const pb = @import("pb.zig");

pub const service_name = "proto.NezhaService";

pub const rpc = struct {
    pub const report_system_state = "/proto.NezhaService/ReportSystemState";
    pub const report_system_info = "/proto.NezhaService/ReportSystemInfo";
    pub const request_task = "/proto.NezhaService/RequestTask";
    pub const iostream = "/proto.NezhaService/IOStream";
    pub const report_geoip = "/proto.NezhaService/ReportGeoIP";
    pub const report_system_info2 = "/proto.NezhaService/ReportSystemInfo2";
};

/// 注意：Go 枚举以 `_ = iota` 开头，值从 1 开始（对齐 model/task.go）
pub const task_type = struct {
    pub const http_get: u64 = 1;
    pub const icmp_ping: u64 = 2;
    pub const tcp_ping: u64 = 3;
    pub const command: u64 = 4;
    pub const terminal: u64 = 5;
    pub const upgrade: u64 = 6;
    pub const keepalive: u64 = 7;
    pub const terminal_grpc: u64 = 8;
    pub const nat: u64 = 9;
    pub const report_host_info_deprecated: u64 = 10;
    pub const fm: u64 = 11;
    pub const report_config: u64 = 12;
    pub const apply_config: u64 = 13;
    pub const server_transfer_apply: u64 = 14;
    pub const exec: u64 = 15;
    pub const fs_list: u64 = 16;
    pub const fs_read: u64 = 17;
    pub const fs_write: u64 = 18;
    pub const fs_delete: u64 = 19;
    pub const fs_transfer: u64 = 20;

};

pub const Host = struct {
    platform: []const u8 = "",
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

    pub fn encode(self: *const Host, w: *pb.Writer) !void {
        try w.stringField(1, self.platform);
        try w.stringField(2, self.platform_version);
        for (self.cpu) |c| try w.stringField(3, c);
        try w.uint64Field(4, self.mem_total);
        try w.uint64Field(5, self.disk_total);
        try w.uint64Field(6, self.swap_total);
        try w.stringField(7, self.arch);
        try w.stringField(8, self.virtualization);
        try w.uint64Field(9, self.boot_time);
        try w.stringField(10, self.version);
        for (self.gpu) |g| try w.stringField(11, g);
    }
};

pub const StateSensorTemperature = struct {
    name: []const u8 = "",
    temperature: f64 = 0,
};

pub const StateGpu = struct {
    utilization: f64 = 0,
    memory_used: u64 = 0,
    memory_total: u64 = 0,
};

pub const State = struct {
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
    temperatures: []const StateSensorTemperature = &.{},
    gpu: []const f64 = &.{},
    gpus: []const StateGpu = &.{},

    pub fn encode(self: *const State, w: *pb.Writer) !void {
        try w.doubleField(1, self.cpu);
        try w.uint64Field(2, self.mem_used);
        try w.uint64Field(3, self.swap_used);
        try w.uint64Field(4, self.disk_used);
        try w.uint64Field(5, self.net_in_transfer);
        try w.uint64Field(6, self.net_out_transfer);
        try w.uint64Field(7, self.net_in_speed);
        try w.uint64Field(8, self.net_out_speed);
        try w.uint64Field(9, self.uptime);
        try w.doubleField(10, self.load1);
        try w.doubleField(11, self.load5);
        try w.doubleField(12, self.load15);
        try w.uint64Field(13, self.tcp_conn_count);
        try w.uint64Field(14, self.udp_conn_count);
        try w.uint64Field(15, self.process_count);
        // 16: repeated State_SensorTemperature temperatures
        for (self.temperatures) |t| {
            var sub = pb.Writer.init(w.alloc);
            defer sub.deinit();
            try sub.stringField(1, t.name);
            try sub.doubleField(2, t.temperature);
            try w.lenField(16, sub.items());
        }
        // 17: repeated double gpu（proto3 重复字段需写出全部元素，含 0）
        for (self.gpu) |u| {
            try w.tag(17, .i64);
            const bits: u64 = @bitCast(u);
            var i: usize = 0;
            while (i < 8) : (i += 1) {
                try w.buf.append(w.alloc, @intCast((bits >> @intCast(i * 8)) & 0xff));
            }
        }
        // 18: repeated State_GPU gpus
        for (self.gpus) |g| {
            var sub = pb.Writer.init(w.alloc);
            defer sub.deinit();
            try sub.doubleField(1, g.utilization);
            try sub.uint64Field(2, g.memory_used);
            try sub.uint64Field(3, g.memory_total);
            try w.lenField(18, sub.items());
        }
    }
};

pub const Task = struct {
    id: u64 = 0,
    type: u64 = 0,
    data: []const u8 = "",

    pub fn decode(bytes: []const u8) !Task {
        var out = Task{};
        var r = pb.Reader.init(bytes);
        while (try r.next()) |f| {
            switch (f.number) {
                1 => out.id = f.varint,
                2 => out.type = f.varint,
                3 => out.data = f.bytes,
                else => {},
            }
        }
        return out;
    }
};

pub const TaskResult = struct {
    id: u64 = 0,
    type: u64 = 0,
    delay: f32 = 0,
    data: []const u8 = "",
    successful: bool = false,

    pub fn encode(self: *const TaskResult, w: *pb.Writer) !void {
        try w.uint64Field(1, self.id);
        try w.uint64Field(2, self.type);
        try w.floatField(3, self.delay);
        try w.stringField(4, self.data);
        try w.boolField(5, self.successful);
    }
};

pub const Receipt = struct {
    proced: bool = false,

    pub fn decode(bytes: []const u8) !Receipt {
        var out = Receipt{};
        var r = pb.Reader.init(bytes);
        while (try r.next()) |f| {
            switch (f.number) {
                1 => out.proced = f.varint != 0,
                else => {},
            }
        }
        return out;
    }
};

pub const Uint64Receipt = struct {
    data: u64 = 0,

    pub fn decode(bytes: []const u8) !Uint64Receipt {
        var out = Uint64Receipt{};
        var r = pb.Reader.init(bytes);
        while (try r.next()) |f| {
            switch (f.number) {
                1 => out.data = f.varint,
                else => {},
            }
        }
        return out;
    }
};

pub const IOStreamData = struct {
    data: []const u8 = "",

    pub fn encode(self: *const IOStreamData, w: *pb.Writer) !void {
        try w.lenField(1, self.data);
    }

    pub fn decode(bytes: []const u8) !IOStreamData {
        var out = IOStreamData{};
        var r = pb.Reader.init(bytes);
        while (try r.next()) |f| {
            switch (f.number) {
                1 => out.data = f.bytes,
                else => {},
            }
        }
        return out;
    }
};

pub const IP = struct {
    ipv4: []const u8 = "",
    ipv6: []const u8 = "",

    pub fn encode(self: *const IP, w: *pb.Writer) !void {
        try w.stringField(1, self.ipv4);
        try w.stringField(2, self.ipv6);
    }
};

pub const GeoIP = struct {
    use6: bool = false,
    ip: IP = .{},
    country_code: []const u8 = "",
    dashboard_boot_time: u64 = 0,

    pub fn encode(self: *const GeoIP, w: *pb.Writer) !void {
        try w.boolField(1, self.use6);
        var ip_buf = pb.Writer.init(w.alloc);
        defer ip_buf.deinit();
        try self.ip.encode(&ip_buf);
        try w.lenField(2, ip_buf.items());
        try w.stringField(3, self.country_code);
        try w.uint64Field(4, self.dashboard_boot_time);
    }

    pub fn decode(bytes: []const u8) !GeoIP {
        var out = GeoIP{};
        var r = pb.Reader.init(bytes);
        while (try r.next()) |f| {
            switch (f.number) {
                1 => out.use6 = f.varint != 0,
                2 => {
                    var sub = pb.Reader.init(f.bytes);
                    while (try sub.next()) |sf| {
                        switch (sf.number) {
                            1 => out.ip.ipv4 = sf.bytes,
                            2 => out.ip.ipv6 = sf.bytes,
                            else => {},
                        }
                    }
                },
                3 => out.country_code = f.bytes,
                4 => out.dashboard_boot_time = f.varint,
                else => {},
            }
        }
        return out;
    }
};

const expect = std.testing.expect;

test "host encode field numbers" {
    const alloc = std.testing.allocator;
    var w = pb.Writer.init(alloc);
    defer w.deinit();
    const host = Host{ .platform = "linux", .arch = "amd64", .mem_total = 2048 };
    try host.encode(&w);
    var r = pb.Reader.init(w.items());
    var f = (try r.next()).?;
    try expect(f.number == 1 and std.mem.eql(u8, f.bytes, "linux"));
    f = (try r.next()).?;
    try expect(f.number == 4 and f.varint == 2048);
    f = (try r.next()).?;
    try expect(f.number == 7 and std.mem.eql(u8, f.bytes, "amd64"));
    try expect((try r.next()) == null);
}

test "task decode round trip" {
    const alloc = std.testing.allocator;
    var w = pb.Writer.init(alloc);
    defer w.deinit();
    try w.uint64Field(1, 42);
    try w.uint64Field(2, 3);
    try w.stringField(3, "echo hi");
    const task = try Task.decode(w.items());
    try expect(task.id == 42 and task.type == 3 and std.mem.eql(u8, task.data, "echo hi"));
}
