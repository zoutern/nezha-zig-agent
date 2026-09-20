//! 极简 protobuf 编解码（proto3 wire format），只覆盖 nezha 协议用到的类型。

const std = @import("std");

pub const WireType = enum(u3) {
    varint = 0,
    i64 = 1,
    len = 2,
    i32 = 5,
    _,
};

pub const Writer = struct {
    alloc: std.mem.Allocator,
    buf: std.ArrayList(u8) = .empty,

    pub fn init(alloc: std.mem.Allocator) Writer {
        return .{ .alloc = alloc };
    }

    pub fn deinit(self: *Writer) void {
        self.buf.deinit(self.alloc);
    }

    pub fn items(self: *const Writer) []const u8 {
        return self.buf.items;
    }

    pub fn varint(self: *Writer, value: u64) !void {
        var v = value;
        while (v >= 0x80) {
            try self.buf.append(self.alloc, @intCast((v & 0x7f) | 0x80));
            v >>= 7;
        }
        try self.buf.append(self.alloc, @intCast(v));
    }

    pub fn tag(self: *Writer, field: u32, wire: WireType) !void {
        try self.varint((@as(u64, field) << 3) | @intFromEnum(wire));
    }

    /// proto3 语义：零值字段省略。
    pub fn uint64Field(self: *Writer, field: u32, value: u64) !void {
        if (value == 0) return;
        try self.tag(field, .varint);
        try self.varint(value);
    }

    pub fn doubleField(self: *Writer, field: u32, value: f64) !void {
        if (value == 0) return;
        try self.tag(field, .i64);
        const bits: u64 = @bitCast(value);
        var i: usize = 0;
        while (i < 8) : (i += 1) {
            try self.buf.append(self.alloc, @intCast((bits >> @intCast(i * 8)) & 0xff));
        }
    }

    pub fn floatField(self: *Writer, field: u32, value: f32) !void {
        if (value == 0) return;
        try self.tag(field, .i32);
        const bits: u32 = @bitCast(value);
        var i: usize = 0;
        while (i < 4) : (i += 1) {
            try self.buf.append(self.alloc, @intCast((bits >> @intCast(i * 8)) & 0xff));
        }
    }

    pub fn boolField(self: *Writer, field: u32, value: bool) !void {
        if (!value) return;
        try self.tag(field, .varint);
        try self.buf.append(self.alloc, 1);
    }

    pub fn stringField(self: *Writer, field: u32, value: []const u8) !void {
        if (value.len == 0) return;
        try self.lenField(field, value);
    }

    pub fn lenField(self: *Writer, field: u32, value: []const u8) !void {
        try self.tag(field, .len);
        try self.varint(value.len);
        try self.buf.appendSlice(self.alloc, value);
    }
};

pub const Field = struct {
    number: u32,
    wire: WireType,
    varint: u64 = 0,
    bytes: []const u8 = &.{},
};

pub const Reader = struct {
    buf: []const u8,
    pos: usize = 0,

    pub fn init(bytes: []const u8) Reader {
        return .{ .buf = bytes };
    }

    pub fn atEnd(self: *const Reader) bool {
        return self.pos >= self.buf.len;
    }

    pub fn varint(self: *Reader) !u64 {
        var result: u64 = 0;
        var shift: u6 = 0;
        var i: usize = 0;
        while (i < 10) : (i += 1) {
            if (self.pos >= self.buf.len) return error.Truncated;
            const b = self.buf[self.pos];
            self.pos += 1;
            result |= @as(u64, b & 0x7f) << shift;
            if (b < 0x80) return result;
            if (i < 9) shift += 7;
        }
        return error.VarintOverflow;
    }

    fn fixedN(self: *Reader, comptime n: usize) !u64 {
        if (self.pos + n > self.buf.len) return error.Truncated;
        var result: u64 = 0;
        var i: usize = 0;
        while (i < n) : (i += 1) {
            result |= @as(u64, self.buf[self.pos + i]) << @intCast(i * 8);
        }
        self.pos += n;
        return result;
    }

    pub fn next(self: *Reader) !?Field {
        if (self.atEnd()) return null;
        const key = try self.varint();
        const number: u32 = @intCast(key >> 3);
        if (number == 0) return error.InvalidFieldNumber;
        const wire: WireType = @enumFromInt(@as(u3, @intCast(key & 7)));
        switch (wire) {
            .varint => return .{ .number = number, .wire = wire, .varint = try self.varint() },
            .i64 => return .{ .number = number, .wire = wire, .varint = try self.fixedN(8) },
            .i32 => return .{ .number = number, .wire = wire, .varint = try self.fixedN(4) },
            .len => {
                const len64 = try self.varint();
                if (len64 > std.math.maxInt(usize)) return error.Truncated;
                const len: usize = @intCast(len64);
                if (self.pos + len > self.buf.len) return error.Truncated;
                const bytes = self.buf[self.pos .. self.pos + len];
                self.pos += len;
                return .{ .number = number, .wire = wire, .bytes = bytes };
            },
            else => return error.UnsupportedWireType,
        }
    }
};

pub fn readDouble(field: Field) f64 {
    return @bitCast(field.varint);
}

pub fn readFloat(field: Field) f32 {
    return @bitCast(@as(u32, @intCast(field.varint)));
}

const expect = std.testing.expect;

test "varint round trip" {
    const alloc = std.testing.allocator;
    var w = Writer.init(alloc);
    defer w.deinit();
    try w.varint(300);
    var r = Reader.init(w.items());
    try expect(try r.varint() == 300);
}

test "field round trip" {
    const alloc = std.testing.allocator;
    var w = Writer.init(alloc);
    defer w.deinit();
    try w.uint64Field(4, 123456789);
    try w.stringField(1, "hello");
    var r = Reader.init(w.items());
    var f = (try r.next()).?;
    try expect(f.number == 4 and f.varint == 123456789);
    f = (try r.next()).?;
    try expect(f.number == 1 and std.mem.eql(u8, f.bytes, "hello"));
    try expect((try r.next()) == null);
}
