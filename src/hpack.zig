//! HPACK (RFC 7541)。解码端完整实现（静态/动态表 + 霍夫曼）；
//! 编码端只输出"从不索引字面量、不霍夫曼"，无状态且完全合规。

const std = @import("std");
const tables = @import("hpack_tables.zig");

pub const Header = struct {
    name: []u8,
    value: []u8,
};

pub const DecodeError = error{
    Truncated,
    InvalidIndex,
    InvalidHuffmanPadding,
    HuffmanEOS,
    OutOfMemory,
};

const SymCode = struct { code: u32, sym: u8 };

/// 编译期按码长分桶的霍夫曼解码表（不含 EOS）。
const huffman_bucket_data: [256]SymCode = blk: {
    @setEvalBranchQuota(200000);
    var data: [256]SymCode = undefined;
    var n: usize = 0;
    for (5..31) |bits| {
        for (tables.huffman_table, 0..) |e, sym| {
            if (sym == 256) continue; // EOS 不参与解码
            if (e.bits == bits) {
                data[n] = .{ .code = e.code, .sym = @intCast(sym) };
                n += 1;
            }
        }
    }
    break :blk data;
};

const BucketRange = struct { start: usize, len: usize };
const huffman_bucket_ranges: [31]BucketRange = blk: {
    @setEvalBranchQuota(200000);
    var ranges: [31]BucketRange = [1]BucketRange{.{ .start = 0, .len = 0 }} ** 31;
    var n: usize = 0;
    for (5..31) |bits| {
        var len: usize = 0;
        for (tables.huffman_table) |e| {
            if (e.bits == bits) len += 1;
        }
        ranges[bits] = .{ .start = n, .len = len };
        n += len;
    }
    break :blk ranges;
};

fn huffmanSymbol(nbits: u5, code: u32) ?u8 {
    const r = huffman_bucket_ranges[nbits];
    var i = r.start;
    const end = r.start + r.len;
    while (i < end) : (i += 1) {
        if (huffman_bucket_data[i].code == code) return huffman_bucket_data[i].sym;
    }
    return null;
}

/// 霍夫曼解码：逐位匹配码长分桶。data 长度通常 <1KB，性能足够。
fn huffmanDecode(alloc: std.mem.Allocator, data: []const u8, out: *std.ArrayList(u8)) DecodeError!void {
    var cur: u32 = 0;
    var nbits: u5 = 0;
    for (data) |byte| {
        var bit: u4 = 8;
        while (bit > 0) {
            bit -= 1;
            cur = (cur << 1) | @as(u32, (byte >> @intCast(bit)) & 1);
            nbits += 1;
            if (nbits < 5) continue;
            if (huffmanSymbol(nbits, cur)) |sym| {
                out.append(alloc, sym) catch return DecodeError.OutOfMemory;
                cur = 0;
                nbits = 0;
            } else if (nbits >= 30) {
                return DecodeError.HuffmanEOS;
            }
        }
    }
    // 尾部填充必须全 1 且短于一个码字
    if (nbits >= 8) return DecodeError.InvalidHuffmanPadding;
    var i: u5 = 0;
    while (i < nbits) : (i += 1) {
        if ((cur >> @intCast(nbits - 1 - i)) & 1 != 1) return DecodeError.InvalidHuffmanPadding;
    }
}

fn readIntWithPrefix(data: []const u8, pos: *usize, prefix_bits: u3) DecodeError!u64 {
    if (pos.* >= data.len) return DecodeError.Truncated;
    const mask: u8 = @intCast((@as(u16, 1) << prefix_bits) - 1);
    var value: u64 = data[pos.*] & mask;
    pos.* += 1;
    if (value < mask) return value;
    var shift: u6 = 0;
    while (true) {
        if (pos.* >= data.len) return DecodeError.Truncated;
        const b = data[pos.*];
        pos.* += 1;
        value += @as(u64, b & 0x7f) << shift;
        if (b < 0x80) return value;
        shift += 7;
        if (shift >= 63) return DecodeError.Truncated;
    }
}

fn readStringLiteral(alloc: std.mem.Allocator, data: []const u8, pos: *usize) DecodeError![]u8 {
    const first = data[pos.*];
    const huffman = (first & 0x80) != 0;
    const len64 = try readIntWithPrefix(data, pos, 7);
    if (len64 > std.math.maxInt(usize)) return DecodeError.Truncated;
    const len: usize = @intCast(len64);
    if (pos.* + len > data.len) return DecodeError.Truncated;
    const raw = data[pos.* .. pos.* + len];
    pos.* += len;
    if (!huffman) {
        return alloc.dupe(u8, raw) catch DecodeError.OutOfMemory;
    }
    var out: std.ArrayList(u8) = .empty;
    try huffmanDecode(alloc, raw, &out);
    return out.toOwnedSlice(alloc) catch DecodeError.OutOfMemory;
}

pub const DynamicTable = struct {
    entries: std.ArrayList(Header) = .empty,
    alloc: std.mem.Allocator,
    /// HPACK 动态表按 FIFO 淘汰：entries[0] 是最旧的（索引最大）。
    max_size: usize = 4096,
    current_size: usize = 0,

    pub fn init(alloc: std.mem.Allocator) DynamicTable {
        return .{ .alloc = alloc };
    }

    pub fn deinit(self: *DynamicTable) void {
        for (self.entries.items) |e| {
            self.alloc.free(e.name);
            self.alloc.free(e.value);
        }
        self.entries.deinit(self.alloc);
    }

    fn entrySize(name: []const u8, value: []const u8) usize {
        return name.len + value.len + 32;
    }

    fn evict(self: *DynamicTable) void {
        // entries[0] 是最新条目，entries[len-1] 是最旧条目；超限时淘汰最旧。
        while (self.current_size > self.max_size and self.entries.items.len > 0) {
            const oldest = self.entries.pop() orelse break;
            self.current_size -= entrySize(oldest.name, oldest.value);
            self.alloc.free(oldest.name);
            self.alloc.free(oldest.value);
        }
    }

    pub fn setMaxSize(self: *DynamicTable, size: usize) void {
        self.max_size = size;
        self.evict();
    }

    pub fn insert(self: *DynamicTable, name: []const u8, value: []const u8) DecodeError!void {
        const name_copy = self.alloc.dupe(u8, name) catch return DecodeError.OutOfMemory;
        const value_copy = self.alloc.dupe(u8, value) catch return DecodeError.OutOfMemory;
        self.entries.insert(self.alloc, 0, .{ .name = name_copy, .value = value_copy }) catch return DecodeError.OutOfMemory;
        self.current_size += entrySize(name, value);
        self.evict();
    }

    fn lookup(self: *const DynamicTable, index: u64) DecodeError!Header {
        if (index == 0) return DecodeError.InvalidIndex;
        if (index > std.math.maxInt(usize)) return DecodeError.InvalidIndex;
        if (index <= tables.static_table.len) {
            const e = tables.static_table[@intCast(index - 1)];
            return .{ .name = @constCast(e.name), .value = @constCast(e.value) };
        }
        const dyn_index64 = index - tables.static_table.len - 1;
        if (dyn_index64 > std.math.maxInt(usize)) return DecodeError.InvalidIndex;
        const dyn_index: usize = @intCast(dyn_index64);
        if (dyn_index >= self.entries.items.len) return DecodeError.InvalidIndex;
        return self.entries.items[dyn_index];
    }
};

/// 解码一个完整的头部块（调用方需先把 CONTINUATION 拼接完整）。
/// 返回的 Header 内存归调用者所有（静态表条目为常量，无需释放；
/// 动态表命中与字面量条目为堆分配）。
pub fn decodeBlock(alloc: std.mem.Allocator, data: []const u8, dyn: *DynamicTable) DecodeError![]Header {
    var headers: std.ArrayList(Header) = .empty;
    errdefer {
        for (headers.items) |h| {
            alloc.free(h.name);
            alloc.free(h.value);
        }
        headers.deinit(alloc);
    }
    var pos: usize = 0;
    while (pos < data.len) {
        const b = data[pos];
        if (b & 0x80 != 0) {
            // 索引头部字段
            const index = try readIntWithPrefix(data, &pos, 7);
            const h = try dyn.lookup(index);
            headers.append(alloc, .{ .name = try alloc.dupe(u8, h.name), .value = try alloc.dupe(u8, h.value) }) catch return DecodeError.OutOfMemory;
        } else if (b & 0xc0 == 0x40) {
            // 增量索引字面量
            const index = try readIntWithPrefix(data, &pos, 6);
            const name = if (index == 0)
                try readStringLiteral(alloc, data, &pos)
            else
                try alloc.dupe(u8, (try dyn.lookup(index)).name);
            const value = try readStringLiteral(alloc, data, &pos);
            try dyn.insert(name, value);
            headers.append(alloc, .{ .name = name, .value = value }) catch return DecodeError.OutOfMemory;
        } else if (b & 0xe0 == 0x20) {
            // 动态表大小更新
            const size = try readIntWithPrefix(data, &pos, 5);
            dyn.setMaxSize(@intCast(size));
        } else {
            // 不索引 / 从不索引字面量（0x00-0x0f, 0x10-0x1f）
            const index = try readIntWithPrefix(data, &pos, 4);
            const name = if (index == 0)
                try readStringLiteral(alloc, data, &pos)
            else
                try alloc.dupe(u8, (try dyn.lookup(index)).name);
            const value = try readStringLiteral(alloc, data, &pos);
            headers.append(alloc, .{ .name = name, .value = value }) catch return DecodeError.OutOfMemory;
        }
    }
    return headers.toOwnedSlice(alloc) catch DecodeError.OutOfMemory;
}

pub const EncodeError = error{OutOfMemory};

fn appendIntWithPrefix(out: *std.ArrayList(u8), alloc: std.mem.Allocator, value: u64, prefix_bits: u3, first_byte_prefix: u8) EncodeError!void {
    const mask: u8 = @intCast((@as(u16, 1) << prefix_bits) - 1);
    if (value < mask) {
        out.append(alloc, first_byte_prefix | @as(u8, @intCast(value))) catch return EncodeError.OutOfMemory;
        return;
    }
    out.append(alloc, first_byte_prefix | mask) catch return EncodeError.OutOfMemory;
    var v = value - mask;
    while (v >= 0x80) {
        out.append(alloc, @intCast((v & 0x7f) | 0x80)) catch return EncodeError.OutOfMemory;
        v >>= 7;
    }
    out.append(alloc, @intCast(v)) catch return EncodeError.OutOfMemory;
}

fn appendString(out: *std.ArrayList(u8), alloc: std.mem.Allocator, s: []const u8) EncodeError!void {
    try appendIntWithPrefix(out, alloc, s.len, 7, 0); // H=0，不霍夫曼
    out.appendSlice(alloc, s) catch return EncodeError.OutOfMemory;
}

/// 编码一组头部：全部使用"从不索引字面量"（0x10 前缀，名字索引 0）。
pub fn encodeBlock(alloc: std.mem.Allocator, headers: []const [2][]const u8, out: *std.ArrayList(u8)) EncodeError!void {
    for (headers) |h| {
        // 从不索引字面量（0001 前缀）+ 名字索引 0 => 单字节 0x10
        try appendIntWithPrefix(out, alloc, 0, 4, 0x10);
        try appendString(out, alloc, h[0]);
        try appendString(out, alloc, h[1]);
    }
}

// ---------------------------------------------------------------------------
// 测试（含 RFC 7541 附录 C 向量）

const testing = std.testing;

test "huffman decode rfc vector" {
    const alloc = testing.allocator;
    // "www.example.com" -> f1e3 c2e5 f23a 6ba0 ab90 f4ff (附录 C.4.1)
    const encoded = [_]u8{ 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff };
    var out: std.ArrayList(u8) = .empty;
    try huffmanDecode(alloc, &encoded, &out);
    defer out.deinit(alloc);
    try testing.expectEqualStrings("www.example.com", out.items);
}

test "huffman decode rfc vector with padding mid-symbol" {
    const alloc = testing.allocator;
    // "a" -> 0x1f (5 位码 00011 + 3 位填充 111)
    const encoded = [_]u8{0x1f};
    var out: std.ArrayList(u8) = .empty;
    try huffmanDecode(alloc, &encoded, &out);
    defer out.deinit(alloc);
    try testing.expectEqualStrings("a", out.items);
}

test "decode literal never indexed" {
    const alloc = testing.allocator;
    var dyn = DynamicTable.init(alloc);
    defer dyn.deinit();
    // 自编码后应能还原
    var block: std.ArrayList(u8) = .empty;
    defer block.deinit(alloc);
    try encodeBlock(alloc, &.{ .{ "content-type", "application/grpc" }, .{ "client-uuid", "abc123" } }, &block);
    const headers = try decodeBlock(alloc, block.items, &dyn);
    defer {
        for (headers) |h| {
            alloc.free(h.name);
            alloc.free(h.value);
        }
        alloc.free(headers);
    }
    try testing.expectEqual(@as(usize, 2), headers.len);
    try testing.expectEqualStrings("content-type", headers[0].name);
    try testing.expectEqualStrings("application/grpc", headers[0].value);
    try testing.expectEqualStrings("client-uuid", headers[1].name);
    try testing.expectEqualStrings("abc123", headers[1].value);
}

test "decode indexed static entry" {
    const alloc = testing.allocator;
    var dyn = DynamicTable.init(alloc);
    defer dyn.deinit();
    // 0x82 = 索引 2 => :method GET
    const block = [_]u8{0x82};
    const headers = try decodeBlock(alloc, &block, &dyn);
    defer {
        for (headers) |h| {
            alloc.free(h.name);
            alloc.free(h.value);
        }
        alloc.free(headers);
    }
    try testing.expectEqualStrings(":method", headers[0].name);
    try testing.expectEqualStrings("GET", headers[0].value);
}

test "dynamic table insert and lookup" {
    const alloc = testing.allocator;
    var dyn = DynamicTable.init(alloc);
    defer dyn.deinit();
    // 手工构造增量索引字面量：新名字 "x-custom" 值 "v1"
    var block: std.ArrayList(u8) = .empty;
    defer block.deinit(alloc);
    try block.append(alloc, 0x40); // 字面量增量索引，名字索引 0
    try appendString(&block, alloc, "x-custom");
    try appendString(&block, alloc, "v1");
    const headers = try decodeBlock(alloc, block.items, &dyn);
    defer {
        for (headers) |h| {
            alloc.free(h.name);
            alloc.free(h.value);
        }
        alloc.free(headers);
    }
    try testing.expectEqual(@as(usize, 1), headers.len);
    // 动态表索引 62
    const h = try dyn.lookup(62);
    try testing.expectEqualStrings("x-custom", h.name);
}

test "dynamic table evicts oldest entry when over max size" {
    const alloc = testing.allocator;
    var dyn = DynamicTable.init(alloc);
    defer dyn.deinit();
    // 每条 entrySize = name.len + value.len + 32；设置上限只够 2 条
    dyn.setMaxSize(2 * (1 + 1 + 32));
    try dyn.insert("a", "1");
    try dyn.insert("b", "2");
    try dyn.insert("c", "3");
    // 最旧的 "a" 被淘汰，最新的 "c" 在索引 62，最旧仍在索引 63
    const newest = try dyn.lookup(62);
    try testing.expectEqualStrings("c", newest.name);
    const older = try dyn.lookup(63);
    try testing.expectEqualStrings("b", older.name);
    try testing.expectError(DecodeError.InvalidIndex, dyn.lookup(64));
}
