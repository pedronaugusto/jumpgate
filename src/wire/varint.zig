//! Variable-length integers (RFC 9000 §16): a number up to 2^62-1 in 1, 2, 4 or 8 bytes, most significant
//! byte first, the top two bits of the first saying how many. The numbers are `u62`, so one that
//! has no encoding cannot be asked for.
const std = @import("std");
const Io = std.Io;

/// The most bytes a number takes.
pub const max_len = 8;

/// How many bytes a number is written in, as its first byte's top two bits say it.
pub const Len = enum(u2) {
    one,
    two,
    four,
    eight,

    /// 1, 2, 4 or 8.
    pub fn bytes(len: Len) usize {
        return @as(usize, 1) << @backingInt(len);
    }

    /// The fewest bytes that hold `value`.
    pub fn least(value: u62) Len {
        if (value <= std.math.maxInt(u6)) return .one;
        if (value <= std.math.maxInt(u14)) return .two;
        if (value <= std.math.maxInt(u30)) return .four;
        return .eight;
    }
};

/// The bytes `write` takes for `value`.
pub fn encodedLen(value: u62) usize {
    return Len.least(value).bytes();
}

/// A number read, and the bytes it took, which may be more than it needed.
pub const Decoded = struct { value: u62, len: usize };

/// The number at the front of `bytes`. One in more bytes than it needs is read as any other.
pub fn decode(bytes: []const u8) error{Truncated}!Decoded {
    if (bytes.len == 0) return error.Truncated;
    const len: Len = @fromBackingInt(@as(u2, @truncate(bytes[0] >> 6))); // safe: the two bits that are left
    if (bytes.len < len.bytes()) return error.Truncated;
    // Truncating drops the two bits of the length, and nothing else.
    const value: u62 = switch (len) {
        .one => @as(u6, @truncate(bytes[0])),
        .two => @as(u14, @truncate(std.mem.readInt(u16, bytes[0..2], .big))),
        .four => @as(u30, @truncate(std.mem.readInt(u32, bytes[0..4], .big))),
        .eight => @truncate(std.mem.readInt(u64, bytes[0..8], .big)),
    };
    return .{ .value = value, .len = len.bytes() };
}

/// Writes `value` in the fewest bytes.
pub fn write(w: *Io.Writer, value: u62) Io.Writer.Error!void {
    var buffer: [max_len]u8 = undefined;
    try w.writeAll(put(&buffer, value, .least(value)));
}

/// `value` in exactly `len` bytes at the front of `out`, for a place that was kept before the value
/// was known.
pub fn encode(out: *[max_len]u8, value: u62, len: Len) error{ValueTooLarge}![]const u8 {
    if (Len.least(value).bytes() > len.bytes()) return error.ValueTooLarge;
    return put(out, value, len);
}

/// `value` in `len` bytes, which hold it.
fn put(out: *[max_len]u8, value: u62, len: Len) []const u8 {
    switch (len) {
        .one => out[0] = @as(u6, @truncate(value)),
        .two => std.mem.writeInt(u16, out[0..2], @as(u16, 0b01 << 14) | @as(u14, @truncate(value)), .big),
        .four => std.mem.writeInt(u32, out[0..4], @as(u32, 0b10 << 30) | @as(u30, @truncate(value)), .big),
        .eight => std.mem.writeInt(u64, out[0..8], @as(u64, 0b11 << 62) | value, .big),
    }
    return out[0..len.bytes()];
}
