//! Reads fields off the front of bytes that came from the network. Each call checks what is left before
//! it takes, so bytes that end early are `error.Truncated` and nothing else.
const std = @import("std");
const varint = @import("varint.zig");

/// Fewer bytes are left than the field takes.
pub const Error = error{Truncated};

/// What has not been read yet.
rest: []const u8,

const Cursor = @This();

pub fn init(bytes: []const u8) Cursor {
    return .{ .rest = bytes };
}

pub fn isEmpty(c: *const Cursor) bool {
    return c.rest.len == 0;
}

/// The next `count` bytes.
pub fn take(c: *Cursor, count: usize) Error![]const u8 {
    if (count > c.rest.len) return error.Truncated;
    defer c.rest = c.rest[count..];
    return c.rest[0..count];
}

/// The next `count` bytes, `count` a number read from the wire, which may be more than a `usize` holds.
pub fn takeCounted(c: *Cursor, count: u62) Error![]const u8 {
    if (count > c.rest.len) return error.Truncated;
    return c.take(@intCast(count)); // safe: at most the length of a slice, checked above
}

/// The next `len` bytes, `len` known when the program is compiled.
pub fn array(c: *Cursor, comptime len: usize) Error!*const [len]u8 {
    return (try c.take(len))[0..len];
}

/// An integer of whole bytes, most significant first.
pub fn int(c: *Cursor, comptime T: type) Error!T {
    return std.mem.readInt(T, try c.array(@divExact(@bitSizeOf(T), 8)), .big);
}

/// A variable-length integer.
pub fn number(c: *Cursor) Error!u62 {
    const decoded = try varint.decode(c.rest);
    c.rest = c.rest[decoded.len..];
    return decoded.value;
}

/// Bytes after their length, a variable-length integer.
pub fn prefixed(c: *Cursor) Error![]const u8 {
    return c.takeCounted(try c.number());
}
