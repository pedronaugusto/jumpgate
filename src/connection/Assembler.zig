//! A row of bytes that comes in pieces, in any order and more than once, put together for a reader. How far ahead a
//! piece may lie is its user's to check. Its memory reaches from the first byte that was not read to the last that came, up
//! to the next power of two, and is given back by `fit`.
const std = @import("std");
const aegis = @import("aegis");
const Ranges = @import("Ranges.zig");
const Ring = @import("Ring.zig");
const Allocator = std.mem.Allocator;
const Range = Ranges.Range;

/// The most pieces that wait with something missing between them, besides one at the front.
pub const max_pieces = 1024;

ring: Ring = .{},
/// What came and was not read.
pieces: Ranges = .{},
/// All below it was read.
read: u62 = 0,

const Assembler = @This();

pub fn deinit(assembler: *Assembler, gpa: Allocator) void {
    assembler.release(gpa);
    assembler.* = undefined;
}

/// Gives all memory back. What was not read is gone.
pub fn release(assembler: *Assembler, gpa: Allocator) void {
    assembler.ring.free(gpa);
    assembler.pieces.deinit(gpa);
    assembler.pieces = .{};
}

/// Takes `bytes` that lie at `offset`, their last below 2^62. What is there already is not looked at.
///
/// False, and nothing has changed, where they would be a piece too many: they have to come again. One at the front is
/// always taken, and so is one beside another, so whoever sends the oldest first gets on.
pub fn insert(assembler: *Assembler, gpa: Allocator, offset: u62, bytes: []const u8) Allocator.Error!bool {
    const end = offset + @as(u62, @intCast(bytes.len)); // safe: no slice has 2^62 bytes
    const start = @max(offset, assembler.read);
    if (start >= end) return true;
    const pieces = assembler.pieces.items();
    if (pieces.len >= max_pieces and start > assembler.read) {
        const beside = assembler.pieces.meeting(.{ .start = start - 1, .end = end +| 1 });
        if (beside.len == 0) return false;
    }
    const there = assembler.reach();
    try assembler.ring.reserve(gpa, .{ .start = there.start, .end = @max(end, there.end) }, there);
    try assembler.pieces.insert(gpa, .{ .start = start, .end = end });
    assembler.ring.write(start, bytes[@intCast(start - offset)..]); // safe: less than the slice's length
    return true;
}

/// From the first byte that was not read to the last that came.
pub fn reach(assembler: *const Assembler) Range {
    const pieces = assembler.pieces.items();
    return .{ .start = assembler.read, .end = if (pieces.len == 0) assembler.read else pieces[pieces.len - 1].end };
}

/// The bytes of memory it has for what comes.
pub fn memoryLen(assembler: *const Assembler) usize {
    return assembler.ring.memory.len;
}

/// Gives memory back that is much more than what it holds needs.
pub fn fit(assembler: *Assembler, gpa: Allocator) void {
    assembler.ring.fit(gpa, assembler.reach());
}

/// What came from `size` on is gone, and its memory with it. What came before stays.
pub fn cut(assembler: *Assembler, gpa: Allocator, size: u62) void {
    assembler.pieces.remove(gpa, .{ .start = size, .end = std.math.maxInt(u62) }) catch |err| switch (err) {
        error.OutOfMemory => aegis.assert.never("what reaches to the end is taken off without a new range"),
    };
    if (!assembler.isWaiting()) assembler.pieces.settle(gpa);
    assembler.fit(gpa);
}

/// Whether anything came that was not read, in its order or not.
pub fn isWaiting(assembler: *const Assembler) bool {
    return assembler.pieces.items().len > 0;
}

/// How many bytes can be read now.
pub fn ready(assembler: *const Assembler) u62 {
    const first = assembler.pieces.first() orelse return 0;
    return if (first.start == assembler.read) first.len() else 0;
}

/// The bytes to read next, as far as they lie in one piece. Lent until the next call that changes the row.
pub fn peek(assembler: *const Assembler) []const u8 {
    if (assembler.ready() == 0) return "";
    return assembler.ring.slice(assembler.pieces.first().?);
}

/// The reader is done with the next `count` bytes, which are ready.
pub fn take(assembler: *Assembler, gpa: Allocator, count: usize) void {
    aegis.assert.invariant(count <= assembler.ready(), "only what can be read is taken");
    if (count == 0) return;
    const end = assembler.read + @as(u62, @intCast(count)); // safe: checked above
    assembler.pieces.remove(gpa, .{ .start = assembler.read, .end = end }) catch |err| switch (err) {
        error.OutOfMemory => aegis.assert.never("the front of a range is taken off without a new one"),
    };
    assembler.read = end;
    if (!assembler.isWaiting()) assembler.pieces.settle(gpa);
}
