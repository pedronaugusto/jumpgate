//! A row of bytes on its way to the peer: kept from when it is written until it is acknowledged, with what was lost
//! and is to go again. A stream has one, and so has each level of the handshake. Its memory reaches from the first byte
//! that is not acknowledged to the last that was written, up to the next power of two, and is given back by `fit`.
const std = @import("std");
const aegis = @import("aegis");
const Ranges = @import("Ranges.zig");
const Ring = @import("Ring.zig");
const Allocator = std.mem.Allocator;
const Range = Ranges.Range;

/// The most pieces that are known to have come while something before them has not. A peer that acknowledges every other
/// packet makes as many as it likes.
pub const max_pieces = 1024;
/// How far a look for the next late bytes goes at once: as far as a packet.
const near = 1500;

ring: Ring = .{},
/// Acknowledged, past `base`.
acknowledged: Ranges = .{},
/// Sent, and to be sent again. Between two of its ranges lies one that is acknowledged or a frame on its way.
lost: Ranges = .{},
/// Sent and late, though it may still come: what of it is not acknowledged goes once more when nothing else is to go. It
/// begins where what went last of it ended.
late: Range = .{ .start = 0, .end = 0 },
/// All below it is acknowledged.
base: u62 = 0,
/// What was never sent begins here.
sent: u62 = 0,
/// What was never written begins here.
end: u62 = 0,

const SendBuffer = @This();

pub fn deinit(buffer: *SendBuffer, gpa: Allocator) void {
    buffer.release(gpa);
    buffer.* = undefined;
}

/// Gives all memory back. What was not acknowledged is gone.
pub fn release(buffer: *SendBuffer, gpa: Allocator) void {
    buffer.ring.free(gpa);
    buffer.acknowledged.deinit(gpa);
    buffer.acknowledged = .{};
    buffer.lost.deinit(gpa);
    buffer.lost = .{};
    buffer.late = .{ .start = 0, .end = 0 };
}

/// The bytes of memory it has for what is written.
pub fn memoryLen(buffer: *const SendBuffer) usize {
    return buffer.ring.memory.len;
}

/// Gives memory back that is much more than what it holds needs.
pub fn fit(buffer: *SendBuffer, gpa: Allocator) void {
    buffer.ring.fit(gpa, .{ .start = buffer.base, .end = buffer.end });
}

/// Gives up what lies from `size` on, which is no more than was written: the row ends there, or where what is acknowledged
/// does if that is further. What becomes of the bytes past it that went is not asked any more.
pub fn cut(buffer: *SendBuffer, gpa: Allocator, size: u62) void {
    aegis.assert.invariant(size <= buffer.end, "a row is only cut shorter");
    const end = @max(buffer.base, size);
    const gone: Range = .{ .start = end, .end = std.math.maxInt(u62) };
    for ([_]*Ranges{ &buffer.acknowledged, &buffer.lost }) |ranges| ranges.remove(gpa, gone) catch |err| switch (err) {
        error.OutOfMemory => aegis.assert.never("what reaches to the end is taken off without a new range"),
    };
    buffer.late = .{ .start = @min(buffer.late.start, end), .end = @min(buffer.late.end, end) };
    buffer.sent = @min(buffer.sent, end);
    buffer.end = end;
    if (buffer.isDelivered()) buffer.release(gpa) else buffer.fit(gpa);
}

/// What the row still has of a frame's bytes: those from `base` on, and none from where it was cut.
fn within(buffer: *const SendBuffer, range: Range) Range {
    return .{ .start = @max(range.start, buffer.base), .end = @min(range.end, buffer.end) };
}

/// Puts `bytes` at the end. Their last lies below 2^62. Out of memory, nothing has changed.
pub fn write(buffer: *SendBuffer, gpa: Allocator, bytes: []const u8) Allocator.Error!void {
    try buffer.reserve(gpa, bytes.len);
    buffer.append(bytes);
}

/// Makes room for so many bytes more. Out of memory, nothing has changed.
pub fn reserve(buffer: *SendBuffer, gpa: Allocator, count: usize) Allocator.Error!void {
    const end = buffer.end + @as(u62, @intCast(count)); // safe: no slice has 2^62 bytes
    try buffer.ring.reserve(gpa, .{ .start = buffer.base, .end = end }, .{ .start = buffer.base, .end = buffer.end });
}

/// `write` where the room was made.
pub fn append(buffer: *SendBuffer, bytes: []const u8) void {
    buffer.ring.write(buffer.end, bytes);
    buffer.end += @intCast(bytes.len); // safe: no slice has 2^62 bytes
}

/// What is to go next: first what was lost, and last what is late. Null where all has gone.
pub fn pending(buffer: *const SendBuffer) ?Range {
    if (buffer.lost.first()) |range| return range;
    return if (buffer.sent < buffer.end) .{ .start = buffer.sent, .end = buffer.end } else buffer.pendingLate();
}

/// The first of the late bytes that are not acknowledged, a packet's worth at most.
fn pendingLate(buffer: *const SendBuffer) ?Range {
    var start = @max(buffer.late.start, buffer.base);
    // Behind an acknowledged range there is one that is not, so this goes round twice at most.
    while (start < buffer.late.end) {
        const range: Range = .{ .start = start, .end = @min(start +| near, buffer.late.end) };
        const there = buffer.acknowledged.meeting(range);
        if (there.len == 0) return range;
        if (there[0].start > start) return .{ .start = start, .end = there[0].start };
        start = there[0].end;
    }
    return null;
}

/// The bytes at the front of `range` that lie in one piece, at most `most`.
pub fn peek(buffer: *const SendBuffer, range: Range, most: usize) []const u8 {
    const piece = buffer.ring.slice(range);
    return piece[0..@min(piece.len, most)];
}

/// The bytes of `range` go. It begins where `pending` does and is no longer.
pub fn take(buffer: *SendBuffer, gpa: Allocator, range: Range) void {
    if (range.start == buffer.sent) {
        buffer.sent = range.end;
        return;
    }
    if (buffer.lost.first() == null) {
        buffer.late.start = range.end;
        return;
    }
    buffer.lost.remove(gpa, range) catch |err| switch (err) {
        error.OutOfMemory => aegis.assert.never("the front of a range is taken off without a new one"),
    };
}

/// The peer has the bytes of `range`. Past the most pieces it is taken for lost and goes again: nothing breaks, and
/// nothing grows.
pub fn acknowledge(buffer: *SendBuffer, gpa: Allocator, range: Range) Allocator.Error!void {
    const left = buffer.within(range);
    if (left.isEmpty()) return;
    try buffer.lost.remove(gpa, left);
    try buffer.acknowledged.insert(gpa, left);
    if (buffer.acknowledged.items().len > max_pieces) {
        try buffer.acknowledged.remove(gpa, left);
        return buffer.lost.insert(gpa, left);
    }
    const first = buffer.acknowledged.first() orelse return;
    if (first.start != buffer.base) return;
    buffer.base = first.end;
    try buffer.acknowledged.remove(gpa, first);
    if (!buffer.isDelivered()) return;
    buffer.acknowledged.settle(gpa);
    buffer.lost.settle(gpa);
}

/// A packet with the bytes of `range` was lost, or is taken for it: what is not acknowledged goes again.
pub fn lose(buffer: *SendBuffer, gpa: Allocator, range: Range) Allocator.Error!void {
    const left = buffer.within(range);
    if (left.isEmpty()) return;
    try buffer.lost.insert(gpa, left);
    // It goes now, and not a second time as late.
    if (buffer.pendingLate()) |next| if (left.start <= next.start) {
        buffer.late.start = @max(next.start, left.end);
    };
    // Only those are looked at that the frame meets, however many there are.
    for (buffer.acknowledged.meeting(left)) |there| try buffer.lost.remove(gpa, there);
}

/// The bytes of `range` went and are late. They go once more, but after all that never went. What lies between them and
/// others that are late went no later than the last of these, so it is late too.
pub fn postpone(buffer: *SendBuffer, range: Range) void {
    const left = buffer.within(range);
    if (left.isEmpty()) return;
    if (buffer.pendingLate() == null) {
        buffer.late = left;
        return;
    }
    buffer.late = .{ .start = @min(buffer.late.start, left.start), .end = @max(buffer.late.end, left.end) };
}

/// Whether the peer has all that was written, and was not cut off.
pub fn isDelivered(buffer: *const SendBuffer) bool {
    return buffer.base == buffer.end;
}

/// The bytes that are kept.
pub fn held(buffer: *const SendBuffer) u62 {
    return buffer.end - buffer.base;
}

/// The bytes that were never sent.
pub fn unsent(buffer: *const SendBuffer) u62 {
    return buffer.end - buffer.sent;
}
