//! Bytes that are found by their offset in a stream, for as long as they lie in a window that moves on. The memory is a
//! power of two and an offset's low bits are its place, so nothing moves when the window does. It grows to what is put in,
//! by doubling, and `fit` gives back what is not needed any more, so each byte is copied a few times at most. Its user knows
//! which offsets are filled.
const std = @import("std");
const aegis = @import("aegis");
const Range = @import("Ranges.zig").Range;
const Allocator = std.mem.Allocator;

const least = 256;
/// A ring of twice this is not worth giving back: it has a packet's worth.
const least_kept = 1024;

memory: []u8 = &.{},

const Ring = @This();

/// Gives the memory back. The ring can be used again.
pub fn free(ring: *Ring, gpa: Allocator) void {
    gpa.free(ring.memory);
    ring.memory = &.{};
}

/// Makes room for the offsets of `window`, and keeps the bytes that lie at the offsets of `kept`, which is in it. Out of
/// memory, nothing has changed.
pub fn reserve(ring: *Ring, gpa: Allocator, window: Range, kept: Range) Allocator.Error!void {
    const wanted = std.math.cast(usize, window.len()) orelse return error.OutOfMemory;
    if (wanted <= ring.memory.len) return;
    const size = std.math.ceilPowerOfTwo(usize, @max(wanted, least)) catch |err| switch (err) {
        error.Overflow => return error.OutOfMemory,
    };
    ring.moveTo(gpa, try gpa.alloc(u8, size), kept);
}

/// Gives memory back where the bytes at the offsets of `kept`, which are all it has, need a quarter of it or less: half of
/// it goes at least, and all where there are none. After it a ring has 2 KiB at most, or less than four times what is in it.
///
/// Without memory for a smaller one it stays as it is.
pub fn fit(ring: *Ring, gpa: Allocator, kept: Range) void {
    const wanted = @max(@as(usize, @intCast(kept.len())), least_kept); // safe: it is in the ring
    if (wanted > ring.memory.len / 4) return;
    if (kept.isEmpty()) return ring.free(gpa);
    const size = 2 * (std.math.ceilPowerOfTwo(usize, wanted) catch aegis.assert.never("it is less than what there is"));
    const smaller: ?[]u8 = gpa.alloc(u8, size) catch null;
    if (smaller) |memory| ring.moveTo(gpa, memory, kept);
}

/// Moves the bytes at the offsets of `kept` into `memory`, which is `gpa`'s, a power of two and has room for them.
fn moveTo(ring: *Ring, gpa: Allocator, memory: []u8, kept: Range) void {
    var other: Ring = .{ .memory = memory };
    var at = kept.start;
    while (at < kept.end) {
        const part = ring.slice(.{ .start = at, .end = kept.end });
        other.write(at, part);
        at += @intCast(part.len); // safe: within `kept`
    }
    gpa.free(ring.memory);
    ring.* = other;
}

/// Puts `bytes` at `offset`. The room was made.
pub fn write(ring: *Ring, offset: u62, bytes: []const u8) void {
    aegis.assert.invariant(bytes.len <= ring.memory.len, "bytes are put where room was made for them");
    if (bytes.len == 0) return;
    const at = ring.place(offset);
    const first = @min(bytes.len, ring.memory.len - at);
    @memcpy(ring.memory[at..][0..first], bytes[0..first]);
    @memcpy(ring.memory[0 .. bytes.len - first], bytes[first..]);
}

/// The bytes at the front of `range` that lie in one piece: all of them, or those up to the memory's end.
pub fn slice(ring: *const Ring, range: Range) []const u8 {
    if (range.isEmpty() or ring.memory.len == 0) return "";
    const at = ring.place(range.start);
    const most: u62 = @intCast(ring.memory.len - at); // safe: no slice has 2^62 bytes
    return ring.memory[at..][0..@intCast(@min(range.len(), most))]; // safe: at most `most`, which was a usize
}

fn place(ring: *const Ring, offset: u62) usize {
    return @intCast(offset & (ring.memory.len - 1)); // safe: below the length of a slice
}
