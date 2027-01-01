//! The ring between a connection and the task that writes its trace.
const std = @import("std");
const expect = @import("shakedown").expect;
const Ring = @import("Ring.zig");

/// Takes all there is, and holds it against `expected`.
fn expectTaken(ring: *Ring, expected: []const u8) !void {
    var taken: [32]u8 = undefined;
    var len: usize = 0;
    while (ring.pending().len > 0) {
        const piece = ring.pending();
        @memcpy(taken[len..][0..piece.len], piece);
        len += piece.len;
        ring.take(piece.len);
    }
    try expect.equalSlices(u8, expected, taken[0..len]);
}

test "records come out as they went in, and in one piece where they lie so" {
    var memory: [16]u8 = undefined;
    var ring: Ring = .init(&memory);
    try expect.equal(@as(usize, 0), ring.pending().len);
    try std.testing.expect(ring.put("one"));
    try std.testing.expect(ring.put("two"));
    try expect.equalSlices(u8, "onetwo", ring.pending());
    ring.take(4);
    try expect.equalSlices(u8, "wo", ring.pending());
    try expectTaken(&ring, "wo");
    try expect.equal(@as(usize, 15), ring.room());
}

test "a record goes round the end of the memory, at every place it can begin" {
    for (0..16) |start| {
        var memory: [16]u8 = undefined;
        var ring: Ring = .init(&memory);
        for (0..start) |_| {
            try std.testing.expect(ring.put("x"));
            ring.take(1);
        }
        try expect.equal(@as(usize, 15), ring.room());
        try std.testing.expect(ring.put("0123456789"));
        try std.testing.expect(ring.put("abcde"));
        try expect.equal(@as(usize, 0), ring.room());
        try expectTaken(&ring, "0123456789abcde");
    }
}

test "a record that does not fit whole is not put at all" {
    var memory: [8]u8 = undefined;
    var ring: Ring = .init(&memory);
    try std.testing.expect(!ring.put("12345678"));
    try std.testing.expect(ring.put("12345"));
    try std.testing.expect(!ring.put("678"));
    try std.testing.expect(ring.put("67"));
    try std.testing.expect(!ring.put("8"));
    // Nothing always fits.
    try std.testing.expect(ring.put(""));
    try expectTaken(&ring, "1234567");
    try std.testing.expect(ring.put("678"));
    try expectTaken(&ring, "678");
}

test "two tasks hand over every byte in its order" {
    const many = 20_000;
    const Giver = struct {
        fn run(ring: *Ring) void {
            var next: u32 = 0;
            while (next < many) {
                var record: [4]u8 = undefined;
                std.mem.writeInt(u32, &record, next, .little);
                if (ring.put(&record)) next += 1 else std.Thread.yield() catch std.atomic.spinLoopHint();
            }
        }
    };
    var memory: [67]u8 = undefined;
    var ring: Ring = .init(&memory);
    const io = std.testing.io;
    var giver = try io.concurrent(Giver.run, .{&ring});
    defer giver.await(io);
    var record: [4]u8 = undefined;
    var len: usize = 0;
    var next: u32 = 0;
    var is_right = true;
    // Taken to the end whatever comes, or the other task would wait for ever.
    while (next < many) {
        const piece = ring.pending();
        if (piece.len == 0) std.Thread.yield() catch std.atomic.spinLoopHint();
        for (piece) |byte| {
            record[len] = byte;
            len += 1;
            if (len < record.len) continue;
            if (std.mem.readInt(u32, &record, .little) != next) is_right = false;
            len = 0;
            next += 1;
        }
        ring.take(piece.len);
    }
    try std.testing.expect(is_right);
}
