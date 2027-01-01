//! `SendBuffer` and `Assembler`: the bytes that come out are the ones that went in, whatever is lost, repeated or out
//! of order.
const std = @import("std");
const shakedown = @import("shakedown");
const SendBuffer = @import("SendBuffer.zig");
const Assembler = @import("Assembler.zig");
const Range = @import("Ranges.zig").Range;
const expect = shakedown.expect;
const gen = shakedown.gen;

const gpa = std.testing.allocator;

test "what was lost goes first, without what was acknowledged meanwhile" {
    var buffer: SendBuffer = .{};
    defer buffer.deinit(gpa);
    try buffer.write(gpa, "0123456789");
    try expect.equal(Range{ .start = 0, .end = 10 }, buffer.pending().?);
    buffer.take(gpa, .{ .start = 0, .end = 4 });
    buffer.take(gpa, .{ .start = 4, .end = 8 });
    try buffer.lose(gpa, .{ .start = 0, .end = 8 });
    try buffer.acknowledge(gpa, .{ .start = 2, .end = 4 });
    try expect.equal(Range{ .start = 0, .end = 2 }, buffer.pending().?);
    buffer.take(gpa, .{ .start = 0, .end = 2 });
    try expect.equal(Range{ .start = 4, .end = 8 }, buffer.pending().?);
    try expect.equalSlices(u8, "4567", buffer.peek(buffer.pending().?, 100));
    buffer.take(gpa, .{ .start = 4, .end = 8 });
    try expect.equal(Range{ .start = 8, .end = 10 }, buffer.pending().?);
    // Lost again after it was acknowledged: nothing to do.
    try buffer.lose(gpa, .{ .start = 2, .end = 4 });
    try expect.equal(Range{ .start = 8, .end = 10 }, buffer.pending().?);
}

test "what is late goes after what never went, once, and without what was acknowledged meanwhile" {
    var buffer: SendBuffer = .{};
    defer buffer.deinit(gpa);
    try buffer.write(gpa, "0123456789");
    for (0..4) |i| {
        const start: u62 = @intCast(2 * i); // safe: below 8
        buffer.take(gpa, .{ .start = start, .end = start + 2 });
    }
    buffer.postpone(.{ .start = 0, .end = 2 });
    buffer.postpone(.{ .start = 4, .end = 6 });
    try buffer.acknowledge(gpa, .{ .start = 2, .end = 4 });
    try expect.equal(Range{ .start = 8, .end = 10 }, buffer.pending().?);
    buffer.take(gpa, .{ .start = 8, .end = 10 });
    try expect.equal(Range{ .start = 0, .end = 2 }, buffer.pending().?);
    buffer.take(gpa, .{ .start = 0, .end = 2 });
    try expect.equal(Range{ .start = 4, .end = 6 }, buffer.pending().?);
    // Of what is lost before its turn there is one copy.
    try buffer.lose(gpa, .{ .start = 4, .end = 6 });
    buffer.take(gpa, .{ .start = 4, .end = 6 });
    try expect.equal(@as(?Range, null), buffer.pending());
    // What came needs no copy.
    buffer.postpone(.{ .start = 6, .end = 8 });
    try expect.equal(Range{ .start = 6, .end = 8 }, buffer.pending().?);
    try buffer.acknowledge(gpa, .{ .start = 0, .end = 8 });
    try expect.equal(@as(?Range, null), buffer.pending());
}

test "a buffer that is delivered or read uses its memory again, and gives back what is much more than it needs" {
    var counting: shakedown.alloc.Counting = .init(gpa);
    const memory = counting.allocator();
    var buffer: SendBuffer = .{};
    defer buffer.deinit(memory);
    var assembler: Assembler = .{};
    defer assembler.deinit(memory);
    const bytes: [1200]u8 = @splat(1);
    var warm: u64 = 0;
    for (0..100) |i| {
        const range: Range = .{ .start = @intCast(i * bytes.len), .end = @intCast((i + 1) * bytes.len) };
        try buffer.write(memory, &bytes);
        buffer.take(memory, range);
        try buffer.acknowledge(memory, range);
        try std.testing.expect(buffer.isDelivered());
        try std.testing.expect(try assembler.insert(memory, range.start, &bytes));
        while (assembler.ready() > 0) assembler.take(memory, assembler.peek().len);
        buffer.fit(memory);
        assembler.fit(memory);
        if (i == 0) warm = counting.allocations;
    }
    try expect.equal(warm, counting.allocations);
    // It doubles with what is put in, and nothing is given back before three quarters are not needed.
    var many: [5000]u8 = undefined;
    for (&many, 0..) |*byte, at| byte.* = @truncate(at *% 7);
    const from = assembler.read;
    try std.testing.expect(try assembler.insert(memory, from, &many));
    try expect.equal(@as(usize, 8192), assembler.memoryLen());
    var got: usize = 0;
    const steps = [_]struct { read: usize, memory: usize }{ .{ .read = 2500, .memory = 8192 }, .{ .read = 4900, .memory = 2048 }, .{ .read = 5000, .memory = 2048 } };
    for (steps) |step| {
        while (got < step.read) {
            const part = assembler.peek()[0..@min(assembler.peek().len, step.read - got)];
            try expect.equalSlices(u8, many[got..][0..part.len], part);
            got += part.len;
            assembler.take(memory, part.len);
        }
        assembler.fit(memory);
        try expect.equal(step.memory, assembler.memoryLen());
    }
    try std.testing.expect(try assembler.insert(memory, assembler.read, &many));
    while (assembler.ready() > 0) assembler.take(memory, assembler.peek().len);
    assembler.fit(memory);
    try expect.equal(@as(usize, 0), assembler.memoryLen());
}

/// Ten bytes, the `index`th.
fn pieceOf(index: usize) Range {
    return .{ .start = @intCast(10 * index), .end = @intCast(10 * index + 10) };
}

test "what a loss costs does not grow with what was acknowledged" {
    const pieces = 2 * SendBuffer.max_pieces;
    var buffer: SendBuffer = .{};
    defer buffer.deinit(gpa);
    const bytes: [10 * pieces]u8 = @splat(1);
    try buffer.write(gpa, &bytes);
    for (0..pieces) |i| buffer.take(gpa, pieceOf(i));
    // The peer acknowledges every other packet, and all the others are lost.
    for (0..pieces / 2) |i| try buffer.acknowledge(gpa, pieceOf(2 * i + 1));
    var looked_at: usize = 0;
    for (0..pieces / 2) |i| {
        looked_at += buffer.acknowledged.meeting(pieceOf(2 * i)).len;
        try buffer.lose(gpa, pieceOf(2 * i));
        try expect.equal(i + 1, buffer.lost.items().len);
    }
    try expect.equal(@as(usize, 0), looked_at);
    // A frame that meets some of what was acknowledged looks at just those.
    const wide: Range = .{ .start = 0, .end = 50 };
    try expect.equal(@as(usize, 2), buffer.acknowledged.meeting(wide).len);
    try buffer.lose(gpa, wide);
    try expect.equal(pieces / 2, buffer.lost.items().len);
}

test "past the most pieces an ACK is not kept, and the bytes go again" {
    const pieces = 2 * SendBuffer.max_pieces + 40;
    var buffer: SendBuffer = .{};
    defer buffer.deinit(gpa);
    const bytes: [10 * pieces]u8 = @splat(1);
    try buffer.write(gpa, &bytes);
    for (0..pieces) |i| buffer.take(gpa, pieceOf(i));
    for (0..pieces / 2) |i| try buffer.acknowledge(gpa, pieceOf(2 * i + 1));
    try expect.equal(@as(usize, SendBuffer.max_pieces), buffer.acknowledged.items().len);
    try expect.equal(@as(usize, 20), buffer.lost.items().len);
    try expect.equal(pieceOf(2 * SendBuffer.max_pieces + 1), buffer.pending().?);
    for (0..pieces / 2) |i| try buffer.lose(gpa, pieceOf(2 * i));
    while (buffer.pending()) |range| {
        buffer.take(gpa, range);
        try buffer.acknowledge(gpa, range);
    }
    try std.testing.expect(buffer.isDelivered());
}

test "a piece too many is left to come again, but for one at the front or beside another" {
    var assembler: Assembler = .{};
    defer assembler.deinit(gpa);
    const end = 2 * Assembler.max_pieces;
    // One byte of every two is missing, the first among them.
    for (0..Assembler.max_pieces) |i| try std.testing.expect(try assembler.insert(gpa, @intCast(2 * i + 1), "x"));
    try std.testing.expect(!try assembler.insert(gpa, end + 1, "x"));
    try expect.equal(@as(usize, Assembler.max_pieces), assembler.pieces.items().len);
    try std.testing.expect(try assembler.insert(gpa, end, "x"));
    try std.testing.expect(try assembler.insert(gpa, 0, "x"));
    try expect.equal(@as(u62, 2), assembler.ready());
    // Two pieces fewer now, so there is room for one behind a gap.
    assembler.take(gpa, 2);
    try std.testing.expect(try assembler.insert(gpa, end + 2, "x"));
}

const text_len = 3000;

/// Written, cut, lost, repeated and put together again.
fn carried(_: void, case: *shakedown.Case) !void {
    var text: [text_len]u8 = undefined;
    for (&text, 0..) |*byte, i| byte.* = @truncate(i *% 31 +% (i >> 8));
    var out: SendBuffer = .{};
    defer out.deinit(gpa);
    var in: Assembler = .{};
    defer in.deinit(gpa);
    var written: usize = 0;
    var arrived: usize = 0;
    var steps: usize = 0;
    while (arrived < text_len) : (steps += 1) {
        // Past a number of steps nothing is lost any more, so that it ends.
        const is_kind = steps > 400;
        if (written < text_len) {
            const more = gen.intRange(case.source, usize, 1, @min(700, text_len - written));
            try out.write(gpa, text[written..][0..more]);
            written += more;
        }
        // What was not read was not sent either, or was lost: each turn has a byte to bring, so this ends.
        const pending = out.pending() orelse return error.NothingPending;
        const piece = out.peek(pending, gen.intRange(case.source, usize, 1, 500));
        try std.testing.expect(piece.len > 0);
        const range: Range = .{ .start = pending.start, .end = pending.start + @as(u62, @intCast(piece.len)) };
        const is_lost = !is_kind and gen.boolean(case.source);
        if (!is_lost) try std.testing.expect(try in.insert(gpa, range.start, piece));
        out.take(gpa, range);
        if (!is_lost) try out.acknowledge(gpa, range) else if (gen.boolean(case.source)) out.postpone(range) else try out.lose(gpa, range);
        // Bytes that go round the end of the ring come in two reads.
        while (true) {
            const ready = in.peek();
            if (ready.len == 0) break;
            try expect.equalSlices(u8, text[arrived..][0..ready.len], ready);
            arrived += ready.len;
            in.take(gpa, ready.len);
        }
        if (gen.boolean(case.source)) {
            in.fit(gpa);
            out.fit(gpa);
        }
    }
    try std.testing.expect(out.isDelivered());
}

test "a row that is cut sends what lies before the cut, and asks nothing of what went from past it" {
    var buffer: SendBuffer = .{};
    defer buffer.deinit(gpa);
    try buffer.write(gpa, "0123456789");
    buffer.take(gpa, .{ .start = 0, .end = 4 });
    buffer.take(gpa, .{ .start = 4, .end = 8 });
    try buffer.acknowledge(gpa, .{ .start = 6, .end = 8 });
    try buffer.lose(gpa, .{ .start = 0, .end = 4 });
    buffer.cut(gpa, 5);
    try expect.equal(@as(u62, 5), buffer.held());
    try expect.equal(@as(u62, 0), buffer.unsent());
    try expect.equal(Range{ .start = 0, .end = 4 }, buffer.pending().?);
    buffer.take(gpa, .{ .start = 0, .end = 4 });
    try expect.equal(@as(?Range, null), buffer.pending());
    buffer.postpone(.{ .start = 5, .end = 8 });
    try expect.equal(@as(?Range, null), buffer.pending());
    try buffer.lose(gpa, .{ .start = 4, .end = 8 });
    try expect.equal(Range{ .start = 4, .end = 5 }, buffer.pending().?);
    try expect.equalSlices(u8, "4", buffer.peek(buffer.pending().?, 100));
    buffer.take(gpa, .{ .start = 4, .end = 5 });
    try buffer.acknowledge(gpa, .{ .start = 0, .end = 8 });
    try std.testing.expect(buffer.isDelivered());
}

test "a row is cut among what never went, and no shorter than what was acknowledged" {
    var buffer: SendBuffer = .{};
    defer buffer.deinit(gpa);
    try buffer.write(gpa, "0123456789");
    buffer.take(gpa, .{ .start = 0, .end = 2 });
    buffer.cut(gpa, 6);
    try expect.equal(Range{ .start = 2, .end = 6 }, buffer.pending().?);
    try buffer.acknowledge(gpa, .{ .start = 0, .end = 2 });
    buffer.cut(gpa, 1);
    try std.testing.expect(buffer.isDelivered());
    try expect.equal(@as(u62, 0), buffer.held());
    try expect.equal(@as(?Range, null), buffer.pending());
}

test "what came past a cut is gone, and what lies before it is read" {
    var assembler: Assembler = .{};
    defer assembler.deinit(gpa);
    try std.testing.expect(try assembler.insert(gpa, 2, "cdefgh"));
    try std.testing.expect(try assembler.insert(gpa, 10, "kl"));
    assembler.cut(gpa, 4);
    try std.testing.expect(assembler.isWaiting());
    try expect.equal(@as(u62, 0), assembler.ready());
    try std.testing.expect(try assembler.insert(gpa, 0, "ab"));
    try expect.equalSlices(u8, "abcd", assembler.peek());
    assembler.cut(gpa, 0);
    try std.testing.expect(!assembler.isWaiting());
}

test "the bytes that come out are the ones that went in" {
    try shakedown.check(gpa, {}, carried, .{});
}
