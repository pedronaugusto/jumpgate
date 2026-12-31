const std = @import("std");
const shakedown = @import("shakedown");
const wire = @import("../wire.zig");
const time = @import("time.zig");
const Acks = @import("Acks.zig");
const expect = shakedown.expect;
const gen = shakedown.gen;
const Instant = time.Instant;

const delay: time.Span = .literal("25ms");

fn at(milliseconds: i64) Instant {
    return Instant.epoch.saturatingAdd(time.Span.literal("1ms").saturatingMul(milliseconds));
}

fn receive(acks: *Acks, number: u62, now: Instant) void {
    acks.record(.fromInt(number), now, true, delay);
}

fn expectRanges(acks: *const Acks, expected: []const [2]u62) !void {
    const report = acks.report(.epoch, .literal(3)) orelse return expect.equal(@as(usize, 0), expected.len);
    try expect.equal(expected.len, report.ranges.len);
    for (expected, report.ranges) |pair, range| {
        try expect.equal(pair[0], range.smallest.int());
        try expect.equal(pair[1], range.largest.int());
    }
}

test "every second packet is acknowledged at once, one alone after the delay" {
    var acks: Acks = .{};
    receive(&acks, 0, at(0));
    try std.testing.expect(acks.isWanted());
    try std.testing.expect(!acks.isDue(at(24)));
    try std.testing.expect(acks.isDue(at(25)));
    receive(&acks, 1, at(3));
    try std.testing.expect(acks.isDue(at(3)));
    acks.sent();
    try std.testing.expect(!acks.isWanted());
    // A packet that asks for no ACK is owed none.
    acks.record(.fromInt(2), at(4), false, delay);
    try std.testing.expect(!acks.isWanted());
    try expectRanges(&acks, &.{.{ 0, 2 }});
}

test "a packet out of order is acknowledged at once" {
    var acks: Acks = .{};
    receive(&acks, 0, at(0));
    acks.sent();
    receive(&acks, 2, at(1));
    try std.testing.expect(acks.isDue(at(1)));
    acks.sent();
    receive(&acks, 1, at(2));
    try std.testing.expect(acks.isDue(at(2)));
    try expectRanges(&acks, &.{.{ 0, 2 }});
}

test "marks are counted and told of, and that of congestion at once" {
    var acks: Acks = .{};
    receive(&acks, 0, at(0));
    acks.noteMark(at(0), .none);
    try std.testing.expect(acks.report(at(0), .literal(3)).?.ecn == null);
    acks.sent();
    receive(&acks, 1, at(1));
    acks.noteMark(at(1), .ect0);
    try std.testing.expect(!acks.isDue(at(1)));
    acks.sent();
    receive(&acks, 2, at(2));
    acks.noteMark(at(2), .ce);
    try std.testing.expect(acks.isDue(at(2)));
    acks.sent();
    // One that asks for no ACK is owed none, whatever its mark.
    acks.record(.fromInt(3), at(3), false, delay);
    acks.noteMark(at(3), .ce);
    try std.testing.expect(!acks.isWanted());
    const told = acks.report(at(3), .literal(3)).?.ecn.?;
    try expect.equal(wire.ack.EcnCounts{ .ect0 = 1, .ect1 = 0, .ce = 2 }, told);
}

test "the delay is counted from the largest packet, in the exponent's steps" {
    var acks: Acks = .{};
    receive(&acks, 7, at(10));
    receive(&acks, 6, at(14));
    // 8 ms since packet 7 came: 8000 microseconds over 2^3.
    try expect.equal(@as(u62, 1000), acks.report(at(18), .literal(3)).?.scaled_delay);
}

test "the wait for keys is part of the delay" {
    var acks: Acks = .{};
    acks.record(.fromInt(0), at(30), true, .literal("25ms"));
    acks.cameAt(.fromInt(0), at(10));
    acks.cameAt(.fromInt(7), at(0));
    // 20 ms and the 5 after, in steps of 8 us.
    try expect.equal(@as(u62, 25_000 / 8), acks.report(at(35), .literal(3)).?.scaled_delay);
}

test "ranges the peer has seen acknowledged are left out, one that comes late among them is not" {
    var acks: Acks = .{};
    for ([_]u62{ 0, 1, 4, 5, 9 }) |number| receive(&acks, number, at(0));
    try expectRanges(&acks, &.{ .{ 9, 9 }, .{ 4, 5 }, .{ 0, 1 } });
    acks.acknowledged(.fromInt(5));
    try expectRanges(&acks, &.{ .{ 9, 9 }, .{ 4, 5 } });
    receive(&acks, 3, at(1));
    try expectRanges(&acks, &.{ .{ 9, 9 }, .{ 3, 5 } });
    receive(&acks, 2, at(1));
    try expectRanges(&acks, &.{ .{ 9, 9 }, .{ 0, 5 } });
}

test "past the most ranges the lowest goes, and what lies there is a duplicate" {
    var acks: Acks = .{};
    // Every second number: one range for each.
    for (0..Acks.max_ranges + 1) |i| receive(&acks, @intCast(2 * i), at(0));
    try expect.equal(@as(usize, Acks.max_ranges), acks.ranges.len());
    try std.testing.expect(acks.isDuplicate(.fromInt(0)));
    // Number 1 never came, and nobody can say so any more; 3 can still come.
    try std.testing.expect(!acks.isDuplicate(.fromInt(1)));
    receive(&acks, 1, at(0));
    try std.testing.expect(acks.isDuplicate(.fromInt(1)));
    try std.testing.expect(!acks.isDuplicate(.fromInt(3)));
}

test "a packet that is withheld is a duplicate, and in no ACK" {
    var acks: Acks = .{};
    receive(&acks, 0, at(0));
    acks.withhold(.fromInt(1));
    receive(&acks, 2, at(0));
    try std.testing.expect(acks.isDuplicate(.fromInt(1)));
    try expectRanges(&acks, &.{ .{ 2, 2 }, .{ 0, 0 } });
}

test "past the most withheld the lowest goes, and what lies there is a duplicate still" {
    var acks: Acks = .{};
    // The lowest comes neither first nor last.
    acks.withhold(.fromInt(12));
    acks.withhold(.fromInt(10));
    for (0..Acks.max_withheld - 2) |i| acks.withhold(.fromInt(@intCast(14 + 2 * i))); // safe: below 50
    try std.testing.expect(!acks.isDuplicate(.fromInt(9)));
    acks.withhold(.fromInt(100));
    try expect.equal(@as(usize, Acks.max_withheld), acks.withheld.len());
    for ([_]u62{ 9, 10, 12, 14, 100 }) |number| try std.testing.expect(acks.isDuplicate(.fromInt(number)));
    try std.testing.expect(!acks.isDuplicate(.fromInt(11)));
    // One below all that are kept goes itself.
    acks.withhold(.fromInt(11));
    for ([_]u62{ 11, 12, 100 }) |number| try std.testing.expect(acks.isDuplicate(.fromInt(number)));
    try std.testing.expect(!acks.isDuplicate(.fromInt(13)));
    try std.testing.expect(acks.report(at(0), .literal(3)) == null);
}

/// Beside a table of what was received.
fn sameAsTable(_: void, case: *shakedown.Case) !void {
    var acks: Acks = .{};
    var table: [100]bool = @splat(false);
    for (0..gen.intRange(case.source, usize, 1, 60)) |_| {
        const number = gen.intRange(case.source, u62, 0, table.len - 1);
        try expect.equal(table[@intCast(number)], acks.isDuplicate(.fromInt(number)));
        if (table[@intCast(number)]) continue;
        table[@intCast(number)] = true;
        receive(&acks, number, .epoch);
        const report = acks.report(.epoch, .literal(3)).?;
        // What an ACK frame takes: the largest first, one missing at least between two.
        _ = try report.encodedLen();
        var many: usize = 0;
        for (report.ranges) |range| {
            for (@intCast(range.smallest.int())..@intCast(range.largest.int() + 1)) |i| {
                try std.testing.expect(table[i]);
                many += 1;
            }
        }
        try expect.equal(std.mem.countScalar(bool, &table, true), many);
    }
}

test "the ranges are the numbers received" {
    try shakedown.check(std.testing.allocator, {}, sameAsTable, .{});
}
