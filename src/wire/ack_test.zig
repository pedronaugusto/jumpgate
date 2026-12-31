const std = @import("std");
const shakedown = @import("shakedown");
const ack = @import("ack.zig");
const Cursor = @import("Cursor.zig");
const hex = @import("../testing/hex.zig").hex;
const PacketNumber = @import("packet/number.zig").PacketNumber;
const expect = shakedown.expect;
const gen = shakedown.gen;

const last = std.math.maxInt(u62);

fn range(smallest: u62, largest: u62) ack.Range {
    return .{ .smallest = .fromInt(smallest), .largest = .fromInt(largest) };
}

/// Reads one frame, its type among `bytes`, and nothing after it.
fn read(bytes: []const u8) !ack.Ack {
    var cursor: Cursor = .init(bytes);
    const kind = try cursor.int(u8);
    const received: ack.Ack = try .read(&cursor, kind == 0x03);
    try expect.equal(true, cursor.isEmpty());
    return received;
}

fn expectRanges(expected: []const ack.Range, received: *const ack.Ack) !void {
    var ranges = received.ranges();
    for (expected) |one| try expect.equalDeep(@as(?ack.Range, one), ranges.next());
    try expect.equalDeep(@as(?ack.Range, null), ranges.next());
    try expect.equalDeep(@as(?ack.Range, null), ranges.next());
}

test "ranges are counted down from the largest by gaps and lengths" {
    // 20 to 18, a gap of 1 for the two numbers 17 and 16, 15 to 10, a gap of 0 for 9, then 8.
    const received = try read(hex("0214" ++ "05" ++ "02" ++ "02" ++ "0105" ++ "0000"));
    try expect.equal(PacketNumber.fromInt(20), received.largest);
    try expectRanges(&.{ range(18, 20), range(10, 15), range(8, 8) }, &received);
    try expect.equal(@as(u64, 40), received.delay(.literal(3)).raw());
    try std.testing.expect(received.ecn == null);
}

test "a frame of type 3 has the counts of the marks after its ranges" {
    const received = try read(hex("0300" ++ "00" ++ "00" ++ "00" ++ "4400" ++ "01" ++ "02"));
    try expectRanges(&.{range(0, 0)}, &received);
    try expect.equalDeep(@as(?ack.EcnCounts, .{ .ect0 = 1024, .ect1 = 1, .ce = 2 }), received.ecn);
}

test "a range below packet 0 is refused, by the first range, a gap or a length" {
    const refused = [_][]const u8{
        // The first range goes from 5 down by 6.
        hex("0205000006"),
        // It ends at 1, and below that no gap leaves a number.
        hex("02050001040000"),
        // It is 5 alone. A gap of 4 leads past 0, and one of 0 to a range from 3 down by 4.
        hex("02050001000400"),
        hex("02050001000004"),
    };
    for (refused) |bytes| try expect.failure(error.NegativePacketNumber, read(bytes));
    const lowest = try read(hex("02050001000300"));
    try expectRanges(&.{ range(5, 5), range(0, 0) }, &lowest);
}

test "a count of ranges the packet has no bytes for ends before a walk of them" {
    try expect.failure(error.Truncated, read(hex("020a00ffffffffffffffff00")));
    try expect.failure(error.Truncated, read(hex("0214000100" ++ "00")));
    try expect.failure(error.Truncated, read(hex("0300000000" ++ "0000")));
}

test "a delay is cut by an exponent and restored, and never runs over" {
    try expect.equal(@as(u62, 125), ack.scaleDelay(.fromRaw(1000), .literal(3)));
    try expect.equal(@as(u62, 0), ack.scaleDelay(.fromRaw(7), .literal(3)));
    try expect.equal(@as(u62, last), ack.scaleDelay(.fromRaw(std.math.maxInt(u64)), .literal(0)));
    const longest: ack.Ack = .{ .largest = .fromInt(0), .scaled_delay = last, .first_range = 0, .range_count = 0, .encoded = "", .ecn = null };
    try expect.equal(@as(u64, std.math.maxInt(u64)), longest.delay(.literal(20)).raw());
    try expect.equal(@as(u64, last), longest.delay(.literal(0)).raw());
}

test "ranges that are none, out of order, touching or upside down are not written" {
    const refused = [_][]const ack.Range{
        &.{},
        &.{range(5, 4)},
        &.{ range(1, 2), range(8, 9) },
        &.{ range(5, 9), range(2, 4) },
        &.{ range(5, 9), range(3, 2) },
        &.{ range(1, 9), range(0, 0) },
        &.{ range(0, 9), range(0, 0) },
    };
    for (refused) |ranges| {
        const report: ack.Report = .{ .ranges = ranges };
        var buffer: [64]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buffer);
        try expect.failure(error.InvalidRanges, report.write(&w));
        try expect.failure(error.InvalidRanges, report.encodedLen());
        try expect.equal(@as(usize, 0), w.end);
    }
}

const max_ranges = 80;

/// Any ranges a report takes, largest first.
fn anyRanges(s: *shakedown.Source, buffer: *[max_ranges]ack.Range) []ack.Range {
    var largest = gen.int(s, u62) >> gen.intRange(s, u6, 0, 61);
    var len: usize = 0;
    while (len < buffer.len) {
        const smallest = largest - gen.intRange(s, u62, 0, largest) / shorter(s);
        buffer[len] = range(smallest, largest);
        len += 1;
        if (smallest < 2 or !s.more(20)) break;
        largest = smallest - 2 - gen.intRange(s, u62, 0, smallest - 2) / shorter(s);
    }
    return buffer[0..len];
}

/// So that many ranges fit below a number, and steps of every size are drawn.
fn shorter(s: *shakedown.Source) u62 {
    return @as(u62, 1) << gen.intRange(s, u6, 0, 40);
}

fn anyCounts(s: *shakedown.Source) ?ack.EcnCounts {
    if (gen.boolean(s)) return null;
    return .{ .ect0 = gen.int(s, u62), .ect1 = gen.int(s, u62), .ce = gen.int(s, u62) };
}

test "any ranges are read as they were written, and written again byte for byte" {
    try shakedown.check(std.testing.allocator, {}, bothWays, .{ .cases = 2000 });
}

fn bothWays(_: void, case: *shakedown.Case) !void {
    const s = case.source;
    var ranges: [max_ranges]ack.Range = undefined;
    const report: ack.Report = .{ .scaled_delay = gen.int(s, u62), .ranges = anyRanges(s, &ranges), .ecn = anyCounts(s) };
    var buffer: [2048]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buffer);
    try report.write(&w);
    const bytes = w.buffered();
    try expect.equal(bytes.len, try report.encodedLen());
    const received = try read(bytes);
    try expect.equal(report.scaled_delay, received.scaled_delay);
    try expect.equalDeep(report.ecn, received.ecn);
    try expectRanges(report.ranges, &received);
    try expect.equal(bytes.len, 1 + received.encodedLen());
    var again: [2048]u8 = undefined;
    var w_again: std.Io.Writer = .fixed(&again);
    try received.write(&w_again);
    try expect.equalSlices(u8, bytes[1..], w_again.buffered());
    // Every prefix ends early: the count says how many ranges there are, and the type whether counts follow.
    const cut = gen.intRange(s, usize, 1, bytes.len - 1);
    try expect.failure(error.Truncated, read(bytes[0..cut]));
}

test "a report cut to a room fits it, and one range more would not" {
    try shakedown.check(std.testing.allocator, {}, fitted, .{ .cases = 2000 });
}

fn fitted(_: void, case: *shakedown.Case) !void {
    const s = case.source;
    var ranges: [max_ranges]ack.Range = undefined;
    const report: ack.Report = .{ .scaled_delay = gen.int(s, u14), .ranges = anyRanges(s, &ranges), .ecn = anyCounts(s) };
    const room = gen.intRange(s, usize, 0, 400);
    const one: ack.Report = .{ .scaled_delay = report.scaled_delay, .ranges = report.ranges[0..1], .ecn = report.ecn };
    const cut = try report.fitting(room) orelse return std.testing.expect(try one.encodedLen() > room);
    try std.testing.expect(try cut.encodedLen() <= room);
    try expect.equal(report.ranges.ptr, cut.ranges.ptr);
    if (cut.ranges.len == report.ranges.len) return;
    const more: ack.Report = .{ .scaled_delay = report.scaled_delay, .ranges = report.ranges[0 .. cut.ranges.len + 1], .ecn = report.ecn };
    try std.testing.expect(try more.encodedLen() > room);
}

/// What follows a frame's type.
const examples = [_][]const u8{ hex("1405020201050000"), hex("0000000044000102"), hex("05000006"), hex("0a00ffffffffffffffff00") };

test "any bytes are ranges that go down and never touch, or are refused" {
    try shakedown.check(std.testing.allocator, {}, anyBytes, .{ .cases = 4000 });
}

fn anyBytes(_: void, case: *shakedown.Case) !void {
    var buffer: [256]u8 = undefined;
    const bytes = gen.mutated(case.source, &buffer, &examples);
    var cursor: Cursor = .init(bytes);
    const received = ack.Ack.read(&cursor, gen.boolean(case.source)) catch |err| switch (err) {
        error.Truncated, error.NegativePacketNumber => return,
    };
    var ranges = received.ranges();
    var above: ?ack.Range = null;
    var count: u62 = 0;
    while (ranges.next()) |one| : (count += 1) {
        try std.testing.expect(one.smallest.int() <= one.largest.int());
        if (above) |other| try std.testing.expect(one.largest.int() + 1 < other.smallest.int());
        above = one;
    }
    try expect.equal(received.range_count + 1, count);
}
