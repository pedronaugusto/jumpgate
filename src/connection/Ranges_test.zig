const std = @import("std");
const shakedown = @import("shakedown");
const Ranges = @import("Ranges.zig");
const Range = Ranges.Range;
const expect = shakedown.expect;
const gen = shakedown.gen;

const gpa = std.testing.allocator;

test "ranges that touch become one, and one that is cut becomes two" {
    var ranges: Ranges = .{};
    defer ranges.deinit(gpa);
    try ranges.insert(gpa, .{ .start = 10, .end = 20 });
    try ranges.insert(gpa, .{ .start = 30, .end = 40 });
    try ranges.insert(gpa, .{ .start = 5, .end = 5 });
    try expect.equalSlices(Range, &.{ .{ .start = 10, .end = 20 }, .{ .start = 30, .end = 40 } }, ranges.items());
    try ranges.insert(gpa, .{ .start = 20, .end = 30 });
    try expect.equalSlices(Range, &.{.{ .start = 10, .end = 40 }}, ranges.items());
    try ranges.remove(gpa, .{ .start = 15, .end = 25 });
    try expect.equalSlices(Range, &.{ .{ .start = 10, .end = 15 }, .{ .start = 25, .end = 40 } }, ranges.items());
    try ranges.remove(gpa, .{ .start = 12, .end = 30 });
    try expect.equalSlices(Range, &.{ .{ .start = 10, .end = 12 }, .{ .start = 30, .end = 40 } }, ranges.items());
    try ranges.remove(gpa, .{ .start = 0, .end = 100 });
    try expect.equal(@as(?Range, null), ranges.first());
}

/// The set beside a table of the first 64 numbers.
fn sameAsTable(_: void, case: *shakedown.Case) !void {
    var ranges: Ranges = .{};
    defer ranges.deinit(gpa);
    var table: [64]bool = @splat(false);
    for (0..gen.intRange(case.source, usize, 1, 40)) |_| {
        const start = gen.intRange(case.source, u62, 0, 63);
        const end = gen.intRange(case.source, u62, start, 64);
        const isIn = gen.boolean(case.source);
        if (isIn) try ranges.insert(gpa, .{ .start = start, .end = end }) else try ranges.remove(gpa, .{ .start = start, .end = end });
        for (table[@intCast(start)..@intCast(end)]) |*there| there.* = isIn;
        var expected: [64]bool = @splat(false);
        var before: ?u62 = null;
        for (ranges.items()) |range| {
            try std.testing.expect(!range.isEmpty());
            if (before) |last| try std.testing.expect(last < range.start);
            before = range.end;
            for (expected[@intCast(range.start)..@intCast(range.end)]) |*there| there.* = true;
        }
        try expect.equalSlices(bool, &table, &expected);
        // Those that meet a part of it are the ones with a number there.
        const part: Range = .{ .start = start / 2, .end = end };
        var met: usize = 0;
        for (ranges.items()) |range| {
            if (range.start < part.end and range.end > part.start and !part.isEmpty()) met += 1;
        }
        const found = ranges.meeting(part);
        try expect.equal(met, found.len);
        for (found) |range| try std.testing.expect(range.start < part.end and range.end > part.start);
    }
}

test "a set of ranges holds the numbers a table of them does" {
    try shakedown.check(gpa, {}, sameAsTable, .{});
}

test "ranges that go at the front and come at the back take no more memory than those there are" {
    var ranges: Ranges = .{};
    defer ranges.deinit(gpa);
    for (0..10_000) |i| {
        const start: u62 = @intCast(4 * i);
        try ranges.insert(gpa, .{ .start = start, .end = start + 2 });
        if (i >= 10) try ranges.remove(gpa, ranges.first().?);
        try expect.equal(@min(i + 1, 10), ranges.items().len);
    }
    try std.testing.expect(ranges.list.capacity < 100);
}

test "a set is as it was where memory runs out" {
    var failing: std.testing.FailingAllocator = .init(gpa, .{ .fail_index = 0 });
    var ranges: Ranges = .{};
    defer ranges.deinit(gpa);
    try expect.failure(error.OutOfMemory, ranges.insert(failing.allocator(), .{ .start = 0, .end = 9 }));
    try expect.equal(@as(usize, 0), ranges.items().len);
}
