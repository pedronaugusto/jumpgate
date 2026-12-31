const std = @import("std");
const expect = @import("shakedown").expect;
const time = @import("time.zig");
const Datagrams = @import("Datagrams.zig");
const Urgency = @import("Urgency.zig").Urgency;
const Instant = time.Instant;

const gpa = std.testing.allocator;
const round: time.Span = .literal("50ms");

fn at(milliseconds: i64) Instant {
    return Instant.epoch.saturatingAdd(time.Span.literal("1ms").saturatingMul(milliseconds));
}

fn expectReport(datagrams: *Datagrams, number: u64, outcome: Datagrams.Outcome) !void {
    var reports: [1]Datagrams.Report = undefined;
    try expect.equal(@as(usize, 1), datagrams.readReports(&reports));
    try expect.equal(number, reports[0].number);
    try expect.equal(outcome, reports[0].outcome);
}

test "a datagram that is replaced never goes, and the new one has its place" {
    var datagrams: Datagrams = .{ .limits = .{} };
    defer datagrams.deinit(gpa);
    try datagrams.send(gpa, at(0), "old", .{ .replaces = 1 << 40, .report = 1 });
    try datagrams.send(gpa, at(0), "other", .{});
    try datagrams.send(gpa, at(1), "newer", .{ .replaces = 1 << 40, .report = 2 });
    try expectReport(&datagrams, 1, .dropped);
    try expect.equalSlices(u8, "newer", datagrams.first(.normal).?.bytes);
    try expect.equal(@as(u64, 10), datagrams.waiting_bytes);
    datagrams.sent(at(1), &datagrams.first(.normal).?, round);
    // What has gone is not replaced.
    try datagrams.send(gpa, at(2), "third", .{ .replaces = 1 << 40 });
    try expect.equalSlices(u8, "other", datagrams.first(.normal).?.bytes);
    datagrams.tell(2, .received, at(60), at(1));
    try expectReport(&datagrams, 2, .received);
}

test "a datagram that has waited for as long as it may is dropped, and one that may not wait at once" {
    var datagrams: Datagrams = .{ .limits = .{} };
    defer datagrams.deinit(gpa);
    try datagrams.send(gpa, at(0), "a", .{ .expires = .literal("10ms"), .report = 1 });
    try datagrams.send(gpa, at(0), "b", .{ .expires = .literal("20ms"), .report = 2 });
    try expect.equal(at(10), datagrams.expires.?);
    datagrams.expire(at(10));
    try expectReport(&datagrams, 1, .dropped);
    try expect.equal(at(20), datagrams.expires.?);
    try datagrams.send(gpa, at(20), "c", .{ .expires = time.zero, .report = 3 });
    try expectReport(&datagrams, 3, .dropped);
    datagrams.expire(at(20));
    try expectReport(&datagrams, 2, .dropped);
    try std.testing.expect(!datagrams.isWaiting());
    // It is counted from the call. One that went grows old no more.
    try datagrams.send(gpa, at(30), "d", .{ .expires = .literal("50ms") });
    try expect.equal(at(80), datagrams.expires.?);
    datagrams.sent(at(30), &datagrams.first(.normal).?, round);
    try expect.equal(@as(?Instant, null), datagrams.expires);
}

test "a datagram that takes another's place waits for its own time, not for that of the other" {
    var datagrams: Datagrams = .{ .limits = .{} };
    defer datagrams.deinit(gpa);
    try datagrams.send(gpa, at(0), "old", .{ .replaces = 7, .expires = .literal("10ms") });
    try datagrams.send(gpa, at(5), "new", .{ .replaces = 7, .expires = .literal("10ms"), .report = 1 });
    datagrams.expire(at(10));
    try expect.equalSlices(u8, "new", datagrams.first(.normal).?.bytes);
    datagrams.expire(at(15));
    try expectReport(&datagrams, 1, .dropped);
    try std.testing.expect(!datagrams.isWaiting());
}

test "a full queue drops the oldest of the least urgent, and never one more urgent than the new" {
    var datagrams: Datagrams = .{ .limits = .{ .outgoing = 2 } };
    defer datagrams.deinit(gpa);
    const low: Urgency = .background;
    const high: Urgency = .highest;
    try datagrams.send(gpa, at(0), "1", .{ .urgency = low, .report = 1 });
    try datagrams.send(gpa, at(0), "2", .{ .urgency = low, .report = 2 });
    try datagrams.send(gpa, at(0), "3", .{ .urgency = high, .report = 3 });
    try expectReport(&datagrams, 1, .dropped);
    try datagrams.send(gpa, at(0), "4", .{ .urgency = high, .report = 4 });
    try expectReport(&datagrams, 2, .dropped);
    try datagrams.send(gpa, at(0), "5", .{ .urgency = low, .report = 5 });
    try expectReport(&datagrams, 5, .dropped);
    try expect.equalSlices(u8, "3", datagrams.first(high).?.bytes);
    try expect.equal(@as(u64, 3), datagrams.crowded_out);
    // One too old, and one that is replaced, went for another reason.
    try datagrams.send(gpa, at(1), "6", .{ .expires = time.zero });
    datagrams.sent(at(1), &datagrams.first(high).?, round);
    try datagrams.send(gpa, at(1), "7", .{ .replaces = 1 << 40 });
    try datagrams.send(gpa, at(1), "8", .{ .replaces = 1 << 40 });
    try expect.equal(@as(u64, 3), datagrams.crowded_out);
}

test "without a queue every datagram gives way, and is counted" {
    var datagrams: Datagrams = .{ .limits = .{ .outgoing = 0 } };
    defer datagrams.deinit(gpa);
    try datagrams.send(gpa, at(0), "1", .{ .report = 1 });
    try expectReport(&datagrams, 1, .dropped);
    try expect.equal(@as(u64, 1), datagrams.crowded_out);
}

test "the parts of a datagram lie one after another, also of one that takes another's place" {
    var datagrams: Datagrams = .{ .limits = .{ .outgoing = 1 } };
    defer datagrams.deinit(gpa);
    try datagrams.sendParts(gpa, at(0), &.{ "he", "", "ad", "body" }, .{ .replaces = 1 << 40 });
    try expect.equalSlices(u8, "headbody", datagrams.first(.normal).?.bytes);
    try datagrams.sendParts(gpa, at(0), &.{ "a", "nother" }, .{ .replaces = 1 << 40 });
    try expect.equalSlices(u8, "another", datagrams.first(.normal).?.bytes);
    try expect.equal(@as(u64, 7), datagrams.waiting_bytes);
    try datagrams.sendParts(gpa, at(0), &.{ "pushes ", "it", " out" }, .{});
    try expect.equalSlices(u8, "pushes it out", datagrams.first(.normal).?.bytes);
    try datagrams.sendParts(gpa, at(0), &.{}, .{});
    try expect.equalSlices(u8, "", datagrams.first(.normal).?.bytes);
    try expect.equal(@as(u64, 0), datagrams.waiting_bytes);
}

test "reports have their room before a datagram is taken" {
    var datagrams: Datagrams = .{ .limits = .{ .reports = 1 } };
    defer datagrams.deinit(gpa);
    try datagrams.send(gpa, at(0), "a", .{ .report = 1 });
    try expect.failure(error.TooManyReports, datagrams.send(gpa, at(0), "b", .{ .report = 2 }));
    try datagrams.send(gpa, at(0), "c", .{});
}

test "of datagrams nobody reads the newest stay, and each has the time it came" {
    var datagrams: Datagrams = .{ .limits = .{ .incoming = 2 } };
    defer datagrams.deinit(gpa);
    for ([_][]const u8{ "a", "b", "c" }, 0..) |bytes, i| try datagrams.receive(gpa, at(@intCast(i)), bytes);
    try expect.equal(@as(u64, 1), datagrams.overflowed);
    const second = datagrams.read().?;
    try expect.equalSlices(u8, "b", second.bytes);
    try expect.equal(at(1), second.at);
    // The one that is lent stays as it is while others come.
    for (0..5) |i| try datagrams.receive(gpa, at(@intCast(10 + i)), "zz");
    try expect.equalSlices(u8, "b", second.bytes);
    try expect.equalSlices(u8, "zz", datagrams.read().?.bytes);
}

test "once warm, a tick's datagrams take no memory" {
    var counted: std.testing.FailingAllocator = .init(gpa, .{});
    const memory = counted.allocator();
    var datagrams: Datagrams = .{ .limits = .{} };
    defer datagrams.deinit(memory);
    var before: usize = 0;
    for (0..200) |tick| {
        if (tick == 20) before = counted.allocations;
        const now = at(@intCast(tick * 16));
        for (0..8) |i| try datagrams.send(memory, now, &@as([300]u8, @splat(1)), .{ .report = i });
        while (datagrams.first(.normal)) |waiting| datagrams.sent(now, &waiting, round);
        for (0..8) |i| datagrams.tell(i, .received, now, now);
        for (0..8) |_| try datagrams.receive(memory, now, &@as([300]u8, @splat(2)));
        while (datagrams.read()) |_| {}
        var reports: [16]Datagrams.Report = undefined;
        try expect.equal(@as(usize, 8), datagrams.readReports(&reports));
    }
    try expect.equal(before, counted.allocations);
}

test "the window's share for datagrams follows what is sent and fades after" {
    var datagrams: Datagrams = .{ .limits = .{} };
    defer datagrams.deinit(gpa);
    try expect.equal(@as(u64, 0), datagrams.spare(at(0), round));
    try datagrams.send(gpa, at(0), &@as([100]u8, @splat(0)), .{});
    datagrams.sent(at(0), &datagrams.first(.normal).?, round);
    // Twice the one that went, and one more, each with the 64 bytes its packet takes.
    try expect.equal(@as(u64, 492), datagrams.spare(at(0), round));
    // Many round trips later there is still room for the next.
    try expect.equal(@as(u64, 164), datagrams.spare(at(999), round));
    try expect.equal(@as(u64, 0), datagrams.spare(at(1000), round));
}
