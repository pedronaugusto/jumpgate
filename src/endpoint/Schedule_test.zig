const std = @import("std");
const expect = @import("shakedown").expect;
const Schedule = @import("Schedule.zig");
const clock = @import("clock.zig");

const gpa = std.testing.allocator;

test "a connection that was handed out is held, though it leaves" {
    const io = std.testing.io;
    var schedule: Schedule = .{};
    defer schedule.deinit(gpa);
    var node: Schedule.Node = .{};
    try schedule.join(io, gpa, &node);
    schedule.ready(io, &node);
    var room: [4]*Schedule.Node = undefined;
    const due = try schedule.next(io, &room);
    try expect.equal(@as(usize, 1), due.len);
    schedule.leave(io, &node);
    // Its own share, and the one of whoever looks at it.
    try expect.equal(@as(u32, 2), node.shares.load(.acquire).raw());
    // It has left: nothing brings it back.
    schedule.ready(io, &node);
    schedule.settle(io, &node, clock.now(io));
}

test "a call ends the sleep though no connection has anything" {
    const io = std.testing.io;
    var schedule: Schedule = .{};
    defer schedule.deinit(gpa);
    schedule.call(io);
    var room: [4]*Schedule.Node = undefined;
    try expect.equal(@as(usize, 0), (try schedule.next(io, &room)).len);
}

test "those something happened to come first, then those whose time has come, and no other" {
    const io = std.testing.io;
    var schedule: Schedule = .{};
    defer schedule.deinit(gpa);
    var nodes: [3]Schedule.Node = @splat(.{});
    for (&nodes) |*node| try schedule.join(io, gpa, node);
    defer for (&nodes) |*node| schedule.leave(io, node);
    const now = clock.now(io);
    schedule.settle(io, &nodes[0], now);
    schedule.settle(io, &nodes[1], now.saturatingAdd(.literal("1h")));
    schedule.ready(io, &nodes[2]);
    var room: [4]*Schedule.Node = undefined;
    try expect.equalSlices(*Schedule.Node, &.{ &nodes[2], &nodes[0] }, try schedule.next(io, &room));
}
