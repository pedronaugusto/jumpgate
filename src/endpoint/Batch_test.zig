const std = @import("std");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const wire = @import("../wire.zig");
const time = @import("../connection/time.zig");
const inlet = @import("inlet.zig");
const World = @import("../testing/World.zig");
const door_of = @import("../testing/door.zig");
const Batch = @import("Batch.zig");
const Door = @import("Door.zig");
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const Sim = shakedown.Sim;

const gpa = std.testing.allocator;

/// Sends three datagrams of one byte to the socket they leave from, and checks which come, in any order.
fn sendThree(node: *Sim.Node, address: *const IpAddress, wanted: []const u8) anyerror!void {
    const io = node.io();
    const socket = try address.bind(io, .{ .mode = .dgram });
    defer socket.close(io);
    var door = door_of.around(socket);
    var batch: Batch = try .init(gpa, 3, 1);
    defer batch.deinit(gpa);
    for ("abc") |byte| {
        batch.slot().?[0] = byte;
        try std.testing.expect(batch.admits(&door));
        batch.commit(&door, 1, address, .none);
    }
    try std.testing.expect(batch.slot() == null);
    try expect.equal(3 - wanted.len, try batch.flush(io, null));
    try std.testing.expect(batch.slot() != null);
    try expectCome(io, &socket, wanted);
}

fn expectSent(first_failure: anyerror, wanted: []const u8) !void {
    const address: IpAddress = try .parse("10.9.0.1", 4000);
    const sim = try Sim.init(gpa, .{
        .watchdog = null,
        .faults = &.{.{ .at = .{ .nth = .{ .call = .net_send, .n = 1 } }, .fault = .{ .fail = first_failure } }},
    });
    defer sim.deinit();
    const node = try sim.node("one", .{ .addresses = &.{address} });
    try World.finished(sim.run(sendThree, .{ node, &address, wanted }));
}

/// A system that has no room once, and a task that does not wait for it.
fn leaveThree(node: *Sim.Node, address: *const IpAddress) anyerror!void {
    const io = node.io();
    const socket = try address.bind(io, .{ .mode = .dgram });
    defer socket.close(io);
    var door = door_of.around(socket);
    var batch: Batch = try .init(gpa, 3, 1);
    defer batch.deinit(gpa);
    for ("abc") |byte| {
        batch.slot().?[0] = byte;
        try std.testing.expect(batch.admits(&door));
        batch.commit(&door, 1, address, .none);
    }
    const from = Io.Clock.awake.now(io);
    try expect.equal(@as(usize, 0), try batch.flushNow(io));
    try expect.equal(from, Io.Clock.awake.now(io));
    try expect.equal(@as(usize, 3), batch.left());
    // Another batch takes what it has room for.
    var other: Batch = try .init(gpa, 2, 1);
    defer other.deinit(gpa);
    try expect.equal(@as(usize, 2), other.take(&batch));
    batch.clear();
    try std.testing.expect(batch.isEmpty() and batch.slot() != null);
    try expectLeft(&other, "ab");
    try expect.equal(@as(usize, 0), try other.flushNow(io));
    try expect.equal(@as(usize, 0), other.left());
}

/// Puts a datagram of one byte into a batch for each of `bytes`.
fn put(batch: *Batch, door: *Door, address: *const IpAddress, bytes: []const u8) void {
    for (bytes) |byte| {
        batch.slot().?[0] = byte;
        std.debug.assert(batch.admits(door));
        batch.commit(door, 1, address, .none);
    }
}

fn expectLeft(batch: *const Batch, wanted: []const u8) !void {
    try expect.equal(wanted.len, batch.left());
    for (batch.messages[batch.gone..batch.len], wanted) |*message, byte| try expect.equal(byte, message.data_ptr[0]);
}

test "of what waits for the system the oldest is dropped, and only where the next does not fit behind it" {
    const address: IpAddress = try .parse("10.9.0.1", 4000);
    const at: [3]time.Instant = .{ .fromRaw(1000), .fromRaw(2000), .fromRaw(3000) };
    var door = door_of.closed();
    const rest: *Batch.Rest = try .create(gpa, 3, 1, 1);
    defer rest.release();
    var batch: Batch = try .init(gpa, 3, 1);
    defer batch.deinit(gpa);
    try std.testing.expect(!rest.isBehind());
    // One of it went already.
    put(&batch, &door, &address, "abc");
    batch.gone = 1;
    try expect.equal(@as(usize, 0), rest.hold(at[0], &batch));
    try std.testing.expect(rest.isBehind() and batch.isEmpty());
    try expectLeft(&rest.waiting, "bc");
    put(&batch, &door, &address, "de");
    try expect.equal(@as(usize, 2), rest.hold(at[1], &batch));
    try expectLeft(&rest.waiting, "de");
    put(&batch, &door, &address, "f");
    try expect.equal(@as(usize, 0), rest.hold(at[2], &batch));
    try expectLeft(&rest.waiting, "def");
    try expect.equal(at[1], rest.since);
    // What the sending task has in its hands is not touched.
    rest.hand();
    put(&batch, &door, &address, "ghi");
    try expect.equal(@as(usize, 0), rest.hold(at[2], &batch));
    try expectLeft(&rest.in_hand, "def");
    try expectLeft(&rest.waiting, "ghi");
    // A smaller batch is copied.
    var small: Batch = try .init(gpa, 1, 1);
    defer small.deinit(gpa);
    put(&small, &door, &address, "j");
    try expect.equal(@as(usize, 3), rest.hold(at[2], &small));
    try expectLeft(&rest.waiting, "j");
    try expect.equal(@as(usize, 1), small.capacity);
}

test "what the system has no room for is left at once to whoever may wait" {
    const address: IpAddress = try .parse("10.9.0.1", 4000);
    const sim = try Sim.init(gpa, .{
        .watchdog = null,
        .faults = &.{.{ .at = .{ .nth = .{ .call = .net_send, .n = 1 } }, .fault = .{ .fail = error.SystemResources } }},
    });
    defer sim.deinit();
    const node = try sim.node("one", .{ .addresses = &.{address} });
    try World.finished(sim.run(leaveThree, .{ node, &address }));
}

/// A system that has no room once at the first of two sockets.
fn leaveOfOne(node: *Sim.Node, address: *const IpAddress) anyerror!void {
    const io = node.io();
    const full = try address.bind(io, .{ .mode = .dgram });
    defer full.close(io);
    var there = address.*;
    there.setPort(4001);
    const free = try there.bind(io, .{ .mode = .dgram });
    defer free.close(io);
    var doors: [2]Door = .{ door_of.around(full), door_of.around(free) };
    var batch: Batch = try .init(gpa, 8, 1);
    defer batch.deinit(gpa);
    for ("abcdefg", 0..) |byte, i| put(&batch, &doors[i % 2], &there, &.{byte});
    try expect.equal(@as(usize, 0), try batch.flushNow(io));
    try expectCome(io, &free, "bdf");
    // What is left is the first socket's, in its order. What is added now goes behind it.
    try expectLeft(&batch, "aceg");
    put(&batch, &doors[0], &there, "h");
    try expectLeft(&batch, "acegh");
    try expect.equal(@as(usize, 0), try batch.flushNow(io));
    try expect.equal(@as(usize, 0), batch.left());
    try expectCome(io, &free, "acegh");
}

/// Checks which datagrams of one byte are the next that come, in any order.
fn expectCome(io: Io, socket: *const Io.net.Socket, wanted: []const u8) !void {
    var came: [8]u8 = undefined;
    for (came[0..wanted.len]) |*byte| {
        var messages: [1]Io.net.IncomingMessage = undefined;
        var buffer: [2048]u8 = undefined;
        _, const count = try inlet.receive(io, socket, &messages, &.{}, &buffer);
        try expect.equal(@as(usize, 1), count);
        try expect.equal(@as(usize, 1), messages[0].data.len);
        byte.* = messages[0].data[0];
    }
    std.mem.sort(u8, came[0..wanted.len], {}, std.sort.asc(u8));
    try expect.equalSlices(u8, wanted, came[0..wanted.len]);
}

test "where one socket has no room what goes by another is sent, and what is left goes later in its order" {
    const address: IpAddress = try .parse("10.9.0.1", 4000);
    const sim = try Sim.init(gpa, .{
        .watchdog = null,
        .faults = &.{.{ .at = .{ .nth = .{ .call = .net_send, .n = 1 } }, .fault = .{ .fail = error.SystemResources } }},
    });
    defer sim.deinit();
    const node = try sim.node("one", .{ .addresses = &.{address} });
    try World.finished(sim.run(leaveOfOne, .{ node, &address }));
}

test "a datagram the system has no room for goes a little later, and one it does not take is passed over and counted" {
    try expectSent(error.SystemResources, "abc");
    try expectSent(error.NetworkUnreachable, "bc");
}

/// Puts datagrams of these lengths into a batch, each byte its number.
fn putAll(batch: *Batch, door: *Door, address: *const IpAddress, mark: wire.Mark, lens: []const usize) void {
    for (lens, batch.many..) |len, number| {
        @memset(batch.slot().?[0..len], @intCast(number)); // safe: a test has few
        std.debug.assert(batch.admits(door));
        batch.commit(door, len, address, mark);
    }
}

fn expectRuns(batch: *const Batch, wanted: []const usize) !void {
    try expect.equal(wanted.len, batch.len - batch.gone);
    for (batch.runs[batch.gone..batch.len], wanted) |*run, many| try expect.equal(many, run.many);
}

test "datagrams in a row to one address, with one mark and of one length are one send, and the last may be shorter" {
    const one: IpAddress = try .parse("10.9.0.1", 4000);
    const other: IpAddress = try .parse("10.9.0.1", 4001);
    var door = door_of.closed();
    var batch: Batch = try .init(gpa, 40, 5);
    defer batch.deinit(gpa);
    putAll(&batch, &door, &one, .ect0, &.{ 1200, 1200, 1200, 700 });
    // A longer one, another address, another mark, and more than the system cuts.
    putAll(&batch, &door, &one, .ect0, &.{ 1200, 1200 });
    putAll(&batch, &door, &other, .ect0, &.{ 1200, 1200 });
    putAll(&batch, &door, &other, .none, &(@as([7]usize, @splat(1200))));
    try expectRuns(&batch, &.{ 4, 2, 2, 5, 2 });
    try expect.equal(@as(usize, 15), batch.left());
    try expect.equal(@as(usize, 4300), batch.messages[0].data_len);
    // A smaller batch that cuts nothing takes them one by one.
    var small: Batch = try .init(gpa, 5, 1);
    defer small.deinit(gpa);
    try expect.equal(@as(usize, 5), small.take(&batch));
    try expectRuns(&small, &.{ 1, 1, 1, 1, 1 });
    for (small.messages[0..5], [_]usize{ 1200, 1200, 1200, 700, 1200 }, 0..) |*message, len, number| {
        try expect.equal(len, message.data_len);
        try expect.equal(number, message.data_ptr[len - 1]);
    }
    // Once it is empty nothing goes behind what went.
    batch.clear();
    putAll(&batch, &door, &one, .none, &.{1200});
    batch.gone = 1;
    putAll(&batch, &door, &one, .none, &.{1200});
    try expectRuns(&batch, &.{1});
}

/// Has the system say of the first address that it has no way there, of two datagrams that are one send, and then of one
/// that the next to the same address follows.
fn sendBarred(node: *Sim.Node, address: *const IpAddress) anyerror!void {
    const io = node.io();
    const socket = try address.bind(io, .{ .mode = .dgram });
    defer socket.close(io);
    var there = address.*;
    there.setPort(4001);
    var door = door_of.around(socket);
    const other = door_of.closed();
    var batch: Batch = try .init(gpa, 5, 64);
    defer batch.deinit(gpa);
    var barred: Batch.Barred = .{};
    putAll(&batch, &door, &there, .none, &.{ 500, 500 });
    putAll(&batch, &door, address, .none, &.{500});
    try expect.equal(@as(usize, 2), try batch.flush(io, &barred));
    try std.testing.expect(barred.has(&door, &there) and !barred.has(&door, address) and !barred.has(&other, &there));
    // It is no word on whether the system cuts a send into several.
    try expect.equal(@as(u16, 64), batch.segments);
    try expect.equal(@as(u8, 0), batch.refusals);
    barred.clear();
    try std.testing.expect(barred.isEmpty());
    // One that goes after says otherwise, and so does one that went before.
    putAll(&batch, &door, &there, .none, &.{ 500, 600 });
    try expect.equal(@as(usize, 1), try batch.flush(io, &barred));
    try std.testing.expect(barred.isEmpty());
    there.setPort(4002);
    const second = try there.bind(io, .{ .mode = .dgram });
    defer second.close(io);
    var beside = door_of.around(second);
    putAll(&batch, &door, &there, .none, &.{500});
    putAll(&batch, &beside, address, .none, &.{500});
    putAll(&batch, &door, &there, .none, &.{500});
    try expect.equal(@as(usize, 1), try batch.flush(io, &barred));
    try std.testing.expect(barred.isEmpty());
}

test "a batch says where the system has no way to, unless another datagram goes there, and sends the others" {
    const address: IpAddress = try .parse("10.9.0.1", 4000);
    const sim = try Sim.init(gpa, .{
        .watchdog = null,
        // The second call of the first batch takes the rest of it.
        .faults = &.{
            .{ .at = .{ .nth = .{ .call = .net_send, .n = 1 } }, .fault = .{ .fail = error.NetworkUnreachable } },
            .{ .at = .{ .nth = .{ .call = .net_send, .n = 3 } }, .fault = .{ .fail = error.HostUnreachable } },
            // The second and third of the last batch go by one socket and by another, so each is a call.
            .{ .at = .{ .nth = .{ .call = .net_send, .n = 7 } }, .fault = .{ .fail = error.NetworkUnreachable } },
        },
    });
    defer sim.deinit();
    const node = try sim.node("one", .{ .addresses = &.{address} });
    try World.finished(sim.run(sendBarred, .{ node, &address }));
}

test "datagrams go by the socket each is for, in their order, and a batch has a share in each socket until it is empty" {
    const address: IpAddress = try .parse("10.9.0.1", 4000);
    var doors: [5]Door = undefined;
    for (&doors) |*door| door.* = door_of.closed();
    var batch: Batch = try .init(gpa, 8, 64);
    defer batch.deinit(gpa);
    put(&batch, &doors[0], &address, "ab");
    put(&batch, &doors[1], &address, "c");
    put(&batch, &doors[0], &address, "d");
    try expectRuns(&batch, &.{ 2, 1, 1 });
    try std.testing.expect(!doors[0].isIdle() and !doors[1].isIdle() and doors[2].isIdle());
    // One endpoint's has datagrams for four at most.
    put(&batch, &doors[2], &address, "e");
    put(&batch, &doors[3], &address, "f");
    try std.testing.expect(!batch.admits(&doors[4]) and batch.admits(&doors[1]));
    // What waits for the system keeps them, and gives way where a later batch has others.
    const rest: *Batch.Rest = try .create(gpa, 8, 64, 1);
    defer rest.release();
    try expect.equal(@as(usize, 0), rest.hold(.fromRaw(1), &batch));
    try std.testing.expect(!doors[1].isIdle());
    put(&batch, &doors[4], &address, "g");
    try expect.equal(@as(usize, 6), rest.hold(.fromRaw(2), &batch));
    try std.testing.expect(doors[1].isIdle() and !doors[4].isIdle());
    rest.waiting.clear();
    for (&doors) |*door| try std.testing.expect(door.isIdle());
}

/// Has the system refuse the first of two sends, of three datagrams and of two, three times.
fn sendRuns(node: *Sim.Node, address: *const IpAddress) anyerror!void {
    const io = node.io();
    const socket = try address.bind(io, .{ .mode = .dgram });
    defer socket.close(io);
    var door = door_of.around(socket);
    var batch: Batch = try .init(gpa, 5, 64);
    defer batch.deinit(gpa);
    for ([_]bool{ true, false, true }, [_]u16{ 64, 64, 1 }) |does_wait, segments| {
        batch.clear();
        putAll(&batch, &door, address, .none, &.{ 500, 500, 90, 500, 10 });
        try expectRuns(&batch, &.{ 3, 2 });
        const refused = if (does_wait) try batch.flush(io, null) else try batch.flushNow(io);
        try expect.equal(@as(usize, 0), refused);
        try expect.equal(segments, batch.segments);
        var had: [5]bool = @splat(false);
        for (0..5) |_| {
            var messages: [1]Io.net.IncomingMessage = undefined;
            var buffer: [4096]u8 = undefined;
            _, const count = try inlet.receive(io, &socket, &messages, &.{}, &buffer);
            try expect.equal(@as(usize, 1), count);
            const data = messages[0].data;
            try expect.equal(([_]usize{ 500, 500, 90, 500, 10 })[data[0]], data.len);
            had[data[0]] = true;
        }
        try expect.equal([5]bool{ true, true, true, true, true }, had);
    }
}

test "a send of several that the system refuses goes one by one, and after the third in a row so does all" {
    const address: IpAddress = try .parse("10.9.0.1", 4000);
    const sim = try Sim.init(gpa, .{
        .watchdog = null,
        // Each batch takes two calls: the one that is refused, and one for all five.
        .faults = &.{
            .{ .at = .{ .nth = .{ .call = .net_send, .n = 1 } }, .fault = .{ .fail = error.MessageOversize } },
            .{ .at = .{ .nth = .{ .call = .net_send, .n = 3 } }, .fault = .{ .fail = error.MessageOversize } },
            .{ .at = .{ .nth = .{ .call = .net_send, .n = 5 } }, .fault = .{ .fail = error.MessageOversize } },
        },
    });
    defer sim.deinit();
    const node = try sim.node("one", .{ .addresses = &.{address} });
    try World.finished(sim.run(sendRuns, .{ node, &address }));
}
