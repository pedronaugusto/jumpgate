//! Endpoints on shakedown's simulated network: what a program sees of them.
const std = @import("std");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const wire = @import("../wire.zig");
const Hello = @import("../testing/Hello.zig");
const World = @import("../testing/World.zig");
const Forwarder = @import("../testing/Forwarder.zig");
const Handshaking = @import("../connection/Handshaking.zig");
const Connection = @import("Connection.zig");
const Endpoint = @import("Endpoint.zig");
const options_of = @import("options.zig");
const Io = std.Io;

const gpa = std.testing.allocator;

fn play(setup: World.Setup, comptime body: anytype) !void {
    var world: World = undefined;
    try world.init(setup);
    defer world.deinit();
    try world.play(body);
}

/// One tick of a game's client: a datagram goes, and what came is read.
fn tick(io: Io, connection: Connection, outbox: *@import("Outbox.zig"), came: *usize) !void {
    try connection.queueDatagram(io, &@as([150]u8, @splat(7)), .{ .urgency = .high, .report = 1 });
    try outbox.add(io, connection);
    try outbox.flush(io);
    try io.sleep(.fromMilliseconds(16), .awake);
    var room: [4096]u8 = undefined;
    var received: [8]Connection.Received = undefined;
    came.* += connection.takeDatagrams(io, &received, &room).len;
    var reports: [8]Connection.Report = undefined;
    _ = connection.takeReports(io, &reports);
}

test "packets become as large as the path carries on a socket whose datagrams are not cut, and on no other" {
    const Case = struct { abilities: Endpoint.Abilities, is_ip6: bool = false, widest: usize = std.math.maxInt(usize), packet: usize };
    for ([_]Case{
        .{ .abilities = .{}, .packet = 1200 },
        .{ .abilities = .{ .is_unfragmented = true }, .packet = 1472 },
        .{ .abilities = .{ .is_unfragmented = true }, .is_ip6 = true, .packet = 1452 },
        // Found by halves, to within 32 bytes.
        .{ .abilities = .{ .is_unfragmented = true }, .widest = 1452, .packet = 1438 },
    }) |case| {
        var world: World = undefined;
        try world.init(.{ .abilities = case.abilities, .is_ip6 = case.is_ip6, .weather = .{ .widest = case.widest } });
        defer world.deinit();
        try world.play(struct {
            fn body(io: Io, w: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
                const connection = try endpoint.connect(io, &w.middle_address, w.connecting());
                defer connection.deinit(io);
                try connection.confirmed(io);
                const least = connection.maxDatagram(io);
                try io.sleep(.fromSeconds(3), .awake);
                w.packet = connection.sending(io).packet;
                try World.fetch(io, connection, 200_000);
                // The largest there may be, both ways.
                const len = connection.maxDatagram(io);
                try expect.equal(least + w.packet - 1200, len);
                const bytes: [1472]u8 = @splat(7);
                try connection.sendDatagram(io, bytes[0..len], .{});
                var buffer: [1472]u8 = undefined;
                try expect.equal(len, (try connection.receiveDatagram(io, &buffer)).bytes.len);
            }
        }.body);
        try expect.equal(case.packet, world.packet);
    }
}

test "where the marks of a socket's datagrams get lost everything goes without them" {
    try play(.{ .abilities = .{ .marks = true, .is_unfragmented = true } }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer connection.deinit(io);
            try connection.confirmed(io);
            // The simulated network carries no control data, so the server never hears of a mark.
            try World.fetch(io, connection, 100_000);
            try io.sleep(.fromSeconds(1), .awake);
            const sending = connection.sending(io);
            try expect.equal(.failed, sending.marks);
            try expect.equal(@as(u64, 0), sending.marked);
        }
    }.body);
}

test "once it runs, a connection takes no memory for a datagram" {
    // The second takes apart what a call brought, as on a socket that joins datagrams.
    for ([_]bool{ false, true }) |is_joined| {
        var counting: shakedown.alloc.Counting = .init(gpa);
        try play(.{ .gpa = counting.allocator(), .abilities = .{ .is_joined = is_joined } }, struct {
            fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
                const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
                defer connection.deinit(io);
                var outbox = try endpoint.outbox(world.setup.gpa, 8);
                defer outbox.deinit();
                var came: usize = 0;
                for (0..300) |_| try tick(io, connection, &outbox, &came);
                const count: *shakedown.alloc.Counting = @ptrCast(@alignCast(world.setup.gpa.ptr)); // the allocator was made of one
                const allocations = count.allocations;
                const remaps = count.remaps;
                came = 0;
                for (0..600) |_| try tick(io, connection, &outbox, &came);
                try std.testing.expect(came > 590);
                try expect.equal(allocations, count.allocations);
                try expect.equal(remaps, count.remaps);
            }
        }.body);
    }
}

fn addTo(io: Io, outbox: *@import("Outbox.zig"), connection: Connection) Io.Cancelable!void {
    try outbox.add(io, connection);
}

test "what a connection has left to send goes though its outbox was canceled" {
    for (1..5) |seed| try play(.{ .seed = seed }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer connection.deinit(io);
            try connection.confirmed(io);
            try io.sleep(.fromSeconds(1), .awake);
            var outbox = try endpoint.outbox(gpa, 1);
            defer outbox.deinit();
            // Each fills a packet of its own.
            for (0..3) |_| try connection.queueDatagram(io, &@as([1000]u8, @splat(7)), .{});
            var adding = try io.concurrent(addTo, .{ io, &outbox, connection });
            // It may have sent all of them by now, or the first at most.
            adding.cancel(io) catch |err| try expect.equal(error.Canceled, err);
            try io.sleep(.fromMilliseconds(500), .awake);
            var room: [4096]u8 = undefined;
            var received: [8]Connection.Received = undefined;
            try std.testing.expect(connection.takeDatagrams(io, &received, &room).len >= 2);
        }
    }.body);
}

/// A tick for twenty connections, and an outbox for so many datagrams. More than one of `each` fill a packet of their own.
fn SlowTick(comptime capacity: usize, comptime each: usize) type {
    return struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            var connections: [20]Connection = undefined;
            var many: usize = 0;
            defer for (connections[0..many]) |connection| connection.deinit(io);
            // The forwarder's line is too narrow for a large tick.
            const to = if (each > 1) &world.server_address else &world.middle_address;
            for (&connections) |*connection| {
                connection.* = try endpoint.connect(io, to, world.connecting());
                many += 1;
            }
            try io.sleep(.fromSeconds(1), .awake);
            var outbox = try endpoint.outbox(gpa, capacity);
            defer outbox.deinit();
            // From here on.
            var marker: [1]u8 = undefined;
            io.random(&marker);
            const from = Endpoint.now(io);
            for (connections) |connection| {
                for (0..each) |_| try connection.queueDatagram(io, &@as([if (each > 1) 1000 else 14]u8, @splat(7)), .{});
                try outbox.add(io, connection);
            }
            try outbox.flush(io);
            try std.testing.expect(from.saturatingDurationTo(Endpoint.now(io)).compare(.literal("5ms")) != .gt);
            // Nothing was lost by it.
            try io.sleep(.fromMilliseconds(300), .awake);
            var room: [(each + 1) * 1000]u8 = undefined;
            var received: [each + 1]Connection.Received = undefined;
            for (connections) |connection| try expect.equal(each, connection.takeDatagrams(io, &received, &room).len);
            try expect.equal(@as(u64, 0), endpoint.census(io).refused);
        }
    };
}

/// The call of `random` marks the moment. `times`: so many calls to send find no room from there on. The first is the
/// tick's, and the others are the task's behind it, a millisecond apart.
fn expectQuickTick(comptime capacity: usize, comptime each: usize, times: u32) !void {
    try play(.{ .faults = &.{
        .{ .at = .{ .nth = .{ .call = .random, .n = 1 } }, .fault = .{ .delay = .zero } },
        .{ .at = .{ .nth = .{ .call = .net_send, .n = 1, .after = 0 } }, .fault = .{ .fail = error.SystemResources }, .times = times },
    } }, SlowTick(capacity, each).body);
}

test "a tick does not wait for a system that is short of room, and what it had goes a moment later" {
    try expectQuickTick(2, 1, 1 + 3);
    try expectQuickTick(20, 1, 1 + 3);
}

test "a tick of two hundred datagrams comes whole though the system has no room for as long as a tick takes" {
    try expectQuickTick(200, 10, 1 + 16);
}

test "a client whose router gives it another port in the middle of a game goes on" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer connection.deinit(io);
            var outbox = try endpoint.outbox(world.setup.gpa, 8);
            defer outbox.deinit();
            var came: usize = 0;
            for (0..60) |_| try tick(io, connection, &outbox, &came);
            for (0..3) |_| {
                forwarder.renumber(io);
                came = 0;
                for (0..120) |_| try tick(io, connection, &outbox, &came);
                // Lost is what went to the old port before the server heard from the new: two ways of 15 ms, three ticks.
                try std.testing.expect(came >= 114);
            }
            try std.testing.expect(connection.ending(io) == null);
            try World.fetch(io, connection, 10_000);
            // It is one connection all the while.
            try expect.equal(@as(u32, 1), world.served);
        }
    }.body);
}

/// How many ids of its connections an endpoint knows.
fn countIds(io: Io, endpoint: Endpoint) usize {
    var guard = endpoint.hub.table.acquireUncancelable(io);
    defer guard.deinit(io);
    return guard.value().dispatch.table.ids.count();
}

test "a connection has four ids while it lives, and none after" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            try connection.confirmed(io);
            try World.fetch(io, connection, 10_000);
            try expect.equal(@as(usize, 4), countIds(io, endpoint));
            connection.deinit(io);
            // Closing lasts three probe timeouts.
            try io.sleep(.fromSeconds(5), .awake);
            try expect.equal(@as(usize, 0), countIds(io, endpoint));
        }
    }.body);
}

test "a full server says so, in words the client can show" {
    try play(.{ .server = .{ .is_serving = true, .limits = .{ .connections = 1 } } }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const first = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer first.deinit(io);
            var options = world.connecting();
            var failure: options_of.Failure = undefined;
            options.handshake.failure = &failure;
            try expect.failure(error.HandshakeFailed, endpoint.connect(io, &world.middle_address, options));
            try expect.equal(wire.Code.connection_refused, failure.ending.?.peer.transport.code);
            try expect.equalSlices(u8, "full", failure.reason());
            // Those inside notice nothing.
            try World.fetch(io, first, 1000);
        }
    }.body);
}

test "a server that is not there is waited for as long as was said" {
    try play(.{ .weather = .{ .is_dark = true } }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            var options = world.connecting();
            options.handshake.timeout = .literal("3s");
            const from = Endpoint.now(io);
            try expect.failure(error.HandshakeTimedOut, endpoint.connect(io, &world.middle_address, options));
            const waited = from.saturatingDurationTo(Endpoint.now(io)).toSeconds(f64);
            try std.testing.expect(waited >= 3 and waited < 3.1);
        }
    }.body);
}

test "a task that waits is woken when the connection closes, and one that is canceled leaves" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer connection.deinit(io);
            const stream = try connection.open(io, .{});
            defer stream.deinit(io);
            var reading = try io.concurrent(readOne, .{ io, stream });
            try io.sleep(.fromMilliseconds(10), .awake);
            try expect.failure(error.Canceled, reading.cancel(io));
            var again = try io.concurrent(readOne, .{ io, stream });
            try io.sleep(.fromMilliseconds(10), .awake);
            connection.close(io, 9, "enough");
            try expect.failure(error.ConnectionClosed, again.await(io));
            try expect.equal(@as(u62, 9), connection.ending(io).?.here.application);
            try expect.failure(error.ConnectionClosed, connection.accept(io, .bidirectional));
        }
    }.body);
}

fn readOne(io: Io, stream: @import("Stream.zig")) @import("Stream.zig").ReadError!usize {
    var byte: [1]u8 = undefined;
    return stream.read(io, &byte);
}

test "other protocols' datagrams come to the program, over the same socket" {
    try play(.{ .client = .{ .foreign = 4 } }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer connection.deinit(io);
            const server_io = world.server.io();
            const other = try (try Io.net.IpAddress.parse("10.9.0.2", 9999)).bind(server_io, .{ .mode = .dgram });
            defer other.close(server_io);
            var to = world.client_address;
            to.setPort(endpoint.localAddress().getPort());
            const stun = "\x00\x01\x00\x00 a STUN request";
            try other.send(server_io, &to, stun);
            var buffer: [64]u8 = undefined;
            const came = try endpoint.receiveForeign(io, &buffer);
            try expect.equalSlices(u8, stun, came.bytes);
            try expect.equal(@as(u16, 9999), came.from.getPort());
            try World.fetch(io, connection, 1000);
        }
    }.body);
}

test "one socket is a client and a server at once" {
    try play(.{ .client = .{ .is_serving = true } }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const out = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer out.deinit(io);
            // The endpoint connects to itself, through its own socket.
            var here = world.client_address;
            here.setPort(endpoint.localAddress().getPort());
            var accepting = try io.concurrent(acceptOne, .{ io, world, endpoint });
            const loop = try endpoint.connect(io, &here, world.connecting());
            defer loop.deinit(io);
            const in = try accepting.await(io);
            defer in.deinit(io);
            try loop.sendDatagram(io, "to myself", .{});
            var buffer: [64]u8 = undefined;
            try expect.equalSlices(u8, "to myself", (try in.receiveDatagram(io, &buffer)).bytes);
            try World.fetch(io, out, 1000);
        }
    }.body);
}

fn acceptOne(io: Io, world: *World, endpoint: Endpoint) anyerror!Connection {
    const incoming = try endpoint.accept(io);
    return incoming.accept(io, world.accepting());
}

test "an endpoint that finishes waits until its peers have all, and begins nothing more" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer connection.deinit(io);
            const stream = try connection.open(io, .{});
            defer stream.deinit(io);
            // The answer is to be no bytes: what counts is that the request arrives.
            try stream.write(io, &@as([8]u8, @splat(0)));
            try stream.finish(io);
            const from = Endpoint.now(io);
            try std.testing.expect(try endpoint.finish(io, 3, "good night", .literal("20s")));
            const waited = from.saturatingDurationTo(Endpoint.now(io)).toSeconds(f64);
            try std.testing.expect(waited < 5);
            try expect.equal(@as(u62, 3), connection.ending(io).?.here.application);
            try expect.equal(@as(u32, 0), endpoint.census(io).connections);
            try expect.failure(error.EndpointClosed, endpoint.connect(io, &world.middle_address, world.connecting()));
            try expect.failure(error.EndpointClosed, endpoint.accept(io));
        }
    }.body);
}

fn fetchAside(io: Io, connection: Connection, size: u64) anyerror!void {
    return World.fetch(io, connection, size);
}

test "a server that finishes lets a player have the rest of a download, and only then says good night" {
    // The line takes a second for the download.
    try play(.{ .weather = .{ .rate = 100_000 } }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            var at = world.server_address;
            at.setPort(5000);
            const server = try Endpoint.bind(gpa, server_io, &at, .{ .is_serving = true });
            defer server.deinit(server_io);
            var serving = try server_io.concurrent(World.serve, .{ world, server_io, server });
            defer serving.cancel(server_io) catch |err| std.log.debug("the server's task ended: {t}", .{err});
            forwarder.lead(world.middle.io(), &at);
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer connection.deinit(io);
            var fetching = try io.concurrent(fetchAside, .{ io, connection, 100_000 });
            defer fetching.cancel(io) catch |err| std.log.debug("the download ended: {t}", .{err});
            // The server has written all of it by now, and most has yet to come.
            try io.sleep(.fromMilliseconds(200), .awake);
            const from = Endpoint.now(io);
            try std.testing.expect(try server.finish(server_io, 3, "good night", .literal("20s")));
            try std.testing.expect(from.saturatingDurationTo(Endpoint.now(io)).toSeconds(f64) > 0.4);
            try fetching.await(io);
            try connection.closed(io);
            try expect.equal(@as(u62, 3), connection.ending(io).?.peer.application);
            // The task that met the players ends by itself.
            try serving.await(server_io);
        }
    }.body);
}

test "an endpoint that closes misses no connection, whatever its handshake is at" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, _: Endpoint, _: *Forwarder) anyerror!void {
            for (0..40) |step| {
                const endpoint = try Endpoint.bind(gpa, io, &world.client_address, .{});
                defer endpoint.deinit(io);
                var connecting = try io.concurrent(connectOne, .{ io, world, endpoint });
                try io.sleep(.fromMilliseconds(@intCast(2 * step)), .awake); // safe: below 100
                endpoint.close(io, 5, "enough");
                const connection = connecting.await(io) catch |err| {
                    try expect.failure(error.EndpointClosed, @as(anyerror!void, err));
                    continue;
                };
                defer connection.deinit(io);
                try std.testing.expect(connection.ending(io) != null);
            }
        }
    }.body);
}

/// An allocator that waits as it takes memory back, and says nothing of a `Canceled` it hears there.
const Waiting = struct {
    io: Io,
    does_wait: bool = false,
    waits: usize = 0,

    fn allocator(waiting: *Waiting) std.mem.Allocator {
        return .{ .ptr = waiting, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(_: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        return gpa.rawAlloc(len, alignment, ret_addr);
    }

    fn resize(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        return gpa.rawResize(memory, alignment, new_len, ret_addr);
    }

    fn remap(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        return gpa.rawRemap(memory, alignment, new_len, ret_addr);
    }

    fn free(context: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const waiting: *Waiting = @ptrCast(@alignCast(context)); // safe: `allocator` gives no other
        if (waiting.does_wait) {
            waiting.does_wait = false;
            waiting.waits += 1;
            waiting.io.sleep(.fromMilliseconds(20), .awake) catch {}; // as a lock's wait may be ended
        }
        gpa.rawFree(memory, alignment, ret_addr);
    }
};

test "an endpoint closes while its allocator waits, whatever that does with a cancellation" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, _: Endpoint, _: *Forwarder) anyerror!void {
            var waiting: Waiting = .{ .io = io };
            const endpoint = try Endpoint.bind(waiting.allocator(), io, &world.client_address, .{});
            defer endpoint.deinit(io);
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            errdefer connection.deinit(io);
            try connection.confirmed(io);
            connection.close(io, 0, "");
            connection.deinit(io);
            // The connection's memory goes back once its peer has had time to hear of the end: the sending task sees to it.
            waiting.does_wait = true;
            while (waiting.waits == 0) try io.sleep(.fromMilliseconds(1), .awake);
        }
    }.body);
}

fn connectOne(io: Io, world: *World, endpoint: Endpoint) anyerror!Connection {
    return endpoint.connect(io, &world.middle_address, world.connecting());
}

/// A server at `at` whose secret is kept.
fn bindKept(io: Io, at: *const Io.net.IpAddress) !Endpoint {
    return Endpoint.bind(gpa, io, at, .{ .is_serving = true, .secret = &@splat(7) });
}

/// Has a server fall over in the middle of a connection and start again.
fn comeBack(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) !void {
    const server_io = world.server.io();
    const middle_io = world.middle.io();
    var at = world.server_address;
    at.setPort(5000);
    forwarder.lead(middle_io, &at);
    const connection = blk: {
        const before = try bindKept(server_io, &at);
        defer before.deinit(server_io);
        var serving: Io.Group = .init;
        defer serving.cancel(server_io);
        try serving.concurrent(server_io, World.serve, .{ world, server_io, before });
        const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
        errdefer connection.deinit(io);
        try World.fetch(io, connection, 1000);
        // It falls over: its last words reach nobody.
        forwarder.turn(middle_io, .{ .is_dark = true });
        break :blk connection;
    };
    defer connection.deinit(io);
    try io.sleep(.fromMilliseconds(20), .awake);
    const after = try bindKept(server_io, &at);
    defer after.deinit(server_io);
    forwarder.turn(middle_io, .{});
    try std.testing.expect(connection.ending(io) == null);
    try connection.sendDatagram(io, &@as([200]u8, @splat(1)), .{});
    try connection.closed(io);
    try std.testing.expect(connection.ending(io).? == .reset);
}

test "a server that comes back with its secret tells the peers of before that their connections are gone" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            try comeBack(io, world, endpoint, forwarder);
        }
    }.body);
}

test "an address nobody answers from is refused at once" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            var nowhere = world.middle_address;
            nowhere.setPort(0);
            for ([_]Io.net.IpAddress{ nowhere, .{ .ip4 = .unspecified(4433) }, .{ .ip6 = .loopback(4433) } }) |address| {
                try expect.failure(error.InvalidAddress, endpoint.connect(io, &address, world.connecting()));
            }
        }
    }.body);
}

/// Sends forty first packets a second, each to an id of its own, for so many seconds.
fn flood(io: Io, from: *const Io.net.IpAddress, to: *const Io.net.IpAddress, seconds: u32) anyerror!void {
    const socket = try from.bind(io, .{ .mode = .dgram });
    defer socket.close(io);
    for (0..seconds * 40) |i| {
        var id: [12]u8 = @splat(0xee);
        std.mem.writeInt(u32, id[0..4], @intCast(i), .big); // safe: a few thousand
        const hello: Hello = try .to(&(try wire.ConnectionId.init(&id)), "");
        try socket.send(io, to, &hello.bytes);
        try io.sleep(.fromMilliseconds(25), .awake);
    }
}

fn takeOne(io: Io, world: *World, endpoint: Endpoint) anyerror!void {
    const incoming = try endpoint.accept(io);
    const connection = try incoming.accept(io, world.accepting());
    connection.deinit(io);
}

test "a handshake whose client says no more ends at once when its task is canceled or its endpoint closes" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, _: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            var at = world.server_address;
            at.setPort(5000);
            const socket = try world.client_address.bind(io, .{ .mode = .dgram });
            defer socket.close(io);
            for ([_]bool{ true, false }) |is_canceled| {
                const server = try Endpoint.bind(gpa, server_io, &at, .{ .is_serving = true });
                defer server.deinit(server_io);
                var taking = try server_io.concurrent(takeOne, .{ server_io, world, server });
                defer taking.cancel(server_io) catch |err| std.log.debug("the handshake ended: {t}", .{err});
                const hello: Hello = try .init(1);
                try socket.send(io, &at, &hello.bytes);
                try io.sleep(.fromMilliseconds(500), .awake);
                const census = server.census(server_io);
                try expect.equal(@as(u32, 0), census.waiting);
                try expect.equal(@as(u32, 1), census.unproven);
                const from = Endpoint.now(io);
                if (is_canceled) {
                    try expect.failure(error.Canceled, taking.cancel(server_io));
                } else {
                    server.close(server_io, 0, "enough");
                    try expect.failure(error.EndpointClosed, taking.await(server_io));
                }
                try std.testing.expect(from.saturatingDurationTo(Endpoint.now(io)).toSeconds(f64) < 0.1);
            }
        }
    }.body);
}

test "a handshake that came to nothing counts no more, though its connection stays to say so" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, _: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            var at = world.server_address;
            at.setPort(5000);
            const server = try Endpoint.bind(gpa, server_io, &at, .{ .is_serving = true });
            defer server.deinit(server_io);
            const socket = try world.client_address.bind(io, .{ .mode = .dgram });
            defer socket.close(io);
            const hello: Hello = try .init(1);
            try socket.send(io, &at, &hello.bytes);
            const incoming = try server.accept(server_io);
            const link = incoming.link;
            var options = world.accepting();
            options.handshake.timeout = .literal("1s");
            try expect.failure(error.HandshakeTimedOut, incoming.accept(server_io, options));
            const census = server.census(server_io);
            try expect.equal(@as(u32, 1), census.connections);
            try expect.equal(@as(u32, 0), census.unproven);
            var guard = server.hub.table.acquireUncancelable(server_io);
            defer guard.deinit(server_io);
            try expect.equal(@as(u32, 0), guard.value().dispatch.shaking);
            try std.testing.expect(link.row == null);
        }
    }.body);
}

test "a client gets in while strangers send first packets and never go on" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            var at = world.server_address;
            at.setPort(5000);
            const server = try Endpoint.bind(gpa, server_io, &at, .{ .is_serving = true });
            defer server.deinit(server_io);
            var serving: Io.Group = .init;
            defer serving.cancel(server_io);
            for (0..64) |_| try serving.concurrent(server_io, World.serveOne, .{ world, server_io, server });
            forwarder.lead(world.middle.io(), &at);
            var flooding = try io.concurrent(flood, .{ io, &world.client_address, &at, 30 });
            defer flooding.cancel(io) catch |err| std.log.debug("the flood ended: {t}", .{err});
            try io.sleep(.fromSeconds(14), .awake);
            // One address has a quarter of the handshakes without a token, and forty come a second.
            try std.testing.expect(server.census(server_io).strangers.retried > 0);
            const from = Endpoint.now(io);
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer connection.deinit(io);
            const waited = from.saturatingDurationTo(Endpoint.now(io)).toSeconds(f64);
            try std.testing.expect(waited < 1);
            try World.fetch(io, connection, 1000);
        }
    }.body);
}

/// Follows each Retry that comes: whoever has an address of its own can.
fn followAll(io: Io, socket: *const Io.net.Socket, to: *const Io.net.IpAddress) anyerror!void {
    var buffer: [2048]u8 = undefined;
    while (true) {
        const message = try socket.receive(io, &buffer);
        if (message.data.len == 0 or message.data[0] & 0xf0 != 0xf0) continue;
        var packets: wire.packet.Packets = .init(message.data, .literal(8));
        const retry = (try packets.next()).?.retry;
        const hello: Hello = try .to(&retry.source, retry.token);
        try socket.send(io, to, &hello.bytes);
    }
}

/// `flood` from one address, with the tokens that prove it.
fn provenFlood(io: Io, from: *const Io.net.IpAddress, to: *const Io.net.IpAddress, seconds: u32) anyerror!void {
    const socket = try from.bind(io, .{ .mode = .dgram });
    defer socket.close(io);
    var following = try io.concurrent(followAll, .{ io, &socket, to });
    defer following.cancel(io) catch |err| std.log.debug("no Retry is followed any more: {t}", .{err});
    for (0..seconds * 40) |i| {
        var id: [12]u8 = @splat(0xdd);
        std.mem.writeInt(u32, id[0..4], @intCast(i), .big); // safe: a few thousand
        const hello: Hello = try .to(&(try wire.ConnectionId.init(&id)), "");
        try socket.send(io, to, &hello.bytes);
        try io.sleep(.fromMilliseconds(25), .awake);
    }
}

test "a client gets in while one address that is its own takes every handshake there may be" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            var at = world.server_address;
            at.setPort(5000);
            // Everybody has to show a token.
            const server = try Endpoint.bind(gpa, server_io, &at, .{ .is_serving = true, .limits = .{ .unproven = 0 } });
            defer server.deinit(server_io);
            var serving: Io.Group = .init;
            defer serving.cancel(server_io);
            for (0..64) |_| try serving.concurrent(server_io, World.serveOne, .{ world, server_io, server });
            forwarder.lead(world.middle.io(), &at);
            var flooding = try io.concurrent(provenFlood, .{ io, &world.client_address, &at, 30 });
            defer flooding.cancel(io) catch |err| std.log.debug("the flood ended: {t}", .{err});
            try io.sleep(.fromSeconds(14), .awake);
            const from = Endpoint.now(io);
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer connection.deinit(io);
            // They have been silent for a second, most of them.
            try std.testing.expect(from.saturatingDurationTo(Endpoint.now(io)).toSeconds(f64) < 2);
            try World.fetch(io, connection, 1000);
        }
    }.body);
}

/// Takes clients, and is away for so many milliseconds after each that comes to nothing: it may log, or ask somebody.
fn serveSlowly(io: Io, server: Endpoint, options: options_of.Accept, ended: *usize, away: u32) anyerror!void {
    while (true) {
        const incoming = try server.accept(io);
        const connection = incoming.accept(io, options) catch |err| {
            if (err == error.Canceled) return error.Canceled;
            ended.* += 1;
            try io.sleep(.fromMilliseconds(away), .awake);
            continue;
        };
        connection.deinit(io);
    }
}

test "one client that waits ends one handshake, however many datagrams come before its task is back" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, _: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            var at = world.server_address;
            at.setPort(5000);
            const server = try Endpoint.bind(gpa, server_io, &at, .{ .is_serving = true });
            defer server.deinit(server_io);
            var ended: usize = 0;
            var serving: Io.Group = .init;
            defer serving.cancel(server_io);
            for (0..3) |_| try serving.concurrent(server_io, serveForGroup, .{ server_io, server, world.accepting(), &ended, 500 });
            const socket = try world.client_address.bind(io, .{ .mode = .dgram });
            defer socket.close(io);
            for (0..3) |seed| {
                const hello: Hello = try .init(@intCast(seed)); // safe: below 3
                try socket.send(io, &at, &hello.bytes);
            }
            try io.sleep(.fromSeconds(4), .awake);
            try expect.equal(@as(usize, 0), ended);
            const hello: Hello = try .init(9);
            try socket.send(io, &at, &hello.bytes);
            for (0..20) |_| {
                try io.sleep(.fromMilliseconds(10), .awake);
                try socket.send(io, &at, &@as([20]u8, @splat(0x41)));
            }
            try expect.equal(@as(usize, 1), ended);
            try expect.equal(@as(u64, 1), server.census(server_io).displaced);
        }
    }.body);
}

fn serveForGroup(io: Io, server: Endpoint, options: options_of.Accept, ended: *usize, away: u32) Io.Cancelable!void {
    serveSlowly(io, server, options, ended, away) catch |err| {
        if (err == error.Canceled) return error.Canceled;
        std.log.debug("no more clients: {t}", .{err});
    };
}

test "a handshake makes room though its client sends, where that shows nothing of the server's answer" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, _: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            var at = world.server_address;
            at.setPort(5000);
            const server = try Endpoint.bind(gpa, server_io, &at, .{ .is_serving = true });
            defer server.deinit(server_io);
            var ended: usize = 0;
            var serving = try server_io.concurrent(serveForGroup, .{ server_io, server, world.accepting(), &ended, 500 });
            defer serving.cancel(server_io) catch |err| std.log.debug("the server's task ended: {t}", .{err});
            const socket = try world.client_address.bind(io, .{ .mode = .dgram });
            defer socket.close(io);
            const hello: Hello = try .init(1);
            try socket.send(io, &at, &hello.bytes);
            // Whoever writes another's address on its packets can make these too.
            for (1..6) |number| {
                try io.sleep(.fromMilliseconds(600), .awake);
                const again: Hello = try .again(1, @intCast(number)); // safe: below 6
                try socket.send(io, &at, &again.bytes);
            }
            // Nobody waits, so it goes on.
            try io.sleep(.fromMilliseconds(200), .awake);
            try expect.equal(@as(usize, 0), ended);
            const other: Hello = try .init(2);
            for (0..2) |_| {
                try socket.send(io, &at, &other.bytes);
                try io.sleep(.fromMilliseconds(100), .awake);
            }
            try expect.equal(@as(usize, 1), ended);
            try expect.equal(@as(u64, 1), server.census(server_io).displaced);
        }
    }.body);
}

test "a client that waits among strangers and sends again is asked for a token, and waits with those that have one" {
    try play(.{ .client = .{ .is_serving = true, .limits = .{ .waiting = 8 } } }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            var to = world.client_address;
            to.setPort(endpoint.localAddress().getPort());
            const server_io = world.server.io();
            const other = try (try Io.net.IpAddress.parse("10.9.0.2", 9999)).bind(server_io, .{ .mode = .dgram });
            defer other.close(server_io);
            var following = try server_io.concurrent(followAll, .{ server_io, &other, &to });
            defer following.cancel(server_io) catch |err| std.log.debug("no Retry is followed any more: {t}", .{err});
            const hello: Hello = try .init(1);
            // The second of a first flight of two, and one that is sent again.
            for ([_]u32{ 0, 0, 1 }, [_]i64{ 0, 100, 100 }) |retried, wait| {
                try other.send(server_io, &to, &hello.bytes);
                try io.sleep(.fromMilliseconds(wait), .awake);
                const census = endpoint.census(io);
                try expect.equal(@as(u64, retried), census.strangers.retried);
                if (wait > 0) try expect.equal(@as(u32, 1), census.waiting);
            }
            const incoming = try endpoint.accept(io);
            defer incoming.ignore(io);
            try std.testing.expect(incoming.isProven());
        }
    }.body);
}

test "a program that takes each client with a task of its own ends no handshake for another" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            var at = world.server_address;
            at.setPort(5000);
            const server = try Endpoint.bind(gpa, server_io, &at, .{ .is_serving = true });
            defer server.deinit(server_io);
            // One loop accepts, and gives each client a task.
            var serving = try server_io.concurrent(World.serve, .{ world, server_io, server });
            defer serving.cancel(server_io) catch |err| std.log.debug("the server's task ended: {t}", .{err});
            const socket = try world.client_address.bind(io, .{ .mode = .dgram });
            defer socket.close(io);
            for (0..3) |seed| {
                const hello: Hello = try .init(@intCast(seed)); // safe: below 3
                try socket.send(io, &at, &hello.bytes);
            }
            try io.sleep(.fromSeconds(4), .awake);
            var came: usize = 0;
            var longest: f64 = 0;
            var coming: Io.Group = .init;
            defer coming.cancel(io);
            for (0..40) |_| try coming.concurrent(io, comeAndGo, .{ io, world, endpoint, &at, &came, &longest });
            try coming.await(io);
            try expect.equal(@as(usize, 40), came);
            const census = server.census(server_io);
            try expect.equal(@as(u64, 0), census.displaced);
            try std.testing.expect(census.unproven >= 3);
        }
    }.body);
}

/// Asks somebody far away which certificate to show, who takes so many milliseconds.
fn Asking(comptime milliseconds: i64) type {
    return struct {
        fn choose(_: ?*anyopaque, io: Io, asked: Handshaking.Request) ?Handshaking.Answer {
            if (asked.service != .choose) return null;
            io.sleep(.fromMilliseconds(milliseconds), .awake) catch |err| switch (err) {
                error.Canceled => {
                    io.recancel();
                    return null;
                },
            };
            return .{ .chosen = .as_made };
        }
    };
}

test "what a server takes to answer is not held against its client" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            var at = world.server_address;
            at.setPort(5000);
            const server = try Endpoint.bind(gpa, server_io, &at, .{ .is_serving = true });
            defer server.deinit(server_io);
            var accepting = world.accepting();
            accepting.tls.choose = true;
            accepting.handshake.answerer = .{ .answer = Asking(4000).choose };
            var ended: usize = 0;
            var serving = try server_io.concurrent(serveForGroup, .{ server_io, server, accepting, &ended, 500 });
            defer serving.cancel(server_io) catch |err| std.log.debug("the server's task ended: {t}", .{err});
            forwarder.lead(world.middle.io(), &at);
            var came: usize = 0;
            var longest: f64 = 0;
            var coming = try io.concurrent(comeAndGo, .{ io, world, endpoint, &world.middle_address, &came, &longest });
            defer coming.cancel(io) catch |err| std.log.debug("the client's task ended: {t}", .{err});
            try io.sleep(.fromMilliseconds(3500), .awake);
            const socket = try world.client_address.bind(io, .{ .mode = .dgram });
            defer socket.close(io);
            const hello: Hello = try .init(1);
            try socket.send(io, &at, &hello.bytes);
            try coming.await(io);
            try expect.equal(@as(usize, 1), came);
            try expect.equal(@as(usize, 0), ended);
        }
    }.body);
}

/// Connects to the server at `to`, notes how long that took at most, and leaves once the server has the end of the handshake:
/// one that closes sooner may take that with it, and the server's `accept` fails.
fn comeAndGo(io: Io, world: *World, endpoint: Endpoint, to: *const Io.net.IpAddress, came: *usize, longest: *f64) Io.Cancelable!void {
    const from = Endpoint.now(io);
    const connection = endpoint.connect(io, to, world.connecting()) catch |err| {
        if (err == error.Canceled) return error.Canceled;
        return std.log.debug("not in: {t}", .{err});
    };
    defer connection.deinit(io);
    came.* += 1;
    longest.* = @max(longest.*, from.saturatingDurationTo(Endpoint.now(io)).toSeconds(f64));
    connection.confirmed(io) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        // The server has it, and was done with the connection at once.
        error.ConnectionClosed => return,
    };
}

test "all players of a server that comes back get in at once, though few handshakes go on at a time" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            var at = world.server_address;
            at.setPort(5000);
            const server = try Endpoint.bind(gpa, server_io, &at, .{ .is_serving = true });
            defer server.deinit(server_io);
            var serving: Io.Group = .init;
            defer serving.cancel(server_io);
            for (0..64) |_| try serving.concurrent(server_io, World.serveOne, .{ world, server_io, server });
            forwarder.lead(world.middle.io(), &at);
            // The line is not what is tried here.
            forwarder.turn(world.middle.io(), .{ .rate = 1e9, .row = 2000 });
            var came: usize = 0;
            var longest: f64 = 0;
            var coming: Io.Group = .init;
            defer coming.cancel(io);
            for (0..400) |_| try coming.concurrent(io, comeAndGo, .{ io, world, endpoint, &world.middle_address, &came, &longest });
            try coming.await(io);
            try expect.equal(@as(usize, 400), came);
            try std.testing.expect(longest < 5);
            // Those that wait for a handshake do so in the row, not by sending again.
            try expect.equal(@as(u64, 0), server.census(server_io).strangers.crowded);
        }
    }.body);
}

/// A machine with many addresses, and what comes from each in turn.
const Everywhere = struct {
    const many = 40;
    const apart = 25;

    io: Io,
    addresses: [many]Io.net.IpAddress,

    fn init(everywhere: *Everywhere, world: *World) !void {
        for (&everywhere.addresses, 1..) |*address, number| {
            address.* = .{ .ip4 = .{ .bytes = .{ 10, 9, 1, @intCast(number) }, .port = 0 } }; // safe: 40 at most
        }
        const node = try world.sim.node("everywhere", .{ .addresses = &everywhere.addresses });
        everywhere.io = node.io();
    }

    /// Forty clients a second for so many seconds, each from the next address.
    fn come(everywhere: *Everywhere, world: *World, to: *const Io.net.IpAddress, seconds: u32, came: *usize, longest: *f64) anyerror!void {
        const io = everywhere.io;
        var endpoints: [many]Endpoint = undefined;
        var made: usize = 0;
        defer for (endpoints[0..made]) |endpoint| endpoint.deinit(io);
        for (&endpoints, &everywhere.addresses) |*endpoint, *address| {
            endpoint.* = try .bind(gpa, io, address, .{ .receive_batch = 1, .send_batch = 1 });
            made += 1;
        }
        var coming: Io.Group = .init;
        defer coming.cancel(io);
        for (0..seconds * many) |i| {
            try coming.concurrent(io, comeAndGo, .{ io, world, endpoints[i % many], to, came, longest });
            try io.sleep(.fromMilliseconds(apart), .awake);
        }
        try coming.await(io);
    }

    /// As many first packets, each to an id of its own and with nothing after it.
    fn forge(everywhere: *Everywhere, to: *const Io.net.IpAddress, seconds: u32) anyerror!void {
        const io = everywhere.io;
        var sockets: [many]Io.net.Socket = undefined;
        var made: usize = 0;
        defer for (sockets[0..made]) |*socket| socket.close(io);
        for (&sockets, &everywhere.addresses) |*socket, *address| {
            socket.* = try address.bind(io, .{ .mode = .dgram });
            made += 1;
        }
        for (0..seconds * many) |i| {
            var id: [12]u8 = @splat(0xcc);
            std.mem.writeInt(u32, id[0..4], @intCast(i), .big); // safe: a few thousand
            const hello: Hello = try .to(&(try wire.ConnectionId.init(&id)), "");
            try sockets[i % many].send(io, to, &hello.bytes);
            try io.sleep(.fromMilliseconds(apart), .awake);
        }
    }
};

/// Has thirty clients come at once from the one address of `endpoint`, and checks that all are in within ten seconds.
fn expectAllIn(io: Io, world: *World, endpoint: Endpoint, to: *const Io.net.IpAddress) !void {
    var came: usize = 0;
    var longest: f64 = 0;
    var coming: Io.Group = .init;
    defer coming.cancel(io);
    for (0..30) |_| try coming.concurrent(io, comeAndGo, .{ io, world, endpoint, to, &came, &longest });
    try coming.await(io);
    try expect.equal(@as(usize, 30), came);
    try std.testing.expect(longest < 10);
}

test "thirty players behind one address get in while others come faster than the server takes them" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            var at = world.server_address;
            at.setPort(5000);
            const server = try Endpoint.bind(gpa, server_io, &at, .{ .is_serving = true });
            defer server.deinit(server_io);
            // Sixteen handshakes of half a second: 32 a second.
            var accepting = world.accepting();
            accepting.tls.choose = true;
            accepting.handshake.answerer = .{ .answer = Asking(500).choose };
            var ended: usize = 0;
            var serving: Io.Group = .init;
            defer serving.cancel(server_io);
            for (0..16) |_| try serving.concurrent(server_io, serveForGroup, .{ server_io, server, accepting, &ended, 500 });
            var everywhere: Everywhere = undefined;
            try everywhere.init(world);
            var others: usize = 0;
            var longest: f64 = 0;
            var coming = try everywhere.io.concurrent(Everywhere.come, .{ &everywhere, world, &at, 20, &others, &longest });
            defer coming.cancel(everywhere.io) catch |err| std.log.debug("nobody else comes: {t}", .{err});
            try io.sleep(.fromSeconds(2), .awake);
            const before = others;
            try expectAllIn(io, world, endpoint, &at);
            // The others were not kept waiting for them.
            try std.testing.expect(others > before + 30);
        }
    }.body);
}

test "one address whose clients all fall silent leaves three quarters of the tasks to the others" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, _: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            var at = world.server_address;
            at.setPort(5000);
            const server = try Endpoint.bind(gpa, server_io, &at, .{ .is_serving = true });
            defer server.deinit(server_io);
            // Sixteen handshakes of a quarter of a second: 48 a second in twelve tasks, and 32 in eight. A task is back at once
            // after one that comes to nothing.
            var accepting = world.accepting();
            accepting.tls.choose = true;
            accepting.handshake.answerer = .{ .answer = Asking(250).choose };
            var ended: usize = 0;
            var serving: Io.Group = .init;
            defer serving.cancel(server_io);
            for (0..16) |_| try serving.concurrent(server_io, serveForGroup, .{ server_io, server, accepting, &ended, 0 });
            // It has the tasks to itself at first.
            var flooding = try io.concurrent(provenFlood, .{ io, &world.client_address, &at, 20 });
            defer flooding.cancel(io) catch |err| std.log.debug("the flood ended: {t}", .{err});
            try io.sleep(.fromSeconds(3), .awake);
            var everywhere: Everywhere = undefined;
            try everywhere.init(world);
            // Forty others a second.
            var came: usize = 0;
            var longest: f64 = 0;
            try everywhere.come(world, &at, 8, &came, &longest);
            try expect.equal(@as(usize, 8 * Everywhere.many), came);
            try std.testing.expect(longest < 2);
            try std.testing.expect(server.census(server_io).displaced > 0);
        }
    }.body);
}

test "a client is found behind hundreds of an address that has its share" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            var at = world.server_address;
            at.setPort(5000);
            const server = try Endpoint.bind(gpa, server_io, &at, .{ .is_serving = true, .limits = .{ .unproven = 0 } });
            defer server.deinit(server_io);
            const socket = try world.client_address.bind(io, .{ .mode = .dgram });
            defer socket.close(io);
            var following = try io.concurrent(followAll, .{ io, &socket, &at });
            defer following.cancel(io) catch |err| std.log.debug("no Retry is followed any more: {t}", .{err});
            const crowd = 300;
            for (0..crowd) |i| {
                var id: [12]u8 = @splat(0xbb);
                std.mem.writeInt(u32, id[0..4], @intCast(i), .big); // safe: below 300
                const hello: Hello = try .to(&(try wire.ConnectionId.init(&id)), "");
                try socket.send(io, &at, &hello.bytes);
                try io.sleep(.fromMilliseconds(1), .awake);
            }
            try io.sleep(.fromMilliseconds(200), .awake);
            try expect.equal(@as(u32, crowd), server.census(server_io).waiting);
            forwarder.lead(world.middle.io(), &at);
            var came: usize = 0;
            var longest: f64 = 0;
            var coming = try io.concurrent(comeAndGo, .{ io, world, endpoint, &world.middle_address, &came, &longest });
            defer coming.cancel(io) catch |err| std.log.debug("the client's task ended: {t}", .{err});
            try io.sleep(.fromMilliseconds(500), .awake);
            try expect.equal(@as(u32, crowd + 1), server.census(server_io).waiting);
            var ended: usize = 0;
            var serving: Io.Group = .init;
            defer serving.cancel(server_io);
            // Four are the address's share, and the fifth takes the client that came last.
            for (0..5) |_| try serving.concurrent(server_io, serveForGroup, .{ server_io, server, world.accepting(), &ended, 0 });
            try io.sleep(.fromMilliseconds(500), .awake);
            try expect.equal(@as(usize, 1), came);
            try expect.equal(@as(usize, 0), ended);
        }
    }.body);
}

test "thirty players behind one address get in while forged first packets hold every task" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            var at = world.server_address;
            at.setPort(5000);
            const server = try Endpoint.bind(gpa, server_io, &at, .{ .is_serving = true });
            defer server.deinit(server_io);
            var serving: Io.Group = .init;
            defer serving.cancel(server_io);
            for (0..16) |_| try serving.concurrent(server_io, World.serveOne, .{ world, server_io, server });
            var everywhere: Everywhere = undefined;
            try everywhere.init(world);
            var forging = try everywhere.io.concurrent(Everywhere.forge, .{ &everywhere, &at, 20 });
            defer forging.cancel(everywhere.io) catch |err| std.log.debug("the flood ended: {t}", .{err});
            try io.sleep(.fromSeconds(6), .awake);
            const census = server.census(server_io);
            try std.testing.expect(census.displaced > 0 and census.unproven > 16);
            try expectAllIn(io, world, endpoint, &at);
        }
    }.body);
}

test "what only looks like a first packet does not come out of accept" {
    try play(.{ .client = .{ .is_serving = true } }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            const other = try (try Io.net.IpAddress.parse("10.9.0.2", 9999)).bind(server_io, .{ .mode = .dgram });
            defer other.close(server_io);
            var to = world.client_address;
            to.setPort(endpoint.localAddress().getPort());
            var hello: Hello = try .init(1);
            @memset(hello.bytes[100..], 0x5a);
            try other.send(server_io, &to, &hello.bytes);
            var accepting = try io.concurrent(acceptNext, .{ io, endpoint });
            try io.sleep(.fromMilliseconds(100), .awake);
            try expect.failure(error.Canceled, accepting.cancel(io));
            try expect.equal(@as(u64, 1), endpoint.census(io).strangers.unreadable);
        }
    }.body);
}

fn acceptNext(io: Io, endpoint: Endpoint) anyerror!void {
    const incoming = try endpoint.accept(io);
    incoming.ignore(io);
}

test "a client nobody takes in time is forgotten" {
    try play(.{ .client = .{ .is_serving = true, .patience = .literal("2s") } }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            var to = world.client_address;
            to.setPort(endpoint.localAddress().getPort());
            const server_io = world.server.io();
            const other = try (try Io.net.IpAddress.parse("10.9.0.2", 9999)).bind(server_io, .{ .mode = .dgram });
            defer other.close(server_io);
            for ([_]u8{ 1, 2 }) |seed| {
                const hello: Hello = try .init(seed);
                try other.send(server_io, &to, &hello.bytes);
                try io.sleep(.fromMilliseconds(1500), .awake);
            }
            // The first came three seconds ago, the second half as long.
            const incoming = try endpoint.accept(io);
            defer incoming.ignore(io);
            try std.testing.expect(incoming.link.arrival.?.destination.eql(&(try wire.ConnectionId.init(&@as([12]u8, @splat(2))))));
            const census = endpoint.census(io);
            try expect.equal(@as(u64, 1), census.strangers.outwaited);
            try expect.equal(@as(u32, 1), census.connections);
        }
    }.body);
}
