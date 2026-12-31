//! Endpoints whose client changes its network, on shakedown's simulated one: by itself and by the program's word.
const std = @import("std");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const time = @import("../connection/time.zig");
const World = @import("../testing/World.zig");
const Forwarder = @import("../testing/Forwarder.zig");
const clock = @import("clock.zig");
const Connection = @import("Connection.zig");
const Endpoint = @import("Endpoint.zig");
const Outbox = @import("Outbox.zig");
const Io = std.Io;

const gpa = std.testing.allocator;

/// A client on the unspecified address, each of whose sockets is on a network of its own.
fn play(setup: World.Setup, comptime body: anytype) !void {
    const Divided = struct {
        fn run(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            forwarder.divide(world.middle.io());
            return body(io, world, endpoint, forwarder);
        }
    };
    var free = setup;
    free.is_free = true;
    var world: World = undefined;
    try world.init(free);
    defer world.deinit();
    try world.play(Divided.run);
}

/// A game's client: a datagram each 16 ms, which the server sends back.
const Match = struct {
    connection: Connection,
    outbox: Outbox,
    came: usize = 0,
    last: time.Instant,
    /// The longest time between two that came.
    pause: time.Span = time.zero,

    fn init(match: *Match, io: Io, world: *World, endpoint: Endpoint) !void {
        const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
        errdefer connection.deinit(io);
        try connection.confirmed(io);
        match.* = .{ .connection = connection, .outbox = try endpoint.outbox(gpa, 8), .last = clock.now(io) };
    }

    fn deinit(match: *Match, io: Io) void {
        match.outbox.deinit();
        match.connection.deinit(io);
        match.* = undefined;
    }

    fn run(match: *Match, io: Io, ticks: usize) !void {
        for (0..ticks) |_| {
            try match.connection.queueDatagram(io, &@as([150]u8, @splat(7)), .{ .urgency = .high, .expires = .literal("100ms") });
            try match.outbox.add(io, match.connection);
            try match.outbox.flush(io);
            try io.sleep(.fromMilliseconds(16), .awake);
            var room: [4096]u8 = undefined;
            var received: [8]Connection.Received = undefined;
            for (match.connection.takeDatagrams(io, &received, &room)) |*one| {
                match.came += 1;
                match.pause = time.longer(match.pause, time.between(match.last, one.at));
                match.last = one.at;
            }
        }
    }
};

/// How many sockets an endpoint has.
fn countDoors(io: Io, endpoint: Endpoint) usize {
    var guard = endpoint.hub.table.acquireUncancelable(io);
    defer guard.deinit(io);
    return guard.value().intakes.len();
}

test "a player whose network goes away has another within 400 ms, by itself, and streams go on as datagrams do" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var match: Match = undefined;
            try match.init(io, world, endpoint);
            defer match.deinit(io);
            try match.run(io, 60);
            const before = match.connection.localAddress(io);
            const stream = try match.connection.open(io, .{});
            defer stream.deinit(io);
            try stream.write(io, &std.mem.toBytes(std.mem.nativeToBig(u64, 2000)));
            try stream.finish(io);
            forwarder.darken(world.middle.io(), 0, true);
            match.pause = time.zero;
            try match.run(io, 60);
            // The round trip is 30 ms. Three probe timeouts without an answer, one round trip to prove the way, and one
            // until what the server sends comes by it.
            try std.testing.expect(match.pause.compare(.literal("400ms")) == .lt);
            try std.testing.expect(match.pause.compare(.literal("150ms")) == .gt);
            try std.testing.expect(!match.connection.localAddress(io).eql(&before));
            var answer: [2048]u8 = undefined;
            var got: usize = 0;
            while (got < 2000) got += try stream.read(io, answer[got..]);
            try World.fetch(io, match.connection, 100_000);
            match.came = 0;
            try match.run(io, 60);
            try std.testing.expect(match.came >= 56);
            // It is one connection all the while.
            try expect.equal(@as(u32, 1), world.served);
        }
    }.body);
}

test "a socket that was left is closed once no connection uses it, and the next connection begins by the new one" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var match: Match = undefined;
            try match.init(io, world, endpoint);
            defer match.deinit(io);
            try match.run(io, 30);
            try expect.equal(@as(usize, 1), countDoors(io, endpoint));
            forwarder.darken(world.middle.io(), 0, true);
            try match.run(io, 30);
            try expect.equal(@as(usize, 2), countDoors(io, endpoint));
            try match.run(io, 600);
            try expect.equal(@as(usize, 1), countDoors(io, endpoint));
            const next = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer next.deinit(io);
            try std.testing.expect(next.localAddress(io).eql(&match.connection.localAddress(io)));
            try World.fetch(io, next, 10_000);
        }
    }.body);
}

test "connections that lose their network at once share the new socket" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var matches: [4]Match = undefined;
            var many: usize = 0;
            defer for (matches[0..many]) |*match| match.deinit(io);
            for (&matches) |*match| {
                try match.init(io, world, endpoint);
                many += 1;
            }
            for (0..30) |_| for (&matches) |*match| try match.run(io, 1);
            forwarder.darken(world.middle.io(), 0, true);
            // The old one is kept for three seconds: what is on its way still counts.
            for (0..20) |_| for (&matches) |*match| try match.run(io, 1);
            try expect.equal(@as(usize, 2), countDoors(io, endpoint));
            const there = matches[0].connection.localAddress(io);
            for (matches[1..]) |*match| try std.testing.expect(match.connection.localAddress(io).eql(&there));
            try expect.equal(@as(u32, 4), world.served);
        }
    }.body);
}

fn moveLater(io: Io, connection: Connection) anyerror!void {
    try io.sleep(.fromMilliseconds(200), .awake);
    try connection.move(io, .system);
}

test "a program that asks for the system's way has it without a pause, and both ends hear of it" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            var match: Match = undefined;
            try match.init(io, world, endpoint);
            defer match.deinit(io);
            try match.run(io, 30);
            const connection = match.connection;
            const before = connection.localAddress(io);
            const seen = connection.moves(io);
            try expect.equal(@as(u32, 0), seen.count);
            try std.testing.expect(seen.last == null);
            var moving = try io.concurrent(moveLater, .{ io, connection });
            match.pause = time.zero;
            const outcome = match.run(io, 60);
            try moving.await(io);
            try outcome;
            try std.testing.expect(match.pause.compare(.literal("40ms")) == .lt);
            _ = try connection.wait(io, &.{.{ .moved = seen.count }}, .none);
            const moves = connection.moves(io);
            try expect.equal(@as(u32, 1), moves.count);
            const last = moves.last.?;
            try std.testing.expect(last.local_before.eql(&before) and last.local.eql(&connection.localAddress(io)));
            // The client's peer is where it was.
            try std.testing.expect(last.peer_before.eql(&world.middle_address) and last.peer.eql(&world.middle_address));
        }
    }.body);
}

/// The server's end of the one connection there is, from its table.
fn movesOfServer(io: Io, server: Endpoint) Connection.Moves {
    var guard = server.hub.table.acquireUncancelable(io);
    defer guard.deinit(io);
    const connection: Connection = .{ .hub = server.hub, .link = guard.value().links.first.? };
    return connection.moves(io);
}

test "a server hears where its client went, and where it was" {
    var world: World = undefined;
    try world.init(.{ .is_free = true });
    defer world.deinit();
    try world.play(struct {
        fn body(io: Io, w: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            const middle_io = w.middle.io();
            forwarder.divide(middle_io);
            const server_io = w.server.io();
            var at = w.server_address;
            at.setPort(5000);
            const server = try Endpoint.bind(gpa, server_io, &at, .{ .is_serving = true });
            defer server.deinit(server_io);
            forwarder.lead(middle_io, &at);
            var serving: Io.Group = .init;
            defer serving.cancel(server_io);
            try serving.concurrent(server_io, World.serve, .{ w, server_io, server });
            const connection = try endpoint.connect(io, &w.middle_address, w.connecting());
            defer connection.deinit(io);
            try connection.confirmed(io);
            try connection.move(io, .system);
            try World.fetch(io, connection, 10_000);
            const moves = movesOfServer(server_io, server);
            try expect.equal(@as(u32, 1), moves.count);
            try std.testing.expect(moves.last.?.peer_before.eql(&forwarder.rears[0].address));
            try std.testing.expect(moves.last.?.peer.eql(&forwarder.rears[1].address));
            try std.testing.expect(moves.last.?.local.eql(&at) and moves.last.?.local_before.eql(&at));
        }
    }.body);
}

test "a way that leads nowhere is not taken, the call says so, and its socket is closed" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var match: Match = undefined;
            try match.init(io, world, endpoint);
            defer match.deinit(io);
            const before = match.connection.localAddress(io);
            forwarder.darken(world.middle.io(), 1, true);
            const free: Io.net.IpAddress = .{ .ip4 = .unspecified(0) };
            const socket = try free.bind(io, .{ .mode = .dgram });
            try expect.failure(error.Unanswered, match.connection.move(io, .{ .socket = .{ .socket = socket } }));
            try std.testing.expect(match.connection.localAddress(io).eql(&before));
            try match.run(io, 60);
            try std.testing.expect(match.came >= 56);
            try expect.equal(@as(usize, 1), countDoors(io, endpoint));
        }
    }.body);
}

test "whoever may not move is told why, and nothing is left of the try" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer connection.deinit(io);
            const ip6: Io.net.IpAddress = .{ .ip6 = .unspecified(0) };
            const other = try ip6.bind(io, .{ .mode = .dgram });
            try expect.failure(error.AddressFamilyUnsupported, connection.move(io, .{ .socket = .{ .socket = other } }));
            try connection.confirmed(io);
            connection.close(io, 0, "done");
            try expect.failure(error.ConnectionClosed, connection.move(io, .system));
            try io.sleep(.fromMilliseconds(10), .awake);
            try expect.equal(@as(usize, 1), countDoors(io, endpoint));
        }
    }.body);
}

test "an endpoint that was told where to be stays there" {
    try play(.{ .client = .{ .roams = false } }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var match: Match = undefined;
            try match.init(io, world, endpoint);
            defer match.deinit(io);
            const before = match.connection.localAddress(io);
            // At once, so that the ids the client gives the server are lost with it.
            forwarder.darken(world.middle.io(), 0, true);
            try match.run(io, 120);
            try expect.equal(@as(usize, 0), match.came);
            try std.testing.expect(match.connection.localAddress(io).eql(&before));
            // The program sees it, and has the last word.
            try match.connection.move(io, .system);
            try match.run(io, 60);
            try std.testing.expect(match.came >= 56);
        }
    }.body);
}

fn fetchLarge(io: Io, connection: Connection) anyerror!void {
    try World.fetch(io, connection, 2_000_000);
}

test "a download comes whole though the router gives the client another port again and again" {
    var world: World = undefined;
    try world.init(.{});
    defer world.deinit();
    try world.play(struct {
        fn body(io: Io, w: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            const connection = try endpoint.connect(io, &w.middle_address, w.connecting());
            defer connection.deinit(io);
            var fetching = try io.concurrent(fetchLarge, .{ io, connection });
            for (0..6) |_| {
                try io.sleep(.fromMilliseconds(200), .awake);
                forwarder.renumber(w.middle.io());
            }
            try fetching.await(io);
            try expect.equal(@as(u32, 1), w.served);
        }
    }.body);
}

test "a download comes whole over two networks, the first of which goes away in the middle of it" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            var options = world.connecting();
            // Who only reads asks for no answer. This does.
            options.tuning.keep_alive = .literal("250ms");
            const connection = try endpoint.connect(io, &world.middle_address, options);
            defer connection.deinit(io);
            const before = connection.localAddress(io);
            var fetching = try io.concurrent(fetchLarge, .{ io, connection });
            try io.sleep(.fromMilliseconds(600), .awake);
            forwarder.darken(world.middle.io(), 0, true);
            try fetching.await(io);
            try std.testing.expect(!connection.localAddress(io).eql(&before));
            try expect.equal(@as(u32, 1), world.served);
        }
    }.body);
}
