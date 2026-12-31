//! Early data (0-RTT) between real endpoints on shakedown's network: what a program is told of it on both sides, and when.
const std = @import("std");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const cloak = @import("cloak");
const aegis = @import("aegis");
const wire = @import("../wire.zig");
const time = @import("../connection/time.zig");
const Machine = @import("../connection/Connection.zig");
const World = @import("../testing/World.zig");
const Forwarder = @import("../testing/Forwarder.zig");
const Ahead = @import("Ahead.zig");
const Connection = @import("Connection.zig");
const Endpoint = @import("Endpoint.zig");
const Inbox = @import("Inbox.zig");
const Stream = @import("Stream.zig");
const Tokens = @import("Tokens.zig");
const inlet = @import("inlet.zig");
const options_of = @import("options.zig");
const Io = std.Io;
const IpAddress = Io.net.IpAddress;

const gpa = std.testing.allocator;

/// A world whose client was at the server some seconds ago, with the word for early data on both sides, from any address. The
/// guard is older than any calendar the simulation begins with, so it takes early data at once.
fn play(setup: World.Setup, comptime body: anytype) !void {
    var cache: cloak.tls.SessionCache = try .init(gpa, .{});
    defer cache.deinit();
    var keys: cloak.tls.TicketKeys = try .init(gpa, .{});
    defer keys.deinit();
    const seed: [32]u8 = @splat(7);
    var guard: cloak.tls.quic.ReplayGuard = try .init(gpa, .{ .max_entries = .fromRaw(64) }, &seed, .fromNanoseconds(0));
    defer guard.deinit();
    var given = setup;
    given.cache = &cache;
    given.tickets = &keys;
    given.is_early = true;
    given.early = .{ .guard = &guard, .takes_unproven = true };
    var world: World = undefined;
    try world.init(given);
    defer world.deinit();
    const Whole = struct {
        fn run(io: Io, w: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            const material: [32]u8 = @splat(0x3c);
            try w.setup.tickets.?.rotate(&material, Io.Clock.real.now(io));
            try visit(io, w, endpoint);
            try io.sleep(.fromSeconds(20), .awake);
            try body(io, w, endpoint, forwarder);
        }
    };
    try world.play(Whole.run);
}

/// A connection as any other: it leaves the client two sessions.
fn visit(io: Io, world: *World, endpoint: Endpoint) !void {
    const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
    defer connection.deinit(io);
    try connection.confirmed(io);
    try World.fetch(io, connection, 10_000);
    try expect.equal(.none, connection.early(io));
}

fn secondsSince(from: time.Instant, io: Io) f64 {
    return from.saturatingDurationTo(Endpoint.now(io)).toSeconds(f64);
}

test "a client that comes back is answered one round trip after its first word" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const before = Endpoint.now(io);
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer connection.deinit(io);
            try expect.equal(.going, connection.early(io));
            try std.testing.expect(connection.isAddressProven(io));
            try World.fetchBy(io, connection, .{ .early = true }, 2_000);
            // It is 30 ms there and back, and the line's own time. A handshake alone would be as much.
            try std.testing.expect(secondsSince(before, io) < 0.055);
            try connection.confirmed(io);
            try expect.equal(.taken, connection.early(io));
            try std.testing.expect(connection.info(io).resumed);
            try expect.equal(@as(u32, 1), world.served_early);
            // The word says nothing any more.
            const late = try connection.open(io, .{ .early = true });
            defer late.deinit(io);
            try std.testing.expect(!late.early);
            try World.fetch(io, connection, 2_000);
            try expect.equal(@as(u32, 1), world.served_early);
        }
    }.body);
}

/// Has the client come back and ask with its first words, and expects them to be taken or refused, and all else as ever.
fn comeBack(io: Io, world: *World, endpoint: Endpoint, tokens: ?*Tokens, are_taken: bool) !void {
    const before = world.served_early;
    var options = world.connecting();
    options.tokens = tokens;
    const connection = try endpoint.connect(io, &world.middle_address, options);
    defer connection.deinit(io);
    // It has a session, and its words go, whatever becomes of them.
    try expect.equal(.going, connection.early(io));
    const asked = World.fetchBy(io, connection, .{ .early = true }, 2_000);
    if (are_taken) try asked else try expect.failure(error.EarlyRejected, asked);
    try connection.confirmed(io);
    try std.testing.expect(connection.early(io) == if (are_taken) @as(Machine.Early, .taken) else .refused);
    try expect.equal(before + @intFromBool(are_taken), world.served_early);
    try std.testing.expect(connection.info(io).resumed);
    try World.fetch(io, connection, 2_000);
    // Until the server's new session is good.
    try io.sleep(.fromSeconds(20), .awake);
}

test "early data is taken of a client whose token or answer to a Retry proves its address, and of any other only with the word" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            var tokens: Tokens = try .init(gpa, .{});
            defer tokens.deinit(gpa);
            // It has none yet, and is given one.
            world.setup.early.?.takes_unproven = false;
            try comeBack(io, world, endpoint, &tokens, false);
            for ([_]bool{ false, true }) |takes_unproven| {
                world.setup.early.?.takes_unproven = takes_unproven;
                for (std.enums.values(enum { token, retry, neither })) |proof| {
                    errdefer std.debug.print("{t}, {}\n", .{ proof, takes_unproven });
                    world.setup.asks_retry = proof == .retry;
                    try comeBack(io, world, endpoint, if (proof == .token) &tokens else null, takes_unproven or proof != .neither);
                }
            }
        }
    }.body);
}

test "a client refused for its address keeps its session's use, and its first words are taken the next time" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            var tokens: Tokens = try .init(gpa, .{});
            defer tokens.deinit(gpa);
            world.setup.early.?.takes_unproven = false;
            // The two sessions it came with are used up, and it goes by what it was given while refused.
            for (0..4) |_| try comeBack(io, world, endpoint, null, false);
            try comeBack(io, world, endpoint, &tokens, false);
            try comeBack(io, world, endpoint, &tokens, true);
        }
    }.body);
}

test "what is opened without the word waits for the handshake, and so do datagrams" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const before = Endpoint.now(io);
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer connection.deinit(io);
            try expect.equal(@as(u64, 0), connection.openable(io, .bidirectional));
            try std.testing.expect(try connection.tryOpen(io, .{}) == null);
            try expect.equal(@as(usize, 0), connection.maxDatagram(io));
            try expect.failure(error.TooLarge, connection.sendDatagram(io, "a word of a game's", .{}));
            const stream = try connection.open(io, .{});
            defer stream.deinit(io);
            try std.testing.expect(!stream.early and secondsSince(before, io) >= 0.03);
            try World.ask(io, stream, 2_000);
            try connection.sendDatagram(io, "a word of a game's", .{});
            var buffer: [64]u8 = undefined;
            try expect.equalSlices(u8, "a word of a game's", (try connection.receiveDatagram(io, &buffer)).bytes);
            try expect.equal(@as(u32, 0), world.served_early);
        }
    }.body);
}

fn readOne(io: Io, stream: Stream) Stream.ReadError!usize {
    var buffer: [16]u8 = undefined;
    return stream.read(io, &buffer);
}

test "a server that takes no early data has each such stream say so, and nothing of one reaches the next of its number" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            // Its protocol is set to something else since.
            world.setup.early.?.context = "another";
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer connection.deinit(io);
            const first = try connection.open(io, .{ .early = true });
            try std.testing.expect(first.early);
            try first.write(io, "nobody hears this");
            const before = first.fate(io);
            var reading = try io.concurrent(readOne, .{ io, first });
            defer _ = reading.cancel(io) catch 0;
            // Whoever waits for several things is led to the stream.
            try expect.equal(@as(usize, 1), try connection.wait(io, &.{ .datagrams, .{ .readable = first.id } }, .none));
            try expect.equal(.refused, connection.early(io));
            try expect.failure(error.EarlyRejected, reading.await(io));

            const again = try connection.open(io, .{});
            defer again.deinit(io);
            try std.testing.expect(!again.early);
            try expect.equal(first.id, again.id);
            // News of the old one is that it is gone, once, whatever the new one does.
            const soon: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(200), .clock = .awake } };
            try expect.equal(@as(usize, 0), try connection.wait(io, &.{first.changedSince(before)}, soon));
            try expect.failure(error.Timeout, connection.wait(io, &.{first.changedSince(.gone)}, soon));
            try expect.failure(error.Timeout, connection.wait(io, &.{again.changedSince(again.fate(io))}, soon));
            // No call on the old one is one on the new.
            var buffer: [16]u8 = undefined;
            try expect.failure(error.EarlyRejected, first.tryRead(io, &buffer));
            try expect.failure(error.EarlyRejected, first.take(io, &buffer));
            try expect.failure(error.EarlyRejected, first.write(io, "more"));
            try expect.failure(error.EarlyRejected, first.tryWrite(io, "more"));
            try expect.failure(error.EarlyRejected, first.credit(io));
            try expect.failure(error.EarlyRejected, first.finish(io));
            try expect.failure(error.EarlyRejected, first.delivered(io));
            try expect.failure(error.EarlyRejected, first.reset(io, 1));
            try expect.failure(error.EarlyRejected, first.stop(io, 1));
            try expect.failure(error.EarlyRejected, first.prioritize(io, .high, false));
            try first.release(io, 1);
            try expect.equal(@as(u64, 0), first.held(io));
            try expect.equal(Stream.Fate.gone, first.fate(io));
            first.deinit(io);
            try World.ask(io, again, 2_000);
            try expect.equal(@as(u32, 0), world.served_early);
        }
    }.body);
}

test "a connection is not settled before the program let go of each stream that was refused" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            world.setup.early.?.context = "another";
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer connection.deinit(io);
            const first = try connection.open(io, .{ .early = true });
            const second = try connection.open(io, .{ .early = true });
            const aside = try connection.open(io, .{ .early = true, .direction = .unidirectional });
            defer aside.deinit(io);
            try first.write(io, "nobody hears this");
            try connection.confirmed(io);
            try expect.equal(.refused, connection.early(io));
            try expect.equal(false, connection.isSettled(io));
            var waiting = try io.concurrent(settled, .{ io, connection });
            defer _ = waiting.cancel(io) catch {};
            try io.sleep(.fromMilliseconds(100), .awake);
            first.deinit(io);
            try expect.equal(false, connection.isSettled(io));
            // Nothing comes from the server that could end the wait: this does.
            second.deinit(io);
            try expect.equal(true, connection.isSettled(io));
            try waiting.await(io);
        }
    }.body);
}

fn settled(io: Io, connection: Connection) !void {
    try expect.equal(@as(usize, 0), try connection.wait(io, &.{.settled}, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } }));
}

test "a client that sends early data to where the system has no way hears so at once" {
    try play(.{ .faults = World.refusing(error.NetworkUnreachable) }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            World.mark(io);
            const before = Endpoint.now(io);
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer connection.deinit(io);
            try expect.failure(error.ConnectionClosed, connection.confirmed(io));
            try std.testing.expect(connection.ending(io).? == .no_route and secondsSince(before, io) < 0.005);
        }
    }.body);
}

test "a full server ends a connection that sends early data, and whether it did anything is not said" {
    try play(.{ .server = .{ .is_serving = true, .limits = .{ .connections = 1 } } }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            var plain = world.connecting();
            plain.early = false;
            plain.tls.resumption = null;
            const other = try endpoint.connect(io, &world.middle_address, plain);
            defer other.deinit(io);
            try other.confirmed(io);
            var failure: options_of.Failure = .{};
            defer failure.deinit(gpa);
            var options = world.connecting();
            options.handshake.failure = &failure;
            {
                const connection = try endpoint.connect(io, &world.middle_address, options);
                defer connection.deinit(io);
                const stream = try connection.open(io, .{ .early = true });
                defer stream.deinit(io);
                try stream.write(io, "one more");
                try expect.failure(error.ConnectionClosed, readOne(io, stream));
                try expect.failure(error.ConnectionClosed, connection.confirmed(io));
                try expect.equal(.going, connection.early(io));
            }
            try expect.equalSlices(u8, "full", failure.reason());
        }
    }.body);
}

test "early data nobody answers ends with the handshake's time, and a program that leaves sooner waits for nothing" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            forwarder.turn(world.middle.io(), .{ .is_dark = true });
            var options = world.connecting();
            options.handshake.timeout = .literal("2s");
            for ([_]bool{ true, false }) |stays| {
                const before = Endpoint.now(io);
                const connection = try endpoint.connect(io, &world.middle_address, options);
                const stream = try connection.open(io, .{ .early = true });
                try stream.write(io, "is anybody there");
                if (stays) {
                    try expect.failure(error.ConnectionClosed, stream.delivered(io));
                    try expect.equal(.going, connection.early(io));
                }
                stream.deinit(io);
                connection.deinit(io);
                const took = secondsSince(before, io);
                try std.testing.expect(if (stays) took >= 2 and took < 2.5 else took < 0.1);
            }
        }
    }.body);
}

/// A line with one socket, between a client and the server at `server`.
const Relay = struct {
    io: Io,
    socket: Io.net.Socket,
    server: IpAddress,
    way: Way,
    client: ?IpAddress = null,
    /// What waits for the first datagram that begins with early data, which goes before it.
    held: aegis.bounded.Array(Held, 4) = .init,
    /// Whether that one has come.
    has_turned: bool = false,
    lost: usize = 0,

    const Way = enum {
        /// The client's first words come in another order.
        turned,
        /// Nothing comes back.
        there_only,
    };
    const Held = struct { len: usize, bytes: [2048]u8 };

    /// One at the middle's address with the port 5001.
    fn init(world: *const World, server: IpAddress, way: Way) !Relay {
        const io = world.middle.io();
        var address = world.middle_address;
        address.setPort(5001);
        return .{ .io = io, .socket = try address.bind(io, .{ .mode = .dgram }), .server = server, .way = way };
    }

    fn deinit(relay: *Relay) void {
        relay.socket.close(relay.io);
        relay.* = undefined;
    }

    fn run(relay: *Relay) Io.Cancelable!void {
        var messages: [1]Io.net.IncomingMessage = undefined;
        var buffer: [2048]u8 = undefined;
        while (true) {
            const outcome, const count = try inlet.receive(relay.io, &relay.socket, &messages, &.{}, &buffer);
            if (outcome == .broken) return;
            for (messages[0..count]) |*message| try relay.pass(message);
        }
    }

    fn pass(relay: *Relay, message: *const Io.net.IncomingMessage) Io.Cancelable!void {
        if (message.from.eql(&relay.server)) {
            if (relay.way == .there_only) return;
            if (relay.client) |*client| try relay.send(client, message.data);
            return;
        }
        relay.client = message.from;
        if (relay.way == .turned and !relay.has_turned and !wire.packet.beginsEarly(message.data)) {
            var kept: Held = .{ .len = message.data.len, .bytes = undefined };
            @memcpy(kept.bytes[0..kept.len], message.data);
            relay.held.append(kept) catch |err| switch (err) {
                error.Full => relay.lost += 1,
            };
            return;
        }
        relay.has_turned = true;
        try relay.send(&relay.server, message.data);
        for (relay.held.constItems()) |*kept| try relay.send(&relay.server, kept.bytes[0..kept.len]);
        relay.held = .init;
    }

    fn send(relay: *Relay, to: *const IpAddress, bytes: []const u8) Io.Cancelable!void {
        relay.socket.send(relay.io, to, bytes) catch |err| {
            if (err == error.Canceled) return error.Canceled;
            relay.lost += 1;
        };
    }
};

test "early data that overtakes its client's first packet is kept for it" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            var relay: Relay = try .init(world, world.server_address, .turned);
            defer relay.deinit();
            var running = try relay.io.concurrent(Relay.run, .{&relay});
            defer running.cancel(relay.io) catch |err| std.log.debug("the line ended: {t}", .{err});
            const connection = try endpoint.connect(io, &relay.socket.address, world.connecting());
            defer connection.deinit(io);
            const stream = try connection.open(io, .{ .early = true });
            defer stream.deinit(io);
            // Enough for a datagram with nothing else in it.
            var request: [5000]u8 = @splat(0);
            std.mem.writeInt(u64, request[0..8], 2_000, .big);
            try expect.equal(request.len, try stream.tryWriteParts(io, &.{&request}, .end));
            var got: usize = 0;
            var buffer: [4096]u8 = undefined;
            while (true) {
                const count = try stream.read(io, &buffer);
                if (count == 0) break;
                got += count;
            }
            try expect.equal(@as(usize, 2_000), got);
            try connection.confirmed(io);
            try expect.equal(.taken, connection.early(io));
            try std.testing.expect(relay.has_turned);
            // Nothing had to go a second time.
            try expect.equal(@as(f64, 0), connection.sending(io).loss);
            try expect.equal(@as(usize, 0), relay.lost);
        }
    }.body);
}

/// What a server's program finds where a client sends its first words and nothing after.
const Seen = struct {
    is_early: bool = false,
    is_proven: bool = true,
    unproven: u32 = 0,
    has_waited: bool = false,
    was_closed: bool = false,
    took: f64 = 0,

    fn take(seen: *Seen, io: Io, endpoint: Endpoint, options: options_of.Accept) anyerror!void {
        const incoming = try endpoint.accept(io);
        const before = Endpoint.now(io);
        const connection = try incoming.accept(io, options);
        defer connection.deinit(io);
        const stream = try connection.accept(io, .bidirectional);
        defer stream.deinit(io);
        seen.is_early = stream.early;
        seen.is_proven = connection.isAddressProven(io);
        seen.unproven = endpoint.census(io).unproven;
        // Its own streams wait for the handshake as well, unless it writes the word.
        const early = try connection.tryOpen(io, .{ .early = true, .direction = .unidirectional });
        defer if (early) |its| its.deinit(io);
        const other = try connection.tryOpen(io, .{ .direction = .unidirectional });
        defer if (other) |its| its.deinit(io);
        seen.has_waited = early != null and early.?.early and other == null;
        connection.confirmed(io) catch |err| switch (err) {
            error.ConnectionClosed => seen.was_closed = true,
            error.Canceled => return err,
        };
        seen.took = secondsSince(before, io);
    }
};

test "a server's program has early data at once, is told that nobody is proven, and hears when nobody is" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            var at = world.server_address;
            at.setPort(5000);
            const server = try Endpoint.bind(gpa, server_io, &at, .{ .is_serving = true });
            defer server.deinit(server_io);
            var options = world.accepting();
            options.handshake.timeout = .literal("4s");
            var seen: Seen = .{};
            var taking = try server_io.concurrent(Seen.take, .{ &seen, server_io, server, options });
            defer taking.cancel(server_io) catch |err| std.log.debug("the server's program ended: {t}", .{err});

            var relay: Relay = try .init(world, at, .there_only);
            defer relay.deinit();
            var running = try relay.io.concurrent(Relay.run, .{&relay});
            defer running.cancel(relay.io) catch |err| std.log.debug("the line ended: {t}", .{err});
            const connection = try endpoint.connect(io, &relay.socket.address, world.connecting());
            defer connection.deinit(io);
            const stream = try connection.open(io, .{ .early = true });
            defer stream.deinit(io);
            try stream.write(io, "whoever this is");
            try taking.await(server_io);
            try std.testing.expect(seen.is_early and !seen.is_proven and seen.has_waited and seen.was_closed);
            try expect.equal(@as(u32, 1), seen.unproven);
            try std.testing.expect(seen.took >= 4 and seen.took < 4.5);
        }
    }.body);
}

test "what comes ahead of a client is given to that client alone, in its order, and the oldest gives way" {
    const io = std.testing.io;
    var ahead: Ahead = try .init(gpa, true);
    defer ahead.deinit(gpa);
    const here: IpAddress = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 1 }, .port = 1 } };
    const elsewhere: IpAddress = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 2 }, .port = 1 } };
    const first: wire.ConnectionId = try .init("theclient");
    const other: wire.ConnectionId = try .init("anotherone");
    ahead.keep(&first, &here, .none, "gone");
    ahead.keep(&other, &here, .none, "another's");
    ahead.keep(&first, &elsewhere, .none, "from elsewhere");
    for (0..14) |i| ahead.keep(&first, &here, .none, &.{@as(u8, @intCast(i))}); // safe: below 14
    // Too long to be kept.
    const long: [1501]u8 = @splat(0);
    ahead.keep(&first, &here, .none, &long);

    var inbox: Inbox = .{};
    defer inbox.deinit(gpa);
    try expect.equal(@as(usize, 0), ahead.handTo(io, gpa, &first, &here, &inbox));
    var load: Inbox.Load = .{};
    defer load.deinit(gpa);
    inbox.take(io, &load);
    try expect.equalSlices(u8, &.{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13 }, load.bytes.items);
    // Once.
    _ = ahead.handTo(io, gpa, &first, &here, &inbox);
    inbox.take(io, &load);
    try expect.equal(@as(usize, 0), load.items.len());
    // An endpoint that meets nobody keeps nothing.
    var idle: Ahead = try .init(gpa, false);
    defer idle.deinit(gpa);
    idle.keep(&first, &here, .none, "word");
    try expect.equal(@as(usize, 0), idle.handTo(io, gpa, &first, &here, &inbox));
}
