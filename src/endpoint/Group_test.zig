//! Several endpoints of one server, on shakedown's network: with one socket, and with one each. The simulation gives a port
//! to one socket alone, so where each has its own those have ports of their own, and the forwarder leads to one or the other.
const std = @import("std");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const wire = @import("../wire.zig");
const Hello = @import("../testing/Hello.zig");
const World = @import("../testing/World.zig");
const Forwarder = @import("../testing/Forwarder.zig");
const Connection = @import("Connection.zig");
const Endpoint = @import("Endpoint.zig");
const Group = @import("Group.zig");
const Tokens = @import("Tokens.zig");
const options_of = @import("options.zig");
const Io = std.Io;
const IpAddress = Io.net.IpAddress;

const gpa = std.testing.allocator;

fn play(setup: World.Setup, comptime body: anytype) !void {
    var world: World = undefined;
    try world.init(setup);
    defer world.deinit();
    try world.play(body);
}

/// The server's address with another port.
fn at(world: *const World, port: u16) IpAddress {
    var address = world.server_address;
    address.setPort(port);
    return address;
}

/// Two with a socket each, at ports 5000 and 5001.
fn takeTwo(world: *const World) !Group {
    const io = world.server.io();
    var sockets: [2]options_of.Given = undefined;
    var made: usize = 0;
    errdefer for (sockets[0..made]) |*given| given.socket.close(io);
    for (&sockets, 0..) |*given, i| {
        given.* = .{ .socket = try at(world, @intCast(5000 + i)).bind(io, .{ .mode = .dgram }) }; // safe: 5001 at most
        made += 1;
    }
    return Group.adopt(gpa, io, &sockets, 2, .{ .is_serving = true });
}

/// Has each endpoint of a group serve.
fn serveAll(world: *World, group: Group, serving: *Io.Group) !void {
    const io = world.server.io();
    for (group.endpoints()) |endpoint| try serving.concurrent(io, World.serve, .{ world, io, endpoint });
}

test "a datagram that reaches another endpoint of the group than its connection's is handed over" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            const group = try takeTwo(world);
            defer group.deinit(server_io);
            var serving: Io.Group = .init;
            defer serving.cancel(server_io);
            try serveAll(world, group, &serving);
            forwarder.lead(world.middle.io(), &at(world, 5001));
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer connection.deinit(io);
            try connection.confirmed(io);
            const members = group.endpoints();
            try expect.equal(@as(u64, 0), group.census(server_io).handed);
            // From here on the system brings every datagram to the first.
            forwarder.lead(world.middle.io(), &at(world, 5000));
            try World.fetch(io, connection, 100_000);
            try expect.equal(@as(u32, 0), members[0].census(server_io).connections);
            try expect.equal(@as(u32, 1), members[1].census(server_io).connections);
            try std.testing.expect(members[0].census(server_io).handed > 0);
            try expect.equal(@as(u64, 0), members[1].census(server_io).handed);
        }
    }.body);
}

test "with one socket for all each endpoint has its part of the clients, and the first receives for them" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            const group = try Group.bind(gpa, server_io, &at(world, 5000), 3, .{ .is_serving = true });
            defer group.deinit(server_io);
            var serving: Io.Group = .init;
            defer serving.cancel(server_io);
            try serveAll(world, group, &serving);
            var connections: [30]Connection = undefined;
            var begun: usize = 0;
            defer for (connections[0..begun]) |connection| connection.deinit(io);
            for (&connections) |*connection| {
                connection.* = try endpoint.connect(io, &group.localAddress(), world.connecting());
                begun += 1;
            }
            for (connections) |connection| try World.fetch(io, connection, 10_000);
            // Ten each, more or less: were it chance, one of them had fewer than three once in 500 times.
            for (group.endpoints(), 0..) |member, number| {
                const census = member.census(server_io);
                try std.testing.expect(census.connections >= 3);
                try expect.equal(number == 0, census.handed > 0);
                try std.testing.expect(member.localAddress().eql(&at(world, 5000)));
            }
            try expect.equal(@as(u32, 30), group.census(server_io).connections);
        }
    }.body);
}

test "a client is met though its first id begins like those of an endpoint, and though it begins like nobody's" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, _: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            const group = try Group.bind(gpa, server_io, &at(world, 5000), 2, .{ .is_serving = true });
            defer group.deinit(server_io);
            const other = try world.client_address.bind(io, .{ .mode = .dgram });
            defer other.close(io);
            const id: wire.ConnectionId = try .init("\x01abcdefg");
            const hello: Hello = try .to(&id, "");
            try other.send(io, &group.localAddress(), &hello.bytes);
            const incoming = try group.endpoints()[1].accept(server_io);
            defer incoming.ignore(server_io);
            try std.testing.expect(incoming.link.arrival.?.destination.eql(&id));
            // No endpoint has this number.
            const stranger: Hello = try .to(&try .init("\x09abcdefg"), "");
            try other.send(io, &group.localAddress(), &stranger.bytes);
            try io.sleep(.fromMilliseconds(100), .awake);
            try expect.equal(@as(u32, 1), group.census(server_io).waiting);
        }
    }.body);
}

test "a group has as many connections as its limits say, whichever endpoints they are at" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            const group = try Group.bind(gpa, server_io, &at(world, 5000), 4, .{ .is_serving = true, .limits = .{ .connections = 6 } });
            defer group.deinit(server_io);
            var serving: Io.Group = .init;
            defer serving.cancel(server_io);
            try serveAll(world, group, &serving);
            var connections: [6]Connection = undefined;
            var begun: usize = 0;
            defer for (connections[0..begun]) |connection| connection.deinit(io);
            for (&connections) |*connection| {
                connection.* = try endpoint.connect(io, &group.localAddress(), world.connecting());
                begun += 1;
            }
            // Each that comes is dealt to one of them, and all say no.
            for (0..8) |_| try expect.failure(error.HandshakeFailed, endpoint.connect(io, &group.localAddress(), world.connecting()));
            connections[5].deinit(io);
            begun = 5;
            // Until the server has forgotten it.
            try io.sleep(.fromSeconds(5), .awake);
            try expect.equal(@as(u32, 5), group.census(server_io).connections);
            connections[5] = try endpoint.connect(io, &group.localAddress(), world.connecting());
            begun = 6;
            try World.fetch(io, connections[5], 1000);
        }
    }.body);
}

/// Connects with what `tokens` has, uses the connection, and leaves.
fn visit(io: Io, world: *World, endpoint: Endpoint, to: *const IpAddress, tokens: *Tokens) !void {
    var options = world.connecting();
    options.tokens = tokens;
    const connection = try endpoint.connect(io, to, options);
    defer connection.deinit(io);
    try connection.confirmed(io);
    try World.fetch(io, connection, 1000);
}

test "a client that was asked once is known to every endpoint of the group, and a token lets one in once" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            // Everybody is asked for proof of the address, by a Retry that is answered at any endpoint too.
            const group = try Group.bind(gpa, server_io, &at(world, 5000), 4, .{ .is_serving = true, .limits = .{ .unproven = 0 } });
            defer group.deinit(server_io);
            var serving: Io.Group = .init;
            defer serving.cancel(server_io);
            try serveAll(world, group, &serving);
            var tokens: Tokens = try .init(gpa, .{});
            defer tokens.deinit(gpa);
            try visit(io, world, endpoint, &group.localAddress(), &tokens);
            const retried = group.census(server_io).strangers.retried;
            try std.testing.expect(retried > 0);
            var buffer: [1024]u8 = undefined;
            var written: Io.Writer = .fixed(&buffer);
            try tokens.save(io, &written);
            for (0..8) |_| try visit(io, world, endpoint, &group.localAddress(), &tokens);
            try expect.equal(retried, group.census(server_io).strangers.retried);
            // The one that was written down let the client in already, at some endpoint.
            for (0..4) |_| {
                const before = group.census(server_io).strangers.retried;
                var copy: Tokens = try .init(gpa, .{});
                defer copy.deinit(gpa);
                try copy.load(io, written.buffered());
                try visit(io, world, endpoint, &group.localAddress(), &copy);
                try std.testing.expect(group.census(server_io).strangers.retried > before);
            }
        }
    }.body);
}

test "a group that comes back with its secret tells the peers of before that their connections are gone" {
    for (1..4) |seed| try play(.{ .seed = seed }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            const middle_io = world.middle.io();
            const options: Endpoint.Options = .{ .is_serving = true, .secret = &@splat(7) };
            forwarder.lead(middle_io, &at(world, 5000));
            const connection = blk: {
                const before = try Group.bind(gpa, server_io, &at(world, 5000), 3, options);
                defer before.deinit(server_io);
                var serving: Io.Group = .init;
                defer serving.cancel(server_io);
                try serveAll(world, before, &serving);
                const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
                errdefer connection.deinit(io);
                try World.fetch(io, connection, 1000);
                // It falls over: its last words reach nobody.
                forwarder.turn(middle_io, .{ .is_dark = true });
                break :blk connection;
            };
            defer connection.deinit(io);
            try io.sleep(.fromMilliseconds(20), .awake);
            const after = try Group.bind(gpa, server_io, &at(world, 5000), 3, options);
            defer after.deinit(server_io);
            forwarder.turn(middle_io, .{});
            try std.testing.expect(connection.ending(io) == null);
            try connection.sendDatagram(io, &@as([200]u8, @splat(1)), .{});
            try connection.closed(io);
            try std.testing.expect(connection.ending(io).? == .reset);
        }
    }.body);
}

test "a peer's word that a connection is gone is heard though it comes to another endpoint of the group" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, _: Endpoint, forwarder: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            const middle_io = world.middle.io();
            const group = try takeTwo(world);
            defer group.deinit(server_io);
            // One of the group's connects to another server, which falls over and comes back.
            var peer_address = world.client_address;
            peer_address.setPort(6000);
            const options: Endpoint.Options = .{ .is_serving = true, .secret = &@splat(7) };
            forwarder.lead(middle_io, &peer_address);
            const connection = blk: {
                const before = try Endpoint.bind(gpa, io, &peer_address, options);
                defer before.deinit(io);
                var serving: Io.Group = .init;
                defer serving.cancel(io);
                try serving.concurrent(io, World.serve, .{ world, io, before });
                const connection = try group.endpoints()[1].connect(server_io, &world.middle_address, world.connecting());
                errdefer connection.deinit(server_io);
                try World.fetch(server_io, connection, 1000);
                forwarder.turn(middle_io, .{ .is_dark = true });
                break :blk connection;
            };
            defer connection.deinit(server_io);
            try io.sleep(.fromMilliseconds(20), .awake);
            const after = try Endpoint.bind(gpa, io, &peer_address, options);
            defer after.deinit(io);
            forwarder.turn(middle_io, .{});
            try std.testing.expect(connection.ending(server_io) == null);
            const from = Endpoint.now(server_io);
            try connection.sendDatagram(server_io, &@as([200]u8, @splat(1)), .{});
            // What comes back goes to whoever sent last: to the first.
            try server_io.sleep(.fromMilliseconds(1), .awake);
            try group.endpoints()[0].sendForeign(server_io, &world.middle_address, "\x00 no packet of QUIC's");
            try connection.closed(server_io);
            try std.testing.expect(connection.ending(server_io).? == .reset);
            // Within one round trip: the next packet, a probe timeout later, would have had it come to the second itself.
            try std.testing.expect(from.saturatingDurationTo(Endpoint.now(server_io)).toSeconds(f64) < 0.05);
        }
    }.body);
}

/// The players of a match, at whichever endpoint of the group each was met.
const Match = struct {
    world: *World,
    players: [40]Connection = undefined,
    many: usize = 0,

    fn meet(match: *Match, io: Io, endpoint: Endpoint) Io.Cancelable!void {
        while (true) {
            const incoming = endpoint.accept(io) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                error.EndpointClosed, error.SocketFailed => return,
            };
            const player = incoming.accept(io, match.world.accepting()) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                else => |other| {
                    std.log.debug("a player is not in: {t}", .{other});
                    continue;
                },
            };
            match.players[match.many] = player;
            match.many += 1;
        }
    }
};

test "one outbox sends to the players of every endpoint of the group, though the system has no room for a moment, and all are ended together" {
    try play(.{ .faults = World.refusingSome(error.SystemResources, 1) }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            const group = try Group.bind(gpa, server_io, &at(world, 5000), 6, .{ .is_serving = true });
            defer group.deinit(server_io);
            var match: Match = .{ .world = world };
            defer for (match.players[0..match.many]) |player| player.deinit(server_io);
            var meeting: Io.Group = .init;
            defer meeting.cancel(server_io);
            for (group.endpoints()) |member| try meeting.concurrent(server_io, Match.meet, .{ &match, server_io, member });
            var connections: [match.players.len]Connection = undefined;
            var begun: usize = 0;
            defer for (connections[0..begun]) |connection| connection.deinit(io);
            for (&connections) |*connection| {
                connection.* = try endpoint.connect(io, &group.localAddress(), world.connecting());
                begun += 1;
                try connection.confirmed(io);
            }
            try expect.equal(connections.len, match.many);
            for (group.endpoints()) |member| try std.testing.expect(member.census(server_io).connections > 0);

            var outbox = try group.endpoints()[0].outbox(gpa, match.players.len);
            defer outbox.deinit();
            // Nothing else is under way.
            try io.sleep(.fromSeconds(1), .awake);
            World.mark(io);
            for (match.players[0..match.many]) |player| {
                try player.queueDatagram(server_io, "the state of the world", .{});
                try outbox.add(server_io, player);
            }
            try outbox.flush(server_io);
            for (connections) |connection| {
                var buffer: [64]u8 = undefined;
                try expect.equalSlices(u8, "the state of the world", (try connection.receiveDatagram(io, &buffer)).bytes);
            }
            try expect.equal(@as(u64, 0), group.census(server_io).refused);
            try std.testing.expect(try group.finish(server_io, 3, "good night", .literal("20s")));
            for (connections) |connection| try expect.equal(@as(u62, 3), connection.ending(io).?.peer.application);
            try expect.equal(@as(u32, 0), group.census(server_io).connections);
            for (group.endpoints()) |member| try expect.failure(error.EndpointClosed, member.accept(server_io));
        }
    }.body);
}

test "where the socket all have fails, each endpoint says so" {
    try play(.{ .faults = &.{
        .{ .at = .{ .nth = .{ .call = .random, .n = 1 } }, .fault = .{ .delay = .zero } },
        .{ .at = .{ .nth = .{ .call = .net_receive, .n = 1, .after = 0 } }, .fault = .{ .fail = error.SocketUnconnected } },
    } }, struct {
        fn body(io: Io, world: *World, _: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            const group = try Group.bind(gpa, server_io, &at(world, 5000), 3, .{ .is_serving = true });
            defer group.deinit(server_io);
            try io.sleep(.fromSeconds(1), .awake);
            // The next that receives is the first endpoint's task, once it had this.
            var marker: [1]u8 = undefined;
            io.random(&marker);
            const other = try world.client_address.bind(io, .{ .mode = .dgram });
            defer other.close(io);
            try other.send(io, &group.localAddress(), "\x00 no packet of QUIC's");
            for (group.endpoints()) |member| try expect.failure(error.SocketFailed, member.accept(server_io));
        }
    }.body);
}

/// Closes one endpoint of three that have one socket, and has clients come.
fn closeOne(io: Io, world: *World, endpoint: Endpoint, closed: usize) !void {
    const server_io = world.server.io();
    const group = try Group.bind(gpa, server_io, &at(world, 5000), 3, .{ .is_serving = true });
    defer group.deinit(server_io);
    var serving: Io.Group = .init;
    defer serving.cancel(server_io);
    try serveAll(world, group, &serving);
    const members = group.endpoints();
    members[closed].close(server_io, 0, "");
    try expect.failure(error.EndpointClosed, members[closed].accept(server_io));
    var connections: [24]Connection = undefined;
    var begun: usize = 0;
    defer for (connections[0..begun]) |connection| connection.deinit(io);
    for (&connections) |*connection| {
        connection.* = try endpoint.connect(io, &group.localAddress(), world.connecting());
        begun += 1;
        try World.fetch(io, connection.*, 1000);
    }
    for (members, 0..) |member, number| try expect.equal(number == closed, member.census(server_io).connections == 0);
}

test "clients of an endpoint that was closed alone are met by the others of its group, also where it receives for all" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            for (0..3) |closed| try closeOne(io, world, endpoint, closed);
        }
    }.body);
}

test "an endpoint that was closed alone hands on the clients that come to its own socket, asked for proof or not" {
    for ([_]bool{ false, true }) |asks_retry| try play(.{ .asks_retry = asks_retry }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            const group = try takeTwo(world);
            defer group.deinit(server_io);
            var serving: Io.Group = .init;
            defer serving.cancel(server_io);
            try serveAll(world, group, &serving);
            const members = group.endpoints();
            forwarder.lead(world.middle.io(), &at(world, 5001));
            members[1].close(server_io, 0, "");
            for (0..4) |_| {
                const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
                defer connection.deinit(io);
                try World.fetch(io, connection, 1000);
                try expect.equal(@as(u32, 0), members[1].census(server_io).connections);
            }
            try std.testing.expect(members[1].census(server_io).handed > 0);
        }
    }.body);
}

test "an endpoint whose own socket failed closes it, though the program keeps its connections, and the others meet its clients" {
    try play(.{ .faults = &.{
        .{ .at = .{ .nth = .{ .call = .random, .n = 1 } }, .fault = .{ .delay = .zero } },
        .{ .at = .{ .nth = .{ .call = .net_receive, .n = 1, .after = 0 } }, .fault = .{ .fail = error.SocketUnconnected } },
    } }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            const group = try takeTwo(world);
            defer group.deinit(server_io);
            const members = group.endpoints();
            var accepting = try server_io.concurrent(acceptOne, .{ server_io, world, members[1] });
            defer if (accepting.cancel(server_io)) |there| there.deinit(server_io) else |err| std.log.debug("nobody came: {t}", .{err});
            const here = try endpoint.connect(io, &at(world, 5001), world.connecting());
            defer here.deinit(io);
            const there = try accepting.await(server_io);
            // Until nothing is under way any more. The next that receives is the second endpoint's task, once it had this.
            try io.sleep(.fromSeconds(5), .awake);
            World.mark(io);
            const other = try world.client_address.bind(io, .{ .mode = .dgram });
            defer other.close(io);
            try other.send(io, &at(world, 5001), "\x00 no packet of QUIC's");
            try expect.failure(error.SocketFailed, members[1].accept(server_io));
            try io.sleep(.fromSeconds(5), .awake);
            try std.testing.expect(there.ending(server_io) != null);
            try expect.equal(@as(u16, 5001), there.localAddress(server_io).getPort());
            // Whoever binds the port has it, so the socket is closed.
            const next = try at(world, 5001).bind(server_io, .{ .mode = .dgram });
            next.close(server_io);
            try expect.failure(error.NetworkDown, members[1].sendForeign(server_io, &at(world, 5009), "\x00 no packet of QUIC's"));
            // A client whose id names that endpoint is met by the other.
            const id: wire.ConnectionId = try .init("\x01abcdefg");
            const hello: Hello = try .to(&id, "");
            try other.send(io, &at(world, 5000), &hello.bytes);
            const incoming = try members[0].accept(server_io);
            defer incoming.ignore(server_io);
            try std.testing.expect(incoming.link.arrival.?.destination.eql(&id));
        }
    }.body);
}

fn acceptOne(io: Io, world: *World, member: Endpoint) anyerror!Connection {
    const incoming = try member.accept(io);
    return incoming.accept(io, world.accepting());
}

test "a group that cannot be made leaves nothing behind, and the program its sockets" {
    const Case = struct {
        fn make(allocator: std.mem.Allocator, io: Io, given: []const options_of.Given) !void {
            const group = try Group.adopt(allocator, io, given, 3, .{ .is_serving = true, .receive_batch = 1, .send_batch = 1 });
            group.deinit(io);
            // It was the group's, and is closed now.
            return error.Made;
        }
    };
    try play(.{}, struct {
        fn body(_: Io, world: *World, _: Endpoint, _: *Forwarder) anyerror!void {
            const io = world.server.io();
            const socket = try at(world, 5000).bind(io, .{ .mode = .dgram });
            // Each allocation fails once, until none does.
            for (0..500) |index| {
                var failing: std.testing.FailingAllocator = .init(gpa, .{ .fail_index = index });
                Case.make(failing.allocator(), io, &.{.{ .socket = socket }}) catch |err| switch (err) {
                    error.OutOfMemory => {
                        // It is open still.
                        try socket.send(io, &at(world, 5009), "here");
                        continue;
                    },
                    error.Made => return,
                    else => |other| return other,
                };
            }
            return error.NeverMade;
        }
    }.body);
}
