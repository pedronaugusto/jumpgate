//! Endpoints whose server hands its clients from the address they came to over to another, on shakedown's network.
const std = @import("std");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const World = @import("../testing/World.zig");
const Forwarder = @import("../testing/Forwarder.zig");
const Connection = @import("Connection.zig");
const Endpoint = @import("Endpoint.zig");
const Group = @import("Group.zig");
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

/// A group of two with a socket each, at ports 5000 and 5001: the simulation gives a port to one socket alone.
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

/// How a client connects that goes where its server asks it to.
fn willing(world: *World) options_of.Connect {
    var options = world.connecting();
    options.tuning.goes_to_preferred = true;
    return options;
}

/// A server at port 5000 that has not been told of another address yet.
const Host = struct {
    io: Io,
    endpoint: Endpoint,
    serving: Io.Group,
    address: IpAddress,

    fn init(host: *Host, world: *World) !void {
        host.* = .{ .io = world.server.io(), .endpoint = undefined, .serving = .init, .address = at(world, 5000) };
        host.endpoint = try .bind(gpa, host.io, &host.address, .{ .is_serving = true });
        errdefer host.endpoint.deinit(host.io);
        try host.serving.concurrent(host.io, World.serve, .{ world, host.io, host.endpoint });
    }

    fn deinit(host: *Host) void {
        host.serving.cancel(host.io);
        host.endpoint.deinit(host.io);
        host.* = undefined;
    }

    fn prefer(host: *const Host, address: IpAddress) !IpAddress {
        return host.endpoint.prefer(host.io, .{ .own = .{ .address = address } });
    }
};

/// Waits for the first move of a connection, two seconds at most.
fn moved(io: Io, connection: Connection) !Connection.Moves {
    _ = try connection.wait(io, &.{.{ .moved = 0 }}, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } });
    return connection.moves(io);
}

/// How many sockets an endpoint has.
fn countDoors(io: Io, endpoint: Endpoint) usize {
    var guard = endpoint.hub.table.acquireUncancelable(io);
    defer guard.deinit(io);
    return guard.value().intakes.len();
}

test "a match goes over from the address everybody comes to to the one of its own, and no client is asked twice" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            var host: Host = undefined;
            try host.init(world);
            defer host.deinit();
            // Port 0: any that is free.
            const own = try host.prefer(at(world, 0));
            try std.testing.expect(own.getPort() != 0 and own.getPort() != 5000);
            const connection = try endpoint.connect(io, &host.address, willing(world));
            defer connection.deinit(io);
            const moves = try moved(io, connection);
            try expect.equal(@as(u32, 1), moves.count);
            try std.testing.expect(moves.last.?.peer_before.eql(&host.address) and moves.last.?.peer.eql(&own));
            try std.testing.expect(moves.last.?.local_before.eql(&moves.last.?.local));
            try World.fetch(io, connection, 100_000);
            try connection.sendDatagram(io, "still here", .{});
            var buffer: [64]u8 = undefined;
            try expect.equalSlices(u8, "still here", (try connection.receiveDatagram(io, &buffer)).bytes);
            try expect.equal(@as(u32, 1), world.served);
            // One that comes there by itself is met, and stays.
            const direct = try endpoint.connect(io, &own, willing(world));
            defer direct.deinit(io);
            try World.fetch(io, direct, 100_000);
            try expect.equal(@as(u32, 0), direct.moves(io).count);
            try expect.equal(@as(u32, 2), world.served);
        }
    }.body);
}

test "a client that was not told to go plays on where it came to" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            var host: Host = undefined;
            try host.init(world);
            defer host.deinit();
            _ = try host.prefer(at(world, 5001));
            const connection = try endpoint.connect(io, &host.address, world.connecting());
            defer connection.deinit(io);
            try connection.confirmed(io);
            try io.sleep(.fromSeconds(1), .awake);
            try World.fetch(io, connection, 100_000);
            try expect.equal(@as(u32, 0), connection.moves(io).count);
        }
    }.body);
}

test "a server may prefer one address after another, and each stays for as long as a client has it" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            var host: Host = undefined;
            try host.init(world);
            defer host.deinit();
            const first = try host.prefer(at(world, 5001));
            const one = try endpoint.connect(io, &host.address, willing(world));
            var is_there = true;
            defer if (is_there) one.deinit(io);
            try std.testing.expect((try moved(io, one)).last.?.peer.eql(&first));
            const next = try host.prefer(at(world, 5002));
            const other = try endpoint.connect(io, &host.address, willing(world));
            defer other.deinit(io);
            try std.testing.expect((try moved(io, other)).last.?.peer.eql(&next));
            try World.fetch(io, one, 10_000);
            try World.fetch(io, other, 10_000);
            try expect.equal(@as(usize, 3), countDoors(host.io, host.endpoint));
            one.deinit(io);
            is_there = false;
            // It says to its peer for three probe timeouts that it is over.
            try io.sleep(.fromSeconds(5), .awake);
            try World.fetch(io, other, 10_000);
            try expect.equal(@as(usize, 2), countDoors(host.io, host.endpoint));
        }
    }.body);
}

test "what clients could not be told is refused, and leaves no socket" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            var host: Host = undefined;
            try host.init(world);
            defer host.deinit();
            const free: IpAddress = .{ .ip4 = .unspecified(5001) };
            try expect.failure(error.InvalidAddress, host.prefer(free));
            try expect.failure(error.InvalidAddress, host.endpoint.prefer(host.io, .{
                .own = .{ .address = at(world, 5001) },
                .ip4 = .{ .bytes = .{ 192, 0, 2, 1 }, .port = 0 },
            }));
            try expect.failure(error.AddressFamilyUnsupported, host.prefer(.{ .ip6 = .loopback(5001) }));
            const socket = try at(world, 5001).bind(host.io, .{ .mode = .dgram });
            try expect.failure(error.InvalidAddress, host.endpoint.prefer(host.io, .{
                .own = .{ .socket = .{ .socket = socket } },
                .ip6 = .{ .bytes = @splat(0), .port = 5001 },
            }));
            try expect.equal(@as(usize, 1), countDoors(host.io, host.endpoint));
            // It was closed: the port is free. A server on every address says where it is reached.
            const own = try host.endpoint.prefer(host.io, .{ .own = .{ .address = free }, .ip4 = at(world, 5001).ip4 });
            try expect.equal(@as(u16, 5001), own.getPort());
            const connection = try endpoint.connect(io, &host.address, willing(world));
            defer connection.deinit(io);
            try std.testing.expect((try moved(io, connection)).last.?.peer.eql(&at(world, 5001)));
        }
    }.body);
}

test "matches go on at their own address though the socket clients come to fails, and the server says that it did" {
    try play(.{ .faults = &.{
        .{ .at = .{ .nth = .{ .call = .random, .n = 1 } }, .fault = .{ .delay = .zero } },
        .{ .at = .{ .nth = .{ .call = .net_receive, .n = 1, .after = 0 } }, .fault = .{ .fail = error.SocketUnconnected } },
    } }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            const address = at(world, 5000);
            const server = try Endpoint.bind(gpa, server_io, &address, .{ .is_serving = true });
            defer server.deinit(server_io);
            const own = try server.prefer(server_io, .{ .own = .{ .address = at(world, 5001) } });
            var accepting = try server_io.concurrent(acceptOne, .{ server_io, world, server });
            const here = endpoint.connect(io, &address, willing(world)) catch |err| {
                if (accepting.cancel(server_io)) |there| there.deinit(server_io) else |other| std.log.debug("nobody came: {t}", .{other});
                return err;
            };
            defer here.deinit(io);
            const there = try accepting.await(server_io);
            defer there.deinit(server_io);
            try std.testing.expect((try moved(io, here)).last.?.peer.eql(&own));
            // Until nothing is under way any more. The next that receives is the first socket's task, once it had this.
            try io.sleep(.fromSeconds(5), .awake);
            var marker: [1]u8 = undefined;
            io.random(&marker);
            const other = try world.client_address.bind(io, .{ .mode = .dgram });
            defer other.close(io);
            try other.send(io, &address, "\x00 no packet of QUIC's");
            try expect.failure(error.SocketFailed, server.accept(server_io));
            try here.sendDatagram(io, "play on", .{});
            var buffer: [64]u8 = undefined;
            try expect.equalSlices(u8, "play on", (try there.receiveDatagram(server_io, &buffer)).bytes);
            try there.sendDatagram(server_io, "so do we", .{});
            try expect.equalSlices(u8, "so do we", (try here.receiveDatagram(io, &buffer)).bytes);
        }
    }.body);
}

fn acceptOne(io: Io, world: *World, server: Endpoint) anyerror!Connection {
    const incoming = try server.accept(io);
    return incoming.accept(io, world.accepting());
}

test "a member of a group is found by its connection's packets at the address it prefers, whoever receives them" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            const group = try takeTwo(world);
            defer group.deinit(server_io);
            const members = group.endpoints();
            // Clients of the second are sent to where the first receives, as the system may do with a port both have.
            _ = try members[0].prefer(server_io, .{ .own = .{ .address = at(world, 5010) } });
            _ = try members[1].prefer(server_io, .{ .own = .{ .address = at(world, 5011) }, .ip4 = at(world, 5010).ip4 });
            var serving: Io.Group = .init;
            defer serving.cancel(server_io);
            for (members) |member| try serving.concurrent(server_io, World.serve, .{ world, server_io, member });
            const connection = try endpoint.connect(io, &at(world, 5001), world.connecting());
            defer connection.deinit(io);
            try World.fetch(io, connection, 10_000);
            // The client asks at the first's. The answer comes from the second's, which is another port here: it stays.
            const asking = try endpoint.connect(io, &at(world, 5001), willing(world));
            defer asking.deinit(io);
            try io.sleep(.fromSeconds(1), .awake);
            try expect.equal(@as(u32, 0), members[0].census(server_io).connections);
            try expect.equal(@as(u32, 2), members[1].census(server_io).connections);
            try expect.equal(@as(u32, 0), asking.moves(io).count);
            try std.testing.expect(hasHeardAtPreferred(server_io, members[1]));
            try World.fetch(io, asking, 10_000);
        }
    }.body);
}

test "two members of a group prefer one address that both are reached at, and each keeps its clients there" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            const middle_io = world.middle.io();
            // The address both have. The simulation gives a port to one socket alone, so this brings what comes there to one
            // of theirs, as a system does with a port that is shared, and their answers go out by it.
            var shared = world.middle_address;
            shared.setPort(4434);
            var port: Forwarder = undefined;
            try port.start(gpa, middle_io, &shared, &at(world, 5010), .{}, 1);
            defer port.stop(middle_io);
            const group = try takeTwo(world);
            defer group.deinit(server_io);
            const members = group.endpoints();
            for (members, 0..) |member, i| {
                _ = try member.prefer(server_io, .{
                    .own = .{ .address = at(world, @intCast(5010 + i)) }, // safe: 5011 at most
                    .ip4 = shared.ip4,
                });
            }
            var serving: Io.Group = .init;
            defer serving.cancel(server_io);
            for (members) |member| try serving.concurrent(server_io, World.serve, .{ world, server_io, member });
            var connections: [2]Connection = undefined;
            var begun: usize = 0;
            defer for (connections[0..begun]) |connection| connection.deinit(io);
            for (&connections, 0..) |*connection, i| {
                connection.* = try endpoint.connect(io, &at(world, @intCast(5000 + i)), willing(world)); // safe: 5001 at most
                begun += 1;
                const moves = try moved(io, connection.*);
                try expect.equal(@as(u32, 1), moves.count);
                try std.testing.expect(moves.last.?.peer.eql(&shared));
            }
            for (members) |member| try expect.equal(@as(u32, 1), member.census(server_io).connections);
            // Whichever of the two sockets the system gives the packets to.
            for ([_]u16{ 5011, 5010 }) |socket| {
                port.lead(middle_io, &at(world, socket));
                for (connections) |connection| try World.fetch(io, connection, 50_000);
            }
            for (members) |member| try expect.equal(@as(u32, 1), member.census(server_io).connections);
            for (connections) |connection| try expect.equal(@as(u32, 1), connection.moves(io).count);
        }
    }.body);
}

test "a match goes over to its own address over IPv6 too, and packets become as large there as that carries" {
    try play(.{ .is_ip6 = true, .abilities = .{ .is_unfragmented = true } }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            var host: Host = undefined;
            try host.init(world);
            defer host.deinit();
            const own = try host.prefer(at(world, 5001));
            try std.testing.expect(own == .ip6);
            const connection = try endpoint.connect(io, &host.address, willing(world));
            defer connection.deinit(io);
            const moves = try moved(io, connection);
            try expect.equal(@as(u32, 1), moves.count);
            try std.testing.expect(moves.last.?.peer.eql(&own));
            try World.fetch(io, connection, 100_000);
            try io.sleep(.fromSeconds(3), .awake);
            try expect.equal(@as(usize, 1452), connection.sending(io).packet);
            try connection.sendDatagram(io, "still here", .{});
            var buffer: [64]u8 = undefined;
            try expect.equalSlices(u8, "still here", (try connection.receiveDatagram(io, &buffer)).bytes);
            try expect.equal(@as(u32, 1), world.served);
        }
    }.body);
}

/// Whether the last connection of a server's has a path by its second socket: what came there was given to it as such.
fn hasHeardAtPreferred(io: Io, server: Endpoint) bool {
    var table = server.hub.table.acquireUncancelable(io);
    defer table.deinit(io);
    var core = table.value().links.last.?.core.acquireUncancelable(io);
    defer core.deinit(io);
    const tried = core.value().machine.?.state.tried orelse return false;
    return tried.way.number == 1;
}
