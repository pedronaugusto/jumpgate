//! What becomes of connections where the system does not take their datagrams, on shakedown's network.
const std = @import("std");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const time = @import("../connection/time.zig");
const World = @import("../testing/World.zig");
const Forwarder = @import("../testing/Forwarder.zig");
const Connection = @import("Connection.zig");
const Endpoint = @import("Endpoint.zig");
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

fn millisecondsSince(from: time.Instant, io: Io) f64 {
    return from.saturatingDurationTo(Endpoint.now(io)).toSeconds(f64) * 1000;
}

fn connectTo(io: Io, world: *World, endpoint: Endpoint, address: *const IpAddress) anyerror!Connection {
    return endpoint.connect(io, address, world.connecting());
}

fn acceptOne(io: Io, world: *World, endpoint: Endpoint) anyerror!Connection {
    const incoming = try endpoint.accept(io);
    return incoming.accept(io, world.accepting());
}

/// Lets go of what a task made, if it did.
fn give(io: Io, future: *Io.Future(anyerror!Connection)) void {
    if (future.cancel(io)) |connection| connection.deinit(io) else |err| std.log.debug("not made: {t}", .{err});
}

/// Tries two addresses the system has no way to, one after the other, and then one it has.
fn goOn(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
    var failure: options_of.Failure = .{};
    defer failure.deinit(gpa);
    var options = world.connecting();
    options.handshake.failure = &failure;
    const from = Endpoint.now(io);
    World.mark(io);
    for ([_]*const IpAddress{ &world.middle_address, &world.server_address }) |address| {
        try expect.failure(error.NetworkUnreachable, endpoint.connect(io, address, options));
        try std.testing.expect(failure.ending.? == .no_route);
    }
    try std.testing.expect(millisecondsSince(from, io) < 5);
    World.mark(io);
    try io.sleep(.fromMilliseconds(1), .awake);
    // It has nobody to say anything to, so nothing of it stays.
    try expect.equal(@as(u32, 0), endpoint.census(io).connections);
    const connection = try endpoint.connect(io, &world.server_address, options);
    defer connection.deinit(io);
    try World.fetch(io, connection, 10_000);
}

test "a client hears at once that the system has no way to a server, and goes on to the next address" {
    const refusals = .{ error.NetworkUnreachable, error.HostUnreachable, error.AccessDenied, error.AddressFamilyUnsupported };
    inline for (refusals) |refusal| {
        try play(.{ .faults = World.refusing(refusal) }, goOn);
    }
    try play(.{ .is_ip6 = true, .faults = World.refusing(error.NetworkUnreachable) }, goOn);
}

fn connectAnyway(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
    World.mark(io);
    const connection = try endpoint.connect(io, &world.server_address, world.connecting());
    defer connection.deinit(io);
    try std.testing.expect(connection.ending(io) == null);
    try World.fetch(io, connection, 10_000);
    try std.testing.expect(endpoint.census(io).refused <= 2);
}

test "a refusal that passes costs a client a datagram and not its connection" {
    // Its first words are two datagrams: the second one goes.
    try play(.{ .faults = World.refusingSome(error.NetworkUnreachable, 1) }, connectAnyway);
    // These are not about where it goes. The last is ICMP's word about a port, which anybody can send.
    inline for (.{ error.SystemResources, error.NetworkDown, error.ConnectionRefused }) |refusal| {
        try play(.{ .faults = World.refusingSome(refusal, 2) }, connectAnyway);
    }
}

test "a client whose first words went goes on though the system has no way when it repeats them" {
    try play(.{ .faults = World.refusingSome(error.NetworkUnreachable, 2) }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            const middle_io = world.middle.io();
            // They are lost on the way, so nothing is heard of the server.
            forwarder.turn(middle_io, .{ .is_dark = true });
            var connecting = try io.concurrent(connectTo, .{ io, world, endpoint, &world.middle_address });
            defer give(io, &connecting);
            try io.sleep(.fromMilliseconds(500), .awake);
            World.mark(io);
            forwarder.turn(middle_io, .{});
            const connection = try connecting.await(io);
            try expect.equal(@as(u64, 2), endpoint.census(io).refused);
            try World.fetch(io, connection, 10_000);
        }
    }.body);
}

test "connections whose way is gone for a second go on, a client's and a server's" {
    try play(.{ .faults = World.refusing(error.NetworkUnreachable) }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            var at = world.server_address;
            at.setPort(5000);
            const server = try Endpoint.bind(gpa, server_io, &at, .{ .is_serving = true });
            defer server.deinit(server_io);
            var accepting = try server_io.concurrent(acceptOne, .{ server_io, world, server });
            defer give(server_io, &accepting);
            const connection = try connectTo(io, world, endpoint, &at);
            defer connection.deinit(io);
            const there = try accepting.await(server_io);
            try connection.confirmed(io);
            try there.confirmed(server_io);
            World.mark(io);
            for (0..20) |_| {
                try connection.sendDatagram(io, "lost", .{});
                try there.sendDatagram(server_io, "lost", .{});
                try io.sleep(.fromMilliseconds(50), .awake);
            }
            World.mark(io);
            try std.testing.expect(endpoint.census(io).refused > 0 and server.census(server_io).refused > 0);
            try std.testing.expect(connection.ending(io) == null and there.ending(server_io) == null);
            try connection.sendDatagram(io, "here again", .{});
            try there.sendDatagram(server_io, "here again", .{});
            var buffer: [64]u8 = undefined;
            while (!std.mem.eql(u8, (try connection.receiveDatagram(io, &buffer)).bytes, "here again")) {}
            while (!std.mem.eql(u8, (try there.receiveDatagram(server_io, &buffer)).bytes, "here again")) {}
        }
    }.body);
}

test "an address the system lets nothing go to takes nothing from the connections beside it" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            // A socket that was not set up for it may not send to everybody.
            const everybody: IpAddress = .{ .ip4 = .{ .bytes = @splat(255), .port = 4433 } };
            var tries: [8]Io.Future(anyerror!Connection) = undefined;
            var begun: usize = 0;
            defer for (tries[0..begun]) |*other| give(io, other);
            for (&tries, 0..) |*one, i| {
                const address = if (i % 2 == 0) &everybody else &world.server_address;
                one.* = try io.concurrent(connectTo, .{ io, world, endpoint, address });
                begun += 1;
            }
            for (&tries, 0..) |*one, i| {
                if (i % 2 == 0) {
                    try expect.failure(error.NetworkUnreachable, one.await(io));
                } else try World.fetch(io, try one.await(io), 10_000);
            }
            try expect.equal(@as(u32, 4), endpoint.census(io).connections);
        }
    }.body);
}
