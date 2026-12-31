//! Players who were here before, on shakedown's network: their programs and the server's end and begin again, and the
//! session goes on.
const std = @import("std");
const aegis = @import("aegis");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const cloak = @import("cloak");
const World = @import("../testing/World.zig");
const Forwarder = @import("../testing/Forwarder.zig");
const Endpoint = @import("Endpoint.zig");
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const SessionCache = cloak.tls.SessionCache;
const TicketKeys = cloak.tls.TicketKeys;

const gpa = std.testing.allocator;

/// What a server keeps over its restarts: 32 bytes of the system's randomness, here a test's.
const material: [32]u8 = @splat(0x3c);

/// A world whose client keeps its sessions and whose server gives tickets.
fn play(setup: World.Setup, comptime body: anytype) !void {
    var cache: SessionCache = try .init(gpa, .{});
    defer cache.deinit();
    var keys: TicketKeys = try .init(gpa, .{});
    defer keys.deinit();
    var given = setup;
    given.cache = &cache;
    given.tickets = &keys;
    var world: World = undefined;
    try world.init(given);
    defer world.deinit();
    try world.play(body);
}

fn wall(io: Io) Io.Timestamp {
    return Io.Clock.real.now(io);
}

/// Connects, uses the connection, and says whether the session was an earlier one's.
fn visit(io: Io, world: *World, endpoint: Endpoint, to: *const IpAddress) !bool {
    const connection = try endpoint.connect(io, to, world.connecting());
    defer connection.deinit(io);
    try connection.confirmed(io);
    try World.fetch(io, connection, 10_000);
    const info = connection.info(io);
    try std.testing.expect(info.peer_authenticated);
    try expect.equal(!info.resumed, info.peer_scheme != null);
    return info.resumed;
}

test "a player who comes back goes on with the session, also where the address is to be proven first" {
    for ([_]bool{ false, true }) |asks_retry| {
        try play(.{ .asks_retry = asks_retry, .weather = .{ .lost = 5 } }, struct {
            fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
                try world.setup.tickets.?.rotate(&material, wall(io));
                try expect.equal(false, try visit(io, world, endpoint, &world.middle_address));
                for (0..5) |_| {
                    try io.sleep(.fromSeconds(30), .awake);
                    try expect.equal(true, try visit(io, world, endpoint, &world.middle_address));
                }
            }
        }.body);
    }
}

test "a session goes on after the player's program and the server's have both ended and begun again" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, _: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            var at = world.server_address;
            at.setPort(5000);
            var saved: aegis.SecretBytes = try .init(gpa, 0);
            defer saved.deinit(gpa);
            for (0..3) |run| {
                // Nothing of the run before is there but the server's 32 bytes and the client's file.
                var keys: TicketKeys = try .init(gpa, .{});
                defer keys.deinit();
                try keys.rotate(&material, wall(server_io));
                var cache: SessionCache = try .init(gpa, .{});
                defer cache.deinit();
                if (run > 0) try cache.load(saved.expose(), wall(io), .{});
                world.setup.tickets = &keys;
                world.setup.cache = &cache;
                const server = try Endpoint.bind(gpa, server_io, &at, .{ .is_serving = true });
                defer server.deinit(server_io);
                var serving = try server_io.concurrent(World.serve, .{ world, server_io, server });
                defer serving.cancel(server_io) catch |err| std.log.debug("the server's task ended: {t}", .{err});
                const client = try Endpoint.bind(gpa, io, &world.client_address, .{});
                defer client.deinit(io);
                try expect.equal(run > 0, try visit(io, world, client, &at));
                const written = try cache.save(gpa, wall(io));
                saved.deinit(gpa);
                saved = written;
                try io.sleep(.fromSeconds(60), .awake);
            }
        }
    }.body);
}

test "many connections of one program at once each go on with a session of their own, as far as there are any" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            try world.setup.tickets.?.rotate(&material, wall(io));
            // Four tickets are kept for a server.
            for (0..3) |_| _ = try visit(io, world, endpoint, &world.middle_address);
            try expect.equal(@as(usize, 4), world.setup.cache.?.count());
            var visits: [6]Io.Future(anyerror!bool) = undefined;
            var begun: usize = 0;
            defer for (visits[0..begun]) |*other| {
                _ = other.cancel(io) catch false;
            };
            for (&visits) |*next| {
                next.* = try io.concurrent(visitAnyhow, .{ io, world, endpoint, &world.middle_address });
                begun += 1;
            }
            var resumed: usize = 0;
            for (&visits) |*next| resumed += @intFromBool(try next.await(io));
            try expect.equal(@as(usize, 4), resumed);
        }
    }.body);
}

fn visitAnyhow(io: Io, world: *World, endpoint: Endpoint, to: *const IpAddress) anyerror!bool {
    return visit(io, world, endpoint, to);
}
