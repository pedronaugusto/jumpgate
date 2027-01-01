//! Versions 1 and 2 of QUIC between real endpoints on shakedown's network: which one a connection goes on in, and what a
//! client brings back in which.
const std = @import("std");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const cloak = @import("cloak");
const wire = @import("../wire.zig");
const World = @import("../testing/World.zig");
const Forwarder = @import("../testing/Forwarder.zig");
const Log = @import("../testing/Log.zig");
const Trace = @import("../qlog/Trace.zig");
const Connection = @import("Connection.zig");
const Endpoint = @import("Endpoint.zig");
const Tokens = @import("Tokens.zig");
const options_of = @import("options.zig");
const Io = std.Io;
const IpAddress = Io.net.IpAddress;
const Spoken = wire.SpokenVersion;

const gpa = std.testing.allocator;

fn play(setup: World.Setup, comptime body: anytype) !void {
    var world: World = undefined;
    try world.init(setup);
    defer world.deinit();
    try world.play(body);
}

/// A server that speaks these, the first best.
fn serving(versions: []const Spoken) !options_of.Options {
    return .{ .is_serving = true, .versions = try .init(versions) };
}

/// Connects as a client that speaks `versions`, uses the connection, and expects it to have come to `wanted`. Returns
/// whether it went on with an earlier session.
fn visit(io: Io, endpoint: Endpoint, to: *const IpAddress, given: options_of.Connect, versions: []const Spoken, wanted: Spoken) !bool {
    var options = given;
    options.versions = try .init(versions);
    const connection = try endpoint.connect(io, to, options);
    defer connection.deinit(io);
    try connection.confirmed(io);
    try World.fetch(io, connection, 10_000);
    try expect.equal(wanted, connection.version(io));
    return connection.info(io).resumed;
}

/// A client that speaks both, and begins in the version `wanted` is not.
fn comesTo(comptime wanted: Spoken) fn (Io, *World, Endpoint, *Forwarder) anyerror!void {
    return struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            var failure: options_of.Failure = .{};
            defer failure.deinit(gpa);
            var options = world.connecting();
            options.handshake.failure = &failure;
            const order: [2]Spoken = if (wanted == .v1) .{ .v2, .v1 } else .{ .v1, .v2 };
            for (0..3) |_| _ = try visit(io, endpoint, &world.middle_address, options, &order, wanted);
            // Whatever became of a first attempt, the connection was made.
            try std.testing.expect(failure.ending == null);
        }
    }.body;
}

test "both ends come to the version the server likes better, on a line that loses packets" {
    for (1..4) |seed| {
        const weather: Forwarder.Weather = .{ .lost = 15 };
        try play(.{ .seed = seed, .weather = weather, .server = try serving(&.{ .v2, .v1 }) }, comesTo(.v2));
        try play(.{ .seed = seed, .weather = weather, .server = try serving(&.{ .v1, .v2 }) }, comesTo(.v1));
    }
}

test "a client whose server does not speak its first version connects in the other, on a line that loses packets" {
    for (1..4) |seed| {
        for ([_]bool{ false, true }) |asks_retry| {
            const weather: Forwarder.Weather = .{ .lost = 15 };
            try play(.{ .seed = seed, .weather = weather, .asks_retry = asks_retry, .server = try serving(&.{.v2}) }, comesTo(.v2));
            try play(.{ .seed = seed, .weather = weather, .asks_retry = asks_retry, .server = try serving(&.{.v1}) }, comesTo(.v1));
        }
    }
}

test "a client that has no version in common with the server hears so at once, and one without any is not made" {
    try play(.{ .server = try serving(&.{.v2}) }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            var failure: options_of.Failure = .{};
            defer failure.deinit(gpa);
            var options = world.connecting();
            options.handshake.failure = &failure;
            options.versions = try .init(&.{.v1});
            const before = Endpoint.now(io);
            try expect.failure(error.HandshakeFailed, endpoint.connect(io, &world.middle_address, options));
            try std.testing.expect(failure.ending.? == .no_common_version);
            // One round trip is 30 ms.
            try std.testing.expect(before.saturatingDurationTo(Endpoint.now(io)).toSeconds(f64) < 0.055);
            options.versions = .{};
            try expect.failure(error.InvalidOptions, endpoint.connect(io, &world.middle_address, options));
        }
    }.body);
}

test "a second attempt has what the first one left of the handshake's time" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            var at = world.server_address;
            at.setPort(5000);
            // It answers with its versions by itself, and nobody takes the client that comes then.
            const server = try Endpoint.bind(gpa, server_io, &at, try serving(&.{.v2}));
            defer server.deinit(server_io);
            forwarder.lead(world.middle.io(), &at);
            var options = world.connecting();
            options.handshake.timeout = .literal("2s");
            const before = Endpoint.now(io);
            try expect.failure(error.HandshakeTimedOut, endpoint.connect(io, &world.middle_address, options));
            const seconds = before.saturatingDurationTo(Endpoint.now(io)).toSeconds(f64);
            // The list took 30 ms to come.
            try std.testing.expect(seconds > 1.99 and seconds < 2.015);
        }
    }.body);
}

test "a token lets a client in at once in the version it was given in, and no other" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const server_io = world.server.io();
            var at = world.server_address;
            at.setPort(5000);
            const server = try Endpoint.bind(gpa, server_io, &at, .{ .is_serving = true, .limits = .{ .unproven = 0 } });
            defer server.deinit(server_io);
            var task = try server_io.concurrent(World.serve, .{ world, server_io, server });
            defer task.cancel(server_io) catch |err| std.log.debug("the server's task ended: {t}", .{err});
            var tokens: Tokens = try .init(gpa, .{});
            defer tokens.deinit(gpa);
            var options = world.connecting();
            options.tokens = &tokens;
            // Each version has its own word to give before it knows the client.
            for ([_]Spoken{ .v1, .v2 }, 1..) |version, count| {
                const before = server.census(server_io).strangers.retried;
                _ = try visit(io, endpoint, &at, options, &.{version}, version);
                try std.testing.expect(server.census(server_io).strangers.retried > before);
                try expect.equal(count, tokens.count(io));
            }
            const asked = server.census(server_io).strangers.retried;
            for ([_]Spoken{ .v1, .v2 }) |version| _ = try visit(io, endpoint, &at, options, &.{version}, version);
            try expect.equal(asked, server.census(server_io).strangers.retried);
            // A connection that went over from 2 to 1 was given one for 1.
            _ = try visit(io, endpoint, &at, options, &.{ .v2, .v1 }, .v1);
            try expect.equal(asked, server.census(server_io).strangers.retried);
            var room: [Tokens.max_len]u8 = undefined;
            try std.testing.expect(tokens.take(io, &at, .v2, &room) == null);
            for (0..2) |_| try std.testing.expect(tokens.take(io, &at, .v1, &room) != null);
        }
    }.body);
}

test "a player who comes back goes on with a session of the version it begins in, and no other" {
    var cache: cloak.tls.SessionCache = try .init(gpa, .{});
    defer cache.deinit();
    var keys: cloak.tls.TicketKeys = try .init(gpa, .{});
    defer keys.deinit();
    var keys_v2: cloak.tls.TicketKeys = try .init(gpa, .{});
    defer keys_v2.deinit();
    try play(.{ .cache = &cache, .tickets = &keys, .tickets_v2 = &keys_v2 }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            for ([_]*cloak.tls.TicketKeys{ world.setup.tickets.?, world.setup.tickets_v2.? }, [_]u8{ 0x3c, 0x4d }) |ring, byte| {
                const material: [32]u8 = @splat(byte);
                try ring.rotate(&material, Io.Clock.real.now(io));
            }
            for ([_]Spoken{ .v1, .v2 }) |version| {
                for ([_]bool{ false, true }) |is_back| {
                    try expect.equal(is_back, try visit(io, endpoint, &world.middle_address, world.connecting(), &.{version}, version));
                    try io.sleep(.fromSeconds(20), .awake);
                }
            }
        }
    }.body);
}

test "early data in a version the server gave up ends with the server's own, and a client that waits gets in" {
    var cache: cloak.tls.SessionCache = try .init(gpa, .{});
    defer cache.deinit();
    var keys: cloak.tls.TicketKeys = try .init(gpa, .{});
    defer keys.deinit();
    const seed: [32]u8 = @splat(7);
    var guard: cloak.tls.quic.ReplayGuard = try .init(gpa, .{ .max_entries = .fromRaw(64) }, &seed, .fromNanoseconds(0));
    defer guard.deinit();
    try play(.{ .cache = &cache, .tickets = &keys, .is_early = true, .early = .{ .guard = &guard, .takes_unproven = true } }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            const material: [32]u8 = @splat(0x3c);
            try world.setup.tickets.?.rotate(&material, Io.Clock.real.now(io));
            _ = try visit(io, endpoint, &world.middle_address, world.connecting(), &.{.v1}, .v1);
            try io.sleep(.fromSeconds(20), .awake);
            const server_io = world.server.io();
            var at = world.server_address;
            at.setPort(5000);
            const server = try Endpoint.bind(gpa, server_io, &at, try serving(&.{.v2}));
            defer server.deinit(server_io);
            var task = try server_io.concurrent(World.serve, .{ world, server_io, server });
            defer task.cancel(server_io) catch |err| std.log.debug("the server's task ended: {t}", .{err});
            forwarder.lead(world.middle.io(), &at);
            const memory = try gpa.alloc(u8, 256 * 1024);
            defer gpa.free(memory);
            var trace: Trace = try .init(memory, .{});
            {
                var traced = world.connecting();
                traced.tuning.qlog = &trace;
                const connection: Connection = try endpoint.connect(io, &world.middle_address, traced);
                defer connection.deinit(io);
                try expect.equal(.going, connection.early(io));
                try expect.failure(error.ConnectionClosed, connection.confirmed(io));
                try std.testing.expect(connection.ending(io).? == .other_version);
                try expect.equal(Spoken.v2, connection.ending(io).?.other_version);
            }
            // No second attempt has the trace, so this is its end.
            var out: Io.Writer.Allocating = .init(gpa);
            defer out.deinit();
            try trace.follow(io, &out.writer, .literal("20ms"));
            var log: Log = try .read(out.written());
            defer log.deinit();
            try log.check();
            try Log.expectText(try log.first("quic:connection_closed"), "trigger", "version_mismatch");
            _ = try log.with("quic:connection_state_updated", "new", "closed");
            var options = world.connecting();
            options.early = false;
            try expect.equal(false, try visit(io, endpoint, &world.middle_address, options, &.{ .v1, .v2 }, .v2));
        }
    }.body);
}
