//! The interop runner's cases between two of our own endpoints, over the forwarder that stands for its network. Each name
//! ends in the runner's word for the case.
const std = @import("std");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const wire = @import("../wire.zig");
const World = @import("../testing/World.zig");
const Forwarder = @import("../testing/Forwarder.zig");
const Endpoint = @import("Endpoint.zig");
const clock = @import("clock.zig");
const inlet = @import("inlet.zig");
const Io = std.Io;

fn play(setup: World.Setup, comptime body: anytype) !void {
    var world: World = undefined;
    try world.init(setup);
    defer world.deinit();
    try world.play(body);
}

/// One connection that fetches these many bytes at once, each on its own stream.
fn fetchAll(comptime sizes: []const u64) fn (Io, *World, Endpoint, *Forwarder) anyerror!void {
    return struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer connection.deinit(io);
            var results: [sizes.len]anyerror!void = @splat({});
            {
                var group: Io.Group = .init;
                defer group.cancel(io);
                for (sizes, &results) |size, *result| try group.concurrent(io, fetchInto, .{ io, connection, size, result });
                try group.await(io);
            }
            for (results) |result| try result;
            if (world.setup.suites) |suites| try expect.equal(suites[0], connection.info(io).suite);
            try connection.finish(io, 0, "", .literal("5s"));
        }
    }.body;
}

fn fetchInto(io: Io, connection: @import("Connection.zig"), size: u64, result: *anyerror!void) Io.Cancelable!void {
    result.* = World.fetch(io, connection, size);
}

const files = [_]u64{ 100 * 1024, 200 * 1024, 300 * 1024 };

test "a connection is made and carries a file: handshake" {
    try play(.{}, fetchAll(&.{1024}));
}

test "three files come at once: transfer" {
    try play(.{}, fetchAll(&files));
}

test "a hundred and fifty streams, more than may be open at once: multiplexing" {
    try play(.{}, fetchAll(&(@as([150]u64, @splat(32)))));
}

test "a round trip of a second and a half: longrtt" {
    try play(.{ .weather = .{ .delay = .literal("750ms") } }, fetchAll(&.{1024}));
}

test "the cipher the client asks for: chacha20" {
    try play(.{ .suites = &.{.chacha20_poly1305_sha256} }, fetchAll(&files));
}

test "every client proves its address: retry" {
    try play(.{ .asks_retry = true }, fetchAll(&files));
}

test "over IPv6: ipv6" {
    try play(.{ .is_ip6 = true }, fetchAll(&files));
}

test "a line with loss, for the handshake and the files: transferloss" {
    for (1..4) |seed| try play(.{ .seed = seed, .weather = .{ .lost = 2 } }, fetchAll(&files));
}

test "a line that changes bytes: transfercorruption" {
    for (1..4) |seed| try play(.{ .seed = seed, .weather = .{ .damaged = 2 } }, fetchAll(&files));
}

/// Connections one after another, each for a small file.
fn many(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
    for (0..10) |_| {
        var options = world.connecting();
        options.handshake.timeout = .literal("60s");
        options.tuning.idle = .literal("60s");
        const connection = try endpoint.connect(io, &world.middle_address, options);
        defer connection.deinit(io);
        try World.fetch(io, connection, 1024);
    }
}

test "handshakes on a line that loses three in ten: handshakeloss" {
    try play(.{ .weather = .{ .lost = 30 } }, many);
}

test "handshakes on a line that changes three in ten: handshakecorruption" {
    try play(.{ .weather = .{ .damaged = 30 } }, many);
}

test "the line is dead for two seconds and the file still comes: blackhole" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, forwarder: *Forwarder) anyerror!void {
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer connection.deinit(io);
            var result: anyerror!void = {};
            var group: Io.Group = .init;
            defer group.cancel(io);
            try group.concurrent(io, fetchInto, .{ io, connection, 2 * 1024 * 1024, &result });
            try io.sleep(.fromMilliseconds(500), .awake);
            forwarder.turn(world.middle.io(), .{ .is_dark = true });
            try io.sleep(.fromSeconds(2), .awake);
            forwarder.turn(world.middle.io(), .{});
            try group.await(io);
            try result;
        }
    }.body);
}

test "keys change while a file comes: keyupdate" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer connection.deinit(io);
            try connection.confirmed(io);
            for (0..3) |_| {
                connection.updateKeys(io);
                try World.fetch(io, connection, 100 * 1024);
            }
        }
    }.body);
}

test "a client that begins in version 1 goes over to version 2, as its server likes that better: v2" {
    for (1..4) |seed| try play(.{ .seed = seed, .weather = .{ .lost = 2 }, .server = .{ .is_serving = true, .versions = .{ .items = .{ .v2, .v1 }, .len = 2 } } }, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer connection.deinit(io);
            for (files) |size| try World.fetch(io, connection, size);
            try expect.equal(wire.SpokenVersion.v2, connection.version(io));
        }
    }.body);
}

test "a version nobody has is answered with those there are: versionnegotiation" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, _: Endpoint, _: *Forwarder) anyerror!void {
            const socket = try world.client_address.bind(io, .{ .mode = .dgram });
            defer socket.close(io);
            var hello: [1200]u8 = @splat(0);
            hello[0..14].* = "\xc0\x1a\x2a\x3a\x4a\x08original".*;
            try socket.send(io, &world.middle_address, hello[0..]);
            var messages: [1]Io.net.IncomingMessage = undefined;
            var buffer: [2048]u8 = undefined;
            _, const count = try inlet.receive(io, &socket, &messages, &.{}, &buffer);
            try expect.equal(@as(usize, 1), count);
            const long = (try wire.invariant.parse(messages[0].data)).long;
            try expect.equal(wire.Version.negotiation, long.version);
            try expect.equalSlices(u8, "original", long.source);
            try expect.equalSlices(u8, "\x00\x00\x00\x01\x6b\x33\x43\xcf", long.rest);
        }
    }.body);
}

test "a file fills the line it has: goodput" {
    try play(.{}, struct {
        fn body(io: Io, world: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
            const connection = try endpoint.connect(io, &world.middle_address, world.connecting());
            defer connection.deinit(io);
            const size = 5 * 1024 * 1024;
            const from = clock.now(io);
            try World.fetch(io, connection, size);
            const seconds = from.saturatingDurationTo(clock.now(io)).toSeconds(f64);
            // The line alone takes 4.2 s. Slow start and what is lost where the row overflows take their part.
            try std.testing.expect(size / seconds > 0.6 * 1_250_000.0);
        }
    }.body);
}
