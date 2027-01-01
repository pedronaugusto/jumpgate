//! Whole endpoints whose connections are paced by BBR, on shakedown's simulated network.
const std = @import("std");
const shakedown = @import("shakedown");
const expect = shakedown.expect;
const World = @import("../testing/World.zig");
const Forwarder = @import("../testing/Forwarder.zig");
const Endpoint = @import("Endpoint.zig");
const Io = std.Io;

test "with BBR on both ends all arrives whole, over a line that is slow, loses packets and damages some" {
    for (1..5) |seed| {
        var world: World = undefined;
        try world.init(.{ .seed = seed, .weather = .{ .lost = 2, .damaged = 1 }, .tuning = .{ .controller = .bbr } });
        defer world.deinit();
        try world.play(struct {
            fn body(io: Io, its: *World, endpoint: Endpoint, _: *Forwarder) anyerror!void {
                const connection = try endpoint.connect(io, &its.middle_address, its.connecting());
                defer connection.deinit(io);
                try connection.confirmed(io);
                // The second begins with nothing in flight, and after the round trip is due to be measured anew.
                try World.fetch(io, connection, 1_000_000);
                try io.sleep(.fromMilliseconds(11_000), .awake);
                try World.fetch(io, connection, 1_000_000);
                try std.testing.expect(connection.sending(io).window >= 4 * 1200);
                try expect.equal(@as(u32, 1), its.served);
            }
        }.body);
    }
}
