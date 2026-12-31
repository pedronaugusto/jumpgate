//! A server that asks its client to go over to another address of its (RFC 9000 §9.6), and a client that does, or does not.
const std = @import("std");
const expect = @import("shakedown").expect;
const wire = @import("../wire.zig");
const Connection = @import("Connection.zig");
const LocalIds = @import("LocalIds.zig");
const Match = @import("../testing/Match.zig");
const Pair = @import("../testing/Pair.zig");
const PeerIds = @import("PeerIds.zig");
const Settings = @import("Options.zig").Settings;
const IpAddress = std.Io.net.IpAddress;
const Role = wire.Role;

const home = Pair.homes.get(.client);
const mobile: IpAddress = .{ .ip4 = .{ .bytes = .{ 198, 51, 100, 7 }, .port = 61_000 } };
/// The number of the id that comes with the address.
const second: PeerIds.Number = @fromBackingInt(1);

fn willing() Settings {
    var client = Pair.settings(1);
    client.goes_to_preferred = true;
    return client;
}

fn isAt(pair: *const Pair, server: *const IpAddress) bool {
    return pair.client.peerAddress().eql(server);
}

test "a client goes over to the address its server prefers, with the id for it, and the match does not pause" {
    var pair: Pair = undefined;
    try pair.init(.{ .gives_ids = true, .client = willing(), .preferred = Pair.at_desk });
    defer pair.deinit();
    try pair.handshake();
    var match: Match = .{};
    try match.play(&pair, 60);
    const client = &pair.client;
    try std.testing.expect(isAt(&pair, &Pair.desk));
    try expect.equal(@as(u8, 0), client.socketInUse());
    try expect.equal(@as(u8, 1), pair.server.socketInUse());
    try std.testing.expect(client.state.path.peer_id.? == second);
    try std.testing.expect(pair.server.state.path.local_id == @as(LocalIds.Number, @fromBackingInt(1)));
    // Those of the last 20 ms are under way.
    try std.testing.expect(match.came.get(.server) >= 58 and match.came.get(.client) >= 58);
    for (std.enums.values(Role)) |role| try std.testing.expect(match.pause.get(role).compare(.literal("40ms")) == .lt);
    // Each end hears of it once.
    const here = pair.heard(.client, .moved).?.moved;
    try std.testing.expect(here.from.address.eql(Pair.homes.getPtrConst(.server)) and here.to.address.eql(&Pair.desk));
    try std.testing.expect(here.from.via == 0 and here.to.via == 0);
    const there = pair.heard(.server, .moved).?.moved;
    try std.testing.expect(there.from.via == 0 and there.to.via == 1);
    try std.testing.expect(there.from.address.eql(&home) and there.to.address.eql(&home));
    try match.play(&pair, 300);
    try std.testing.expect(pair.heard(.client, .moved) == null and pair.heard(.server, .moved) == null);
    // The first address is left for good: its id is given up, and the server's socket there is not this connection's.
    try std.testing.expect(!pair.server.uses(0) and pair.server.uses(1));
    for (std.enums.values(Role)) |role| {
        try std.testing.expect(!pair.end(role).state.ids.has(.first));
        try expect.equal(@as(usize, PeerIds.max_ids), pair.end(role).state.ids.entries.len());
    }
}

test "both ends go on at the first address until the other is proven" {
    var pair: Pair = undefined;
    try pair.init(.{ .gives_ids = true, .client = willing(), .preferred = Pair.at_desk });
    defer pair.deinit();
    // Nobody goes there before the handshake is confirmed.
    while (!pair.client.state.is_confirmed) {
        try std.testing.expect(pair.client.state.tried == null);
        try pair.step();
    }
    while (pair.server.state.tried == null) try pair.step();
    try std.testing.expect(isAt(&pair, Pair.homes.getPtrConst(.server)));
    try expect.equal(@as(u8, 0), pair.server.socketInUse());
    // The server's answer came, and the client goes. The server follows its next packet, not its own proof.
    while (!isAt(&pair, &Pair.desk)) {
        try expect.equal(@as(u8, 0), pair.server.socketInUse());
        try pair.step();
    }
    try pair.pass(.literal("50ms"));
    try expect.equal(@as(u8, 1), pair.server.socketInUse());
}

test "a client that was not told to go stays, and has the id for any other way" {
    var pair: Pair = undefined;
    try pair.init(.{ .gives_ids = true, .preferred = Pair.at_desk });
    defer pair.deinit();
    pair.others[0] = mobile;
    try pair.handshake();
    var match: Match = .{};
    try match.play(&pair, 60);
    try std.testing.expect(isAt(&pair, Pair.homes.getPtrConst(.server)));
    try std.testing.expect(pair.client.state.ids.has(second));
    try pair.client.move(pair.now, &.{ .number = 1 }, .asked);
    try match.play(&pair, 60);
    try std.testing.expect(pair.server.peerAddress().eql(&mobile));
    try expect.equal(@as(u8, 0), pair.server.socketInUse());
    try std.testing.expect(pair.client.state.path.peer_id.? == second);
}

test "a client whose server does not answer at the address it prefers stays, and asks there no more" {
    var pair: Pair = undefined;
    try pair.init(.{ .gives_ids = true, .client = willing(), .preferred = Pair.at_desk });
    defer pair.deinit();
    pair.is_desk_dead = true;
    try pair.handshake();
    var match: Match = .{};
    try match.play(&pair, 300);
    try std.testing.expect(isAt(&pair, Pair.homes.getPtrConst(.server)));
    try std.testing.expect(match.came.get(.server) >= 298 and match.came.get(.client) >= 298);
    // Nobody asked for it, so nobody is told that it came to nothing.
    try std.testing.expect(pair.heard(.client, .stayed) == null);
    try std.testing.expect(pair.client.state.offer == null and pair.client.state.tried == null);
    try std.testing.expect(!pair.client.state.ids.has(second));
    pair.is_desk_dead = false;
    try match.play(&pair, 60);
    try std.testing.expect(isAt(&pair, Pair.homes.getPtrConst(.server)));
}

test "a server that asks its clients to stay means the first address: one that left it may change its network" {
    var server = Pair.settings(2);
    server.pins_peer = true;
    var pair: Pair = undefined;
    try pair.init(.{ .gives_ids = true, .client = willing(), .server = server, .preferred = Pair.at_desk });
    defer pair.deinit();
    pair.others[0] = mobile;
    try pair.handshake();
    const way: Connection.Way = .{ .number = 1 };
    try std.testing.expectError(error.MigrationDisabled, pair.client.move(pair.now, &way, .asked));
    var match: Match = .{};
    try match.play(&pair, 60);
    try std.testing.expect(isAt(&pair, &Pair.desk));
    try pair.client.move(pair.now, &way, .asked);
    try match.play(&pair, 60);
    try std.testing.expect(pair.server.peerAddress().eql(&mobile) and isAt(&pair, &Pair.desk));
    try expect.equal(@as(u8, 1), pair.server.socketInUse());
}

test "a client whose network goes while it asks at the other address has another network first, and goes there after" {
    var client = willing();
    client.roams = true;
    var pair: Pair = undefined;
    try pair.init(.{ .gives_ids = true, .client = client, .preferred = Pair.at_desk });
    defer pair.deinit();
    pair.others[0] = mobile;
    pair.way = .{ .number = 1 };
    try pair.handshake();
    try pair.pump();
    try std.testing.expect(pair.client.state.trial.? == .offered);
    pair.is_dead[0] = true;
    var match: Match = .{};
    try match.play(&pair, 120);
    try expect.equal(@as(u8, 1), pair.client.socketInUse());
    try std.testing.expect(isAt(&pair, Pair.homes.getPtrConst(.server)));
    try match.play(&pair, 300);
    try std.testing.expect(isAt(&pair, &Pair.desk));
    try expect.equal(@as(u8, 1), pair.server.socketInUse());
    try std.testing.expect(pair.server.peerAddress().eql(&mobile));
}

test "copies of a client's packets that somebody sends on to the other address bring nobody there" {
    var pair: Pair = undefined;
    try pair.init(.{ .gives_ids = true, .preferred = Pair.at_desk });
    defer pair.deinit();
    try pair.handshake();
    var match: Match = .{};
    try match.play(&pair, 60);
    match.came = .initFill(0);
    for (0..60) |_| {
        try pair.client.sendDatagram(pair.now, "one more", .{});
        try pair.pump();
        // Each is there before the packet itself.
        for (pair.flights.items) |*flight| {
            if (flight.to != .server) continue;
            var copy: [Connection.max_datagram_size]u8 = undefined;
            @memcpy(copy[0..flight.bytes.len], flight.bytes);
            pair.server.receive(pair.now, 1, &home, flight.mark, copy[0..flight.bytes.len]);
        }
        try match.play(&pair, 1);
    }
    try expect.equal(@as(u8, 0), pair.server.socketInUse());
    try std.testing.expect(!pair.server.state.tried.?.is_validated);
    try std.testing.expect(match.came.get(.server) >= 116 and match.came.get(.client) >= 58);
}

test "a client gets to the other address over a line that loses a tenth" {
    for (1..31) |seed| {
        var pair: Pair = undefined;
        try pair.init(.{ .seed = seed, .gives_ids = true, .client = willing(), .preferred = Pair.at_desk, .weather = .{ .lost = 10 } });
        defer pair.deinit();
        errdefer std.debug.print("seed {d}\n", .{seed});
        try pair.handshake();
        var match: Match = .{};
        try match.play(&pair, 250);
        try std.testing.expect(isAt(&pair, &Pair.desk));
        try expect.equal(@as(u8, 1), pair.server.socketInUse());
        try std.testing.expect(match.came.get(.server) >= 180 and match.came.get(.client) >= 180);
    }
}

test "what a server may not prefer is refused: the socket its client came by, and an id of another length" {
    var same = Pair.at_desk;
    same.way.number = 0;
    var short = Pair.at_desk;
    short.told.connection_id = Pair.id("short");
    for ([_]@TypeOf(same){ same, short }) |preferred| {
        var pair: Pair = undefined;
        try expect.failure(error.InvalidOptions, pair.init(.{ .preferred = preferred }));
    }
}
